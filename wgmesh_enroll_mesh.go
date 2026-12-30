package main

// What joins enrollment (wgmesh_enroll.go) with the rest of the mesh: the settings it gets from
// the configuration and our own advertisement, the peers the worker takes from it, and what
// the operator sees and clears.

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Ports that anchors will use for relaying in a later version (docs/wg-mesh-internals.md,
// "Reserved"): nothing listens there now, and nothing else of the mesh may take them.
const (
	wgReservedRelayPort  = 51818
	wgReservedRelayFirst = 52000
)

// enrollConf is what enrollment works with now: the identity in our advertisement (which is
// the next one after a key rotation) and the anchors of the configuration.
func (m *wgMesh) enrollConf(local *wgSiteAdvert, key secretKey) *enrollConf {
	c := m.cfg.WGMesh
	conf := &enrollConf{ID: m.id, ASN: m.b.cfg.ASN, Cert: local.Cert, Priv: key, Pub: local.PublicKey, Trust: m.trust,
		DiscoveryOnly: c.DiscoveryOnly, Server: c.role() == wgRoleAnchor, MaxSites: c.maxSites()}
	for _, a := range c.Anchors {
		addr, err := netip.ParseAddr(a.Address)
		raw, kerr := base64.StdEncoding.DecodeString(a.Key)
		if err != nil || kerr != nil || len(raw) != 32 || [32]byte(raw) == local.PublicKey {
			continue
		}
		pub, port := [32]byte(raw), a.Port
		if port == 0 {
			port = defaultWGListenPort
		}
		i := slices.IndexFunc(conf.Anchors, func(x enrollAnchorConf) bool { return x.Key == pub })
		if i < 0 {
			i = len(conf.Anchors)
			conf.Anchors = append(conf.Anchors, enrollAnchorConf{Key: pub})
		}
		x := &conf.Anchors[i]
		x.Asks = append(x.Asks, netip.AddrPortFrom(addr.Unmap(), uint16(a.enrollPort())))
		x.Tunnel = append(x.Tunnel, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
	}
	return conf
}

// followSites hands enrollment the keys that sites and anchors have rotated to. Only what a
// site says itself, in its own session and after it enrolled, is newer than its enrollment.
func (m *wgMesh) followSites(sites map[netip.Addr]*wgLearned, enrolled map[netip.Addr]enrolledPeer, now time.Time) {
	for id, p := range enrolled {
		r := sites[id]
		if r == nil {
			continue
		}
		if k := r.site.NextKey; k != nil && m.cut[id] == *k && p.Key != *k {
			m.enroll.follow(id, *k, r.site.NextCert, now) // its next key has completed a handshake
			continue
		}
		if r.stale || r.from != id || !r.at.After(p.Since) {
			continue
		}
		m.enroll.follow(id, r.site.PublicKey, r.site.Cert, now)
		m.enroll.announced(id, r.site.NextKey)
	}
}

// noVPNRoutes says why this site exchanges no customer routes although it has overlay VRFs:
// its anchors pass on nothing but sites, and it makes no sessions with the sites itself.
func (m *wgMesh) noVPNRoutes(enrolled map[netip.Addr]enrolledPeer) string {
	c := m.cfg
	if c.WGMesh.DirectPeering != nil || !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.WG != nil && v.WG.ListenPort != 0 }) {
		return ""
	}
	anchors := 0
	for _, p := range enrolled {
		if p.Client {
			anchors++
			if !p.Only && !c.WGMesh.DiscoveryOnly {
				return ""
			}
		}
	}
	if anchors == 0 {
		return ""
	}
	return "no VPN routes are exchanged: the anchors pass on sites only (discovery-only), and this site has no \"direct-peering\""
}

// ---------------------------------------------------------------- status

type wgEnrolledSite struct {
	Site, Role, Fingerprint string
	ASN                     uint32
	Enrolled, LastSeen      time.Time
	Session                 bool
}

type wgAnchorStatus struct {
	Address, Site, State, Reason, Fingerprint string
	ASN                                       uint32
	DiscoveryOnly, Session                    bool
	Answered, LastHandshake                   time.Time
	Tries                                     int // since the last answer that led to a tunnel
}

// wgEnrollStatus is the enrollment part of GET /api/wgmesh/status.
type wgEnrollStatus struct {
	Port     int               `json:",omitempty"` // an anchor's enrollment port
	Problem  string            `json:",omitempty"` // why it is not open
	Maximum  int               `json:",omitempty"`
	Sites    []wgEnrolledSite  `json:",omitempty"`
	Requests map[string]uint64 `json:",omitempty"` // by result
	Refused  string            `json:",omitempty"` // the last request that was refused, and why
	Anchors  []wgAnchorStatus  `json:",omitempty"`
}

func (e *wgEnroll) status(now time.Time) *wgEnrollStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := &wgEnrollStatus{Requests: map[string]uint64{}, Refused: e.refused}
	for k, v := range e.counts {
		st.Requests[k] = v
	}
	if e.conf != nil && e.conf.Server {
		st.Maximum = e.conf.MaxSites
	}
	for _, r := range e.sites {
		st.Sites = append(st.Sites, wgEnrolledSite{Site: r.ID.String(), Role: certRoleName(r.cert.Role), Fingerprint: keyFingerprint(r.Key[:]), ASN: r.ASN, Enrolled: r.At, LastSeen: r.Alive})
	}
	slices.SortFunc(st.Sites, func(a, b wgEnrolledSite) int { return strings.Compare(a.Site, b.Site) })
	for _, a := range e.anchors {
		row := wgAnchorStatus{Fingerprint: keyFingerprint(a.Key[:]), Reason: a.reason, Answered: a.answered, LastHandshake: a.handshake, Tries: a.tries, Session: a.session}
		if a.addr < len(a.conf.Asks) {
			row.Address = a.conf.Asks[a.addr].String()
		}
		if a.cert != nil {
			row.Site, row.ASN, row.DiscoveryOnly = a.ID.String(), a.ASN, a.Only
		}
		switch {
		case !a.needs(now):
			row.State = "enrolled"
		case a.cert != nil:
			row.State = "enrolling again"
		default:
			row.State = "enrolling"
		}
		st.Anchors = append(st.Anchors, row)
	}
	return st
}

// meshStatus is localMeshStatus with what the running mesh knows.
func (r *Router) meshStatus(now time.Time) wgLocalStatus {
	c := r.config()
	st := localMeshStatus(c, keyStoreFor(r.cfgPath), now, meshInterfaceAddresses)
	st.Warnings = c.wgMeshWarnings()
	if r.bgp == nil || r.bgp.mesh == nil {
		return st
	}
	m := r.bgp.mesh
	st.Enrollment = m.enroll.status(now)
	if c.WGMesh != nil && c.WGMesh.role() == wgRoleAnchor {
		st.Enrollment.Port = c.WGMesh.enrollPort()
		if run := m.runner.Load(); run != nil {
			st.Enrollment.Problem = run.problem()
		}
	}
	for i := range st.Enrollment.Sites {
		id, _ := netip.ParseAddr(st.Enrollment.Sites[i].Site)
		st.Enrollment.Sites[i].Session = m.b.meshUp(id)
	}
	if v := m.view.Load(); v.noRoutes != "" {
		st.Warnings = append(st.Warnings, v.noRoutes)
	}
	return st
}

func (r *Router) registerMeshAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/wgmesh/status", func(w http.ResponseWriter, _ *http.Request) { js(w, r.meshStatus(time.Now())) })
	mux.HandleFunc("POST /api/wgmesh/enrollment/clear", func(w http.ResponseWriter, q *http.Request) {
		id, err := netip.ParseAddr(q.URL.Query().Get("site"))
		if err != nil {
			http.Error(w, "site: a site ID is needed", http.StatusBadRequest)
			return
		}
		n := 0
		if r.bgp != nil && r.bgp.mesh != nil && r.bgp.mesh.enroll.forgetSite(id) {
			n = 1
			slog.Info("wireguard mesh: enrollment cleared", "site", id)
			r.bgp.mesh.signal()
		}
		js(w, apiCleared{n})
	})
}

func meshClearNode() *cliNode {
	return kw("wireguard", "WireGuard",
		kw("mesh", "WireGuard mesh",
			kw("enrollment", "Forget a site's enrollment and its clock; it has to enroll again",
				param("SITE-ID", "Site ID").do(func(c *cliCtx, a []string) error {
					return c.post("/api/wgmesh/enrollment/clear?site=" + a[len(a)-1])
				}))))
}

func (c *cliCtx) showWGEnrollment(e *wgEnrollStatus, warnings []string) {
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return time.Since(t).Round(time.Second).String() + " ago"
	}
	session := func(up bool) string {
		if up {
			return "BGP session up"
		}
		return "no BGP session"
	}
	if e != nil {
		for _, a := range e.Anchors {
			fmt.Fprintf(c.out, "  Anchor %s: %s, %s\n", a.Address, a.State, session(a.Session))
			if a.Site != "" {
				only := ""
				if a.DiscoveryOnly {
					only = ", discovery only"
				}
				fmt.Fprintf(c.out, "    Site %s, AS %d, key %s%s, last handshake %s\n", a.Site, a.ASN, a.Fingerprint, only, ago(a.LastHandshake))
			}
			if a.Reason != "" {
				fmt.Fprintf(c.out, "    %s (try %d)\n", a.Reason, a.Tries)
			}
		}
		if e.Port != 0 {
			fmt.Fprintf(c.out, "  Enrollment on UDP port %d: %d of at most %d sites\n", e.Port, len(e.Sites), e.Maximum)
			if e.Problem != "" {
				fmt.Fprintf(c.out, "    The port is not open: %s\n", e.Problem)
			}
			for _, s := range e.Sites {
				fmt.Fprintf(c.out, "    Site %s (%s), AS %d, key %s, enrolled %s, last seen %s, %s\n", s.Site, s.Role, s.ASN, s.Fingerprint, ago(s.Enrolled), ago(s.LastSeen), session(s.Session))
			}
			var counts []string
			for _, k := range sortedKeys(e.Requests) {
				counts = append(counts, fmt.Sprintf("%s %d", k, e.Requests[k]))
			}
			if len(counts) > 0 {
				fmt.Fprintf(c.out, "    Requests: %s\n", strings.Join(counts, ", "))
			}
			if e.Refused != "" {
				fmt.Fprintf(c.out, "    Last refused: %s\n", e.Refused)
			}
		}
	}
	for _, w := range warnings {
		fmt.Fprintf(c.out, "  Warning: %s\n", w)
	}
}
