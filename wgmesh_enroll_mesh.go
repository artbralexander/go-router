package main

// What joins enrollment (wgmesh_enroll.go) with the rest of the mesh: the settings it gets from
// the configuration and our own advertisement, the peers the worker takes from it, and what
// the operator sees and clears.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// enrollConf is what enrollment works with now: the identity in our advertisement (which is
// the next one after a key rotation) and the anchors of the configuration.
func (m *wgMesh) enrollConf(local *wgSiteAdvert, key secretKey) *enrollConf {
	c := m.cfg.WGMesh
	conf := &enrollConf{ID: m.id, ASN: m.b.cfg.ASN, Cert: local.Cert, Priv: key, Pub: local.PublicKey, Trust: m.trust,
		DiscoveryOnly: c.DiscoveryOnly, Issuer: m.issuer, Server: c.role() == wgRoleAnchor, MaxSites: c.maxSites(), Anchors: c.enrollAnchors(local.PublicKey)}
	return conf
}

// enrollAnchors are the anchors to ask, without this router itself.
func (m *WGMeshConfig) enrollAnchors(own [32]byte) (out []enrollAnchorConf) {
	for _, a := range m.Anchors {
		addr, err := netip.ParseAddr(a.Address)
		raw, kerr := base64.StdEncoding.DecodeString(a.Key)
		if err != nil || kerr != nil || len(raw) != 32 || [32]byte(raw) == own {
			continue
		}
		pub, port := [32]byte(raw), a.Port
		if port == 0 {
			port = defaultWGListenPort
		}
		i := slices.IndexFunc(out, func(x enrollAnchorConf) bool { return x.Key == pub })
		if i < 0 {
			i = len(out)
			out = append(out, enrollAnchorConf{Key: pub})
		}
		x := &out[i]
		x.Asks = append(x.Asks, netip.AddrPortFrom(addr.Unmap(), uint16(a.enrollPort())))
		x.Tunnel = append(x.Tunnel, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
	}
	return out
}

// followSites hands enrollment the keys that sites and anchors have rotated to. Only what a
// site says itself, in its own session and after it enrolled, is newer than its enrollment.
func (m *wgMesh) followSites(sites map[netip.Addr]*wgLearned, enrolled map[netip.Addr]enrolledPeer, now time.Time) {
	for id, p := range enrolled {
		r := sites[id]
		if r == nil {
			continue
		}
		// Has another of its keys completed a handshake in wg-ctl since it enrolled? What a VRF's
		// tunnel has seen does not count: the session runs in this one.
		if c, ok := m.cut[wgTunnel{"wg-ctl", id}]; ok && c.at.After(p.Since) && c.key != p.Key {
			switch k := r.site.NextKey; {
			case k != nil && c.key == *k:
				m.enroll.follow(id, c.key, r.site.NextCert, now)
				continue
			case k != nil && c.key == r.site.PublicKey:
				m.enroll.follow(id, c.key, r.site.Cert, now)
				continue
			}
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
	// Line says what the operator should change in the anchor line, whose key is not the one
	// in use
	Line string `json:",omitempty"`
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
		row.Line = a.lineText()
		switch {
		case e.conf == nil:
			row.State, row.Reason = "idle", "nothing is asked while the mesh is idle"
		case !a.Heard && !a.down(now):
			if !a.session && row.Reason == "" {
				row.Reason = "the tunnel is up, but there is no BGP session with the anchor"
			}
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

// lineText compares the key of the anchor line with the one in use.
func (a *enrollAnchor) lineText() string {
	switch {
	case a.cert == nil || a.Key == a.Pin:
		return ""
	case a.Next != nil && *a.Next == a.Pin:
		return "the \"anchor\" line has the key that the anchor will change to"
	}
	return fmt.Sprintf("the \"anchor\" line has the old key %s: the anchor uses %s now. Write \"key %s\" in the line",
		keyFingerprint(a.Pin[:]), keyFingerprint(a.Key[:]), base64.StdEncoding.EncodeToString(a.Key[:]))
}

// mesh is the running mesh, or nil.
func (r *Router) mesh() *wgMesh {
	if r.bgp == nil {
		return nil
	}
	return r.bgp.meshNow()
}

// meshStatus is localMeshStatus with what the running mesh knows.
func (r *Router) meshStatus(now time.Time) wgLocalStatus {
	c := r.config()
	st := localMeshStatus(c, keyStoreFor(r.cfgPath), now, meshInterfaceAddresses)
	st.Warnings = c.wgMeshWarnings()
	m := r.mesh()
	if m == nil {
		return st
	}
	st.Enrollment = m.enroll.status(now)
	st.Renewal, st.Issuer = m.renewal.Load(), m.issuerSt.Load()
	m.b.mu.Lock()
	st.Lists = m.trust.listStatus()
	m.b.mu.Unlock()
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
	r.registerMeshTest(mux) // wgmesh_doctor_run.go
	mux.HandleFunc("GET /api/wgmesh/relay", func(w http.ResponseWriter, _ *http.Request) { js(w, r.relayStatus()) })
	mux.HandleFunc("POST /api/wgmesh/enrollment/clear", func(w http.ResponseWriter, q *http.Request) {
		id, err := netip.ParseAddr(q.URL.Query().Get("site"))
		if err != nil {
			http.Error(w, "site: a site ID is needed", http.StatusBadRequest)
			return
		}
		n := 0
		if m := r.mesh(); m != nil && m.enroll.forgetSite(id) {
			n = 1
			slog.Info("wireguard mesh: enrollment cleared", "site", id)
			m.signal()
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
			if a.Line != "" {
				fmt.Fprintf(c.out, "    Note: %s\n", a.Line)
			}
			if a.Reason != "" && a.Tries == 0 {
				fmt.Fprintf(c.out, "    %s\n", a.Reason)
			} else if a.Reason != "" {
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

// ---------------------------------------------------------------- worker

// behindNAT: this site says that it has no public address of the family.
func (m *WGMeshConfig) behindNAT(v4 bool) bool {
	return slices.ContainsFunc(m.Endpoints, func(ep WGEndpointConf) bool {
		return ep.Mode == wgEndpointModeNAT && (ep.Family == "ipv4") == v4
	})
}

// startEnrollment gives enrollment its sockets and its state file. The result ends it.
func (m *wgMesh) startEnrollment(ctx context.Context) func() {
	run := newEnrollRunner(m.enroll, filepath.Join(filepath.Dir(m.keys.dir), "wg-enroll.json"))
	run.load(time.Now())
	m.runner.Store(run)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		run.run(ctx)
	}()
	return func() {
		cancel()
		<-done
		m.runner.Store(nil)
	}
}

// followConfig tells the runner which sockets the configuration needs, and the operator what
// in a new configuration means nothing.
func (w *wgWorker) followConfig() {
	c := w.cfg.WGMesh
	if run := w.runner.Load(); run != nil {
		s := enrollSockets{client: len(c.Anchors) > 0, vrf: c.VRF}
		if c.role() == wgRoleAnchor {
			s.port = c.enrollPort()
		}
		run.set(s)
	}
	if w.told != w.cfg {
		w.told = w.cfg
		now := w.cfg.wgMeshWarnings()
		for _, s := range now {
			if !slices.Contains(w.warnings, s) {
				slog.Warn("wireguard mesh: " + s)
			}
		}
		w.warnings = now
	}
}

// enrollPass brings enrollment up to date with our identity and the sites, and takes its peers.
func (w *wgWorker) enrollPass(v *wgView, local *wgSiteAdvert, key *secretKey, now time.Time) {
	if key != nil {
		w.priv = key
	}
	if w.priv != nil {
		if pub, err := wgPublicKey(*w.priv); err == nil && pub == local.PublicKey {
			conf := w.enrollConf(local, *w.priv)
			conf.Also = w.otherKeys(local, now)
			w.enroll.configure(conf, now)
		}
	}
	w.followSites(v.sites, w.enroll.peers(), now)
	w.enrolled = w.enroll.peers()
	w.callAnswered()
	v.pins = w.enroll.pins()
	v.noRoutes = w.noVPNRoutes(w.enrolled)
	if v.noRoutes != "" && v.noRoutes != w.view.Load().noRoutes {
		slog.Warn("wireguard mesh: " + v.noRoutes)
	}
	for id := range w.renewed {
		if _, ok := w.enrolled[id]; !ok {
			delete(w.renewed, id)
		}
	}
}

// otherKeys are the identity keys that an anchor answers enrollments with beside the one in
// use: the next one from its announcement on, and the one before for a time.
func (w *wgWorker) otherKeys(local *wgSiteAdvert, now time.Time) (out []enrollIdentity) {
	if w.cfg.WGMesh.role() != wgRoleAnchor {
		return nil
	}
	add := func(name string, want [32]byte, next bool) {
		key, err := w.keys.wireguardKey(name)
		if err != nil {
			return // the operator has removed it
		}
		if pub, err := wgPublicKey(key); err == nil && pub == want && pub != local.PublicKey {
			out = append(out, enrollIdentity{Priv: key, Pub: pub, Next: next})
		}
	}
	if w.rot != nil && local.NextKey != nil && *local.NextKey == w.rot.Next {
		add(w.rot.KeyName, w.rot.Next, true)
	}
	if r := w.state.Retired; r != nil && now.Unix() < r.Until {
		add(r.Name, r.Key, false)
	}
	return out
}

// setMembers notes who gets a peer in wg-ctl, and so may have a session.
func (w *wgWorker) setMembers(v *wgView, ctl *wgPlan) {
	for id := range ctl.peers {
		if e, ok := w.enrolled[id]; ok {
			v.members[id] = wgMember{e.ASN, e.Role}
		} else if r := v.sites[id]; r != nil {
			v.members[id] = wgMember{r.asn, r.cert.Role}
		}
	}
}

// enrollHeard tells enrollment what the kernel knows of its peers, and lets those start with a
// new handshake whose other end has forgotten the old one.
func (w *wgWorker) enrollHeard(p *wgPlan, have map[[32]byte]wgPeerState, now time.Time) {
	p.renew = map[[32]byte]bool{}
	for id, e := range w.enrolled {
		q := p.peers[id]
		if q == nil {
			continue
		}
		st, ok := have[q.PublicKey]
		w.enroll.tunnel(id, q.PublicKey, st.LastHandshake, st.RxBytes, w.b.meshUp(id), now)
		if ok && w.renewed[id] != e.Renew && now.Sub(st.LastHandshake) >= 10*time.Second {
			p.renew[q.PublicKey] = true
		}
	}
}

// pathByEnrollment finds how a peer is reached when it is not by the endpoints that both sides
// advertise: an anchor at the address that answered (own), a site that calls us (calls). The
// reason in why is for a peer that is reached neither way.
func (w *wgWorker) pathByEnrollment(p *wgPlan, id netip.Addr, local, site *wgSiteAdvert, common bool) (own netip.AddrPort, calls bool, why string) {
	if e, ok := w.enrolled[id]; ok && p.vrf == "" {
		return e.Endpoint, !e.Client, ""
	}
	if common {
		return own, false, ""
	}
	if !slices.ContainsFunc(site.Endpoints, func(ep wgEndpoint) bool { return ep.Flags == wgEPNAT }) {
		return own, false, "no common endpoint"
	}
	if slices.ContainsFunc(local.Endpoints, func(ep wgEndpoint) bool { return ep.Addr.IsValid() }) {
		return own, true, ""
	}
	return own, false, wgNoOffer
}

func wgEndpointText(a netip.AddrPort) string {
	if !a.IsValid() {
		return "none (it has not called yet)"
	}
	return a.String()
}

// placeID keeps the site ID on wg-ctl while no other interface has it.
func (w *wgWorker) placeID() {
	host := netip.PrefixFrom(w.id, w.id.BitLen())
	other, err := w.sys().elsewhere(w.id)
	if err != nil {
		w.note("site ID", err)
		return
	}
	has := slices.Contains(w.sys().addresses("wg-ctl"), w.id)
	switch {
	case !other && !has:
		if err := w.sys().addAddress("wg-ctl", host); err != nil {
			w.note("site ID", err)
			return
		}
		for r := range w.routes { // the kernel dropped those from an address that was gone
			if r.device == "wg-ctl" {
				delete(w.routes, r)
			}
		}
	case other && has:
		if err := w.sys().dropAddress("wg-ctl", host); err != nil {
			w.note("site ID", err)
		}
	}
}

func (wgSystem) dropAddress(name string, p netip.Prefix) error { return addrDelete(name, p) }

func (wgSystem) elsewhere(id netip.Addr) (bool, error) {
	all, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(all, func(a net.Addr) bool {
		p, err := netip.ParsePrefix(a.String())
		return err == nil && p.Addr().Unmap() == id
	}) {
		return false, nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, i := range ifs {
		// the address of a port in a VRF is another one
		if i.Name != "wg-ctl" && slices.Contains(meshInterfaceAddresses(i.Name), id) && ifaceMaster(i.Name) == "" {
			return true, nil
		}
	}
	return false, nil
}

// callAnswered starts the sessions with the anchors that have just answered: they know us now.
func (w *wgWorker) callAnswered() {
	for id, p := range w.enrolled {
		if p.Client && !w.called[id].Equal(p.Since) {
			w.called[id] = p.Since
			w.callNow(id)
		}
	}
}

// callNow makes a neighbor that waits for its next attempt to connect try at once.
func (m *wgMesh) callNow(id netip.Addr) {
	if p := m.b.peerMap()[id]; p != nil && p.cfg.overlay() {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

// callNew makes the sessions with sites whose tunnel has just come up start now.
func (m *wgMesh) callNew(old, v *wgView) {
	for id := range v.control {
		if old.control[id] == 0 {
			m.callNow(id)
		}
	}
}

// ---------------------------------------------------------------- sessions

// dialSite opens a session inside wg-ctl; the tests have a network of their own.
func (m *wgMesh) dialSite(ctx context.Context, d *net.Dialer, to netip.AddrPort) (net.Conn, error) {
	if m.dial != nil {
		return m.dial(ctx, to)
	}
	return d.DialContext(ctx, "tcp", to.String())
}

// intoTunnel ties an accepted session to wg-ctl, whatever the routes say later. One that cannot
// be tied to it is refused.
func (m *wgMesh) intoTunnel(conn net.Conn) error {
	if m == nil {
		return errors.New("the WireGuard mesh is not running")
	}
	c, ok := conn.(syscall.Conn)
	f := bindToDevice("wg-ctl")
	if !ok || f == nil {
		return errors.New("the connection cannot be bound to wg-ctl")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return f("", "", raw)
}
