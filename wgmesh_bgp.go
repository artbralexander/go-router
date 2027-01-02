package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func (n *NeighborConfig) discovery() bool { return len(n.WGDiscovery) > 0 }
func (n *NeighborConfig) overlay() bool   { return n.WGOverlay || len(n.WGVPN) > 0 }
func (n *NeighborConfig) meshPeer() bool  { return n.discovery() || n.overlay() }
func (n *NeighborConfig) meshAuto() bool  { return n.WGAuto || n.WGDirect }

// discovers: routes of this family on the session are sites, which only the mesh reads and
// writes (receive, exchange), never the RIB. Everything but VPN routes is, so that a family
// that was not enabled is refused there and never becomes a route.
func (n *NeighborConfig) discovers(f afiSafi) bool { return n.discovery() && !isVPN(f) }

// idleDiscovery is a neighbor of the time when discovery had its own session outside of
// WireGuard. No such session is made (wgMeshWarnings).
func (n *NeighborConfig) idleDiscovery() bool { return n.discovery() && !n.WGOverlay }

func (n *NeighborConfig) vpnFamily(f afiSafi) bool {
	return n.WGOverlay && isVPN(f) && contains(n.WGVPN, f.String())
}
func (n *NeighborConfig) discoveryFamily(f afiSafi) bool {
	return n.WGOverlay && (f == famIPv4 || f == famIPv6) && contains(n.WGDiscovery, strings.TrimSuffix(f.String(), "-unicast"))
}

type wgVersion struct {
	Epoch uint32
	Seq   uint64
	Key   [32]byte
}

type wgLearned struct {
	site       *wgSiteAdvert
	cert       *wgCert
	attrs      *pathAttrs
	version    wgVersion
	from       netip.Addr
	asn        uint32
	at         time.Time // when this advertisement was received (cache: when last vouched for)
	stale      bool      // served from the site cache: no discovery session vouches for it now
	staleSince time.Time // stale entries: when a discovery session last vouched for it
}

// A single worker owns the kernel. BGP and the VRF leaker read immutable
// snapshots and never wait for the worker or call each other under a lock.
type wgView struct {
	sites   map[netip.Addr]*wgLearned
	members map[netip.Addr]wgMember   // who has a peer in wg-ctl: may have a session
	pins    map[netip.Addr][][32]byte // the keys an anchor that we enrolled with may have
	control map[netip.Addr]uint32     // those whose tunnel is up: may be called
	links   map[string]map[netip.Addr]int
	paths   []wgPathStatus
	problem string
	// noRoutes says why no customer routes are exchanged (noVPNRoutes)
	noRoutes string
	// problems are what fails while the rest works
	problems []string
}
type wgMember struct {
	ASN  uint32
	Role uint8 // certRoleSpoke, certRoleAnchor
}

type wgMesh struct {
	next     atomic.Pointer[wgNext]
	cfg      *Config
	id       netip.Addr
	trust    meshTrust
	b        *BGP
	vrfs     *VRFs
	keys     *keyStore
	view     atomic.Pointer[wgView]
	rejected atomic.Uint64
	refusals wgRefusals // what was refused lately, for "test wireguard mesh" (wgmesh_doctor.go)
	rejMu    sync.Mutex
	warned   map[string]time.Time   // certificate expiry warnings already logged
	rejBy    map[string]uint64      // rejected advertisements by reason category (wgmesh_metrics.go)
	own      atomic.Pointer[wgCert] // our own certificate, for the expiry countdown
	// highest and the per-session tables are protected by b.mu.
	highest map[netip.Addr]wgVersion
	cut     map[wgTunnel]wgCut       // tunnels that follow a site's change of key before its advertisement says so; worker only
	direct  map[netip.Addr]time.Time // when the direct session of a stale site was last up; worker only
	cache   map[netip.Addr]*wgCached // verified sites outliving their anchors; see wgmesh_cache.go
	settled map[*session]time.Time   // first exchange that saw each discovery session
	cacheOK bool                     // the persisted cache has been read
	wake    chan struct{}
	enroll  *wgEnroll
	// newLists came from neighbors and are not in force yet; protected by b.mu (wgmesh_crl.go)
	newLists map[[8]byte]*wgCRL
	issuer   *wgIssuer    // of this anchor; worker only (wgmesh_renew.go)
	book     *wgTokenBook // worker; its contents are protected by enroll.mu
	renewal  atomic.Pointer[wgRenewStatus]
	issuerSt atomic.Pointer[wgIssuerStatus]
	runner   atomic.Pointer[enrollRunner]
	nat      *natSite // relay and hole punching (wgmesh_nat_mesh.go)
	// relayConf is what the worker lets an anchor's relay do, relayRun the relay's unit
	relayConf atomic.Pointer[mnRelayConf]
	relayRun  atomic.Pointer[relayRunner]
	dial      func(ctx context.Context, to netip.AddrPort) (net.Conn, error) // tests only
	// underlay is the firewall mark of the devices: the underlay VRF's (wg_underlay.go),
	// 0 for the global table. Set by the unit before the worker reads it.
	underlay atomic.Uint32
}

func (m *WGMeshConfig) trust() meshTrust {
	t := meshTrust{Revoked: map[uint64]bool{}}
	for _, r := range m.TrustRoots {
		if b, e := base64.StdEncoding.DecodeString(r); e == nil && len(b) == ed25519.PublicKeySize {
			t.Roots = append(t.Roots, ed25519.PublicKey(b))
		}
	}
	for _, serial := range m.Revoked {
		t.Revoked[serial] = true
	}
	return t
}

func newWGMesh(c *Config, b *BGP, vs *VRFs, keys *keyStore) *wgMesh {
	id, _ := netip.ParseAddr(c.WGMesh.SiteID)
	m := &wgMesh{cfg: c, b: b, id: id, vrfs: vs, keys: keys, trust: c.WGMesh.trustFor(keys), highest: map[netip.Addr]wgVersion{}, cut: map[wgTunnel]wgCut{}, direct: map[netip.Addr]time.Time{}}
	m.wake = make(chan struct{}, 1)
	m.enroll = newWGEnroll()
	m.enroll.wake = m.signal
	m.nat = newNATSite(m.signal)
	if vs != nil {
		for _, v := range vs.list() {
			if v.cfg.WG != nil && v.mrib != nil {
				v.mrib.mu.Lock()
				v.mrib.subs = append(v.mrib.subs, m.wake)
				v.mrib.mu.Unlock()
			}
		}
	}
	m.view.Store(&wgView{})
	return m
}

func (m *wgMesh) signal() {
	if m == nil {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *wgMesh) canDial(id netip.Addr, asn uint32) bool {
	if m == nil {
		return false
	}
	a := m.view.Load().control[id]
	return a != 0 && (asn == 0 || a == asn)
}

// member reports whether a site has a peer in wg-ctl, which alone can send from its site ID.
// Its session is accepted, also in the moment before the worker has seen the tunnel up.
func (m *wgMesh) member(id netip.Addr, asn uint32) bool {
	if m == nil {
		return false
	}
	a := m.view.Load().members[id].ASN
	return a != 0 && (asn == 0 || a == asn) || m.canDial(id, asn)
}

// is reports whether a member has a role; nobody has one who is no member.
func (m *wgMesh) is(id netip.Addr, role uint8) bool { return m.view.Load().members[id].Role == role }

func wgOrigin(a *pathAttrs) uint32 {
	if a == nil || len(a.ASPath) == 0 {
		return 0
	}
	last := a.ASPath[len(a.ASPath)-1]
	if last.Type != asSequence || len(last.ASNs) == 0 {
		return 0
	}
	return last.ASNs[len(last.ASNs)-1]
}

// verifyAdvert runs every check on a discovery advertisement that does not depend on a
// live session: decoding, the certificate, the signature, the origin AS, the key
// of a configured anchor, the endpoint records and the newest-version rule. It returns the
// reason in why, empty on success. The same checks vet an advertisement read back from the
// disk cache, which is untrusted.
func (m *wgMesh) verifyAdvert(id netip.Addr, a *pathAttrs, now time.Time) (site *wgSiteAdvert, cert *wgCert, v wgVersion, why string) {
	conf := m.cfg.WGMesh
	if len(a.TunnelEncap) == 0 {
		return nil, nil, wgVersion{}, "no tunnel encapsulation attribute (a router on the path may have dropped it)"
	}
	tlvs, err := decodeTunnelEncap(a.TunnelEncap)
	if err != nil {
		return nil, nil, wgVersion{}, fmt.Sprintf("tunnel encapsulation attribute: %v (%d bytes)", err, len(a.TunnelEncap))
	}
	site, err = parseWGSite(tlvs, conf.tunnelType(), conf.containerCode())
	switch {
	case err != nil:
		return nil, nil, wgVersion{}, fmt.Sprintf("site advertisement: %v", err)
	case site == nil:
		return nil, nil, wgVersion{}, fmt.Sprintf("no WireGuard advertisement in the attribute (%d bytes, %d tunnel TLVs)", len(a.TunnelEncap), len(tlvs))
	case site.SiteID != id || site.Port == 0 || len(site.Endpoints) == 0:
		return nil, nil, wgVersion{}, "advertisement does not match the prefix, or has no port or endpoint"
	}
	cert, err = m.trust.acceptSite(site, conf.tunnelType(), now)
	if err != nil {
		return nil, nil, wgVersion{}, err.Error()
	}
	if err := cert.checkASN(wgOrigin(a)); err != nil {
		return nil, nil, wgVersion{}, err.Error()
	}
	// An anchor that we enrolled with keeps its configured key, or one it rotated to.
	if keys, ok := m.view.Load().pins[id]; ok && (cert.Role != certRoleAnchor || !slices.Contains(keys, site.PublicKey)) {
		return nil, nil, wgVersion{}, "does not match the configured anchor"
	}
	if site.NextKey != nil && (*site.NextKey == site.PublicKey || site.NextKeyEpoch != site.Epoch+1) {
		return nil, nil, wgVersion{}, "next key does not follow the current epoch"
	}
	v = wgVersion{Epoch: site.Epoch, Key: site.PublicKey}
	for _, ep := range site.Endpoints {
		if ep.Flags == wgEPNAT && !ep.Addr.IsValid() { // it calls, nobody calls it
			v.Seq = max(v.Seq, ep.Seq)
			continue
		}
		if (ep.Flags != wgEPStatic && ep.Flags != wgEPDynamic) || !ep.Addr.IsGlobalUnicast() || ep.Addr.Is4In6() || ep.Port == 0 || ep.LocalPort != site.Port {
			return nil, nil, wgVersion{}, "unusable endpoint record"
		}
		v.Seq = max(v.Seq, ep.Seq)
	}
	if old, ok := m.highest[id]; ok && (v.Epoch < old.Epoch || v.Epoch == old.Epoch && (v.Key != old.Key || v.Seq < old.Seq)) {
		return nil, nil, wgVersion{}, "older than the newest version seen"
	}
	return site, cert, v, ""
}

// meshNow is the mesh for those that do not hold mu; nil when its unit does not run.
func (b *BGP) meshNow() *wgMesh {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mesh
}

// meshCapCode is the capability code of direct sessions; 0 without them.
func (b *BGP) meshCapCode() uint8 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mesh == nil {
		return 0
	}
	return b.mesh.cfg.WGMesh.DirectPeering.capCode()
}

// attachMesh gives the speaker its mesh. BGP runs before the mesh does: what a discovery
// session brought until now was dropped, and nobody would send it again.
func (b *BGP) attachMesh(m *wgMesh) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mesh = m
	b.askDiscovery()
}

// detachMesh ends the sessions that the mesh made. Those of configured neighbors stay, but
// bring and get nothing without it.
func (b *BGP) detachMesh() {
	b.syncDirect(nil)
	b.mu.Lock()
	b.mesh = nil
	b.mu.Unlock()
}

// askDiscovery asks every discovery neighbor for its advertisements again. One that supports
// no route refresh gets a new session. Caller holds mu.
func (b *BGP) askDiscovery() {
	for s := range b.sessions {
		if !s.peer.cfg.discovery() {
			continue
		}
		if !s.refresh {
			b.log.Warn("wireguard mesh: new session with a neighbor without route refresh to get its sites again", "peer", s.peer.name())
			go s.abort(notif(6, 6)) // Cease / Other Configuration Change
			continue
		}
		for _, f := range []afiSafi{famIPv4, famIPv6} {
			if s.families[f] {
				s.enqueue(encodeRouteRefresh(f))
			}
		}
	}
}

// Discovery never enters the unicast RIB. A rejected replacement withdraws
// only the candidate from this session, preserving other anchors' copies.
func (m *wgMesh) receive(s *session, n nlri, a *pathAttrs, now time.Time) {
	valid, why, what, about := false, "malformed", "advertisement", n.Prefix.Addr().String()
	if n.Prefix.Bits() == 0 {
		what, about = "list", ""
	}
	defer func() {
		if !valid {
			m.rejected.Add(1)
			m.countReject(why)
			m.refusals.add(wgRefusal{What: what, Site: about, From: s.peer.addr.String(), Reason: why, At: now})
			slog.Debug("wireguard mesh: discovery route rejected", "peer", s.peer.addr, "prefix", n.Prefix, "reason", why)
		}
		m.signal()
	}()
	if !n.Prefix.IsSingleIP() {
		why = "not a host route"
		if n.Prefix.Bits() == 0 {
			why = m.takeList(s, n, a)
			if valid = why == ""; valid {
				m.refusals.taken(what, about, s.peer.addr.String())
			}
		}
		return
	}
	id := n.Prefix.Addr()
	delete(s.wgIn, id)
	switch {
	case !s.peer.cfg.discoveryFamily(n.Fam):
		why = "discovery not enabled for the family"
		return
	case !id.IsGlobalUnicast() || id.Is4In6():
		why = "site ID is not a global unicast address"
		return
	case id == m.id:
		why = "our own site"
		return
	case m.is(s.peer.addr, certRoleSpoke) && id != s.peer.addr:
		why = "a spoke speaks for itself only"
		return
	case a == nil || a.hasAS(m.b.cfg.ASN) || wgOrigin(a) == 0:
		why = "AS path loop or empty"
		return
	case a.firstAS() == 0 || (!s.peer.cfg.RouteServer && a.firstAS() != s.peer.remoteAS()):
		why = "first AS is not the neighbor's"
		return
	}
	if limit := s.peer.cfg.MaxPrefix; limit > 0 && len(s.wgIn) >= limit {
		why = "maximum-prefix"
		return
	}
	site, cert, v, reason := m.verifyAdvert(id, a, now)
	if reason != "" {
		why = reason
		return
	}
	m.highest[id] = v
	if s.wgIn == nil {
		s.wgIn = map[netip.Addr]*wgLearned{}
	}
	s.wgIn[id] = &wgLearned{site: site, cert: cert, attrs: a, version: v, from: s.peer.addr, asn: wgOrigin(a), at: now}
	m.refusals.taken("advertisement", id.String(), s.peer.addr.String())
	valid = true
}

func (m *wgMesh) vpnSource(s *session, a *pathAttrs) bool { return m.vpnSourceAs(s, a, false) }

// vpnPath is vpnSource for a path already in the RIB. Routes do not outlive their session, so
// it is the same check.
func (m *wgMesh) vpnPath(p *bgpPath) bool { return m.vpnSource(p.src, p.Attrs) }

func (m *wgMesh) vpnSourceAs(s *session, a *pathAttrs, keep bool) bool {
	return m.vpnWhy(s, a, keep) == ""
}

// refusedVPN notes why a route was not taken.
func (m *wgMesh) refusedVPN(s *session, n nlri, a *pathAttrs, now time.Time) {
	if why := m.vpnWhy(s, a, false); why != "" && a != nil {
		m.refusals.add(wgRefusal{What: "route", Site: a.NextHop.String(), From: s.peer.addr.String(), Reason: why, At: now, n: n})
	}
}

// vpnWhy says why a customer's route from a session is not taken, "" when it is.
func (m *wgMesh) vpnWhy(s *session, a *pathAttrs, keep bool) string {
	if a == nil {
		return "it has no attributes"
	}
	v := m.view.Load()
	source := v.sites[a.NextHop]
	if source == nil {
		return "its next hop is a site that is not known here"
	}
	if source.asn != a.firstAS() {
		return fmt.Sprintf("it comes from AS %d, and the site is AS %d", a.firstAS(), source.asn)
	}
	if keep {
		sender := v.sites[s.peer.addr]
		if sender == nil || (s.peer.remoteAS() != 0 && sender.asn != s.peer.remoteAS()) {
			return "its sender is not a known site"
		}
	} else if !m.member(s.peer.addr, s.peer.remoteAS()) {
		return "its sender has no tunnel here"
	}
	if s.peer.addr != a.NextHop && (!s.peer.cfg.RouteServer || v.sites[s.peer.addr] == nil || v.sites[s.peer.addr].cert.Role != certRoleAnchor) {
		return "its sender speaks for another site and is not an anchor"
	}
	if !wgMatches(source.site, a.ExtCommunities, nil) {
		return "its route targets are in no VRF that the site's advertisement names"
	}
	return ""
}

func wgMatches(site *wgSiteAdvert, cs []uint64, imports map[uint64]bool) bool {
	for _, e := range site.VRFs {
		if e.Port != 0 && (imports == nil || imports[e.RT]) && slices.Contains(cs, e.RT) {
			return true
		}
	}
	return false
}

func (m *wgMesh) allowExport(best *bgpPath, s *session) bool {
	if !m.member(s.peer.addr, s.peer.remoteAS()) {
		return false
	}
	if best.src != nil {
		// between anchors only what comes from the site itself, as with iBGP: they are
		// all connected, and a route could run in circles among them otherwise
		if m.is(s.peer.addr, certRoleAnchor) && best.src.peer.addr != best.Attrs.NextHop {
			return false
		}
		return m.cfg.WGMesh.role() == wgRoleAnchor && s.peer.cfg.RouteServerClient && best.src.peer.cfg.overlay() && m.vpnPath(best)
	}
	if m.vrfs != nil {
		for _, v := range m.vrfs.list() {
			if v.cfg.WG != nil && v.cfg.WG.ListenPort != 0 && v.p.vpn && v.p.rd == best.NLRI.RD && len(v.p.exportRT) > 0 {
				return true
			}
		}
	}
	return false
}

// exchange runs under the BGP lock. Announcements use their own Adj-RIB-Out
// so an unrelated network statement cannot replace a signed host route.
func (m *wgMesh) exchange(local *wgSiteAdvert, now time.Time) map[netip.Addr]*wgLearned {
	m.b.mu.Lock()
	defer m.b.mu.Unlock()
	sites := map[netip.Addr]*wgLearned{}
	for s := range m.b.sessions {
		for id, r := range s.wgIn {
			if !m.trust.holds(r.cert, now) || m.highest[id] != r.version {
				delete(s.wgIn, id)
				continue
			}
			if old := sites[id]; old == nil || r.from.Less(old.from) {
				sites[id] = r
			}
		}
	}
	conf := m.cfg.WGMesh
	for s := range m.b.sessions {
		if !s.peer.cfg.discovery() {
			continue
		}
		m.sendLists(s)
		sent := map[netip.Addr][]byte{}
		// self: we are the next hop, our site ID. Discovery routes are never forwarded, and
		// receivers ignore it. A route-server relay keeps the originator's.
		offer := func(id netip.Addr, a *pathAttrs, self bool) {
			n := prefixNLRI(netip.PrefixFrom(id, id.BitLen()))
			if !s.families[n.Fam] || !s.peer.cfg.discoveryFamily(n.Fam) {
				return
			}
			if self {
				a = a.clone()
				a.NextHop = m.id
			}
			// Always MP_REACH_NLRI, for both families alike.
			msg := encodeMPUpdate(n.Fam, a, []nlri{n}, nil, s.as4, func(nlri) []byte { return nil })
			if len(msg) > bgpMaxLen {
				return
			}
			sent[id] = msg
			if s.wgRefresh || !bytes.Equal(s.wgOut[id], msg) {
				s.enqueue(msg)
			}
		}
		if local != nil {
			raw, err := local.attr(conf.tunnelType(), conf.containerCode())
			if err == nil {
				a := &pathAttrs{Origin: originIGP, TunnelEncap: raw}
				a.prepend(m.b.cfg.ASN)
				offer(m.id, a, true)
			}
			if conf.role() == wgRoleAnchor {
				relay := m.is(s.peer.addr, certRoleAnchor)
				for id, r := range sites {
					if relay && r.from != id { // see allowExport
						continue
					}
					if r.stale || r.from == s.peer.addr || r.attrs.hasAS(s.peer.remoteAS()) || slices.Contains(r.attrs.Communities, commNoAdvertise) || slices.Contains(r.attrs.Communities, commNoExport) {
						continue
					}
					a := r.attrs.clone()
					if !s.peer.cfg.RouteServerClient {
						a.prepend(m.b.cfg.ASN)
					}
					offer(id, a, !s.peer.cfg.RouteServerClient)
				}
			}
		}
		for id := range s.wgOut {
			if sent[id] != nil {
				continue
			}
			n := prefixNLRI(netip.PrefixFrom(id, id.BitLen()))
			if id.Is4() {
				s.enqueue(encodeUpdate(&bgpUpdateMsg{Withdrawn: []netip.Prefix{n.Prefix}}, s.as4))
			} else {
				s.enqueue(encodeMPUpdate(n.Fam, nil, nil, []nlri{n}, s.as4, nil))
			}
		}
		s.wgOut = sent
		if s.wgRefresh {
			s.wgRefresh = false
			for f := range s.families {
				if !s.peer.cfg.discovers(f) {
					continue
				}
				if f == famIPv4 {
					s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
				} else if f == famIPv6 {
					s.enqueue(encodeMPUpdate(f, nil, nil, nil, s.as4, nil))
				}
			}
		}
	}
	return m.mergeCache(sites, now)
}
