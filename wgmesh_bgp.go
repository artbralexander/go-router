package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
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
func (n *NeighborConfig) vpnFamily(f afiSafi) bool {
	return n.WGOverlay && isVPN(f) && contains(n.WGVPN, f.String())
}
func (n *NeighborConfig) discoveryFamily(f afiSafi) bool {
	return (f == famIPv4 || f == famIPv6) && contains(n.WGDiscovery, strings.TrimSuffix(f.String(), "-unicast"))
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
	peerAS     uint32    // the AS of the session it came from, for the configured-anchor check
	stale      bool      // served from the site cache: no discovery session vouches for it now
	staleSince time.Time // stale entries: when a discovery session last vouched for it
}

// A single worker owns the kernel. BGP and the VRF leaker read immutable
// snapshots and never wait for the worker or call each other under a lock.
type wgView struct {
	sites   map[netip.Addr]*wgLearned
	control map[netip.Addr]uint32
	links   map[string]map[netip.Addr]int
	paths   []wgPathStatus
	problem string
	// problems are what fails while the rest works
	problems []string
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
	rejMu    sync.Mutex
	warned   map[string]time.Time   // certificate expiry warnings already logged
	rejBy    map[string]uint64      // rejected advertisements by reason category (wgmesh_metrics.go)
	own      atomic.Pointer[wgCert] // our own certificate, for the expiry countdown
	// highest and the per-session tables are protected by b.mu.
	highest map[netip.Addr]wgVersion
	cut     map[netip.Addr][32]byte  // sites whose next key has taken over before their advertisement says so; worker only
	cache   map[netip.Addr]*wgCached // verified sites outliving their anchors; see wgmesh_cache.go
	settled map[*session]time.Time   // first exchange that saw each discovery session
	cacheOK bool                     // the persisted cache has been read
	wake    chan struct{}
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
	m := &wgMesh{cfg: c, b: b, id: id, vrfs: vs, keys: keys, trust: c.WGMesh.trustFor(keys), highest: map[netip.Addr]wgVersion{}, cut: map[netip.Addr][32]byte{}}
	m.wake = make(chan struct{}, 1)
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
// live session: decoding, the certificate, the signature, the origin AS, the bootstrap key
// of a configured anchor, the endpoint records and the newest-version rule. It returns the
// reason in why, empty on success. The same checks vet an advertisement read back from the
// disk cache, which is untrusted.
func (m *wgMesh) verifyAdvert(id, peerAddr netip.Addr, peerAS uint32, a *pathAttrs, now time.Time) (site *wgSiteAdvert, cert *wgCert, v wgVersion, why string) {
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
	// An anchor's own site must match its configured bootstrap key: with the key in use, or with
	// the one it has announced, so that the line can be changed before the switch. acceptSite
	// has checked that the root certified the next key for this same site.
	for _, anchor := range conf.Anchors {
		if ip, err := netip.ParseAddr(anchor.Address); err == nil && ip == peerAddr && wgOrigin(a) == peerAS {
			is := func(k *[32]byte) bool { return k != nil && base64.StdEncoding.EncodeToString(k[:]) == anchor.Key }
			if cert.Role != certRoleAnchor || !is(&site.PublicKey) && !is(site.NextKey) {
				return nil, nil, wgVersion{}, "does not match the configured anchor"
			}
		}
	}
	if site.NextKey != nil && (*site.NextKey == site.PublicKey || site.NextKeyEpoch != site.Epoch+1) {
		return nil, nil, wgVersion{}, "next key does not follow the current epoch"
	}
	v = wgVersion{Epoch: site.Epoch, Key: site.PublicKey}
	for _, ep := range site.Endpoints {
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

// attachMesh gives the speaker its mesh. BGP runs before the mesh does: what a discovery
// session brought until now was dropped, and nobody would send it again.
func (b *BGP) attachMesh(m *wgMesh) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mesh = m
	b.askDiscovery()
}

// askDiscovery asks every discovery neighbor for its advertisements again. One that supports
// no route refresh gets a new session. Caller holds mu.
func (b *BGP) askDiscovery() {
	for s := range b.sessions {
		if !s.peer.cfg.discovery() {
			continue
		}
		if err := b.softIn(s); err != nil {
			b.log.Warn("wireguard mesh: new session with a discovery neighbor to get its sites again", "peer", s.peer.name(), "err", err)
			go s.abort(notif(6, 6)) // Cease / Other Configuration Change
		}
	}
}

// Discovery never enters the unicast RIB. A rejected replacement withdraws
// only the candidate from this session, preserving other anchors' copies.
func (m *wgMesh) receive(s *session, n nlri, a *pathAttrs, now time.Time) {
	valid, why := false, "malformed"
	defer func() {
		if !valid {
			m.rejected.Add(1)
			m.countReject(why)
			slog.Debug("wireguard mesh: discovery route rejected", "peer", s.peer.addr, "prefix", n.Prefix, "reason", why)
		}
		s.nrecv = len(s.wgIn)
		m.signal()
	}()
	if !n.Prefix.IsSingleIP() {
		why = "not a host route"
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
	site, cert, v, reason := m.verifyAdvert(id, s.peer.addr, s.peer.remoteAS(), a, now)
	if reason != "" {
		why = reason
		return
	}
	m.highest[id] = v
	if s.wgIn == nil {
		s.wgIn = map[netip.Addr]*wgLearned{}
	}
	s.wgIn[id] = &wgLearned{site: site, cert: cert, attrs: a, version: v, from: s.peer.addr, asn: wgOrigin(a), peerAS: s.peer.remoteAS(), at: now}
	valid = true
}

func (m *wgMesh) vpnSource(s *session, a *pathAttrs) bool { return m.vpnSourceAs(s, a, false) }

// vpnPath is vpnSource for a path already in the RIB. Routes do not outlive their session, so
// it is the same check.
func (m *wgMesh) vpnPath(p *bgpPath) bool { return m.vpnSource(p.src, p.Attrs) }

func (m *wgMesh) vpnSourceAs(s *session, a *pathAttrs, keep bool) bool {
	if a == nil {
		return false
	}
	v := m.view.Load()
	source := v.sites[a.NextHop]
	if source == nil || source.asn != a.firstAS() {
		return false
	}
	if keep {
		sender := v.sites[s.peer.addr]
		if sender == nil || (s.peer.remoteAS() != 0 && sender.asn != s.peer.remoteAS()) {
			return false
		}
	} else if !m.canDial(s.peer.addr, s.peer.remoteAS()) {
		return false
	}
	if s.peer.addr != a.NextHop && (!s.peer.cfg.RouteServer || v.sites[s.peer.addr] == nil || v.sites[s.peer.addr].cert.Role != certRoleAnchor) {
		return false
	}
	return wgMatches(source.site, a.ExtCommunities, nil)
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
	if !m.canDial(s.peer.addr, s.peer.remoteAS()) {
		return false
	}
	if best.src != nil {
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

// discoveryNextHop is our underlay address on the session, in the address family of the
// site ID. An IPv6 site ID over an IPv4-only session gets the IPv4-mapped form.
func discoveryNextHop(s *session, id netip.Addr) netip.Addr {
	switch {
	case id.Is4():
		return s.local4
	case s.local6.IsValid():
		return s.local6
	case s.local4.IsValid():
		return netip.AddrFrom16(s.local4.As16())
	}
	return netip.Addr{}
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
		if s.peer.cfg.discovery() {
			s.nrecv = len(s.wgIn)
		}
	}
	conf := m.cfg.WGMesh
	for s := range m.b.sessions {
		if !s.peer.cfg.discovery() {
			continue
		}
		sent := map[netip.Addr][]byte{}
		// self: we are the next hop. It is our underlay address on this session, never the
		// site ID: a route whose next hop is its own prefix loops through itself and FRR
		// refuses it. Discovery routes are never forwarded, so the next hop only has to be
		// valid; receivers ignore it. A route-server relay keeps the originator's.
		offer := func(id netip.Addr, a *pathAttrs, self bool) {
			n := prefixNLRI(netip.PrefixFrom(id, id.BitLen()))
			if !s.families[n.Fam] || !s.peer.cfg.discoveryFamily(n.Fam) {
				return
			}
			if self {
				a = a.clone()
				if a.NextHop = discoveryNextHop(s, id); !a.NextHop.IsValid() {
					return
				}
			}
			// Always MP_REACH_NLRI, even for IPv4: the Tunnel Encapsulation attribute
			// must be the last thing in the UPDATE for FRR to parse it, and the
			// legacy NLRI field would follow it.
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
				for id, r := range sites {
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
