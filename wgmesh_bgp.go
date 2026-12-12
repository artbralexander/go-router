package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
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
	site    *wgSiteAdvert
	cert    *wgCert
	attrs   *pathAttrs
	version wgVersion
	from    netip.Addr
	asn     uint32
}

// A single worker owns the kernel. BGP and the VRF leaker read immutable
// snapshots and never wait for the worker or call each other under a lock.
type wgView struct {
	sites   map[netip.Addr]*wgLearned
	control map[netip.Addr]uint32
	links   map[string]map[netip.Addr]int
	paths   []wgPathStatus
	problem string
}
type wgMesh struct {
	cfg      *Config
	id       netip.Addr
	trust    meshTrust
	b        *BGP
	vrfs     *VRFs
	keys     *keyStore
	view     atomic.Pointer[wgView]
	rejected atomic.Uint64
	// highest and the per-session tables are protected by b.mu.
	highest map[netip.Addr]wgVersion
	wake    chan struct{}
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
	m := &wgMesh{cfg: c, b: b, id: id, vrfs: vs, keys: keys, trust: c.WGMesh.trust(), highest: map[netip.Addr]wgVersion{}}
	m.wake = make(chan struct{}, 1)
	if vs != nil {
		for _, v := range vs.vrfs {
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

// Discovery never enters the unicast RIB. A rejected replacement withdraws
// only the candidate from this session, preserving other anchors' copies.
func (m *wgMesh) receive(s *session, n nlri, a *pathAttrs, now time.Time) {
	valid := false
	defer func() {
		if !valid {
			m.rejected.Add(1)
		}
		s.nrecv = len(s.wgIn)
		m.signal()
	}()
	if !n.Prefix.IsSingleIP() {
		return
	}
	id := n.Prefix.Addr()
	delete(s.wgIn, id)
	if !s.peer.cfg.discoveryFamily(n.Fam) || !id.IsGlobalUnicast() || id == m.id || id.Is4In6() || a == nil || a.hasAS(m.b.cfg.ASN) || wgOrigin(a) == 0 {
		return
	}
	if (!s.peer.cfg.RouteServer && a.firstAS() != s.peer.remoteAS()) || a.firstAS() == 0 {
		return
	}
	if limit := s.peer.cfg.MaxPrefix; limit > 0 && len(s.wgIn) >= limit {
		return
	}
	conf := m.cfg.WGMesh
	tlvs, err := decodeTunnelEncap(a.TunnelEncap)
	if err != nil {
		return
	}
	site, err := parseWGSite(tlvs, conf.tunnelType(), conf.containerCode())
	if err != nil || site == nil || site.SiteID != id || site.Port == 0 || len(site.Endpoints) == 0 {
		return
	}
	cert, err := m.trust.acceptSite(site, conf.tunnelType(), now)
	if err != nil || cert.checkASN(wgOrigin(a)) != nil {
		return
	}
	// An anchor's own site must match its configured bootstrap key.
	for _, anchor := range conf.Anchors {
		if ip, err := netip.ParseAddr(anchor.Address); err == nil && ip == s.peer.addr && wgOrigin(a) == s.peer.remoteAS() {
			if cert.Role != certRoleAnchor || base64.StdEncoding.EncodeToString(site.PublicKey[:]) != anchor.Key {
				return
			}
		}
	}
	v := wgVersion{Epoch: site.Epoch, Key: site.PublicKey}
	for _, ep := range site.Endpoints {
		if (ep.Flags != wgEPStatic && ep.Flags != wgEPDynamic) || !ep.Addr.IsGlobalUnicast() || ep.Addr.Is4In6() || ep.Port == 0 || ep.LocalPort != site.Port {
			return
		}
		v.Seq = max(v.Seq, ep.Seq)
	}
	if old, ok := m.highest[id]; ok && (v.Epoch < old.Epoch || v.Epoch == old.Epoch && (v.Key != old.Key || v.Seq < old.Seq)) {
		return
	}
	m.highest[id] = v
	if s.wgIn == nil {
		s.wgIn = map[netip.Addr]*wgLearned{}
	}
	s.wgIn[id] = &wgLearned{site, cert, a, v, s.peer.addr, wgOrigin(a)}
	valid = true
}

func (m *wgMesh) vpnSource(s *session, a *pathAttrs) bool {
	if a == nil {
		return false
	}
	v := m.view.Load()
	source := v.sites[a.NextHop]
	if source == nil || !m.canDial(s.peer.addr, s.peer.remoteAS()) || source.asn != a.firstAS() {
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
		return m.cfg.WGMesh.role() == wgRoleAnchor && s.peer.cfg.RouteServerClient && best.src.peer.cfg.overlay() && m.vpnSource(best.src, best.Attrs)
	}
	if m.vrfs != nil {
		for _, v := range m.vrfs.vrfs {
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
			if !now.Before(r.cert.NotAfter) || now.Before(r.cert.NotBefore) || m.highest[id] != r.version {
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
		offer := func(id netip.Addr, a *pathAttrs) {
			n := prefixNLRI(netip.PrefixFrom(id, id.BitLen()))
			if !s.families[n.Fam] || !s.peer.cfg.discoveryFamily(n.Fam) {
				return
			}
			var msg []byte
			if id.Is4() {
				msg = encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{n.Prefix}}, s.as4)
			} else {
				msg = encodeMPUpdate(n.Fam, a, []nlri{n}, nil, s.as4, func(nlri) []byte { return nil })
			}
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
				a := &pathAttrs{Origin: originIGP, NextHop: m.id, TunnelEncap: raw}
				a.prepend(m.b.cfg.ASN)
				offer(m.id, a)
			}
			if conf.role() == wgRoleAnchor {
				for id, r := range sites {
					if r.from == s.peer.addr || r.attrs.hasAS(s.peer.remoteAS()) || slices.Contains(r.attrs.Communities, commNoAdvertise) || slices.Contains(r.attrs.Communities, commNoExport) {
						continue
					}
					a := r.attrs.clone()
					if !s.peer.cfg.RouteServerClient {
						a.prepend(m.b.cfg.ASN)
						a.NextHop = m.id
					}
					offer(id, a)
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
	return sites
}
