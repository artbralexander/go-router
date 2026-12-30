package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// Mass withdrawal for host routes in VRFs (RFC 7432 section 8.2, applied to the addresses
// of symmetric IRB). A VTEP that loses its link to an Ethernet segment first withdraws one
// route, the Ethernet A-D route per segment, and then one MAC/IP route per host. The MACs
// follow the first through their next hop group (evpn_mh.go). Here the routes to all hosts
// of the segment leave the VTEP at once too, without waiting for a withdrawal of each.
//
// The rule is "worse than the other VTEPs of the segment", not "unusable": a host that no
// other VTEP advertises keeps its route, and a VTEP whose Ethernet A-D route never arrived
// (a route reflector or a route target filter between can keep it) is as good as any.

type vrfSegments struct {
	ad    map[esiID]map[netip.Addr]map[nlri]bool // A-D per segment routes, by VTEP
	gone  map[esiID]map[netip.Addr]bool          // VTEPs that withdrew theirs and still have host routes
	hosts map[esiID]map[nlri]netip.Addr
	esi   map[nlri]esiID // of the host routes in hosts
}

func newVRFSegments() vrfSegments {
	return vrfSegments{ad: map[esiID]map[netip.Addr]map[nlri]bool{}, gone: map[esiID]map[netip.Addr]bool{},
		hosts: map[esiID]map[nlri]netip.Addr{}, esi: map[nlri]esiID{}}
}

// segmentAD: n is an Ethernet A-D per segment route.
func segmentAD(n nlri) bool {
	const tag = 1 + 8 + 10 // type, RD, ESI
	return len(n.EVPN) >= tag+4 && n.EVPN[0] == evpnEthAD && binary.BigEndian.Uint32([]byte(n.EVPN[tag:tag+4])) == ethTagES
}

// segmentRoute takes a change of such a route. m.mu is held.
func (m *VRFs) segmentRoute(n nlri, best *bgpPath) {
	r, err := decodeEVPNKey(n.EVPN)
	if err != nil {
		return
	}
	esi, s := esiID(r.ESI), &m.segs
	had, now := netip.Addr{}, netip.Addr{}
	for a, ns := range s.ad[esi] {
		if ns[n] {
			had = a
		}
	}
	if best != nil && best.src != nil {
		now = best.Attrs.NextHop
	}
	if had == now {
		return
	}
	if had.IsValid() {
		if delete(s.ad[esi][had], n); len(s.ad[esi][had]) == 0 {
			if delete(s.ad[esi], had); len(s.ad[esi]) == 0 {
				delete(s.ad, esi)
			}
			if s.gone[esi] == nil {
				s.gone[esi] = map[netip.Addr]bool{}
			}
			s.gone[esi][had] = true
		}
	}
	if now.IsValid() {
		if s.ad[esi] == nil {
			s.ad[esi] = map[netip.Addr]map[nlri]bool{}
		}
		if s.ad[esi][now] == nil {
			s.ad[esi][now] = map[nlri]bool{}
		}
		s.ad[esi][now][n] = true
		delete(s.gone[esi], now)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range s.hosts[esi] {
		if !seen[a] {
			seen[a] = true
			m.importHost(a)
		}
	}
	m.forgetGone(esi)
}

// segmentHost notes that host route n belongs to a segment (zero: none, or withdrawn).
func (m *VRFs) segmentHost(n nlri, a netip.Addr, esi esiID) {
	s := &m.segs
	old, had := s.esi[n]
	if had && old != esi {
		delete(s.esi, n)
		if delete(s.hosts[old], n); len(s.hosts[old]) == 0 {
			delete(s.hosts, old)
		}
		m.forgetGone(old)
	}
	if esi.isZero() {
		return
	}
	if s.hosts[esi] == nil {
		s.hosts[esi] = map[nlri]netip.Addr{}
	}
	s.hosts[esi][n], s.esi[n] = a, esi
}

// forgetGone: once no host route of the segment is left there is nothing to remember.
func (m *VRFs) forgetGone(esi esiID) {
	if len(m.segs.hosts[esi]) == 0 || len(m.segs.gone[esi]) == 0 {
		delete(m.segs.gone, esi)
	}
}

// demoted: the VTEP of c has left the segment, and another VTEP of the segment has the
// host too, just as recently and for the same VRF.
func (m *VRFs) demoted(c hostCand, all []hostCand) bool {
	gone := m.segs.gone[c.h.esi]
	if c.h.esi.isZero() || !gone[c.best.Attrs.NextHop] {
		return false
	}
	return slices.ContainsFunc(all, func(o hostCand) bool {
		return o.h.esi == c.h.esi && o.h.vni == c.h.vni && o.h.ext == c.h.ext && o.h.label != 0 && o.seq == c.seq && !gone[o.best.Attrs.NextHop] &&
			slices.ContainsFunc(o.best.Attrs.ExtCommunities, func(x uint64) bool {
				return isRouteTarget(x) && slices.Contains(c.best.Attrs.ExtCommunities, x)
			})
	})
}
