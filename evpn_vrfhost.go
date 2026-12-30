package main

import (
	"net/netip"
	"slices"
)

// Host routes in VRFs from the MAC/IP routes of other VTEPs (symmetric IRB, RFC 9135
// section 5). A MAC/IP route with two labels names the L3VNI of the VRF its host is in;
// a VRF with that VNI and a matching route target gets a /32 or /128 through the VTEP.
//
// Not used are
//   - hosts that are on this VTEP: the route of another VTEP of the same Ethernet segment,
//     or of the VTEP the host has just left, would send the packets away, and two VTEPs of
//     a segment would send them to each other;
//   - routes with a lower sequence number than another one for the same address.
//
// Two VTEPs of one Ethernet segment give one ECMP route, as the segment's MACs have a
// next hop group.

type hostImport struct {
	vni   uint32
	esi   esiID
	label uint32 // over MPLS: the label field of the VRF at the PE
	seq   uint32
	ext   bool // from another fabric (evpn_fabricvni.go)
}

// hostCand is a MAC/IP route that may lead to an address.
type hostCand struct {
	n    nlri
	best *bgpPath
	h    hostImport
	seq  uint32
}

// leaksToVRFs: prefix routes, MAC routes that carry an address, and the Ethernet A-D
// routes per segment (evpn_massmove.go).
func leaksToVRFs(n nlri) bool {
	return len(n.EVPN) > 0 && (n.EVPN[0] == evpnIPPrefix || n.EVPN[0] == evpnMACIP && len(n.EVPN) > 20 || segmentAD(n))
}

// hostRoute takes a change of a MAC/IP route. m.mu is held.
func (m *VRFs) hostRoute(n nlri, best *bgpPath) {
	r, err := decodeEVPNKey(n.EVPN)
	if err != nil || !r.IP.IsValid() || r.IP.IsLinkLocalUnicast() {
		return
	}
	if best != nil && best.src != nil {
		if m.hosts[r.IP] == nil {
			m.hosts[r.IP] = map[nlri]*bgpPath{}
		}
		m.hosts[r.IP][n] = best
		var esi esiID
		if full, err := evpnFromKey(n.EVPN, best.extra); err == nil && len(full.Labels) > 1 {
			esi = full.ESI
		}
		m.segmentHost(n, r.IP, esi)
	} else if _, ok := m.hosts[r.IP][n]; ok {
		m.importTo(n, nil, &hostImport{}, false)
		m.segmentHost(n, r.IP, esiID{})
		if delete(m.hosts[r.IP], n); len(m.hosts[r.IP]) == 0 {
			delete(m.hosts, r.IP)
		}
	} else {
		return
	}
	m.importHost(r.IP)
}

// importHost gives the VRFs the routes of one address again.
func (m *VRFs) importHost(a netip.Addr) {
	var cs []hostCand
	type side struct { // two fabrics may use one L3VNI, and know nothing of each other's moves
		vni uint32
		ext bool
	}
	top := map[side]uint32{} // the latest move
	for n, best := range m.hosts[a] {
		r, err := evpnFromKey(n.EVPN, best.extra)
		c := hostCand{n: n, best: best}
		if err == nil && len(r.Labels) > 1 {
			c.seq, _ = mobilityFromEC(best.Attrs.ExtCommunities)
			c.h = hostImport{r.Labels[1], r.ESI, r.Labels[1], c.seq, best.src.peer.externalFabric()}
			if mplsEncap(best.Attrs.ExtCommunities) && routerMACOf(best.Attrs) == nil {
				c.h.vni = 0 // a label, which says nothing about the VRF at another PE: movedSince
			}
			at := side{c.h.vni, c.h.ext}
			top[at] = max(top[at], c.seq)
		}
		cs = append(cs, c)
	}
	// the new ones first: the address keeps a route while it moves
	slices.SortFunc(cs, func(a, b hostCand) int { return int(int64(b.seq) - int64(a.seq)) })
	for _, c := range cs {
		best := c.best
		if c.h.label == 0 || c.h.vni != 0 && c.seq < top[side{c.h.vni, c.h.ext}] || m.demoted(c, cs) {
			best = nil
		}
		m.importTo(c.n, best, &c.h, false)
	}
}

// followHosts hears of hosts that come to this VTEP or leave it.
func (m *VRFs) followHosts(l *localHosts) {
	m.local = l
	l.onChange(func(a netip.Addr) { m.enqueue(leakEvent{host: a}) })
}

// sameSegment lists the other VTEPs of an imported host's Ethernet segment.
func sameSegment(paths []*bgpPath, best *bgpPath) (out []*bgpPath) {
	b := best.vpn
	if b.ESI.isZero() || b.VNI == 0 && len(b.Labels) == 0 && !b.SID.IsValid() {
		return nil
	}
	for _, x := range paths {
		if x != best && x.vpn != nil && x.vpn.ESI == b.ESI && x.vpn.VNI == b.VNI && len(x.vpn.Labels) == len(b.Labels) && x.vpn.SID.IsValid() == b.SID.IsValid() && x.vpn.PE != b.PE &&
			!slices.ContainsFunc(out, func(o *bgpPath) bool { return o.vpn.PE == x.vpn.PE }) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b *bgpPath) int { return a.vpn.PE.Compare(b.vpn.PE) })
	return out
}
