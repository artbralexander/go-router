package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// OSPF virtual links (RFC 2328 section 15). A virtual link joins this router to another
// area border router through a transit area and behaves as an unnumbered point-to-point
// interface of the backbone: hellos and every other packet are unicast to the far end,
// across whatever routers the transit area has between the two.
//
// The link exists while the far router is reachable inside the transit area. Each SPF
// run (refreshVLinks) creates it, updates its cost and next hops, or removes it.

type vlKey struct{ transit, peer uint32 }

type ospfVLink struct {
	vlKey
	peerAddr netip.Addr // the far end's address in the transit area
	out      *ospfIface // the transit-area interface its packets leave through
	nhs      []ospfNH   // next hops toward the far end (routes through the link use these)
}

// hasFull reports whether the virtual link's neighbor is fully adjacent.
func (i *ospfIface) hasFull() bool {
	for _, n := range i.nbrs {
		if n.state == nbrFull {
			return true
		}
	}
	return false
}

// vlPeerAddr picks the address of the far router in the transit area: the interface
// address (link data) of one of its point-to-point or transit links that we can reach.
func (o *OSPF) vlPeerAddr(transit, peer uint32) netip.Addr {
	l := o.findLSA(transit, lsaRouter, peer)
	if l == nil {
		return netip.Addr{}
	}
	_, links := decodeRouterLSA(l.body())
	var other netip.Addr // with prefix suppression an address has no stub link
	for _, lk := range links {
		if lk.Type != linkP2P && lk.Type != linkTransit {
			continue
		}
		a := u32ToAddr(lk.Data)
		if o.lookupTable(o.table, a) == nil {
			continue
		}
		if lk.Type == linkTransit || lineAddr(links, lk.Data) {
			return a
		}
		if !other.IsValid() && !slices.ContainsFunc(o.ifaces, func(i *ospfIface) bool { return i.ifc.Addr == a }) {
			other = a // not ours, which the far end of a multi-area adjacency has as its link data
		}
	}
	return other
}

// vlinkRx is the virtual link that a packet arrived for: one of the backbone, sent to this
// router alone, on an interface of the transit area or one with an adjacency in that area.
// The far end is known by its router ID, as in FRR: it sends from the interface that its
// path to us leaves by, which need not have the address that we send to.
func (o *OSPF) vlinkRx(p ospfRx) *ospfIface {
	if p.ifc.virtual() || len(p.data) < 12 || p.dst.IsMulticast() || binary.BigEndian.Uint32(p.data[8:12]) != 0 {
		return nil
	}
	on := append([]*ospfIface{p.ifc}, p.ifc.multis...)
	if p.dst == p.ifc.ifc.Addr && slices.ContainsFunc(on, func(x *ospfIface) bool { return x.area == 0 && x.nbrs[p.src] != nil }) {
		return nil // a neighbor in the backbone on this very link, which may be the far end of a virtual link too
	}
	rid := binary.BigEndian.Uint32(p.data[4:8])
	for _, vi := range o.vlinks {
		if vi.virt.peer == rid && (slices.ContainsFunc(on, func(x *ospfIface) bool { return x.area == vi.virt.transit }) ||
			p.ifc.area != 0 && p.src == vi.virt.peerAddr) {
			return vi
		}
	}
	return nil
}

// fromAfar reports a hello of the backbone to this router alone whose sender is not on the
// link: the far end of a virtual link sent it. On a point-to-point interface it would make a
// neighbor, because those do not look at the sender's network.
func (p ospfRx) fromAfar() bool {
	return len(p.data) >= 12 && p.data[1] == ospfHello && !p.dst.IsMulticast() &&
		binary.BigEndian.Uint32(p.data[8:12]) == 0 && !p.ifc.ifc.Prefix.Contains(p.src)
}

// refreshVLinks brings the virtual links in line with the transit-area trees.
// Caller holds mu and has just run the SPF.
func (o *OSPF) refreshVLinks() {
	if len(o.vlConf) == 0 && len(o.vlinks) == 0 {
		return
	}
	if o.vlinks == nil {
		o.vlinks = map[vlKey]*ospfIface{}
	}
	changed := false
	for k, vi := range o.vlinks {
		if !slices.Contains(o.vlConf, k) { // removed from the configuration
			o.log.Info("virtual link removed", "peer", u32ToAddr(k.peer), "transit", u32ToAddr(k.transit))
			o.detach(vi)
			delete(o.vlinks, k)
			changed = true
		}
	}
	for _, k := range o.vlConf {
		var v *spfVertex
		if ta := o.areas[k.transit]; ta != nil {
			v = ta.tree.routerVertex(k.peer)
		}
		var addr netip.Addr
		if v != nil && len(v.nhs) > 0 && v.nhs[0].ifc != nil && v.nhs[0].ifc.wire() != nil {
			addr = o.vlPeerAddr(k.transit, k.peer)
		}
		vi := o.vlinks[k]
		if !addr.IsValid() {
			if vi != nil {
				o.log.Info("virtual link down", "peer", u32ToAddr(k.peer), "transit", u32ToAddr(k.transit))
				o.detach(vi)
				delete(o.vlinks, k)
				changed = true
			}
			continue
		}
		out := v.nhs[0].ifc
		cost := uint16(min(max(v.dist, 1), 65535))
		if vi != nil && vi.virt.peerAddr != addr {
			o.detach(vi) // the far end moved to another address: start over
			delete(o.vlinks, k)
			vi = nil
		}
		if vi == nil {
			name := "VL-" + u32ToAddr(k.peer).String()
			src := out.ifc.Addr
			vi = &ospfIface{
				cfg: o.vlinkConf(k), p2p: true, cost: cost, state: "Point-To-Point",
				nbrs: map[netip.Addr]*ospfNbr{}, authSeq: map[uint32]uint32{},
				ifc:  &ifaceInfo{Name: name, MTU: out.ifc.MTU, Addr: src, Prefix: netip.PrefixFrom(src, 32), Bits: 32},
				virt: &ospfVLink{vlKey: k, peerAddr: addr},
			}
			o.attach(vi, 0)
			o.vlinks[k] = vi
			o.log.Info("virtual link up", "peer", u32ToAddr(k.peer), "transit", u32ToAddr(k.transit), "addr", addr, "cost", cost)
			changed = true
		}
		if vi.cost != cost || vi.ifc.Addr != out.ifc.Addr {
			vi.cost, vi.ifc.Addr = cost, out.ifc.Addr
			vi.ifc.Prefix = netip.PrefixFrom(out.ifc.Addr, 32)
			changed = true
		}
		vi.virt.out, vi.virt.nhs = out, append(vi.virt.nhs[:0], v.nhs...)
	}
	if changed {
		o.dirty, o.spfDirty = true, true
	}
}
