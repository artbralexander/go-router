package main

// OSPFv2 multi-area adjacencies (RFC 5185): one link that belongs to more than one area.
//
//	interface eth0
//	 ip ospf 1 area 0
//	 ip ospf multi-area 1
//	 ip ospf multi-area 2 cost 50
//
// Without it a link is in one area only, so traffic inside another area takes a longer way
// round, because an intra-area path always wins over one through the backbone.
//
// Each further area has an interface structure of its own (ospfIface.parent is set), always
// point-to-point, which uses the socket, the timers and the authentication of the
// interface. It exists while the interface does. A received packet belongs to it when its
// header has its area (multiFor). On a broadcast network the packets are unicast to the one
// neighbor; hellos are multicast until it is known, and a second neighbor is refused.
//
// The router LSA has a point-to-point link whose link data is the neighbor's address, not
// ours as elsewhere (RFC 5185 2.7), and no stub link: the network belongs to the area of
// the interface. So whatever looks up a link by its data asks ospfIface.names.

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// OSPFMultiArea is one further area of an interface.
type OSPFMultiArea struct {
	Area string `json:"area"`
	Cost int    `json:"cost,omitempty"` // 0: the interface's
}

func (o *OSPF2IfaceOpts) validateMulti(where string) error {
	for n, m := range o.MultiAreas {
		if a, err := netip.ParseAddr(m.Area); err != nil || !a.Is4() {
			return fmt.Errorf("%s: multi-area: bad area %q", where, m.Area)
		}
		if m.Cost < 0 || m.Cost > 65535 {
			return fmt.Errorf("%s: multi-area %s: the cost is 1-65535", where, m.Area)
		}
		if slices.ContainsFunc(o.MultiAreas[:n], func(x OSPFMultiArea) bool { return x.Area == m.Area }) {
			return fmt.Errorf("%s: multi-area %s is there twice", where, m.Area)
		}
	}
	return nil
}

// multiProblem says why an interface can have no further areas now ("" when it can).
func (i *ospfIface) multiProblem() string {
	switch {
	case i.passive:
		return "the interface is passive"
	case i.p2mp || i.nbma:
		return "the network type is " + i.cfg.Network
	}
	return ""
}

// syncMulti brings the multi-area adjacencies of interface i in line with its
// configuration. Caller holds o.mu.
func (o *OSPF) syncMulti(i *ospfIface) {
	want := map[uint32]OSPFMultiArea{}
	why := i.multiProblem()
	for _, m := range i.cfg.MultiAreas {
		a, _ := netip.ParseAddr(m.Area)
		reason := why
		if reason == "" && addrToU32(a) == i.area {
			reason = "it is the area of the interface"
		}
		if reason != "" {
			o.log.Warn("multi-area adjacency not used", "if", i.ifc.Name, "area", m.Area, "reason", reason)
			continue
		}
		want[addrToU32(a)] = m
	}
	for _, x := range slices.Clone(i.multis) {
		if _, ok := want[x.area]; !ok {
			o.log.Info("multi-area adjacency removed", "if", i.ifc.Name, "area", u32ToAddr(x.area))
			o.sayGoodbye(x)
			o.detach(x)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(want)) {
		n := slices.IndexFunc(i.multis, func(x *ospfIface) bool { return x.area == id })
		if n < 0 {
			x := &ospfIface{parent: i, ifc: i.ifc, p2p: true, unnum: i.unnum, prio: 1, state: "Point-To-Point",
				nbrs: map[netip.Addr]*ospfNbr{}, authSeq: map[uint32]uint32{}}
			i.multis = append(i.multis, x)
			o.attach(x, id)
			n = len(i.multis) - 1
			o.log.Info("multi-area adjacency", "if", i.ifc.Name, "area", u32ToAddr(id))
		}
		x := i.multis[n]
		if x.cfg.Name != "" && o.helloFor(x) != o.helloFor(i) {
			x.helloAt = time.Time{}
		}
		x.cfg, x.cost = i.cfg, i.cost
		x.cfg.MultiAreas, x.cfg.Network = nil, "point-to-point"
		if c := want[id].Cost; c > 0 {
			x.cost = uint16(c)
		}
		for _, nb := range x.nbrs {
			if !x.cfg.BFD && nb.bfdStop != nil {
				nb.bfdStop()
				nb.bfdStop = nil
			}
			o.bfdSync(nb)
		}
	}
	o.dirty, o.spfDirty = true, true
}

// dropMultis ends what an interface that goes away carries. Caller holds o.mu.
func (o *OSPF) dropMultis(i *ospfIface) {
	for _, x := range slices.Clone(i.multis) {
		o.detach(x)
	}
	if p := i.parent; p != nil {
		p.multis = slices.DeleteFunc(p.multis, func(x *ospfIface) bool { return x == i })
	}
}

// multiFor is the multi-area adjacency of interface i that a packet of this area from src
// belongs to, nil when there is none.
func (i *ospfIface) multiFor(area uint32, src netip.Addr) *ospfIface {
	for _, x := range i.multis {
		if x.area != area {
			continue
		}
		if !i.p2p {
			if !i.ifc.Prefix.Contains(src) {
				return nil
			}
			for a := range x.nbrs { // two routers only (RFC 5185 1.2)
				if a != src {
					return nil
				}
			}
		}
		return x
	}
	return nil
}

// multiDst is where a packet of a multi-area adjacency goes.
func (i *ospfIface) multiDst(dst netip.Addr) netip.Addr {
	if i.parent.p2p || !dst.IsMulticast() {
		return dst
	}
	for a := range i.nbrs {
		return a
	}
	return dst // nobody yet: the hello looks for the neighbor
}

// wire is the socket of the link: a multi-area adjacency sends through its interface's.
func (i *ospfIface) wire() pktConn {
	if i.parent != nil {
		return i.parent.conn
	}
	return i.conn
}

// names reports whether the link data of one of our point-to-point or transit links means
// this interface.
func (i *ospfIface) names(data uint32) bool {
	if i.parent == nil || i.unnum {
		return i.linkData() == data
	}
	for a := range i.nbrs {
		if addrToU32(a) == data {
			return true
		}
	}
	return false
}

// p2pData is the link data of the point-to-point link to neighbor n.
func (i *ospfIface) p2pData(n *ospfNbr) uint32 {
	if i.parent == nil || i.unnum {
		return i.linkData()
	}
	return addrToU32(n.addr)
}

// lineAddr reports whether data, the link data of a point-to-point link in a router LSA, is
// an address of that router: it has a stub link for the network then. On a multi-area
// adjacency it is the neighbor's.
func lineAddr(links []routerLink, data uint32) bool {
	return slices.ContainsFunc(links, func(l routerLink) bool {
		return l.Type == linkStub && l.Data != 0 && l.ID&l.Data == data&l.Data
	})
}

// p2pAddrs are the addresses of the two ends of a point-to-point link: link data l of the
// router with links mine, and back of the other end with links peer; 0 where nothing says it.
// On a multi-area adjacency the link data is the other end's address (RFC 5185 section 3.2).
// All routers of the area must find the same, so only its LSAs count.
func p2pAddrs(mine, peer []routerLink, l, back uint32) (local, remote uint32) {
	if l == back { // one end has a multi-area adjacency, the other an interface of the area
		if lineAddr(mine, l) {
			return l, 0
		}
		return 0, l
	}
	// Prefix suppression leaves out the networks too, but then other links have none either.
	numbered := func(links []routerLink) bool {
		return slices.ContainsFunc(links, func(x routerLink) bool { return x.Type == linkP2P && lineAddr(links, x.Data) })
	}
	if !lineAddr(mine, l) && !lineAddr(peer, back) && (numbered(mine) || numbered(peer)) {
		return back, l
	}
	return l, back
}

func (o *OSPF2IfaceOpts) multiLines() (out []string) {
	for _, m := range o.MultiAreas {
		l := "multi-area " + m.Area
		if m.Cost > 0 {
			l += fmt.Sprintf(" cost %d", m.Cost)
		}
		out = append(out, l)
	}
	return out
}

func multiAreaNode() *cliNode {
	apply := func(b *iosB, t []string) error {
		o := &b.ospfIf(b.iface).OSPF2IfaceOpts
		m := OSPFMultiArea{Area: ospfSpelling(modeOSPF, []string{"area", t[3]})[1]}
		if len(t) > 5 {
			m.Cost = atoi(t[5])
		}
		if n := slices.IndexFunc(o.MultiAreas, func(x OSPFMultiArea) bool { return x.Area == m.Area }); n >= 0 {
			o.MultiAreas[n] = m
			return nil
		}
		o.MultiAreas = append(o.MultiAreas, m)
		return nil
	}
	cost := func() *cliNode {
		return kw("cost", "Cost of the link in this area", param("<1-65535>", "Cost (default: the interface's)").set(apply).key(4))
	}
	return kw("multi-area", "Further areas of this link",
		param("A.B.C.D", "OSPF area ID in IP address format", cost()).set(apply).key(4),
		param("<0-4294967295>", "OSPF area ID as a decimal value", cost()).set(apply).key(4))
}
