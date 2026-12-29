package main

// OSPFv3's segment routing in BGP link state: with MPLS (RFC 8666, TLVs of RFC 9085) and
// over IPv6 (RFC 9513, TLVs of RFC 9514). SIDs are in extended LSAs (RFC 8362), which name
// the same links and prefixes as the LSAs of RFC 5340: the sparse mode sends both, the full
// one only the extended ones. So the objects are made from the ordinary form
// (bgp_ls_ospf6.go), and this file adds what the extended LSAs say about them.

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
)

type lsOSPF6Link struct {
	router6Link
	attrs []lsTLV
}

// lsOSPF6Pfx names a prefix advertisement: the LSA type of RFC 5340, and for a prefix of a
// LAN the interface ID of its network LSA.
type lsOSPF6Pfx struct {
	ospfSRScope
	t   uint16
	net bool
	ifc uint32
	p   netip.Prefix
}

type lsOSPF6SR struct {
	fam    *OSPF6 // for the decoders that depend on the address family
	nodes  map[ospfSRScope][]lsTLV
	flex   map[ospfSRScope]*lsFlexDefs
	links  map[ospfSRScope][]lsOSPF6Link
	pfx    map[lsOSPF6Pfx][]lsTLV
	ranges map[ospfSRKey]lsTLV
	srv6   map[ospfSRScope]*ospf6SRv6Node
}

// lsOSPF6Extra reports whether an LSA of type t is one that only this file reads.
func lsOSPF6Extra(t uint16) bool {
	return t == lsa6RI || t == lsa6Locator || t == lsa6LocatorAS || lsa6Extended(t)
}

func (d *lsOSPF6DB) segmentRouting() *lsOSPF6SR {
	db := &OSPF6{rid: d.rid, v4: d.v4, lsdb: map[lsa6Key]*lsa6{}}
	s := &lsOSPF6SR{fam: db, nodes: map[ospfSRScope][]lsTLV{}, flex: map[ospfSRScope]*lsFlexDefs{}, links: map[ospfSRScope][]lsOSPF6Link{},
		pfx: map[lsOSPF6Pfx][]lsTLV{}, ranges: map[ospfSRKey]lsTLV{}, srv6: map[ospfSRScope]*ospf6SRv6Node{}}
	ls := make([]*lsa6, 0, len(d.extra))
	for i := range d.extra {
		ls = append(ls, &d.extra[i])
		db.lsdb[d.extra[i].lsa6Key] = &d.extra[i]
	}
	if !d.v4 { // locators are IPv6 prefixes (RFC 9513 section 1)
		for _, n := range db.srv6Read() {
			s.srv6[n.scope] = n
		}
	}
	// of several LSAs for one thing the one with the lowest ID counts
	slices.SortFunc(ls, func(a, b *lsa6) int { return cmp.Compare(a.ID, b.ID) })
	for _, l := range ls {
		s.read(l)
	}
	for sc, f := range s.flex {
		s.nodes[sc] = append(s.nodes[sc], f.tlvs(lsProtoOSPF6)...)
	}
	return s
}

func (s *lsOSPF6SR) read(l *lsa6) {
	defer recoverInput("ospfv3 segment routing", nil)
	sc := ospfSRScope{area: l.Scope, as: l.Type == lsa6EExternal, adv: l.Adv}
	if l.Type == lsa6RI {
		if s.flex[sc] == nil {
			s.flex[sc] = &lsFlexDefs{}
		}
		s.nodes[sc] = lsOSPFNode(s.nodes[sc], s.flex[sc], l.body(), true)
		return
	}
	if !lsa6Extended(l.Type) {
		return
	}
	fixed, tlvs, ok := e6Body(l.Type, l.body())
	if !ok {
		return
	}
	k := lsOSPF6Pfx{ospfSRScope: sc, t: lsa6BaseType(l.Type)}
	want := uint16(e6InterPfx)
	switch l.Type {
	case lsa6EIntraPfx:
		want = e6IntraPfx
		if ref := binary.BigEndian.Uint16(fixed[2:]); ref == lsa6Network || ref == lsa6ENetwork {
			k.net, k.ifc = true, binary.BigEndian.Uint32(fixed[4:])
		}
	case lsa6EExternal, lsa6ENSSA:
		want = e6External
	}
	for _, t := range tlvs {
		switch {
		case l.Type == lsa6ERouter:
			if t.t == e6RouterLink {
				s.link(sc, t.v)
			}
		case t.t == e6PrefixRange:
			s.mapping(sc, t.v)
		case t.t == want && (l.Type == lsa6EInterPfx || want != e6InterPfx):
			s.prefix(k, t.v)
		}
	}
}

func (s *lsOSPF6SR) link(sc ospfSRScope, v []byte) {
	l, ok := decodeE6Link(v)
	if !ok {
		return
	}
	x := lsOSPF6Link{router6Link: l.router6Link}
	subs, _ := parseOTLVs(v[16:])
	for _, u := range subs {
		var t lsTLV
		ok := false
		switch {
		case u.t == e6SubAdjSID && len(u.v) > 4:
			t, ok = lsSIDTLV(lsTLVAdjSID, u.v[0], 0x60, u.v[1], nil, u.v[4:])
		case u.t == e6SubLANAdjSID && len(u.v) > 8:
			t, ok = lsSIDTLV(lsTLVLANAdjSID, u.v[0], 0x60, u.v[1], u.v[4:8], u.v[8:])
		case u.t == e6SubEndX, u.t == e6SubLANEndX:
			var e isisSID
			if e, ok = decodeOSPF6EndX(u.t, u.v); !ok || !s.inLocator(sc, e) {
				continue
			}
			t = lsEndX(lsTLVEndX, e, nil)
			if u.t == e6SubLANEndX {
				t = lsEndX(lsTLVLANEndXOSPF, e, u.v[8:12])
			}
		}
		if ok {
			x.attrs = append(x.attrs, t)
		}
	}
	if len(x.attrs) > 0 {
		s.links[sc] = append(s.links[sc], x)
	}
}

// inLocator reports whether the SID of an adjacency may be used: it must be in a locator of
// its algorithm (RFC 9513 section 9).
func (s *lsOSPF6SR) inLocator(sc ospfSRScope, e isisSID) bool {
	n := s.srv6[sc]
	return n != nil && slices.ContainsFunc(n.Locators, func(l ospf6Locator) bool { return l.Algo == e.Algo && l.Prefix.Contains(e.SID) })
}

func (s *lsOSPF6SR) prefix(k lsOSPF6Pfx, v []byte) {
	e, ok := parseE6Prefix(v)
	if ok {
		k.p, ok = s.fam.familyPfx(e.Prefix)
	}
	if !ok || s.pfx[k] != nil {
		return
	}
	out := []lsTLV{{lsTLVPfxAttr, []byte{e.Opts}}}
	var algos [256]int
	for _, x := range e.Subs {
		switch {
		case x.t == e6SubPrefixSID && len(x.v) > 4:
			if sid, ok := lsSIDTLV(lsTLVPrefixSID, x.v[0], 0x0c, x.v[1], nil, x.v[4:]); ok {
				algos[x.v[1]]++
				out = append(out, sid)
			}
		case x.t == ospf6SubFAPM && len(x.v) == 8:
			out = lsFlexMetric(out, x.v[0], x.v[1], x.v[4:])
		}
	}
	// several SIDs of one algorithm: none counts (RFC 8666 section 6)
	out = slices.DeleteFunc(out, func(t lsTLV) bool { return t.T == lsTLVPrefixSID && algos[t.V[1]] > 1 })
	s.pfx[k] = lsSortSIDs(out)
}

const ospf6SubFAPM = 26 // of a prefix in an extended LSA (RFC 9350)

func (s *lsOSPF6SR) mapping(sc ospfSRScope, v []byte) {
	m, ok := decodeOSPF6Range(v)
	if !ok || m.Prefix.Addr().Is4() != s.fam.v4 {
		return
	}
	size := 4
	if v[1] == 1 {
		size = (int(v[0]) + 31) / 32 * 4
	}
	subs, _ := parseOTLVs(v[8+size:])
	k := ospfSRKey{ospfSRScope: sc, p: m.Prefix}
	for _, x := range subs {
		if _, have := s.ranges[k]; have || x.t != e6SubPrefixSID || len(x.v) <= 4 {
			continue
		}
		if sid, ok := lsSIDTLV(lsTLVPrefixSID, x.v[0], 0x0c, x.v[1], nil, x.v[4:]); ok {
			s.ranges[k] = lsRangeTLV(v[4], v[2:4], sid)
		}
	}
}

func (s *lsOSPF6SR) linkTLVs(area, rid uint32, l router6Link) []lsTLV {
	for _, x := range s.links[ospfSRScope{area: area, adv: rid}] {
		l.Metric = x.Metric // the two LSAs change one after the other
		if x.router6Link == l {
			return x.attrs
		}
	}
	return nil
}

// objects adds what no ordinary LSA has: ranges of mapping servers, locators and SIDs.
func (s *lsOSPF6SR) objects(c *lsObjects, areas map[uint32]*lsOSPF6Area, reachable map[uint32]bool) {
	node := func(sc ospfSRScope) *lsNodeDesc {
		if sc.as {
			if !reachable[sc.adv] {
				return nil
			}
			return &lsNodeDesc{AS: c.o.AS, ID: lsRouterID(sc.adv)}
		}
		v := lsOSPF6Vertex{rid: sc.adv}
		if a := areas[sc.area]; a != nil && a.reach[v] {
			return a.desc(v, c.o.AS)
		}
		return nil
	}
	for k, t := range s.ranges {
		if d := node(k.ospfSRScope); d != nil {
			c.prefix(d, k.p, nil, 0, []lsTLV{t})
		}
	}
	for sc, n := range s.srv6 {
		d := node(sc)
		if d == nil {
			continue
		}
		for _, l := range n.Locators {
			if l.Metric == loc6Unreach {
				continue
			}
			c.locator(d, l.Prefix, ospfRouteType(l.Type), lsLocatorTLV(l.Options, l.Algo, l.Metric))
			for _, x := range l.SIDs {
				c.sid(d, nil, l.Algo, x)
			}
		}
	}
}
