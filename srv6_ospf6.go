package main

// SRv6 in OSPFv3 (RFC 9513), for the IPv6 instance of the default table. What this router
// says is spread over four LSAs:
//
//   - the SRv6 Locator LSA has a locator and its End SID; it is flooded by routers that do
//     not know it. One LSA per locator;
//   - the Intra-Area-Prefix LSA of the router has the locator as an ordinary prefix, so that
//     routers without SRv6 forward to it. This one wins when both say something else
//     (RFC 9513 section 5);
//   - the Router Information LSA says that the router can do SRv6;
//   - the E-Router LSA (ospf6_ext.go) has an End.X SID for each neighbor.
//
// The last two are shared with segment routing with MPLS: srOriginate in sr_ospf6.go sends
// all four. A border router passes the locators on with its inter-area prefixes, and the
// translator of an NSSA with its externals: the others then know them as SIDs, which closes
// the border of their SR domain (srv6_guard.go), and not only as prefixes.
//
// The locator of a flexible algorithm is in a Locator LSA only: as an ordinary prefix it would
// attract packets along the ordinary shortest path (RFC 9513 section 5). It is announced in
// the areas where this router takes part in the algorithm; flexalgo_ospf6.go has the routes
// to those of the others.

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

const (
	lsa6Locator   = 0xa02a // function code 42, area scope
	lsa6LocatorAS = 0xc02a // AS scope: external locators

	riSRv6Caps = 20 // TLVs of the Router Information LSA
	riNodeMSD  = 12

	locTLV        = 1 // SRv6 Locator TLV
	locTLVEnd     = 1 // its sub-TLVs
	locTLVFwd     = 2
	locTLVTag     = 3
	locTLVStruct  = 10
	e6SubStruct   = 30 // sub-TLVs of the E-Router-Link TLV
	e6SubEndX     = 31
	e6SubLANEndX  = 32
	loc6Unreach   = 0xffffffff
	loc6Intra     = 1 // route types
	loc6Inter     = 2
	loc6Ext1      = 3
	loc6NSSA2     = 6
	srv6OSPF6Name = "ospf6"
)

// ospf6Locator is an SRv6 Locator TLV.
type ospf6Locator struct {
	Prefix  netip.Prefix `json:"prefix"`
	Type    uint8        `json:"route_type"` // RFC 9513 section 7.1
	Algo    uint8        `json:"algorithm"`
	Metric  uint32       `json:"metric"`
	Options uint8        `json:"options,omitempty"`
	Fwd     *netip.Addr  `json:"forwarding_address,omitempty"`
	Tag     uint32       `json:"tag,omitempty"`
	SIDs    []isisSID    `json:"sids,omitempty"`
}

func (l ospf6Locator) typeName() string {
	return [...]string{"", "intra-area", "inter-area", "external 1", "external 2", "NSSA external 1", "NSSA external 2"}[l.Type]
}

// ospf6SRv6Node is what a router says about SRv6 in an area, or with AS scope.
type ospf6SRv6Node struct {
	Area     string         `json:"area,omitempty"` // "" for AS scope
	Router   string         `json:"router"`
	Self     bool           `json:"self,omitempty"`
	Capable  bool           `json:"srv6_capable"`
	Algos    []uint8        `json:"algorithms,omitempty"`
	MSD      map[uint8]int  `json:"msd,omitempty"`
	Locators []ospf6Locator `json:"locators,omitempty"`
	Adj      []isisSID      `json:"adjacency_sids,omitempty"`

	scope ospfSRScope
}

// ---------------------------------------------------------------- codec

func ospf6SIDStruct(t uint16, s srv6SID) []byte {
	return appendOTLV(nil, t, []byte{byte(s.Block), byte(s.Node), byte(s.Func), byte(s.Arg)})
}

// encodeOSPF6Locator is the body of a Locator LSA; end may be nil.
func encodeOSPF6Locator(l ospf6Locator, end *srv6SID) []byte {
	v := []byte{l.Type, l.Algo, byte(l.Prefix.Bits()), l.Options}
	v = binary.BigEndian.AppendUint32(v, l.Metric)
	v = append(v, l.Prefix.Addr().AsSlice()[:(l.Prefix.Bits()+31)/32*4]...)
	if end != nil {
		s := binary.BigEndian.AppendUint16([]byte{0, 0}, end.Behavior)
		s = append(append(s, end.SID.AsSlice()...), ospf6SIDStruct(locTLVStruct, *end)...)
		v = appendOTLV(v, locTLVEnd, s)
	}
	if l.Fwd != nil {
		v = appendOTLV(v, locTLVFwd, l.Fwd.AsSlice())
	}
	if l.Tag != 0 {
		v = appendOTLV(v, locTLVTag, binary.BigEndian.AppendUint32(nil, l.Tag))
	}
	return appendOTLV(nil, locTLV, v)
}

// ospf6EndX is the sub-TLV with the SID of an adjacency; lan is the neighbor's router ID on
// a broadcast link, unless it is the designated router.
func ospf6EndX(s srv6SID, lan uint32) []byte {
	v := binary.BigEndian.AppendUint16(nil, s.Behavior)
	v = append(v, 0, 0, s.Algo, 0, 0, 0) // flags, reserved, algorithm, weight, reserved
	t := uint16(e6SubEndX)
	if lan != 0 {
		t, v = e6SubLANEndX, binary.BigEndian.AppendUint32(v, lan)
	}
	return appendOTLV(nil, t, append(append(v, s.SID.AsSlice()...), ospf6SIDStruct(e6SubStruct, s)...))
}

// parseSID6 reads a SID and the sub-TLVs after it. A structure that cannot be, or two of
// them, make the SID invalid (RFC 9513 section 10).
func parseSID6(v []byte, structure uint16, s *isisSID) bool {
	if len(v) < 16 {
		return false
	}
	s.SID, s.Name = netip.AddrFrom16([16]byte(v[:16])), sidBehaviorName(s.Behavior)
	subs, ok := parseOTLVs(v[16:])
	seen := false
	for _, x := range subs {
		if x.t != structure {
			continue
		}
		if seen || len(x.v) != 4 || int(x.v[0])+int(x.v[1])+int(x.v[2])+int(x.v[3]) > 128 {
			return false
		}
		seen = true
		s.Block, s.Node, s.Func, s.Arg = int(x.v[0]), int(x.v[1]), int(x.v[2]), int(x.v[3])
	}
	return ok
}

func decodeOSPF6EndX(t uint16, v []byte) (s isisSID, ok bool) {
	n := 8
	if t == e6SubLANEndX {
		n = 12
	}
	if t != e6SubEndX && t != e6SubLANEndX || len(v) < n {
		return s, false
	}
	s.Behavior, s.flags, s.Algo, s.Weight = binary.BigEndian.Uint16(v), v[2], v[4], v[5]
	if n == 12 {
		s.Neighbor = u32ToAddr(binary.BigEndian.Uint32(v[8:])).String()
	}
	return s, parseSID6(v[n:], e6SubStruct, &s)
}

func decodeOSPF6LocatorTLV(v []byte) (l ospf6Locator, ok bool) {
	if len(v) < 8 {
		return l, false
	}
	bits := int(v[2])
	size := (bits + 31) / 32 * 4
	if bits < 1 || bits > 128 || len(v) < 8+size {
		return l, false
	}
	var a [16]byte
	copy(a[:], v[8:8+size])
	l = ospf6Locator{Type: v[0], Algo: v[1], Options: v[3], Metric: binary.BigEndian.Uint32(v[4:]), Prefix: netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()}
	subs, ok := parseOTLVs(v[8+size:])
	if !ok || l.Type < loc6Intra || l.Type > loc6NSSA2 {
		return l, false
	}
	for _, x := range subs {
		switch x.t {
		case locTLVEnd:
			if len(x.v) < 4 {
				continue
			}
			s := isisSID{Behavior: binary.BigEndian.Uint16(x.v[2:]), flags: x.v[0]}
			// a SID outside its locator is ignored, and the second of two that are equal
			if parseSID6(x.v[4:], locTLVStruct, &s) && l.Prefix.Contains(s.SID) &&
				!slices.ContainsFunc(l.SIDs, func(o isisSID) bool { return o.SID == s.SID }) {
				l.SIDs = append(l.SIDs, s)
			}
		case locTLVFwd:
			if len(x.v) == 16 && l.Fwd == nil {
				f := netip.AddrFrom16([16]byte(x.v))
				l.Fwd = &f
			}
		case locTLVTag:
			if len(x.v) == 4 && l.Tag == 0 {
				l.Tag = binary.BigEndian.Uint32(x.v)
			}
		}
	}
	return l, true
}

// decodeOSPF6Locators reads the body of a Locator LSA.
func decodeOSPF6Locators(b []byte) (out []ospf6Locator, ok bool) {
	defer recoverInput("ospfv3 srv6 locators", nil)
	ts, ok := parseOTLVs(b)
	for _, t := range ts {
		if t.t == locTLV {
			if l, is := decodeOSPF6LocatorTLV(t.v); is {
				out = append(out, l)
			}
		}
	}
	return out, ok
}

// ---------------------------------------------------------------- origination

func (o *OSPF6) srv6Node() *srv6Node {
	if o.srv6 == nil {
		return nil
	}
	return o.srv6()
}

// srv6Locators are the configured locators that exist, of any algorithm.
func (o *OSPF6) srv6Locators() (out []srv6Loc) {
	st := o.srv6Node().state()
	if st == nil || o.cfg == nil {
		return nil
	}
	for _, n := range o.cfg.SRv6Locators {
		if l, ok := srv6FindLoc(st.Locators, n); ok {
			out = append(out, l)
		}
	}
	return out
}

// srv6Announced are the locators this router announces in an area.
func (o *OSPF6) srv6Announced(area uint32) []srv6Loc {
	f := o.srs.flex.area(area)
	return slices.DeleteFunc(o.srv6Locators(), func(l srv6Loc) bool { return l.Algo != 0 && !f.has(l.Algo) })
}

func (o *OSPF6) srv6Announces(p netip.Prefix) bool {
	return slices.ContainsFunc(o.srv6Locators(), func(l srv6Loc) bool { return l.Algo == 0 && l.Prefix == p })
}

// srv6Prefixes are the locators for our Intra-Area-Prefix LSA.
func (o *OSPF6) srv6Prefixes() (out []pfx6) {
	for _, l := range o.srv6Locators() {
		if l.Algo == 0 {
			out = append(out, pfx6{Prefix: l.Prefix})
		}
	}
	return out
}

func srv6OSPF6Key(n *ospf6Nbr) string { return "ospf6-" + u32ToAddr(n.rid).String() }

// srv6Adjacencies tells the runtime which neighbors need End.X SIDs.
func (o *OSPF6) srv6Adjacencies() {
	node := o.srv6Node()
	if node == nil {
		return
	}
	names := o.cfg.SRv6Locators // the runtime reports one that does not exist
	var l []srv6Adj
	if len(names) > 0 {
		o.srNbrs(func(i *ospf6Iface, n *ospf6Nbr) {
			if a := n.addr.WithZone(""); a.IsLinkLocalUnicast() {
				l = append(l, srv6Adj{Iface: i.ifc.Name, Neighbor: a, Key: srv6OSPF6Key(n)})
			}
		})
	}
	slices.SortFunc(l, func(a, b srv6Adj) int { return strings.Compare(a.Iface+" "+a.Key, b.Iface+" "+b.Key) })
	node.setAdjacencies(srv6OSPF6Name, names, l)
}

// srv6LinkSIDs are the End.X SIDs of a link in our router LSA.
func (o *OSPF6) srv6LinkSIDs(area uint32, l router6Link) (out []byte) {
	locs := o.srv6Announced(area)
	if len(locs) == 0 || l.Type != link6P2P && l.Type != link6Transit {
		return nil
	}
	sids := o.srv6Node().state().SIDs
	o.srNbrs(func(i *ospf6Iface, n *ospf6Nbr) {
		if i.area != area || i.id != l.IfaceID || l.Type == link6P2P && n.rid != l.NbrRouterID {
			return
		}
		owner := "adj:" + i.ifc.Name + ":" + srv6OSPF6Key(n)
		for _, x := range sids {
			if _, ok := srv6FindLoc(locs, x.Locator); !ok || x.Owner != owner || !x.Installed {
				continue
			}
			lan := uint32(0)
			if n.rid != l.NbrRouterID {
				lan = n.rid
			}
			out = append(out, ospf6EndX(x, lan)...)
		}
	})
	return out
}

// srv6LSAs are the Locator LSAs of this router: its own locators in each area, and those it
// carries from one to another.
func (o *OSPF6) srv6LSAs(want map[lsa6Key][]byte) {
	if o.srs.flex != nil {
		o.srs.flex.passLocators(want) // flexalgo_ospf6.go
	}
	locs := o.srv6Locators()
	if len(locs) == 0 {
		return
	}
	st := o.srv6Node().state()
	for _, l := range locs {
		var end *srv6SID
		for i := range st.SIDs {
			if x := &st.SIDs[i]; x.Installed && x.Owner == "end" && x.Locator == l.Name {
				end = x
			}
		}
		b := encodeOSPF6Locator(ospf6Locator{Prefix: l.Prefix, Type: loc6Intra, Algo: l.Algo}, end)
		for id, a := range o.areas {
			if len(a.ifaces) > 0 && (l.Algo == 0 || o.srs.flex.area(id).has(l.Algo)) {
				want[lsa6Key{lsa6Locator, o.idFor(lsa6Locator, l.Prefix), o.rid, id}] = b
			}
		}
	}
	for k, body := range o.bases {
		l := ospf6Locator{Type: loc6Inter, Options: pfx6Opts(body)}
		switch {
		case k.Type == lsa6InterPfx:
			l.Metric, l.Prefix, _ = decodeInterPfx6LSA(body)
		case k.Type == lsa6External && o.xlat[k]:
			e, ok := o.decodeExt(body)
			if !ok {
				continue
			}
			l.Type, l.Prefix, l.Metric, l.Tag = loc6Ext1, e.Prefix, e.Metric, e.Tag
			if e.E2 {
				l.Type++
			}
			if e.Fwd.IsValid() {
				l.Fwd = &e.Fwd
			}
		default:
			continue
		}
		if !o.srs.locs[l.Prefix] || o.srv6Announces(l.Prefix) {
			continue
		}
		if l.Metric == 0xffffff {
			l.Metric = loc6Unreach
		}
		t := uint16(lsa6Locator)
		if k.Type == lsa6External {
			t = lsa6LocatorAS
		}
		want[lsa6Key{t, o.idFor(t, l.Prefix), o.rid, k.Scope}] = encodeOSPF6Locator(l, nil)
	}
}

// pfx6Opts are the options of the prefix in an inter-area or external LSA.
func pfx6Opts(b []byte) uint8 {
	if len(b) < 6 {
		return 0
	}
	return b[5]
}

// ---------------------------------------------------------------- reading

// srv6Read collects what the routers say, in a fixed order.
func (o *OSPF6) srv6Read() []*ospf6SRv6Node {
	var keys []lsa6Key
	for k, l := range o.lsdb {
		if l.Age() < ospf6MaxLSAAge && (k.Type == lsa6Locator || k.Type == lsa6LocatorAS || k.Type == lsa6RI || k.Type == lsa6ERouter) {
			keys = append(keys, k)
		}
	}
	// of several TLVs for one locator the one in the LSA with the lowest ID counts
	slices.SortFunc(keys, func(a, b lsa6Key) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Adv, b.Adv), cmp.Compare(a.Type, b.Type), cmp.Compare(a.ID, b.ID))
	})
	nodes := map[ospfSRScope]*ospf6SRv6Node{}
	var out []*ospf6SRv6Node
	for _, k := range keys {
		sc := ospfSRScope{area: k.Scope, as: k.Type == lsa6LocatorAS, adv: k.Adv}
		n := nodes[sc]
		if n == nil {
			n = &ospf6SRv6Node{Router: u32ToAddr(k.Adv).String(), Self: k.Adv == o.rid, scope: sc}
			if !sc.as {
				n.Area = u32ToAddr(k.Scope).String()
			}
			nodes[sc] = n
			out = append(out, n)
		}
		b := o.lsdb[k].body()
		switch k.Type {
		case lsa6RI:
			if i, err := decodeOSPFRI(b); err == nil && i.SRv6 {
				n.Capable, n.Algos, n.MSD = true, i.Algos, i.MSD
			}
		case lsa6ERouter:
			_, tlvs, ok := e6Body(k.Type, b)
			if !ok {
				continue
			}
			for _, t := range tlvs {
				if t.t != e6RouterLink {
					continue
				}
				if l, ok := decodeE6Link(t.v); ok {
					n.Adj = append(n.Adj, l.SRv6...)
				}
			}
		default:
			ls, ok := decodeOSPF6Locators(b)
			if !ok {
				continue
			}
			for _, l := range ls {
				if (l.Type == loc6Ext1 || l.Type == loc6Ext1+1) != sc.as || !sidAddr(l.Prefix.Addr()) {
					continue // the scope does not fit the route
				}
				if !slices.ContainsFunc(n.Locators, func(x ospf6Locator) bool { return x.Prefix == l.Prefix }) {
					n.Locators = append(n.Locators, l)
				}
			}
		}
	}
	for _, n := range out {
		// an adjacency's SID must be in a locator of its algorithm (RFC 9513 section 9)
		n.Adj = slices.DeleteFunc(n.Adj, func(s isisSID) bool {
			return !slices.ContainsFunc(n.Locators, func(l ospf6Locator) bool { return l.Algo == s.Algo && l.Prefix.Contains(s.SID) })
		})
	}
	return slices.DeleteFunc(out, func(n *ospf6SRv6Node) bool { return !n.Capable && len(n.Locators) == 0 })
}

// srv6Routes adds the locators of algorithm 0 that are in Locator LSAs only to the table, and
// reports those of every algorithm to the border of the SR domain. rtrs are the routes to the border routers.
func (o *OSPF6) srv6Routes(tbl map[netip.Prefix]*route6, rtrs map[uint32]*route6) {
	node := o.srv6Node()
	o.srs.locs = nil
	if node == nil {
		return
	}
	nets, extra := map[netip.Prefix]bool{}, map[netip.Prefix]*route6{}
	inArea := map[netip.Prefix]map[uint32]bool{} // who has it with area scope
	abr := o.isABR()
	ns := o.srv6Read()
	for _, n := range ns {
		for _, l := range n.Locators {
			if !n.scope.as {
				if inArea[l.Prefix] == nil {
					inArea[l.Prefix] = map[uint32]bool{}
				}
				inArea[l.Prefix][n.scope.adv] = true
			}
		}
	}
	o.srs.locs = map[netip.Prefix]bool{}
	for _, n := range ns {
		if n.Self {
			continue
		}
		for _, l := range n.Locators {
			nets[l.Prefix] = true
			if l.Algo != 0 || n.scope.as && inArea[l.Prefix][n.scope.adv] {
				continue
			}
			o.srs.locs[l.Prefix] = true
			if l.Metric >= 0xffffff || l.Options&ospf6PfxNU != 0 || l.Type != loc6Intra && o.pe.looped(l.Options&ospf6OpDN != 0, 0) {
				continue
			}
			if tbl[l.Prefix] != nil { // an ordinary prefix wins
				continue
			}
			var r *route6
			a := o.areas[n.scope.area]
			if n.scope.as {
				ar := rtrs[n.scope.adv]
				if ar == nil || len(ar.nhs) == 0 {
					continue
				}
				a = nil
				r = &route6{kind: r6Ext1, cost: ar.cost, area: ar.area, nhs: ar.nhs, lfa: ar.lfa}
			} else {
				if a == nil || a.tree == nil || l.Type == loc6Inter && abr && a.id != 0 || l.Type > loc6Inter && !a.nssa {
					continue
				}
				v := a.tree.v[vkey6{rid: n.scope.adv}]
				if v == nil || !v.done || len(v.nhs) == 0 {
					continue
				}
				r = &route6{kind: r6Intra, cost: v.dist, area: a.id, nhs: v.nhs, lfa: endAt(v, 0), t7: l.Type > loc6Inter}
			}
			switch l.Type {
			case loc6Intra, loc6Inter:
				r.kind, r.cost, r.lfa = int(l.Type)-1, flexAdd(r.cost, l.Metric), r.lfa.shift(l.Metric)
			default:
				e := external6{Prefix: l.Prefix, Metric: l.Metric, E2: l.Type%2 == 0, Tag: l.Tag}
				if l.Fwd != nil {
					e.Fwd = *l.Fwd
				}
				r.kind, r.tag = r6Ext1, l.Tag
				if e.E2 {
					r.kind, r.e2 = r6Ext2, l.Metric
				} else {
					r.cost = flexAdd(r.cost, l.Metric)
				}
				if !o.viaForwarding(tbl, r, e, a) {
					continue
				}
				if !e.E2 {
					r.lfa = r.lfa.shift(l.Metric)
				}
			}
			consider6(extra, l.Prefix, r)
		}
	}
	own := o.srv6Node().state()
	for p, r := range extra {
		if own == nil || !slices.ContainsFunc(own.Locators, func(l srv6Loc) bool { return l.Prefix == p }) {
			tbl[p] = r
		}
	}
	if len(o.srv6Locators()) > 0 {
		o.srs.dirty = true // what a border router passes on may change
	}
	node.setRemote(srv6OSPF6Name, slices.Collect(maps.Keys(nets)))
	node.setTopology(srv6OSPF6Name, o.srv6Topology(ns))
}

// srv6Topology is what policies need to know of the other routers of the areas
// (srte_srv6.go).
func (o *OSPF6) srv6Topology(ns []*ospf6SRv6Node) (out []srv6TopoNode) {
	hosts := map[ospfSRScope]map[netip.Addr]uint32{}
	for k, l := range o.view() {
		if k.Type != lsa6IntraPfx || k.Adv == o.rid || l.Age() >= ospf6MaxLSAAge {
			continue
		}
		ref, _, adv, ps := decodeIntraPfx6LSA(l.body())
		if ref != lsa6Router || adv != k.Adv {
			continue
		}
		sc := ospfSRScope{area: k.Scope, adv: k.Adv}
		for _, p := range ps {
			if p.Prefix.IsSingleIP() {
				if hosts[sc] == nil {
					hosts[sc] = map[netip.Addr]uint32{}
				}
				hosts[sc][p.Prefix.Addr()] = uint32(p.Metric)
			}
		}
	}
	for _, n := range ns {
		if n.Self || n.scope.as || len(n.Locators) == 0 {
			continue
		}
		x := srv6TopoNode{ID: n.Router, Hosts: hosts[n.scope]}
		for _, l := range n.Locators {
			t := srv6TopoLoc{Prefix: l.Prefix, Algo: l.Algo}
			if len(l.SIDs) > 0 && l.Type == loc6Intra { // else it is of a router behind this one
				t.End = srv6TopoSID{l.SIDs[0].SID, l.SIDs[0].Behavior}
			}
			x.Locs = append(x.Locs, t)
		}
		for _, a := range n.Adj {
			x.Adj = append(x.Adj, srv6TopoSID{a.SID, a.Behavior})
		}
		out = append(out, x)
	}
	return out
}

// srv6Changed: the runtime has other SIDs or locators now.
func (o *OSPF6) srv6Changed() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.cfg.SRv6Locators)+len(o.cfg.FlexAlgos) > 0 {
		o.dirty = true
	}
	o.spfDirty = true // the border of a runtime that has just started needs the locators
	o.throttleKick()
}

func (o *OSPF6) srv6Drop() {
	n := o.srv6Node()
	n.setAdjacencies(srv6OSPF6Name, nil, nil)
	n.setRemote(srv6OSPF6Name, nil)
	n.dropTopology(srv6OSPF6Name)
}

// ---------------------------------------------------------------- configuration

// srv6LocatorNode is "srv6 locator NAME" under "segment-routing" of an IGP.
func srv6LocatorNode(rfc string, list func(b *iosB) *[]string) *cliNode {
	return kw("srv6", "Announce SRv6 locators and SIDs ("+rfc+")",
		kw("locator", "A locator to announce",
			param("WORD", "Locator name").set(func(b *iosB, t []string) error {
				l := list(b)
				*l = appendUnique(*l, t[3])
				return nil
			}).many()))
}

// srv6OSPF6Notes are the lines about SRv6 in OSPFv3 that have no effect.
func (c *Config) srv6OSPF6Notes() (out []string) {
	if o4, o6 := c.ospf6In("", true), c.ospf6In("", false); o4 != nil && len(o4.SRv6Locators) > 0 && (o6 == nil || len(o6.SRv6Locators) == 0) {
		out = append(out, "OSPFv3 address family ipv4: locators are IPv6 prefixes and are announced by the ipv6 address family only")
	}
	for _, v := range c.VRFs {
		for _, v4 := range []bool{false, true} {
			if o := c.ospf6In(v.Name, v4); o != nil && len(o.SRv6Locators) > 0 {
				out = append(out, "OSPFv3 in vrf "+v.Name+": locators are announced by the default instance only")
				break
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- show

// SRv6Status lists what every router announces.
func (o *OSPF6) SRv6Status() []*ospf6SRv6Node {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]*ospf6SRv6Node{}, o.srv6Read()...)
}

func (c *cliCtx) showOSPF6SRv6() error {
	var ns []ospf6SRv6Node
	if err := c.get("/api/ospf6/srv6", &ns); err != nil {
		return err
	}
	title := ""
	for _, n := range ns {
		t := "Area " + n.Area
		if n.Area == "" {
			t = "AS scope"
		}
		if t != title {
			title = t
			fmt.Fprintf(c.out, "OSPFv3 SRv6 locators, %s\n", t)
		}
		self := ""
		if n.Self {
			self = " (this router)"
		}
		fmt.Fprintf(c.out, "  %s%s\n", n.Router, self)
		for _, l := range n.Locators {
			metric := fmt.Sprint(l.Metric)
			if l.Metric == loc6Unreach {
				metric = "unreachable"
			}
			fmt.Fprintf(c.out, "    Locator %s, %s, algorithm %d, metric %s\n", l.Prefix, l.typeName(), l.Algo, metric)
			for _, s := range l.SIDs {
				fmt.Fprintf(c.out, "      %s %s\n", s.SID, s.Name)
			}
		}
		for _, s := range n.Adj {
			algo := ""
			if s.Algo != 0 {
				algo = fmt.Sprintf(", algorithm %d", s.Algo)
			}
			fmt.Fprintf(c.out, "    Adjacency %s: %s %s%s\n", s.Neighbor, s.SID, s.Name, algo)
		}
	}
	if len(ns) == 0 {
		fmt.Fprintln(c.out, "No router announces SRv6 locators")
	}
	return nil
}

// ospf6LocatorText is a Locator LSA in "show ospfv3 database detail".
func ospf6LocatorText(b []byte) (out []string) {
	ls, ok := decodeOSPF6Locators(b)
	if !ok {
		return []string{"Malformed: not used"}
	}
	for _, l := range ls {
		out = append(out, fmt.Sprintf("SRv6 Locator: %s, Route Type: %s, Algorithm: %d, Metric: %d", l.Prefix, l.typeName(), l.Algo, l.Metric))
		for _, s := range l.SIDs {
			out = append(out, fmt.Sprintf("SRv6 End SID: %s %s", s.SID, s.Name))
		}
	}
	return out
}
