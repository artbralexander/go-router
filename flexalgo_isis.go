package main

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
)

// Flexible algorithms in IS-IS (RFC 9350, RFC 9479): what this router adds to its LSPs,
// the reader of the others' LSPs, and the computation per level. sr_isis.go calls these
// where it builds sub-TLVs, after SPF and when it publishes its view.

const (
	isisSubFAD    = 26 // of 242: the definition of an algorithm
	isisSubFAPM   = 6  // of the prefix reachability TLVs: the metric in an algorithm
	isisSubASLA   = 16 // of 22 and 222: application-specific link attributes
	isisSubLinkIP = 6  // of 22 and 222: the link's own address
	isisSubPeerIP = 8  // and the neighbor's
	tlvSRLG       = 138
	tlvAppSRLG    = 238
)

// ---------------------------------------------------------------- codec

func isisOTLVs(subs []otlv) (b []byte) {
	for _, s := range subs {
		b = appendTLV(b, uint8(s.t), s.v)
	}
	return b
}

func isisSubs(v []byte) (out []otlv) {
	for _, t := range parseTLVs(v) {
		out = append(out, otlv{uint16(t.t), t.v})
	}
	return out
}

func isisFlexDef(d *flexDef) []byte {
	return appendTLV(nil, isisSubFAD, append([]byte{d.Algo, d.Metric, d.Calc, d.Priority}, isisOTLVs(d.subs())...))
}

func decodeISISFlexDef(v []byte) (flexDef, bool) {
	if len(v) < 4 {
		return flexDef{}, false
	}
	return decodeFlexDef(v[:4], isisSubs(v[4:]))
}

// isisASLA is the sub-TLV with a link's attributes for flexible algorithms.
func isisASLA(a flexAttr) []byte {
	subs := isisOTLVs(isisAttrTypes.encode(a))
	if len(subs) == 0 {
		return nil // only shared risk groups, which have a TLV of their own
	}
	return appendTLV(nil, isisSubASLA, append([]byte{1, 0, aslaFlexAlgo}, subs...))
}

func decodeISISASLA(v []byte) (flexASLA, bool) {
	a, rest, ok := aslaMasks(v, 0)
	if ok {
		a.subs = isisSubs(rest)
	}
	return a, ok
}

func isisFAPM(algo uint8, metric uint32) []byte {
	return appendTLV(nil, isisSubFAPM, binary.BigEndian.AppendUint32([]byte{algo}, metric))
}

// isisSRLG is the shared risk link groups of the links to one neighbor, or of the one with
// the address.
type isisSRLG struct {
	to     isisNode
	local  netip.Addr
	asla   flexASLA // only who it is for
	groups []uint32
}

func isisAppSRLG(to isisNode, local, remote netip.Addr, groups []uint32) []byte {
	v := append(append([]byte(nil), to[:]...), 1, 0, aslaFlexAlgo)
	var link []byte
	if local.Is4() {
		link = appendTLV(link, isisSubLinkIP, local.AsSlice())
	}
	if remote.Is4() {
		link = appendTLV(link, isisSubPeerIP, remote.AsSlice())
	}
	v = append(append(v, byte(len(link))), link...)
	return appendTLV(nil, tlvAppSRLG, appendWords(v, groups))
}

func decodeISISAppSRLG(v []byte) (g isisSRLG, ok bool) {
	if len(v) < 7 {
		return g, false
	}
	g.to = isisNode(v[:7])
	a, rest, ok := aslaMasks(v[7:], 0)
	if !ok || len(rest) < 1 || len(rest) < 1+int(rest[0]) {
		return g, false
	}
	g.asla = a
	for _, t := range parseTLVs(rest[1 : 1+int(rest[0])]) {
		if t.t == isisSubLinkIP && len(t.v) == 4 {
			g.local = netip.AddrFrom4([4]byte(t.v))
		}
	}
	g.groups, ok = flexWords(rest[1+int(rest[0]):])
	return g, ok
}

// decodeISISSRLG reads TLV 138 (RFC 5307): neighbor, flags (1: numbered), two addresses.
func decodeISISSRLG(v []byte) (g isisSRLG, ok bool) {
	if len(v) < 16 {
		return g, false
	}
	g.to = isisNode(v[:7])
	if v[7]&1 != 0 {
		g.local = netip.AddrFrom4([4]byte(v[8:12]))
	}
	g.groups, ok = flexWords(v[16:])
	return g, ok
}

// ---------------------------------------------------------------- origination

// flexOn returns the parameters of segment routing while flexible algorithms can run: with
// one of its data planes, labels or SRv6. Narrow metrics have no room for their link
// attributes.
func (s *ISIS) flexOn() *srParams {
	if len(s.cfg.FlexAlgos) == 0 || s.vrf != "" || s.style == "narrow" {
		return nil
	}
	if ps := s.srOn(); ps != nil {
		return ps
	}
	return s.srv6FlexParams() // srv6_flex.go
}

// flexDefSubTLVs are the definitions this router advertises. It does so whether or not
// it takes part (RFC 9350 section 5.3).
func (s *ISIS) flexDefSubTLVs() (out [][]byte) {
	if s.flexOn() == nil {
		return nil
	}
	for _, d := range s.cfg.definitions() {
		out = append(out, isisFlexDef(&d))
	}
	return out
}

// packCaps puts sub-TLVs into as few Router Capability TLVs as they fit.
func (s *ISIS) packCaps(subs [][]byte) (out [][]byte) {
	var cur [][]byte
	n := 5
	for _, x := range subs {
		if n+len(x) > 255 {
			out, cur, n = append(out, isisRouterCap(s.routerID, 0, cur...)), nil, 5
		}
		cur, n = append(cur, x), n+len(x)
	}
	if len(cur) > 0 {
		out = append(out, isisRouterCap(s.routerID, 0, cur...))
	}
	return out
}

func (s *ISIS) flexAttrs(c *isisCircuit) flexAttr {
	return s.cfg.attrs(s.flexOn(), &c.cfg.FlexAlgoIface, c.ifc.Name)
}

// linkAddrs are the IPv4 addresses that tell parallel links apart.
func (c *isisCircuit) linkAddrs(adjs []*isisAdj) (local, remote netip.Addr) {
	if p := c.ifc.Prefix; p.IsValid() && p.Addr().Is4() {
		local = c.ifc.Addr
	}
	if !c.lan && len(adjs) == 1 && len(adjs[0].ipv4) > 0 {
		remote = adjs[0].ipv4[0]
	}
	return local, remote
}

// flexLinkSubTLVs are the attributes of a link. They come first in an entry, which
// appendISReach repeats when an entry has to be split.
func (s *ISIS) flexLinkSubTLVs(c *isisCircuit, adjs []*isisAdj) (out [][]byte) {
	a := s.flexAttrs(c)
	if len(a.SRLG) > 0 {
		local, remote := c.linkAddrs(adjs)
		if local.Is4() {
			out = append(out, appendTLV(nil, isisSubLinkIP, local.AsSlice()))
		}
		if remote.Is4() {
			out = append(out, appendTLV(nil, isisSubPeerIP, remote.AsSlice()))
		}
	}
	if x := isisASLA(a); x != nil {
		out = append(out, x)
	}
	return out
}

// repeatedSub reports whether a link sub-TLV belongs into every entry of its link.
func repeatedSub(s []byte) bool {
	return s[0] == isisSubASLA || s[0] == isisSubLinkIP || s[0] == isisSubPeerIP
}

// flexSRLGTLVs are the shared risk link groups of our links at a level.
func (s *ISIS) flexSRLGTLVs(lv *isisLevel) (out [][]byte) {
	if s.flexOn() == nil {
		return nil
	}
	for _, c := range s.circuits {
		if !c.hasLevel(lv.n) || c.passive {
			continue
		}
		g := s.flexAttrs(c).SRLG
		if len(g) == 0 {
			continue
		}
		local, _ := c.linkAddrs(nil)
		if c.lan {
			if id := c.ls[lv.n].lanID; id != ([7]byte{}) {
				out = append(out, isisAppSRLG(id, local, netip.Addr{}, g))
			}
			continue
		}
		for _, a := range c.upAdjs(lv.n) {
			_, remote := c.linkAddrs([]*isisAdj{a})
			out = append(out, isisAppSRLG(nodeOf(a.sys, 0), local, remote, g))
		}
	}
	return out
}

// flexPrefixSubTLVs are the SIDs of p in the algorithms this router takes part in at the
// level, as many as fit into room octets.
func (s *ISIS) flexPrefixSubTLVs(lv *isisLevel, p netip.Prefix, ri reachInfo, room int) (out []byte) {
	ps := s.flexOn()
	if ps == nil {
		return nil
	}
	o := s.lv[3-lv.n]
	for _, a := range lv.flex.active() {
		var x []byte
		if sid, ok := s.srLocal(ps.forAlgo(a), p); ok {
			sid.Algo = a
			x = isisPrefixSID(sid)
			if sid.Readv && lv.flex.prefixMetric(a) {
				x = append(x, isisFAPM(a, ri.metric)...)
			}
		} else if o != nil && o.flex.has(a) {
			r := o.flex.algos[a].routes[p]
			if r == nil {
				continue
			}
			sid := r.passOn()
			sid.Algo, sid.Readv = a, true
			x = isisPrefixSID(sid)
			if lv.flex.prefixMetric(a) {
				x = append(x, isisFAPM(a, r.metric)...)
			}
		}
		if len(out)+len(x) > room {
			if !lv.flexFull {
				lv.flexFull = true
				s.log.Warn("a prefix has SIDs of more flexible algorithms than fit into an LSP entry", "prefix", p, "algorithm", a)
			}
			break
		}
		out = append(out, x...)
	}
	return out
}

// ---------------------------------------------------------------- reading the LSDB

type isisFlexLink struct {
	to     isisNode
	metric uint32
	mt     uint16
	local  netip.Addr
	asla   []flexASLA
	legacy []otlv
}

type isisFlexPrefix struct {
	reachInfo
	inter bool // from another level or protocol
	sids  map[uint8]srPrefixSID
	fapm  map[uint8]uint32
}

// isisFlexNode is what a router's LSPs of a level say about flexible algorithms.
type isisFlexNode struct {
	links     []isisFlexLink
	srlg      []isisSRLG // TLV 238
	oldSRLG   []isisSRLG // TLV 138
	prefixes  map[netip.Prefix]*isisFlexPrefix
	defs      map[uint8]*flexDef
	overload  bool
	overload6 bool
	algos     []uint8      // those the router takes part in; nil: it has not said
	srv6      isisSRv6Info // its locators (srv6_flex.go)
}

// read collects a TLV; mt is the topology of its links and first says that it is from the
// first fragment. The LSPs come from the network.
func (n *isisFlexNode) read(t tlv, mt uint16, first bool) {
	defer recoverInput("isis flexible algorithm", nil)
	v := t.v
	switch t.t {
	case tlvMTs:
		var m isisMTInfo
		m.read(t, first)
		n.overload6 = n.overload6 || m.overload
	case tlvSRv6Locator:
		n.srv6.add([]tlv{t}, sysID.String)
	case tlvRouterCap:
		if i, err := decodeISISRouterCap(v); err == nil && n.algos == nil {
			n.algos = i.Algos
		}
		if len(v) < 5 || v[4]&1 != 0 { // a definition does not leave the level (RFC 9350 section 5.1)
			return
		}
		for _, x := range parseTLVs(v[5:]) {
			if x.t != isisSubFAD {
				continue
			}
			d, ok := decodeISISFlexDef(x.v)
			switch {
			case !ok:
			case n.defs[d.Algo] != nil:
				n.defs[d.Algo].merge(d)
			default:
				n.defs[d.Algo] = &d
			}
		}
	case tlvExtISReach:
		for len(v) >= 11 && len(v) >= 11+int(v[10]) {
			l := isisFlexLink{to: isisNode(v[:7]), metric: srGet3(v[7:]), mt: mt}
			for _, x := range parseTLVs(v[11 : 11+int(v[10])]) {
				switch {
				case x.t == isisSubASLA:
					if a, ok := decodeISISASLA(x.v); ok {
						l.asla = append(l.asla, a)
					}
				case x.t == isisSubLinkIP && len(x.v) == 4 && !l.local.IsValid():
					l.local = netip.AddrFrom4([4]byte(x.v))
				default:
					l.legacy = append(l.legacy, otlv{uint16(x.t), x.v})
				}
			}
			n.links = append(n.links, l)
			v = v[11+int(v[10]):]
		}
	case tlvAppSRLG:
		if g, ok := decodeISISAppSRLG(v); ok {
			n.srlg = append(n.srlg, g)
		}
	case tlvSRLG:
		if g, ok := decodeISISSRLG(v); ok {
			n.oldSRLG = append(n.oldSRLG, g)
		}
	case tlvExtIPReach, tlvIPv6Reach:
		for {
			p, ri, subs, rest, ok := nextPrefixReach(v, t.t == tlvIPv6Reach)
			if !ok {
				return
			}
			v = rest
			if ri.metric <= isisMaxPathMetric {
				n.addPrefix(p, ri, subs)
			}
		}
	}
}

func (n *isisFlexNode) addPrefix(p netip.Prefix, ri reachInfo, subs []byte) {
	x := &isisFlexPrefix{reachInfo: ri, sids: map[uint8]srPrefixSID{}, fapm: map[uint8]uint32{}}
	attr := false
	for _, t := range parseTLVs(subs) {
		switch t.t {
		case isisSubPfxAttr:
			if len(t.v) > 0 && !attr {
				attr, x.inter = true, t.v[0]&(isisAttrX|isisAttrR) != 0
			}
		case isisSubPfxSID:
			if sid, ok := decodeISISPrefixSID(t.v); ok && !sid.Absolute && sid.Algo >= flexAlgoMin {
				if _, have := x.sids[sid.Algo]; !have { // the first one counts
					x.sids[sid.Algo] = sid
				}
			}
		case isisSubFAPM:
			if len(t.v) == 5 {
				if _, have := x.fapm[t.v[0]]; !have {
					x.fapm[t.v[0]] = binary.BigEndian.Uint32(t.v[1:])
				}
			}
		}
	}
	if !attr { // a router without RFC 7794: what tells is the direction or the metric itself
		x.inter = ri.down || len(x.fapm) > 0
	}
	o := n.prefixes[p]
	switch {
	case o == nil || ri.metric < o.metric:
		n.prefixes[p] = x
	case ri.metric == o.metric: // the same prefix in both topologies' TLVs
		for a, sid := range x.sids {
			if _, have := o.sids[a]; !have {
				o.sids[a] = sid
			}
		}
		for a, m := range x.fapm {
			if _, have := o.fapm[a]; !have {
				o.fapm[a] = m
			}
		}
	}
}

// srlgOf picks the groups that belong to a link: those that name its neighbor and, when
// both sides give one, its address.
func srlgOf(gs []isisSRLG, l *isisFlexLink) (out []uint32) {
	for _, g := range gs {
		if g.to == l.to && (!g.local.IsValid() || !l.local.IsValid() || g.local == l.local) {
			out = append(out, g.groups...)
		}
	}
	return out
}

func (n *isisFlexNode) attr(l *isisFlexLink) flexAttr {
	subs, legacy := flexChoose(l.asla)
	if legacy {
		subs = l.legacy
	}
	a := isisAttrTypes.decode(subs)
	// the groups have advertisements of their own, chosen in the same way
	var as []flexASLA
	var gs []isisSRLG
	for _, g := range n.srlg {
		if g.to == l.to {
			as, gs = append(as, g.asla), append(gs, g)
		}
	}
	if _, legacy = flexChoose(as); legacy {
		a.SRLG = srlgOf(n.oldSRLG, l)
		return a
	}
	ours := slices.ContainsFunc(gs, func(g isisSRLG) bool { return g.asla.ours })
	gs = slices.DeleteFunc(gs, func(g isisSRLG) bool { return ours && !g.asla.ours || !ours && !g.asla.all })
	a.SRLG = srlgOf(gs, l)
	return a
}

// flexRead reads the level's live LSPs, the lowest fragment first.
func (s *ISIS) flexRead(lv *isisLevel) map[isisNode]*isisFlexNode {
	nodes := map[isisNode]*isisFlexNode{}
	for _, id := range s.sortedIDs(lv) {
		l := lv.lsdb[id]
		if l.remaining() == 0 {
			continue
		}
		k := isisNode(id[:7])
		n := nodes[k]
		if n == nil {
			n = &isisFlexNode{prefixes: map[netip.Prefix]*isisFlexPrefix{}, defs: map[uint8]*flexDef{}}
			nodes[k] = n
		}
		if id[7] == 0 && l.flags()&0x04 != 0 {
			n.overload = true
		}
		for _, t := range l.tlvs() {
			if x, mt, ok := s.srTLV(t); ok {
				n.read(x, mt, id[7] == 0)
			}
		}
	}
	return nodes
}

// ---------------------------------------------------------------- computation

// flexFirst is where an edge of this router leads.
type flexFirst struct {
	c *isisCircuit
	a *isisAdj // nil on a LAN: chosen per neighbor
}

// flexGraphOf is the level's topology mt. The links of this router come from its circuits,
// which have the next hops.
func (s *ISIS) flexGraphOf(lv *isisLevel, nodes map[isisNode]*isisFlexNode, mt uint16) (flexGraph, []flexFirst) {
	g := flexGraph{}
	self := nodeOf(s.sys, 0)
	for id, n := range nodes {
		x := &flexNode{LAN: id[6] != 0, NoTransit: n.overload}
		if mt == mtIPv6 {
			x.NoTransit = n.overload6
		}
		if !x.LAN {
			x.Algos = n.algos
		}
		for i := range n.links {
			l := &n.links[i]
			if id == self || !x.LAN && l.mt != mt {
				continue
			}
			x.Edges = append(x.Edges, flexEdge{To: isisNodeName(l.to), IGP: l.metric, NoUse: l.metric == isisMaxLinkMetric, Attr: n.attr(l)})
		}
		g[isisNodeName(id)] = x
	}
	root := g[isisNodeName(self)]
	if root == nil {
		return g, nil
	}
	var first []flexFirst
	add := func(to isisNode, c *isisCircuit, a *isisAdj) {
		m := s.circMetric(c)
		if mt == mtIPv6 {
			m = c.metric6
		}
		root.Edges = append(root.Edges, flexEdge{To: isisNodeName(to), IGP: m, NoUse: m == isisMaxLinkMetric, Attr: s.flexAttrs(c)})
		first = append(first, flexFirst{c, a})
	}
	for _, c := range s.circuits {
		if !c.hasLevel(lv.n) || c.passive {
			continue
		}
		if c.lan {
			if id := c.ls[lv.n].lanID; id != ([7]byte{}) {
				add(id, c, nil)
			}
			continue
		}
		for _, a := range c.topoAdjs(lv.n, mt) {
			add(nodeOf(a.sys, 0), c, a)
		}
	}
	return g, first
}

// flexPaths turns first hops into next hops of a family.
func (s *ISIS) flexPaths(lv *isisLevel, mt uint16, first []flexFirst, hops []flexHop, v6 bool) (out []PathNH) {
	for _, h := range hops {
		f := first[h.Edge]
		a := f.a
		if a == nil {
			for _, x := range f.c.topoAdjs(lv.n, mt) {
				if isisNodeName(nodeOf(x.sys, 0)) == h.Node {
					a = x
				}
			}
			if a == nil {
				continue
			}
		}
		nh := s.nhVia(a, f.c)
		addr := nh.v4
		if v6 {
			addr = nh.v6
		}
		if p := (PathNH{Addr: addr, Ifindex: nh.ifx}); addr.IsValid() && !slicesContainsPath(out, p) {
			out = append(out, p)
		}
	}
	sortPaths(out)
	return out
}

// flexLevel elects the definitions of a level and computes the algorithms' paths, after
// srLevel. A change of what this router takes part in, or passes on, originates again.
func (s *ISIS) flexLevel(lv *isisLevel) {
	old, oldLocs := lv.flex, lv.flexLocs
	lv.flex, lv.flexLocs = nil, nil
	if s.flexOn() != nil {
		lv.flex = s.flexCompute(lv)
	}
	if old == nil && lv.flex == nil {
		return
	}
	if !slices.Equal(old.active(), lv.flex.active()) {
		lv.dirty = true
	}
	for _, a := range lv.flex.active() { // the metrics we add depend on the definition
		if old.has(a) && old.prefixMetric(a) != lv.flex.prefixMetric(a) {
			lv.dirty = true
		}
	}
	if o := s.lv[3-lv.n]; o != nil && (lv.n == 1 || s.cfg.LeakL2L1) && (!flexSameExports(old, lv.flex) || !maps.Equal(oldLocs, lv.flexLocs)) {
		o.dirty = true
	}
	if !maps.Equal(oldLocs, lv.flexLocs) { // a locator that is in doubt is not passed on
		lv.dirty = true
	}
}

func (s *ISIS) flexCompute(lv *isisLevel) *flexArea {
	nodes := s.flexRead(lv)
	lv.flexLocs = s.flexLocAlgos(lv, nodes) // srv6_flex.go
	var offers []flexOffer
	for id, n := range nodes {
		if id[6] != 0 || s.srVertex(lv, id) == nil {
			continue
		}
		sys := id.sys()
		num := binary.BigEndian.Uint64(append([]byte{0, 0}, sys[:]...))
		for _, d := range n.defs {
			offers = append(offers, flexOffer{*d, sys.String(), num})
		}
	}
	slices.SortFunc(offers, func(a, b flexOffer) int {
		return cmp.Or(cmp.Compare(a.Algo, b.Algo), cmp.Compare(b.Priority, a.Priority), cmp.Compare(b.ID, a.ID))
	})
	area := flexDecide(s.cfg.FlexAlgos, offers)
	mts := []uint16{0}
	if s.multiTopology() {
		mts = append(mts, mtIPv6)
	}
	for _, mt := range mts {
		g, first := s.flexGraphOf(lv, nodes, mt)
		for _, a := range area.active() {
			s.flexRoutes(lv, area.algos[a], a, g, first, nodes, mt)
		}
	}
	for _, r := range area.algos {
		r.finish(s.maxPaths())
	}
	return area
}

// flexRoutes adds an algorithm's paths in one topology to its result.
func (s *ISIS) flexRoutes(lv *isisLevel, r *flexResult, algo uint8, g flexGraph, first []flexFirst, nodes map[isisNode]*isisFlexNode, mt uint16) {
	tree := flexSPF(g, isisNodeName(nodeOf(s.sys, 0)), &r.def.flexDef)
	for id, n := range nodes {
		name := isisNodeName(id)
		v := tree[name]
		if v == nil || id[6] != 0 || id == nodeOf(s.sys, 0) {
			continue
		}
		v4, v6 := s.flexPaths(lv, mt, first, v.First, false), s.flexPaths(lv, mt, first, v.First, true)
		if r.nodes[name] == nil {
			ps := v4
			if len(ps) == 0 || mt == mtIPv6 {
				ps = v6
			}
			r.nodes[name] = &flexReach{v.Dist, ps}
		}
		s.flexLocators(r, algo, n, name, v.Dist, v6, mt) // srv6_flex.go
		for p, x := range n.prefixes {
			sid, ok := x.sids[algo]
			is6 := p.Addr().Is6()
			if !ok || s.multiTopology() && is6 != (mt == mtIPv6) {
				continue
			}
			m := x.metric
			if x.inter && r.def.PrefixMetric {
				if m, ok = x.fapm[algo]; !ok || m > isisMaxPathMetric {
					continue // not reachable in this algorithm
				}
			}
			ps, rank := v4, 0
			if is6 {
				ps = v6
			}
			if x.down {
				rank = 1
			}
			cost := flexAdd(v.Dist, m)
			r.offer(p, flexRoute{metric: cost, rank: rank, paths: ps, adverts: []srAdvert{{sid, name, cost}}})
		}
	}
}

// ---------------------------------------------------------------- the view

// flexView adds the algorithms to the view: a level 1 route goes before a level 2 one
// unless it came down from level 2, as for ordinary routes.
func (s *ISIS) flexView(v *srView) {
	ps := s.flexOn()
	if ps == nil {
		return
	}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{}
	put := func(a uint8, p netip.Prefix, x *srPrefix) {
		if v.Flex[a] == nil {
			v.Flex[a] = map[netip.Prefix]*srPrefix{}
		}
		v.Flex[a][p] = x
	}
	for _, n := range []int{2, 1} {
		lv := s.lv[n]
		if lv == nil {
			continue
		}
		for _, a := range lv.flex.active() {
			for p, r := range lv.flex.algos[a].routes {
				if n == 1 && r.rank > 0 && v.Flex[a][p] != nil {
					continue
				}
				put(a, p, &srPrefix{Paths: r.paths, Adverts: r.adverts})
			}
		}
	}
	mine := s.attachedPrefixes()
	s.eachLevel(func(lv *isisLevel) {
		v.FlexAlgos = append(v.FlexAlgos, s.flexLevelStatus(lv)...)
		for _, a := range lv.flex.active() {
			own := ps.forAlgo(a)
			for _, p := range mine {
				if sid, ok := s.srLocal(own, p); ok {
					sid.Algo = a
					put(a, p, &srPrefix{Local: true, Adverts: []srAdvert{{srPrefixSID: sid, Node: v.Self}}})
				}
			}
		}
	})
}

// attachedPrefixes are the prefixes of our addresses and the redistributed connected ones.
func (s *ISIS) attachedPrefixes() (out []netip.Prefix) {
	for _, c := range s.circuits {
		out = append(append(out, c.ifc.Prefix), c.ifc.secondaryNets()...)
		for _, a := range c.ifc.Addr6 {
			out = append(out, a.Masked())
		}
	}
	for p, r := range s.redist {
		if r.Proto == "connected" {
			out = append(out, p)
		}
	}
	return out
}
