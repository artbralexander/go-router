package main

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// Flexible algorithms in OSPFv3 (RFC 9350, RFC 9492), for both address families, with MPLS
// labels (RFC 8666) and SRv6 locators (RFC 9513). flexalgo.go has what all IGPs share.
//
// Where things are said: the definition and who takes part in the Router Information LSA of
// the area, link attributes in the E-Router LSA, SIDs and metrics of prefixes beside them in
// the extended LSAs, metrics of AS boundary routers in the E-Inter-Area-Router LSA, and
// locators in Locator LSAs. All of these are flooded by routers that do not know them. Such
// a router does not say that it takes part, so no path of an algorithm goes through it.
//
// What is known of the others apart from that comes from the LSAs of RFC 5340 through
// view(): the topology, IGP metrics, who has a prefix.
//
// An external prefix with a forwarding address is reached the way the algorithm reaches that
// address (RFC 9350 section 13.1): it has to be in a prefix that exactly one router has,
// such as a loopback. On a LAN several routers could have it, and OSPFv3 does not say which.

const (
	lsa6RIAS = 0xc00c // router information with AS scope: only definitions are read from it

	// sub-TLVs of the extended LSAs (IANA, OSPFv3 Extended-LSA Sub-TLVs)
	e6SubASLA = 11 // RFC 9492
	e6SubFAAM = 33 // RFC 9350 section 10.2, of the Inter-Area-Router TLV
)

// ospf6FlexBase is what the LSAs of RFC 5340 say, by who says it.
type ospf6FlexBase struct {
	intra map[ospfSRKey]ospf6Attached
	inter map[ospfSRKey]uint32
	exts  map[ospfSRKey]external6
	asbrs map[ospf6ASBR]uint32
}

type ospf6Attached struct {
	metric uint32
	net    bool // the prefix of a link with several routers
}

// ospf6ASBR is an AS boundary router as a border router of an area advertises it.
type ospf6ASBR struct{ area, adv, rid uint32 }

// ospf6Flex is the result of one computation. It is not changed afterwards.
type ospf6Flex struct {
	o     *OSPF6
	rd    *ospf6SRRead
	base  ospf6FlexBase
	ids   []uint32 // the areas with a topology, sorted
	areas map[uint32]*flexArea
	trees map[uint32]map[uint8]map[string]*flexVertex
	first map[uint32][]*ospf6Iface // of the edges of this router

	locAlgo   map[netip.Prefix]uint8 // of each locator, 0: the routers do not agree
	locOpts   map[ospf6LocKey]uint8
	locUnused map[netip.Prefix]string
}

type ospf6LocKey struct {
	area uint32
	node string
	p    netip.Prefix
}

// ---------------------------------------------------------------- codec

func ospf6ASLA(a flexAttr) []byte {
	v := []byte{4, 0, 0, 0, aslaFlexAlgo, 0, 0, 0}
	for _, s := range ospf6AttrTypes.encode(a) {
		v = appendOTLV(v, s.t, s.v)
	}
	return appendOTLV(nil, e6SubASLA, v)
}

// ospf6PrefixMetric is the FAPM: OSPFv2's with another number.
func ospf6PrefixMetric(m ospfFAPM) []byte {
	return appendOTLV(nil, ospf6SubFAPM, parsedTLV(ospfPrefixMetric(m)))
}

// ospf6ASBRMetric is the FAAM, the metric of an AS boundary router in an algorithm.
func ospf6ASBRMetric(algo uint8, metric uint32) []byte {
	return appendOTLV(nil, e6SubFAAM, binary.BigEndian.AppendUint32([]byte{algo, 0, 0, 0}, metric))
}

// decodeE6ASBR reads an Inter-Area-Router TLV: the router and its metrics by algorithm, of
// which the first one counts.
func decodeE6ASBR(v []byte) (rid uint32, metrics map[uint8]uint32, ok bool) {
	if len(v) < 12 {
		return 0, nil, false
	}
	subs, ok := parseOTLVs(v[12:])
	if !ok {
		return 0, nil, false
	}
	metrics = map[uint8]uint32{}
	for _, s := range subs {
		if s.t != e6SubFAAM || len(s.v) != 8 {
			continue
		}
		if _, dup := metrics[s.v[0]]; !dup {
			metrics[s.v[0]] = binary.BigEndian.Uint32(s.v[4:])
		}
	}
	return binary.BigEndian.Uint32(v[8:]), metrics, true
}

// ---------------------------------------------------------------- origination

// flexOn returns the parameters of flexible algorithms, nil when none run: they need
// segment routing with MPLS, or SRv6, which is there for the IPv6 instance only.
func (o *OSPF6) flexOn() *srParams {
	if o.cfg == nil || len(o.cfg.FlexAlgos) == 0 || o.vrf != "" {
		return nil
	}
	if ps := o.srOn(); ps != nil {
		return ps
	}
	if o.v4 {
		return nil
	}
	st := o.srv6Node().state()
	if st == nil {
		return nil
	}
	return &srParams{Delay: st.Links.Delay, SRLG: st.Links.SRLG}
}

// area is the result of an area; nil works like one without algorithms.
func (x *ospf6Flex) area(id uint32) *flexArea {
	if x == nil {
		return nil
	}
	return x.areas[id]
}

func (o *OSPF6) flexAttrs(i *ospf6Iface) flexAttr {
	return o.cfg.attrs(o.flexOn(), &i.cfg.FlexAlgoIface, i.ifc.Name)
}

// flexLinkAttrs are the attributes of a link in our router LSA.
func (o *OSPF6) flexLinkAttrs(area uint32, l router6Link) []byte {
	if o.flexOn() == nil || l.Type != link6P2P && l.Type != link6Transit {
		return nil
	}
	for _, i := range o.ifaces {
		if i.area == area && i.id == l.IfaceID && !i.virtual() {
			if a := o.flexAttrs(i); !a.empty() {
				return ospf6ASLA(a)
			}
		}
	}
	return nil
}

// flexASBRSubs are the metrics of an AS boundary router for the area of a border router's
// LSA, in the algorithms whose definition wants them (RFC 9350 section 10.2). There is none
// for a router that the algorithm does not reach.
func (o *OSPF6) flexASBRSubs(area uint32) func(rid uint32) []byte {
	x := o.srs.flex
	if x == nil {
		return nil
	}
	return func(rid uint32) (out []byte) {
		for _, a := range x.area(area).active() {
			if !x.area(area).prefixMetric(a) {
				continue
			}
			if r, ok := x.asbr(a, rid); ok && r.area != area && (r.rank == 0 || r.area == 0) {
				out = append(out, ospf6ASBRMetric(a, r.metric)...)
			}
		}
		return out
	}
}

// flexPrefixSubs gives the prefixes of our LSA with key k their SIDs in the algorithms this
// router takes part in, and their metrics.
func (o *OSPF6) flexPrefixSubs(ps *srParams, k lsa6Key, body []byte) func(p netip.Prefix) (subs []byte, node bool) {
	x, rd := o.srs.flex, o.srs.read
	if x != nil {
		rd = x.rd
	}
	if x == nil && rd == nil {
		return nil
	}
	ext, xlat := k.Type == lsa6External || k.Type == lsa6NSSA, o.xlat[k]
	var algos []uint8
	wantMetric := func(a uint8) bool { return x.area(k.Scope).prefixMetric(a) }
	if k.Type == lsa6External { // for every area the LSA reaches
		if x != nil {
			for _, f := range x.areas {
				algos = append(algos, f.active()...)
			}
		}
		slices.Sort(algos)
		algos = slices.Compact(algos)
		wantMetric = func(a uint8) bool {
			return slices.ContainsFunc(x.ids, func(id uint32) bool { return x.areas[id].prefixMetric(a) })
		}
	} else {
		algos = x.area(k.Scope).active()
	}
	var metric uint32
	var e2 bool
	if ext {
		if e, ok := o.decodeExt(body); ok {
			metric, e2 = e.Metric, e.E2
		}
	} else if k.Type == lsa6InterPfx {
		metric, _, _ = decodeInterPfx6LSA(body)
	}
	own := map[uint8]map[netip.Prefix]ospfOwnSID{}
	if ps != nil && !ext {
		for _, a := range algos {
			own[a] = o.srOwn(ps.forAlgo(a))
		}
	}
	mine := func(a uint8, p netip.Prefix) (srPrefixSID, bool) {
		if ext {
			if c, ok := o.redist[p]; ok && !xlat && c.Proto == "connected" {
				return srOwnSID(ps.forAlgo(a), p, true)
			}
			return srPrefixSID{}, false
		}
		c, ok := own[a][p]
		return c.sid, ok && c.ok && (c.area == k.Scope) == (k.Type == lsa6IntraPfx)
	}
	return func(p netip.Prefix) (subs []byte, node bool) {
		var metrics []ospfFAPM
		first := true
		sid := func(a uint8, s srPrefixSID) {
			s.Algo = a
			if first {
				node, first = s.Node, false
			}
			subs = append(subs, ospf6PrefixSID(s)...)
		}
		for _, a := range algos {
			if ps == nil { // SRv6 only: this router forwards no labels
				break
			}
			if s, ok := mine(a, p); ok {
				sid(a, s)
				if k.Type != lsa6IntraPfx && wantMetric(a) {
					metrics = append(metrics, ospfFAPM{a, e2, metric})
				}
				continue
			}
			// what a border router passes on into another area, or translates
			r := x.best(a, p)
			switch {
			case r == nil:
			case k.Type == lsa6InterPfx && r.rank < 2 && r.area != k.Scope:
				sid(a, r.passOn())
				if wantMetric(a) {
					metrics = append(metrics, ospfFAPM{Algo: a, Metric: r.metric})
				}
			case xlat && r.rank >= 2:
				sid(a, r.passOn())
			}
		}
		if xlat { // the metrics of the original, whatever we take part in (RFC 9350 section 13.1)
			var from *ospfSRKey
			for q := range rd.flex {
				if q.p == p && q.rt == ospfRTNSSA && rd.propagate[q] && (from == nil || q.adv < from.adv) {
					from = &q
				}
			}
			if from != nil {
				metrics = rd.flex[*from].FAPM
			}
		}
		for _, m := range metrics {
			subs = append(subs, ospf6PrefixMetric(m)...)
		}
		return subs, node
	}
}

// ---------------------------------------------------------------- reading

// flexRead takes what belongs to flexible algorithms from an item of an extended LSA.
func (rd *ospf6SRRead) flexRead(sc ospfSRScope, t uint16, p netip.Prefix, e *e6Prefix) {
	x := ospfExtPrefix{Prefix: p}
	switch t {
	case lsa6EIntraPfx:
		x.RouteType = ospfRTIntra
	case lsa6EInterPfx:
		x.RouteType = ospfRTInter
	case lsa6EExternal:
		x.RouteType = ospfRTExt
	case lsa6ENSSA:
		x.RouteType = ospfRTNSSA
	}
	for _, s := range e.Subs {
		switch s.t {
		case e6SubPrefixSID:
			if sid, ok := decodeOSPF6PrefixSID(s.v); ok {
				sid.Node = e.Opts&ospf6PfxN != 0 && p.IsSingleIP()
				x.SIDs = append(x.SIDs, sid)
			}
		case ospf6SubFAPM:
			if m, ok := decodeOSPFPrefixMetric(s.v); ok && t != lsa6EIntraPfx { // RFC 9350 section 9
				x.FAPM = append(x.FAPM, m)
			}
		}
	}
	q := ospfSRKey{sc, x.RouteType, p}
	if f := flexOnly(x); f != nil && rd.flex[q] == nil { // the lowest link state ID counts
		rd.flex[q], rd.propagate[q] = f, e.Opts&pfxOptP != 0
	}
}

func (o *OSPF6) flexReadBase() ospf6FlexBase {
	b := ospf6FlexBase{map[ospfSRKey]ospf6Attached{}, map[ospfSRKey]uint32{}, map[ospfSRKey]external6{}, map[ospf6ASBR]uint32{}}
	var keys []lsa6Key
	for k, l := range o.view() {
		if l.Age() < ospf6MaxLSAAge && (k.Type == lsa6IntraPfx || k.Adv != o.rid && (k.Type == lsa6InterPfx || k.Type == lsa6InterRtr || k.Type == lsa6External || k.Type == lsa6NSSA)) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b lsa6Key) int { return cmp.Compare(a.ID, b.ID) }) // the lowest counts
	for _, k := range keys {
		body := o.view()[k].body()
		sc := ospfSRScope{area: k.Scope, as: k.Type == lsa6External, adv: k.Adv}
		switch k.Type {
		case lsa6IntraPfx:
			t, id, adv, ps := decodeIntraPfx6LSA(body)
			net := t == lsa6Network
			at := uint32(0)
			if net { // over the advertising router's own link to the network
				if at = o.flexLinkTo(k.Scope, adv, id); at == loc6Unreach {
					continue
				}
			} else if t != lsa6Router {
				continue
			}
			sc.adv = adv
			for _, p := range o.familyPfxs(ps) {
				if p.Opts&ospf6PfxNU != 0 {
					continue
				}
				q, x := ospfSRKey{sc, ospfRTIntra, p.Prefix}, ospf6Attached{at + uint32(p.Metric), net}
				if cur, dup := b.intra[q]; !dup || x.metric < cur.metric {
					x.net = x.net || cur.net
					b.intra[q] = x
				}
			}
		case lsa6InterPfx:
			m, p, ok := decodeInterPfx6LSA(body)
			if p, is := o.familyPfx(p); ok && is && m != 0xffffff && pfx6Opts(body)&ospf6PfxNU == 0 {
				q := ospfSRKey{sc, ospfRTInter, p}
				if _, dup := b.inter[q]; !dup {
					b.inter[q] = m
				}
			}
		case lsa6InterRtr:
			if m, rid, ok := decodeInterRtr6LSA(body); ok && m != 0xffffff {
				b.asbrs[ospf6ASBR{k.Scope, k.Adv, rid}] = m
			}
		default:
			rt := uint8(ospfRTExt)
			if k.Type == lsa6NSSA {
				rt = ospfRTNSSA
			}
			if e, ok := o.decodeExt(body); ok && e.Metric != 0xffffff {
				if q := (ospfSRKey{sc, rt, e.Prefix}); !b.exts[q].Prefix.IsValid() {
					b.exts[q] = e
				}
			}
		}
	}
	return b
}

// flexLinkTo is the metric of a designated router's own link to its network.
func (o *OSPF6) flexLinkTo(area, rid, id uint32) uint32 {
	if a := o.areas[area]; a != nil && a.tree != nil && a.tree.rtrs[rid] != nil {
		for _, l := range a.tree.rtrs[rid].links {
			if l.Type == link6Transit && l.NbrRouterID == rid && l.NbrIfaceID == id {
				return uint32(l.Metric)
			}
		}
	}
	return loc6Unreach
}

// ---------------------------------------------------------------- computation

func (o *OSPF6) netName(k vkey6) string { return fmt.Sprintf("net %s %d", u32ToAddr(k.rid), k.id) }

// flexUpdate runs with every SPF, after the ordinary routes: it reads what the others say
// about segment routing and computes the paths of the flexible algorithms.
func (o *OSPF6) flexUpdate() {
	o.srs.flex, o.srs.fresh = nil, nil
	if o.flexOn() == nil {
		return
	}
	o.srs.fresh = o.srReadLSDB()
	o.srs.flex = o.flexCompute(o.srs.fresh)
	o.srs.dirty = true // what we say follows from it
}

// flexCompute elects the definitions of every area and computes the algorithms' paths.
func (o *OSPF6) flexCompute(rd *ospf6SRRead) *ospf6Flex {
	x := &ospf6Flex{o: o, rd: rd, base: o.flexReadBase(), areas: map[uint32]*flexArea{}, trees: map[uint32]map[uint8]map[string]*flexVertex{},
		first: map[uint32][]*ospf6Iface{}, locAlgo: map[netip.Prefix]uint8{}, locOpts: map[ospf6LocKey]uint8{}, locUnused: map[netip.Prefix]string{}}
	self := u32ToAddr(o.rid).String()
	for _, a := range o.areaList() {
		if len(a.ifaces) == 0 || a.tree == nil {
			continue
		}
		x.ids = append(x.ids, a.id)
		var offers []flexOffer
		for _, d := range o.cfg.definitions() {
			offers = append(offers, flexOffer{d, self, uint64(o.rid)})
		}
		// one with AS scope counts in every area it is flooded to (RFC 9350 section 15.1),
		// unless its router has one with area scope too (section 5.2)
		for _, as := range []bool{false, true} {
			for sc, ds := range rd.defs {
				if sc.as != as || !as && sc.area != a.id || as && (a.stub || a.nssa) {
					continue
				}
				v, b := a.tree.v[vkey6{rid: sc.adv}], o.asbrs[sc.adv]
				if (v == nil || !v.done) && !(as && b != nil && b.asbr) {
					continue
				}
				for _, d := range ds {
					if !slices.ContainsFunc(offers, func(y flexOffer) bool { return y.Algo == d.Algo && y.ID == uint64(sc.adv) }) {
						offers = append(offers, flexOffer{d, u32ToAddr(sc.adv).String(), uint64(sc.adv)})
					}
				}
			}
		}
		slices.SortFunc(offers, func(a, b flexOffer) int {
			return cmp.Or(cmp.Compare(a.Algo, b.Algo), cmp.Compare(b.Priority, a.Priority), cmp.Compare(b.ID, a.ID))
		})
		f := flexDecide(o.cfg.FlexAlgos, offers)
		g, first := o.flexGraphOf(a, rd)
		x.areas[a.id], x.first[a.id], x.trees[a.id] = f, first, map[uint8]map[string]*flexVertex{}
		for _, n := range f.active() {
			t := flexSPF(g, self, &f.algos[n].def.flexDef)
			x.trees[a.id][n] = t
			for name, v := range t {
				if !g[name].LAN && name != self {
					f.algos[n].nodes[name] = &flexReach{v.Dist, o.flexPaths(first, v.First)}
				}
			}
		}
	}
	for q, p := range rd.flex {
		for _, sid := range p.SIDs {
			r, ok := x.way(q, p, sid.Algo)
			if !ok {
				continue
			}
			r.adverts = []srAdvert{{sid, u32ToAddr(q.adv).String(), flexAdd(r.metric, r.dist)}}
			x.areas[r.area].algos[sid.Algo].offer(q.p, r)
		}
	}
	x.locators()
	for _, f := range x.areas {
		for _, r := range f.algos {
			r.finish(o.cfg.maxPaths())
		}
	}
	return x
}

// flexGraphOf is an area's topology with the links' attributes, and the interface of each
// edge of this router. Virtual and sham links are in no algorithm.
func (o *OSPF6) flexGraphOf(a *ospf6Area, rd *ospf6SRRead) (flexGraph, []*ospf6Iface) {
	g := flexGraph{}
	var first []*ospf6Iface
	for k, v := range a.tree.v {
		if !v.done {
			continue
		}
		if k.net {
			n := &flexNode{LAN: true}
			if l := o.areaLSA(a, lsa6Network, k.id, k.rid); l != nil {
				for _, r := range decodeNetwork6LSA(l.body()) {
					n.Edges = append(n.Edges, flexEdge{To: u32ToAddr(r).String()})
				}
			}
			g[o.netName(k)] = n
			continue
		}
		n := &flexNode{Algos: rd.algos[ospfSRScope{area: a.id, adv: k.rid}]}
		g[u32ToAddr(k.rid).String()] = n
		rl := a.tree.rtrs[k.rid]
		if rl == nil {
			continue
		}
		n.NoTransit = !rl.transit()
		for _, lk := range rl.links {
			e := flexEdge{IGP: uint32(lk.Metric)}
			switch lk.Type {
			case link6P2P:
				e.To = u32ToAddr(lk.NbrRouterID).String()
			case link6Transit:
				e.To = o.netName(vkey6{net: true, rid: lk.NbrRouterID, id: lk.NbrIfaceID})
			default:
				continue
			}
			if v.root {
				i := o.ifaceByID(lk.IfaceID)
				if i == nil || i.area != a.id || i.virtual() {
					continue
				}
				e.Attr = o.flexAttrs(i)
				first = append(first, i)
			} else {
				for _, y := range rd.links[k.rid] {
					if y.area == a.id && y.Type == lk.Type && y.IfaceID == lk.IfaceID && y.NbrIfaceID == lk.NbrIfaceID && y.NbrRouterID == lk.NbrRouterID {
						subs, _ := flexChoose(y.ASLA)
						e.Attr = ospf6AttrTypes.decode(subs)
						break
					}
				}
			}
			n.Edges = append(n.Edges, e)
		}
	}
	return g, first
}

func (o *OSPF6) flexPaths(first []*ospf6Iface, hops []flexHop) (out []PathNH) {
	for _, h := range hops {
		i := first[h.Edge]
		for rid, n := range i.nbrs {
			if u32ToAddr(rid).String() != h.Node || n.state < nbrTwoWay {
				continue
			}
			if p := (PathNH{Addr: o.nextHopOf(n), Ifindex: i.ifc.Index}); p.Addr.IsValid() && !slicesContainsPath(out, p) {
				out = append(out, p)
			}
		}
	}
	sortPaths(out)
	return out
}

// interArea is the area whose border routers tell about the others.
func (x *ospf6Flex) interArea() uint32 {
	if x.o.isABR() || len(x.ids) == 0 {
		return 0
	}
	return x.ids[0]
}

// router is the algorithm's way to a router of an area.
func (x *ospf6Flex) router(area uint32, algo uint8, rid uint32) (flexRoute, bool) {
	if !x.area(area).has(algo) || rid == x.o.rid {
		return flexRoute{}, false
	}
	v := x.trees[area][algo][u32ToAddr(rid).String()]
	if v == nil {
		return flexRoute{}, false
	}
	return flexRoute{metric: v.Dist, area: area, paths: x.o.flexPaths(x.first[area], v.First)}, true
}

// join keeps the nearer of two ways; equal ones share.
func (x *flexRoute) join(o flexRoute) {
	if len(o.paths) == 0 {
		return
	}
	if len(x.paths) == 0 || o.metric < x.metric {
		*x = o
	} else if o.metric == x.metric {
		x.paths = slices.Clone(x.paths)
		for _, p := range o.paths {
			if !slicesContainsPath(x.paths, p) {
				x.paths = append(x.paths, p)
			}
		}
	}
}

// asbr is the way to an AS boundary router: through one area that it is in, the same at
// every border router, or else through border routers. Their metric is that of the algorithm
// if the definition says so (RFC 9350 section 13.1).
func (x *ospf6Flex) asbr(algo uint8, rid uint32) (best flexRoute, ok bool) {
	for i := len(x.ids) - 1; i >= 0; i-- {
		if x.ids[i] != 0 {
			if r, ok := x.router(x.ids[i], algo, rid); ok {
				return r, true
			}
		}
	}
	if r, ok := x.router(0, algo, rid); ok {
		return r, true
	}
	area := x.interArea()
	if area == 0 && x.o.isABR() && !x.area(0).prefixMetric(algo) && x.within(rid) {
		// Without the metrics of the algorithm the other areas come here for it, because we
		// advertise that we reach it. Over another border router the packets would come back.
		return best, false
	}
	for k, m := range x.base.asbrs {
		if k.area != area || k.rid != rid {
			continue
		}
		r, is := x.router(area, algo, k.adv)
		if is && x.area(area).prefixMetric(algo) {
			m, is = x.rd.asbrs[k][algo]
		}
		if !is {
			continue
		}
		r.rank, r.metric = 1, flexAdd(r.metric, m)
		best.join(r)
	}
	return best, len(best.paths) > 0 // a neighbor that has just gone leaves a way without next hop
}

// within reports whether a router is in one of our areas other than the backbone.
func (x *ospf6Flex) within(rid uint32) bool {
	return slices.ContainsFunc(x.ids, func(id uint32) bool {
		v := x.o.areas[id].tree.v[vkey6{rid: rid}]
		return id != 0 && v != nil && v.done
	})
}

// inter is the way to a prefix over the border router that advertises it.
func (x *ospf6Flex) inter(q ospfSRKey, algo uint8) (flexRoute, bool) {
	m, ok := x.base.inter[q]
	if !ok || q.area != x.interArea() {
		return flexRoute{}, false
	}
	r, ok := x.router(q.area, algo, q.adv)
	if ok && x.areas[q.area].prefixMetric(algo) {
		f := x.rd.flex[q]
		if f == nil {
			return r, false
		}
		var fm ospfFAPM
		fm, ok = f.fapm(algo)
		m = fm.Metric
	}
	r.rank, r.metric = 1, flexAdd(r.metric, m)
	return r, ok
}

// forwarding is the way to a forwarding address; nssa is the area of a type 7 LSA, in which
// it has to be.
func (x *ospf6Flex) forwarding(algo uint8, fwd netip.Addr, nssa *uint32) (best flexRoute, ok bool) {
	var p netip.Prefix
	longer := func(q netip.Prefix) {
		if q.Contains(fwd) && (!p.IsValid() || q.Bits() > p.Bits()) {
			p = q
		}
	}
	for q := range x.base.intra {
		if nssa == nil || q.area == *nssa {
			longer(q.p)
		}
	}
	if nssa == nil {
		for q := range x.base.inter {
			if q.area == x.interArea() {
				longer(q.p)
			}
		}
	}
	if !p.IsValid() {
		return best, false
	}
	n := 0
	for q, m := range x.base.intra {
		if q.p != p || nssa != nil && q.area != *nssa {
			continue
		}
		if n++; n > 1 || m.net {
			return flexRoute{}, false // whose address is it?
		}
		best, ok = x.router(q.area, algo, q.adv)
		best.metric = flexAdd(best.metric, m.metric)
	}
	if n > 0 || nssa != nil {
		return best, ok
	}
	for q := range x.base.inter {
		if q.p == p {
			if r, is := x.inter(q, algo); is {
				best.join(r)
			}
		}
	}
	return best, len(best.paths) > 0
}

// way is the route to a prefix over the router that advertises it.
func (x *ospf6Flex) way(q ospfSRKey, p *ospfExtPrefix, algo uint8) (r flexRoute, ok bool) {
	switch q.rt {
	case ospfRTIntra:
		m, has := x.base.intra[q]
		if r, ok = x.router(q.area, algo, q.adv); !has {
			return r, false
		}
		r.metric = flexAdd(r.metric, m.metric)
		return r, ok
	case ospfRTInter:
		return x.inter(q, algo)
	}
	e, has := x.base.exts[q]
	if !has {
		return r, false
	}
	if r, ok = x.external(q.ospfSRScope, algo, e.Fwd); !ok {
		return r, false
	}
	if x.areas[r.area].prefixMetric(algo) {
		m, has := p.fapm(algo)
		if !has {
			return r, false
		}
		e.E2, e.Metric = m.E2, m.Metric
	}
	r.addExternal(e.E2, e.Metric, q.as)
	return r, true
}

// addExternal turns the way to a router into that to an external route behind it. An NSSA's
// goes before one with AS scope: that may be its translation, and a border router that took
// the way to the translator instead could make a loop with a router of the NSSA.
func (r *flexRoute) addExternal(e2 bool, metric uint32, as bool) {
	if e2 {
		r.metric, r.dist, r.extRank = metric, r.metric, 1
	} else {
		r.metric = flexAdd(r.metric, metric)
	}
	if r.rank = 2 + r.extRank; as {
		r.rank += 2
	}
}

// external is the way to the router behind an external route, or to its forwarding address.
func (x *ospf6Flex) external(sc ospfSRScope, algo uint8, fwd netip.Addr) (flexRoute, bool) {
	var nssa *uint32
	if !sc.as {
		a := x.o.areas[sc.area]
		if a == nil || !a.nssa || a.tree == nil {
			return flexRoute{}, false
		}
		nssa = &sc.area
	}
	if !fwd.IsValid() || fwd.IsUnspecified() {
		if sc.as {
			return x.asbr(algo, sc.adv)
		}
		return x.router(sc.area, algo, sc.adv)
	}
	if sc.as && x.o.asbrs[sc.adv] == nil {
		return flexRoute{}, false
	}
	return x.forwarding(algo, fwd, nssa)
}

// best is the route to a prefix in an algorithm over all areas, and bestLoc that to a
// locator.
func (x *ospf6Flex) best(algo uint8, p netip.Prefix) *flexRoute {
	return x.bestOf(algo, p, func(r *flexResult) map[netip.Prefix]*flexRoute { return r.routes })
}

func (x *ospf6Flex) bestLoc(algo uint8, p netip.Prefix) *flexRoute {
	return x.bestOf(algo, p, func(r *flexResult) map[netip.Prefix]*flexRoute { return r.locs })
}

func (x *ospf6Flex) bestOf(algo uint8, p netip.Prefix, of func(*flexResult) map[netip.Prefix]*flexRoute) (best *flexRoute) {
	if x == nil {
		return nil
	}
	for _, id := range x.ids {
		if f := x.areas[id]; f.has(algo) {
			if r := of(f.algos[algo])[p]; r != nil && (best == nil || r.compare(best) < 0) {
				best = r
			}
		}
	}
	return best
}

// ---------------------------------------------------------------- SRv6 locators

// locators adds the locators of the algorithms (srv6_flex.go says how they are used). The
// M flag of a definition has no meaning for them: the metric is in the Locator TLV.
func (x *ospf6Flex) locators() {
	o := x.o
	if o.v4 {
		return
	}
	ns := o.srv6Read()
	inArea := map[ospf6LocKey]bool{} // who has it with area scope, which goes first
	for _, n := range ns {
		if !n.scope.as {
			for _, l := range n.Locators {
				inArea[ospf6LocKey{node: n.Router, p: l.Prefix}] = true
			}
		}
		if !n.Self {
			a := o.areas[n.scope.area]
			if n.scope.as && o.asbrs[n.scope.adv] == nil {
				continue
			}
			if !n.scope.as && (a == nil || a.tree == nil || a.tree.v[vkey6{rid: n.scope.adv}] == nil) {
				continue
			}
		}
		for _, l := range n.Locators {
			if l.Algo < flexAlgoMin {
				continue
			}
			if a, ok := x.locAlgo[l.Prefix]; ok && a != l.Algo {
				x.locAlgo[l.Prefix] = 0
			} else {
				x.locAlgo[l.Prefix] = l.Algo
			}
		}
	}
	for _, n := range ns {
		if n.Self {
			continue
		}
		for _, l := range n.Locators {
			if l.Algo < flexAlgoMin || l.Metric == loc6Unreach || l.Options&ospf6PfxNU != 0 || n.scope.as && inArea[ospf6LocKey{node: n.Router, p: l.Prefix}] {
				continue
			}
			var r flexRoute
			var ok bool
			switch l.Type {
			case loc6Intra, loc6Inter:
				if l.Type == loc6Inter && n.scope.area != x.interArea() {
					continue
				}
				r, ok = x.router(n.scope.area, l.Algo, n.scope.adv)
				r.metric, r.rank = flexAdd(r.metric, l.Metric), int(l.Type)-1
			default:
				var fwd netip.Addr
				if l.Fwd != nil {
					fwd = *l.Fwd
				}
				r, ok = x.external(n.scope, l.Algo, fwd)
				r.addExternal(l.Type%2 == 0, l.Metric, n.scope.as)
			}
			if !ok {
				continue
			}
			r.adverts = []srAdvert{{Node: n.Router, Cost: flexAdd(r.metric, r.dist)}}
			x.locOpts[ospf6LocKey{r.area, n.Router, l.Prefix}] = l.Options
			flexOfferTo(x.areas[r.area].algos[l.Algo].locs, l.Prefix, r)
		}
	}
}

// srv6Own reports whether p is a locator of this router, announced or not.
func (o *OSPF6) srv6Own(p netip.Prefix) bool {
	st := o.srv6Node().state()
	return st != nil && slices.ContainsFunc(st.Locators, func(l srv6Loc) bool { return l.Prefix == p })
}

// locRoutes adds the routes to locators to those for the RIB. A locator that is an ordinary
// prefix too keeps that route: routers without SRv6 have no other (RFC 9513 section 5). One
// that is in several algorithms gets none, for the routers would not agree on it.
func (x *ospf6Flex) locRoutes(tbl map[netip.Prefix]*route6, routes map[netip.Prefix]*Route) {
	if x == nil {
		return
	}
	for _, id := range x.ids {
		for _, a := range x.areas[id].active() {
			for p := range x.areas[id].algos[a].locs {
				switch {
				case x.o.srv6Own(p):
					x.locUnused[p] = "it is a locator of this router"
				case x.locAlgo[p] != a:
					x.locUnused[p] = "it is announced for several algorithms"
				case tbl[p] != nil:
					x.locUnused[p] = "it is announced as an ordinary prefix too"
				default:
					r := x.bestLoc(a, p)
					routes[p] = &Route{Prefix: p, NextHop: r.paths[0].Addr, Ifindex: r.paths[0].Ifindex, Alt: slices.Clone(r.paths[1:]), Proto: "ospf6",
						Distance: x.o.cfg.routeDistance(r.rank == 0, r.rank == 1), Metric: r.metric}
				}
			}
		}
	}
}

// passLocators adds the Locator LSAs of a border router for the locators of other areas,
// and of the translator of an NSSA for its external ones. The metric is the algorithm's.
// Ranges do not cover them, for one SID space cannot stand for another; a range that is not
// advertised hides them, though.
func (x *ospf6Flex) passLocators(want map[lsa6Key][]byte) {
	o := x.o
	if !o.isABR() {
		return
	}
	pass := func(t uint16, scope uint32, r *flexRoute, l ospf6Locator) {
		if l.Metric = r.metric; l.Metric == loc6Unreach {
			return
		}
		l.Options = x.locOpts[ospf6LocKey{r.area, r.adverts[0].Node, l.Prefix}] & (ospf6PfxAC | ospf6PfxN)
		want[lsa6Key{t, o.idFor(t, l.Prefix), o.rid, scope}] = encodeOSPF6Locator(l, nil)
	}
	each := func(f *flexArea, do func(a uint8, p netip.Prefix)) {
		for _, a := range f.active() {
			for p := range f.algos[a].locs {
				if x.locAlgo[p] == a && !o.srv6Own(p) && o.table[p] == nil {
					do(a, p)
				}
			}
		}
	}
	for _, src := range x.ids {
		sa := o.areas[src]
		hidden := func(p netip.Prefix) bool {
			return slices.ContainsFunc(sa.ranges, func(rg areaRange) bool {
				return rg.noAdv && rg.pfx.Bits() <= p.Bits() && rg.pfx.Contains(p.Addr())
			})
		}
		each(x.areas[src], func(a uint8, p netip.Prefix) {
			r := x.bestLoc(a, p)
			if r.area != src {
				return
			}
			if r.rank >= 2 {
				if o.isTranslator(sa) && r.rank < 4 && x.locOpts[ospf6LocKey{src, r.adverts[0].Node, p}]&pfxOptP != 0 {
					pass(lsa6LocatorAS, 0, r, ospf6Locator{Prefix: p, Type: uint8(loc6Ext1 + r.extRank), Algo: a})
				}
				return
			}
			for _, id := range x.ids {
				t := o.areas[id]
				if id == src || !x.areas[id].has(a) || (t.stub || t.nssa) && t.noSummary || r.rank == 1 && src != 0 || r.rank == 0 && hidden(p) || !o.summaryAllowed(p, sa, t) {
					continue
				}
				pass(lsa6Locator, id, r, ospf6Locator{Prefix: p, Type: loc6Inter, Algo: a})
			}
		})
	}
}

// ---------------------------------------------------------------- the view and status

func (o *OSPF6) flexView(v *srView) {
	ps, x := o.srOn(), o.srs.flex
	if ps == nil || x == nil {
		return
	}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{}
	v.FlexAlgos = o.flexStatus()
	for _, id := range x.ids {
		for _, a := range x.areas[id].active() {
			if v.Flex[a] == nil {
				v.Flex[a] = map[netip.Prefix]*srPrefix{}
			}
			for p := range x.areas[id].algos[a].routes {
				if r := x.best(a, p); r != nil {
					v.Flex[a][p] = &srPrefix{Paths: r.paths, Adverts: r.adverts}
				}
			}
			own := ps.forAlgo(a)
			put := func(p netip.Prefix, node bool) {
				if sid, ok := srOwnSID(own, p, node); ok {
					sid.Algo = a
					v.Flex[a][p] = &srPrefix{Local: true, Adverts: []srAdvert{{srPrefixSID: sid, Node: v.Self}}}
				}
			}
			for p, y := range o.srOwn(own) {
				put(p, y.sid.Node)
			}
			for p, y := range o.redist {
				if y.Proto == "connected" {
					put(p, true)
				}
			}
		}
	}
}

func (o *OSPF6) flexStatus() (out []FlexAlgoStatus) {
	x := o.srs.flex
	for _, id := range x.ids {
		for _, st := range x.areas[id].status(u32ToAddr(id).String(), u32ToAddr(o.rid).String(), &o.cfg.FlexAlgoIGP) {
			for j := range st.Locators {
				st.Locators[j].Unused = x.locUnused[st.Locators[j].Prefix]
			}
			out = append(out, st)
		}
	}
	return out
}

// FlexStatus is ISIS.FlexStatus for this instance: it works without MPLS.
func (o *OSPF6) FlexStatus() SRIGPStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	g := SRIGPStatus{Proto: o.name(), Self: u32ToAddr(o.rid).String(), Ready: true}
	if o.flexOn() == nil || o.srs.flex == nil {
		return g
	}
	g.Flex = o.flexStatus()
	seen := map[uint32]bool{}
	for _, id := range o.srs.flex.ids {
		for k, v := range o.areas[id].tree.v {
			if v.done && !k.net && !seen[k.rid] {
				seen[k.rid] = true
				g.Nodes = append(g.Nodes, srNode{ID: u32ToAddr(k.rid).String(), RouterID: u32ToAddr(k.rid)})
			}
		}
	}
	slices.SortFunc(g.Nodes, func(a, b srNode) int { return cmp.Compare(a.ID, b.ID) })
	return g
}

// srv6LocatorProblems says which locators of an algorithm are not announced, and why.
func (o *OSPF6) srv6LocatorProblems() (out []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.v4 || o.vrf != "" {
		return nil
	}
	for _, l := range o.srv6Locators() {
		if l.Algo == 0 {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(o.areas)) {
			f := o.srs.flex.area(id)
			if len(o.areas[id].ifaces) == 0 || f.has(l.Algo) {
				continue
			}
			why := fmt.Sprintf("OSPFv3 has no \"flex-algo %d\"", l.Algo)
			if slices.ContainsFunc(o.cfg.FlexAlgos, func(f FlexAlgoConfig) bool { return f.Algorithm == int(l.Algo) }) {
				why = "flexible algorithms do not run"
				if f != nil && f.algos[l.Algo] != nil {
					why = f.algos[l.Algo].reason
				}
			}
			out = append(out, fmt.Sprintf("locator %s is not announced in OSPFv3 area %s: %s", l.Name, u32ToAddr(id), why))
		}
	}
	return out
}
