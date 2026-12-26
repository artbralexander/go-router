package main

import (
	"cmp"
	"encoding/binary"
	"maps"
	"math"
	"net/netip"
	"slices"
)

// Flexible algorithms in OSPFv2 (RFC 9350, RFC 9492): the parts of the opaque LSAs, their
// reader, and the computation per area. sr_ospf.go calls these where it originates its
// LSAs and when it publishes its view.
//
// Not done: the reachability of AS boundary routers in other areas (RFC 9350 section 10,
// the FAAM), so external prefixes count only where their router is in an attached area.

const (
	ospfTLVFAD  = 16 // of router information: the definition of an algorithm
	ospfSubFAPM = 3  // of an extended prefix: the metric in an algorithm
	ospfSubASLA = 10 // of an extended link: application-specific link attributes
)

// ospfFAPM is a prefix's metric in an algorithm; E2 is the type 2 external metric.
type ospfFAPM struct {
	Algo   uint8
	E2     bool
	Metric uint32
}

func ospfFlexDef(d *flexDef) []byte {
	v := []byte{d.Algo, d.Metric, d.Calc, d.Priority}
	for _, s := range d.subs() {
		v = appendOTLV(v, s.t, s.v)
	}
	return appendOTLV(nil, ospfTLVFAD, v)
}

func decodeOSPFFlexDef(v []byte) (flexDef, bool) {
	if len(v) < 4 {
		return flexDef{}, false
	}
	subs, ok := parseOTLVs(v[4:])
	if !ok {
		return flexDef{}, false
	}
	return decodeFlexDef(v[:4], subs)
}

func ospfASLA(a flexAttr) []byte {
	v := []byte{4, 0, 0, 0, aslaFlexAlgo, 0, 0, 0}
	for _, s := range ospfAttrTypes.encode(a) {
		v = appendOTLV(v, s.t, s.v)
	}
	return appendOTLV(nil, ospfSubASLA, v)
}

func decodeOSPFASLA(v []byte) (flexASLA, bool) {
	for i := range min(2, len(v)) {
		if v[i] != 0 && v[i] != 4 && v[i] != 8 { // RFC 9492 section 5: ignored
			return flexASLA{}, false
		}
	}
	a, rest, ok := aslaMasks(v, 2)
	if ok {
		a.subs, ok = parseOTLVs(rest)
	}
	return a, ok
}

func ospfPrefixMetric(m ospfFAPM) []byte {
	v := []byte{m.Algo, 0, 0, 0}
	if m.E2 {
		v[1] = 0x80
	}
	return appendOTLV(nil, ospfSubFAPM, binary.BigEndian.AppendUint32(v, m.Metric))
}

func decodeOSPFPrefixMetric(v []byte) (ospfFAPM, bool) {
	if len(v) != 8 {
		return ospfFAPM{}, false
	}
	return ospfFAPM{v[0], v[1]&0x80 != 0, binary.BigEndian.Uint32(v[4:])}, true
}

// ---------------------------------------------------------------- origination

func (o *OSPF) flexOn() *srParams {
	if len(o.cfg.FlexAlgos) == 0 {
		return nil
	}
	return o.srOn()
}

func (o *OSPF) flexDefs() []flexDef {
	if o.flexOn() == nil {
		return nil
	}
	return o.cfg.definitions()
}

func (o *OSPF) flexAttrs(i *ospfIface) flexAttr {
	return o.cfg.attrs(o.flexOn(), &i.cfg.FlexAlgoIface, i.ifc.Name)
}

// flexPrefix completes what we advertise for a prefix: its SIDs in the algorithms this router
// takes part in, and their metrics. Without any SID nothing is advertised.
func (o *OSPF) flexPrefix(ps *srParams, sc ospfSRScope, x *ospfExtPrefix, metric uint32, e2, xlat bool) {
	if o.flexOn() == nil {
		return
	}
	var algos []uint8
	wantMetric := func(a uint8) bool { return o.srs.flex[sc.area].prefixMetric(a) }
	if sc.as { // for every area the LSA reaches
		for _, f := range o.srs.flex {
			algos = append(algos, f.active()...)
		}
		slices.Sort(algos)
		algos = slices.Compact(algos)
		wantMetric = func(a uint8) bool {
			for _, f := range o.srs.flex {
				if f.prefixMetric(a) {
					return true
				}
			}
			return false
		}
	} else {
		algos = o.srs.flex[sc.area].active()
	}
	ext := x.RouteType == ospfRTExt || x.RouteType == ospfRTNSSA
	mine, node := false, true
	for _, i := range o.ifaces {
		if slices.Contains(i.srPrefixes(o), x.Prefix) && (x.RouteType == ospfRTIntra && i.area == sc.area || x.RouteType == ospfRTInter && i.area != sc.area) {
			mine, node = true, node && !i.cfg.NoNodeSID
		}
	}
	if c, ok := o.redist[x.Prefix]; ok && ext && !xlat {
		mine = c.Proto == "connected"
	}
	for _, a := range algos {
		if sid, ok := srOwnSID(ps.forAlgo(a), x.Prefix, node); ok && mine {
			sid.Algo = a
			x.SIDs = append(x.SIDs, sid)
			if x.RouteType != ospfRTIntra && wantMetric(a) {
				x.FAPM = append(x.FAPM, ospfFAPM{a, e2, metric})
			}
			continue
		}
		// what a border router passes on into another area, or translates
		r := o.flexBest(a, x.Prefix)
		switch {
		case r == nil:
			continue
		case x.RouteType == ospfRTInter && r.rank < 2 && r.area != sc.area:
			if wantMetric(a) {
				x.FAPM = append(x.FAPM, ospfFAPM{Algo: a, Metric: r.metric})
			}
		case xlat && r.rank >= 2:
		default:
			continue
		}
		sid := r.passOn()
		sid.Algo = a
		x.SIDs = append(x.SIDs, sid)
	}
	if xlat { // the metrics of the original, whatever we take part in (RFC 9350 section 13.1)
		if rd := o.srs.read; rd != nil {
			for _, q := range slices.SortedFunc(maps.Keys(rd.flex), func(a, b ospfSRKey) int { return cmp.Compare(a.adv, b.adv) }) {
				if q.p == x.Prefix && q.rt == ospfRTNSSA && len(x.FAPM) == 0 {
					x.FAPM = slices.Clone(rd.flex[q].FAPM)
				}
			}
		}
	}
	if len(x.SIDs) > 0 {
		x.Node = x.SIDs[0].Node
	}
}

// flexOnly keeps of an extended prefix what belongs to flexible algorithms: SIDs, one per
// algorithm, and metrics. nil: it has no such SID.
func flexOnly(x ospfExtPrefix) *ospfExtPrefix {
	count := map[uint8]int{}
	for _, s := range x.SIDs {
		count[s.Algo]++
	}
	x.SIDs = slices.DeleteFunc(slices.Clone(x.SIDs), func(s srPrefixSID) bool { // as for algorithm 0 (RFC 8665 section 5)
		return s.Algo < flexAlgoMin || s.Absolute || count[s.Algo] > 1
	})
	if len(x.SIDs) == 0 && len(x.FAPM) == 0 {
		return nil
	}
	return &x
}

// flexBest is the route to a prefix in an algorithm over all areas.
func (o *OSPF) flexBest(algo uint8, p netip.Prefix) *flexRoute {
	var best *flexRoute
	for _, id := range slices.Sorted(maps.Keys(o.srs.flex)) {
		f := o.srs.flex[id]
		if !f.has(algo) {
			continue
		}
		if r := f.algos[algo].routes[p]; r != nil && (best == nil || r.compare(best) < 0) {
			best = r
		}
	}
	return best
}

// ---------------------------------------------------------------- computation

// flexCompute elects the definitions of every area and computes the algorithms' paths, on
// what srReadLSDB found.
func (o *OSPF) flexCompute(rd *ospfSRRead) map[uint32]*flexArea {
	if o.flexOn() == nil {
		return nil
	}
	out := map[uint32]*flexArea{}
	graphs := map[uint32]flexGraph{}
	firsts := map[uint32][]*ospfIface{}
	self := u32ToAddr(o.rid).String()
	ids := slices.Sorted(maps.Keys(o.areas))
	ids = slices.DeleteFunc(ids, func(id uint32) bool { return len(o.areas[id].ifaces) == 0 || o.areas[id].tree == nil })
	trees := map[uint32]map[uint8]map[string]*flexVertex{}
	for _, id := range ids {
		a := o.areas[id]
		var offers []flexOffer
		for _, d := range o.flexDefs() {
			offers = append(offers, flexOffer{d, self, uint64(o.rid)})
		}
		// one with AS scope counts in every area (RFC 9350 section 15.1), unless its router
		// has one with area scope too (section 5.2)
		for _, as := range []bool{false, true} {
			for sc, ds := range rd.defs {
				if sc.as != as || !as && sc.area != id || a.tree.routerVertex(sc.adv) == nil && (!as || o.asbrs[sc.adv] == nil) {
					continue
				}
				for _, d := range ds {
					if !slices.ContainsFunc(offers, func(x flexOffer) bool { return x.Algo == d.Algo && x.ID == uint64(sc.adv) }) {
						offers = append(offers, flexOffer{d, u32ToAddr(sc.adv).String(), uint64(sc.adv)})
					}
				}
			}
		}
		slices.SortFunc(offers, func(a, b flexOffer) int {
			return cmp.Or(cmp.Compare(a.Algo, b.Algo), cmp.Compare(b.Priority, a.Priority), cmp.Compare(b.ID, a.ID))
		})
		out[id] = flexDecide(o.cfg.FlexAlgos, offers)
		graphs[id], firsts[id] = o.flexGraphOf(a, rd)
		trees[id] = map[uint8]map[string]*flexVertex{}
		for _, n := range out[id].active() {
			trees[id][n] = flexSPF(graphs[id], self, &out[id].algos[n].def.flexDef)
			o.flexNodes(out[id].algos[n], trees[id][n], graphs[id], firsts[id])
		}
	}
	abr := o.backboneOnly()
	for q, x := range rd.flex {
		node := u32ToAddr(q.adv).String()
		for _, sid := range x.SIDs {
			offer := func(id uint32, rank int, metric func(dist uint32) (r flexRoute, ok bool)) bool {
				f := out[id]
				if !f.has(sid.Algo) {
					return false
				}
				v, res := trees[id][sid.Algo][node], f.algos[sid.Algo]
				if v == nil {
					return false
				}
				r, ok := metric(v.Dist)
				if !ok {
					return false
				}
				r.rank, r.area = rank+r.extRank, id
				r.paths = o.flexPaths(firsts[id], v.First)
				r.adverts = []srAdvert{{sid, node, flexAdd(r.metric, r.dist)}}
				res.offer(q.p, r)
				return true
			}
			switch {
			case q.as: // through one area for an AS boundary router, the same at every border router
				for i := len(ids) - 1; i >= -1; i-- {
					id := uint32(0)
					if i >= 0 {
						if id = ids[i]; id == 0 {
							continue
						}
					}
					if offer(id, 2, o.flexExternal(rd, out[id], q, x, sid.Algo)) {
						break
					}
				}
			case q.rt == ospfRTNSSA:
				offer(q.area, 2, o.flexExternal(rd, out[q.area], q, x, sid.Algo))
			case q.rt == ospfRTIntra || q.rt == ospfRTAny && o.flexAttached(q) != math.MaxUint32:
				if m := o.flexAttached(q); m != math.MaxUint32 {
					offer(q.area, 0, func(d uint32) (flexRoute, bool) { return flexRoute{metric: flexAdd(d, m)}, true })
				}
			case q.rt == ospfRTInter || q.rt == ospfRTAny:
				m, ok := rd.sums[ospfSRKey{ospfSRScope{area: q.area, adv: q.adv}, ospfRTInter, q.p}]
				if !ok || m == 0xffffff || abr && q.area != 0 {
					continue
				}
				if out[q.area].prefixMetric(sid.Algo) {
					f, ok := x.fapm(sid.Algo)
					if !ok {
						continue
					}
					m = f.Metric
				}
				offer(q.area, 1, func(d uint32) (flexRoute, bool) { return flexRoute{metric: flexAdd(d, m)}, true })
			}
		}
	}
	for _, f := range out {
		for _, r := range f.algos {
			r.finish(o.cfg.maxPaths())
		}
	}
	return out
}

// fapm is the prefix's metric in an algorithm; the first one counts.
func (p *ospfExtPrefix) fapm(algo uint8) (ospfFAPM, bool) {
	i := slices.IndexFunc(p.FAPM, func(m ospfFAPM) bool { return m.Algo == algo })
	if i < 0 {
		return ospfFAPM{}, false
	}
	return p.FAPM[i], true
}

// flexExternal is the metric of a type 5 or 7 route over the router that advertises it.
func (o *OSPF) flexExternal(rd *ospfSRRead, f *flexArea, q ospfSRKey, x *ospfExtPrefix, algo uint8) func(uint32) (flexRoute, bool) {
	return func(d uint32) (flexRoute, bool) {
		e, ok := rd.exts[ospfSRKey{q.ospfSRScope, map[bool]uint8{true: ospfRTExt, false: ospfRTNSSA}[q.as], q.p}]
		if !ok || e.Metric == 0xffffff {
			return flexRoute{}, false
		}
		if f.prefixMetric(algo) {
			m, ok := x.fapm(algo)
			if !ok {
				return flexRoute{}, false
			}
			e.E2, e.Metric = m.E2, m.Metric
		}
		if e.E2 {
			return flexRoute{metric: e.Metric, dist: d, extRank: 1}, true
		}
		return flexRoute{metric: flexAdd(d, e.Metric)}, true
	}
}

// flexAttached is the metric a router gives a prefix of its own in its router LSA: a stub
// network, or the network of a LAN it is on. MaxUint32: it has no such prefix.
func (o *OSPF) flexAttached(q ospfSRKey) uint32 {
	a := o.areas[q.area]
	if a == nil {
		return math.MaxUint32
	}
	v := a.tree.routerVertex(q.adv)
	if v == nil {
		return math.MaxUint32
	}
	if m, ok := stubCost(v.lsa, q.p); ok {
		return m
	}
	_, links := decodeRouterLSA(v.lsa.body())
	for _, lk := range links {
		if n := a.tree.verts[vkey{lsaNetwork, lk.ID}]; lk.Type == linkTransit && n != nil {
			if mask, _ := decodeNetworkLSA(n.lsa.body()); netip.PrefixFrom(u32ToAddr(lk.ID&mask), maskBits(u32ToAddr(mask))) == q.p {
				return uint32(lk.Metric)
			}
		}
	}
	return math.MaxUint32
}

// flexGraphOf is an area's topology with the links' attributes, and the interface of each
// edge of this router. Virtual and sham links are in no algorithm.
func (o *OSPF) flexGraphOf(a *ospfArea, rd *ospfSRRead) (flexGraph, []*ospfIface) {
	g := flexGraph{}
	var first []*ospfIface
	for _, v := range a.tree.verts {
		if !v.done {
			continue
		}
		if v.key.Type == lsaNetwork {
			n := &flexNode{LAN: true}
			_, rs := decodeNetworkLSA(v.lsa.body())
			for _, r := range rs {
				n.Edges = append(n.Edges, flexEdge{To: u32ToAddr(r).String()})
			}
			g["net "+u32ToAddr(v.key.ID).String()] = n
			continue
		}
		n := &flexNode{}
		if i := rd.info[v.key.Adv]; i != nil {
			n.Algos = i.Algos
		}
		_, links := decodeRouterLSA(v.lsa.body())
		for _, lk := range links {
			e := flexEdge{IGP: uint32(lk.Metric)}
			switch lk.Type {
			case linkP2P:
				e.To = u32ToAddr(lk.ID).String()
			case linkTransit:
				e.To = "net " + u32ToAddr(lk.ID).String()
			default:
				continue
			}
			if v.root {
				i := o.ifaceInArea(a, lk.Data)
				if i == nil || i.virtual() {
					continue
				}
				e.Attr = o.flexAttrs(i)
				first = append(first, i)
			} else {
				for _, x := range rd.links[v.key.Adv] {
					if x.Type == lk.Type && x.ID == lk.ID && x.Data == lk.Data {
						subs, _ := flexChoose(x.ASLA)
						e.Attr = ospfAttrTypes.decode(subs)
						break // the lowest LSA ID counts (RFC 7684 section 3)
					}
				}
			}
			n.Edges = append(n.Edges, e)
		}
		g[u32ToAddr(v.key.Adv).String()] = n
	}
	return g, first
}

func (o *OSPF) flexPaths(first []*ospfIface, hops []flexHop) (out []PathNH) {
	for _, h := range hops {
		i := first[h.Edge]
		var nb *ospfNbr // while its old address times out, it is there twice
		for _, n := range i.nbrs {
			if u32ToAddr(n.rid).String() == h.Node && n.state >= nbrTwoWay && (nb == nil || cmp.Or(cmp.Compare(n.state, nb.state), n.since.Compare(nb.since)) > 0) {
				nb = n
			}
		}
		if nb == nil {
			continue
		}
		if p := (PathNH{Addr: nb.addr, Ifindex: i.ifc.Index}); !slicesContainsPath(out, p) {
			out = append(out, p)
		}
	}
	sortPaths(out)
	return out
}

func (o *OSPF) flexNodes(r *flexResult, tree map[string]*flexVertex, g flexGraph, first []*ospfIface) {
	for n, v := range tree {
		if !g[n].LAN && n != u32ToAddr(o.rid).String() {
			r.nodes[n] = &flexReach{v.Dist, o.flexPaths(first, v.First)}
		}
	}
}

// ---------------------------------------------------------------- the view

func (o *OSPF) flexView(v *srView) {
	ps := o.flexOn()
	if ps == nil {
		return
	}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{}
	for _, id := range slices.Sorted(maps.Keys(o.srs.flex)) {
		f := o.srs.flex[id]
		v.FlexAlgos = append(v.FlexAlgos, f.status(u32ToAddr(id).String(), v.Self, &o.cfg.FlexAlgoIGP)...)
		for _, a := range f.active() {
			if v.Flex[a] == nil {
				v.Flex[a] = map[netip.Prefix]*srPrefix{}
			}
			for p := range f.algos[a].routes {
				if r := o.flexBest(a, p); r != nil {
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
			for _, x := range o.srOwn(own) {
				put(x.p, x.sid.Node)
			}
			for p, x := range o.redist {
				if x.Proto == "connected" {
					put(p, true)
				}
			}
		}
	}
}
