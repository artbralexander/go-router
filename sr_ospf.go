package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// Segment routing in OSPFv2 (RFC 8665): the opaque LSAs this router originates (router
// information, extended prefix, extended link), and what it reads from the others' for
// the SR manager (sr.go). The hooks in ospf.go, ospf_area.go and ospf_throttle.go are
// the calls to the functions below.

// ospfSR is the segment routing state of an OSPF instance; its lock is OSPF.mu.
type ospfSR struct {
	dirty bool                 // our opaque LSAs may have to change
	ids   map[string]uint32    // instance numbers of our opaque LSAs
	adjs  []srOwnAdj           // as last published
	read  *ospfSRRead          // of the last SPF run
	lfa   *ospfSRRead          // the same, read earlier for TI-LFA
	flex  map[uint32]*flexArea // per area (flexalgo_ospf.go)
}

// ospfSRRead is what the opaque LSAs of the others say.
type ospfSRRead struct {
	info  map[uint32]*ospfSRInfo
	pfx   map[ospfSRKey]srPrefixSID
	links map[uint32][]ospfExtLink
	maps  map[ospfSRScope][]srMapping
	sums  map[ospfSRKey]uint32 // metrics of the type 3 LSAs
	// for flexible algorithms: definitions, prefixes that have their SIDs, external LSAs
	defs map[ospfSRScope][]flexDef
	flex map[ospfSRKey]*ospfExtPrefix
	exts map[ospfSRKey]ospfExtMetric
}

type ospfExtMetric struct {
	Metric uint32
	E2     bool
}

type ospfSRScope struct {
	area uint32 // 0 for AS scope
	as   bool
	adv  uint32
}

type ospfSRKey struct {
	ospfSRScope
	rt uint8 // route type of RFC 7684
	p  netip.Prefix
}

const (
	ospfRTAny   = 0
	ospfRTIntra = 1
	ospfRTInter = 3
	ospfRTExt   = 5
	ospfRTNSSA  = 7
)

// srOn returns the parameters while this instance runs segment routing.
func (o *OSPF) srOn() *srParams {
	if !o.cfg.SR.on() {
		return nil
	}
	return o.sr.current()
}

func isSROpaque(k lsaKey) bool {
	if k.Type != lsaOpaqueArea && k.Type != lsaOpaqueAS {
		return false
	}
	t := uint8(k.ID >> 24)
	return t == ospfOpaqueRI || t == ospfOpaquePfx || t == ospfOpaqueLink
}

// srRelevant reports whether a received LSA carries segment routing: its change needs
// the labels computed again.
func (o *OSPF) srRelevant(k lsaKey) bool {
	return k.Adv != o.rid && isSROpaque(k) && o.srOn() != nil
}

// ---------------------------------------------------------------- origination

// ospfOwnSID is a prefix attached to this router, and its SID if one is configured.
type ospfOwnSID struct {
	area uint32
	p    netip.Prefix
	sid  srPrefixSID
	ok   bool
}

func (i *ospfIface) srPrefixes(o *OSPF) []netip.Prefix {
	var out []netip.Prefix
	switch {
	case i.virtual():
		return nil
	case i.p2mp:
		out = append(out, netip.PrefixFrom(i.ifc.Addr, 32))
	case !i.unnum:
		out = append(out, i.ifc.Prefix)
	}
	return append(out, o.secondaries(i)...)
}

func srOwnSID(ps *srParams, p netip.Prefix, node bool) (srPrefixSID, bool) {
	i, ok := ps.connected(p)
	if !ok {
		return srPrefixSID{}, false
	}
	null := ps.ExplicitNull[famIndex(p.Addr().Is6())]
	return srPrefixSID{Index: i, Node: node && p.IsSingleIP(), NoPHP: null, ExplNull: null}, true
}

// srOwn lists the prefixes of our interfaces, in a fixed order.
func (o *OSPF) srOwn(ps *srParams) []ospfOwnSID {
	var out []ospfOwnSID
	for _, i := range o.ifaces {
		for _, p := range i.srPrefixes(o) {
			sid, ok := srOwnSID(ps, p, !i.cfg.NoNodeSID)
			if !slices.ContainsFunc(out, func(x ospfOwnSID) bool { return x.p == p && x.area == i.area }) {
				out = append(out, ospfOwnSID{i.area, p, sid, ok})
			}
		}
	}
	slices.SortFunc(out, func(a, b ospfOwnSID) int {
		return cmp.Or(cmp.Compare(a.area, b.area), a.p.Addr().Compare(b.p.Addr()), a.p.Bits()-b.p.Bits())
	})
	return out
}

// srPrefixLSAs returns the extended prefix TLVs we advertise into each scope.
func (o *OSPF) srPrefixLSAs(ps *srParams, add func(sc ospfSRScope, x ospfExtPrefix)) {
	own := map[netip.Prefix]ospfOwnSID{}
	// put adds the SIDs of flexible algorithms (flexalgo_ospf.go)
	put := func(sc ospfSRScope, x ospfExtPrefix, metric uint32, e2, xlat bool) {
		if o.flexPrefix(ps, sc, &x, metric, e2, xlat); len(x.SIDs) > 0 {
			add(sc, x)
		}
	}
	for _, x := range o.srOwn(ps) {
		e := ospfExtPrefix{RouteType: ospfRTIntra, Prefix: x.p}
		if x.ok {
			own[x.p] = x
			e.Node, e.SIDs = x.sid.Node, []srPrefixSID{x.sid}
		}
		put(ospfSRScope{area: x.area}, e, 0, false, false)
	}
	// a border router passes on the SIDs of the prefixes it summarises into an area.
	// Unless the prefix is its own, the penultimate router must not pop: the packet has
	// another area to cross (RFC 8665 section 5)
	passOn := func(p netip.Prefix) (srPrefixSID, bool) {
		if x, ok := own[p]; ok {
			return x.sid, true
		}
		r := o.table[p]
		if r == nil {
			return srPrefixSID{}, false
		}
		a, ok := bestAdvert(o.srAdverts(r))
		if !ok {
			return srPrefixSID{}, false
		}
		sid := a.srPrefixSID
		sid.NoPHP, sid.ExplNull = true, false
		return sid, true
	}
	for k, l := range o.own {
		switch {
		case l.Age() == maxAge:
		case k.Type == lsaSummary:
			mask, metric, ok := decodeSummaryLSA(l.body())
			p := netip.PrefixFrom(u32ToAddr(k.ID&mask), maskBits(u32ToAddr(mask)))
			if ok {
				r := o.table[p]
				x := ospfExtPrefix{RouteType: ospfRTInter, Prefix: p, Attached: r != nil && r.kind == routeIntra}
				if sid, have := passOn(p); have {
					x.Node, x.SIDs = sid.Node, []srPrefixSID{sid}
				}
				put(ospfSRScope{area: k.Area}, x, metric, false, false)
			}
		case k.Type == lsaExternal || k.Type == lsaNSSA:
			e, ok := decodeExternalLSA(l.body())
			if !ok {
				continue
			}
			p := netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))
			sc, rt := ospfSRScope{as: true}, uint8(ospfRTExt)
			if k.Type == lsaNSSA {
				sc, rt = ospfSRScope{area: k.Area}, ospfRTNSSA
			}
			var sid srPrefixSID
			have := false
			if c, mine := o.redist[p]; mine {
				if c.Proto == "connected" {
					sid, have = srOwnSID(ps, p, true)
				}
			} else if o.xlat[k] {
				sid, have = passOn(p)
			}
			x := ospfExtPrefix{RouteType: rt, Prefix: p}
			if have {
				x.Node, x.SIDs = sid.Node, []srPrefixSID{sid}
			}
			put(sc, x, e.Metric, e.E2, o.xlat[k])
		}
	}
}

// srNbrs calls f for every neighbor that gets an adjacency SID: Full on point-to-point
// links; on a LAN also the neighbors that stay in 2-Way.
func (o *OSPF) srNbrs(f func(i *ospfIface, n *ospfNbr)) {
	for _, i := range o.ifaces {
		if i.passive || i.virtual() {
			continue
		}
		for _, a := range slices.SortedFunc(maps.Keys(i.nbrs), netip.Addr.Compare) {
			if n := i.nbrs[a]; n.full() || !i.p2p && !i.p2mp && n.state >= nbrTwoWay {
				f(i, n)
			}
		}
	}
}

func (o *OSPF) srAdjKey(i *ospfIface, n *ospfNbr) srAdjKey {
	return srAdjKey{"ospf", i.ifc.Index, u32ToAddr(n.rid).String(), false}
}

// srOriginate brings our segment routing LSAs up to date.
func (o *OSPF) srOriginate() {
	ps := o.srOn()
	if ps == nil {
		return // originateAll flushes them
	}
	want := map[lsaKey][]byte{}
	ids := map[string]uint32{}
	used := map[uint32]bool{}
	type item struct {
		name string
		k    lsaKey
		body []byte
	}
	var items []item
	put := func(name string, typ uint8, sc ospfSRScope, body []byte) {
		k := lsaKey{Type: lsaOpaqueArea, ID: ospfOpaqueID(typ, 0), Adv: o.rid, Area: sc.area}
		if sc.as {
			k.Type = lsaOpaqueAS
		}
		items = append(items, item{fmt.Sprint(name, sc.area, sc.as), k, body})
	}
	info := ospfSRInfo{SRGB: []SRBlock{ps.Global}, Defs: o.flexDefs()}
	if ps.HasLocal {
		info.SRLB = []SRBlock{ps.Local}
	}
	var maps_ []srMapping
	if o.cfg.SR.AdvertiseMap {
		maps_ = ps.Mapping
	}
	if len(maps_) > 0 {
		pref := uint8(srDefaultPreference)
		info.Pref = &pref
	}
	external := false
	for id, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		external = external || a.external()
		info.Algos = append([]uint8{0}, o.srs.flex[id].active()...)
		want[lsaKey{lsaOpaqueArea, ospfOpaqueID(ospfOpaqueRI, 0), o.rid, id}] = encodeOSPFRI(info)
		for _, m := range maps_ {
			if m.Prefix.Addr().Is4() {
				put(fmt.Sprint("map ", m.Prefix), ospfOpaquePfx, ospfSRScope{area: id}, encodeOSPFExtPrefix(ospfExtPrefix{
					Prefix: m.Prefix, Range: m.Range, SIDs: []srPrefixSID{{Index: m.Index, Mapped: true}}}))
			}
		}
	}
	o.srPrefixLSAs(ps, func(sc ospfSRScope, x ospfExtPrefix) {
		if sc.as && !external {
			return
		}
		put(fmt.Sprint("prefix ", x.Prefix, x.RouteType), ospfOpaquePfx, sc, encodeOSPFExtPrefix(x))
	})
	links := map[*ospfIface]*ospfExtLink{}
	var order []*ospfIface
	o.srNbrs(func(i *ospfIface, n *ospfNbr) {
		label, ok := o.sr.adjLabel(o.srAdjKey(i, n))
		if !ok {
			return
		}
		data := addrToU32(i.ifc.Addr)
		if i.unnum {
			data = uint32(i.ifc.Index)
		}
		a := srAdjSID{Label: label, NbrRID: n.rid}
		if !i.p2p && !i.p2mp && (!i.dr.IsValid() || i.state == "Waiting") {
			return // no transit link in our router LSA yet
		}
		if i.p2p || i.p2mp {
			put(fmt.Sprint("link ", i.ifc.Name, i.ifc.Addr, n.rid), ospfOpaqueLink, ospfSRScope{area: i.area},
				encodeOSPFExtLink(ospfExtLink{Type: linkP2P, ID: n.rid, Data: data, SIDs: []srAdjSID{a}, Attr: o.flexAttrs(i)}))
			return
		}
		l := links[i]
		if l == nil {
			l = &ospfExtLink{Type: linkTransit, ID: addrToU32(i.dr), Data: data, Attr: o.flexAttrs(i)}
			links[i] = l
			order = append(order, i)
		}
		a.LAN = n.addr != i.dr
		l.SIDs = append(l.SIDs, a)
	})
	for _, i := range order {
		put(fmt.Sprint("link ", i.ifc.Name, i.ifc.Addr), ospfOpaqueLink, ospfSRScope{area: i.area}, encodeOSPFExtLink(*links[i]))
	}
	// a stable instance number for each LSA: the ones already given first
	slices.SortFunc(items, func(a, b item) int { return cmp.Compare(a.name, b.name) })
	for _, it := range items {
		if id, ok := o.srs.ids[it.name]; ok {
			ids[it.name], used[id] = id, true
		}
	}
	next := uint32(1)
	for _, it := range items {
		id, ok := ids[it.name]
		if !ok {
			for used[next] {
				next++
			}
			id = next
			ids[it.name], used[id] = id, true
		}
		it.k.ID |= id
		want[it.k] = it.body
	}
	o.srs.ids = ids
	for k, body := range want {
		opts := uint8(optE)
		if a := o.areas[k.Area]; a != nil && k.Type == lsaOpaqueArea {
			opts = a.options()
		}
		if !o.originateOpts(k, opts, body) {
			o.srs.dirty = true // rate limited, again at the next tick
		}
	}
	o.flushStale(want, isSROpaque)
}

// srPending runs after origination and SPF: our LSAs depend on both.
func (o *OSPF) srPending() {
	if !o.srs.dirty {
		return
	}
	o.srs.dirty = false
	if o.srOn() == nil {
		return
	}
	o.srOriginate()
	if adjs, _ := o.srAdjs(); !slices.Equal(adjs, o.srs.adjs) && o.table != nil {
		o.srPublish(o.table, o.routes) // a neighbor on a LAN that SPF does not see
	}
}

func (o *OSPF) srAdjs() ([]srOwnAdj, map[srAdjKey]bool) {
	var out []srOwnAdj
	keys := map[srAdjKey]bool{}
	o.srNbrs(func(i *ospfIface, n *ospfNbr) {
		k := o.srAdjKey(i, n)
		if l, ok := o.sr.adjLabel(k); ok && !keys[k] {
			keys[k] = true
			out = append(out, srOwnAdj{Label: l, Node: k.Nbr, NextHop: n.addr, Ifindex: i.ifc.Index, Iface: i.ifc.Name})
		}
	})
	return out, keys
}

// ---------------------------------------------------------------- reading the LSDB

// srReadLSDB collects the opaque and summary LSAs of the others.
func (o *OSPF) srReadLSDB() *ospfSRRead {
	rd := &ospfSRRead{info: map[uint32]*ospfSRInfo{}, pfx: map[ospfSRKey]srPrefixSID{}, links: map[uint32][]ospfExtLink{},
		maps: map[ospfSRScope][]srMapping{}, sums: map[ospfSRKey]uint32{},
		defs: map[ospfSRScope][]flexDef{}, flex: map[ospfSRKey]*ospfExtPrefix{}, exts: map[ospfSRKey]ospfExtMetric{}}
	var keys []lsaKey
	for k, l := range o.lsdb {
		if k.Adv == o.rid || l.Age() == maxAge {
			continue
		}
		if k.Type == lsaSummary {
			if mask, m, ok := decodeSummaryLSA(l.body()); ok {
				p := netip.PrefixFrom(u32ToAddr(k.ID&mask), maskBits(u32ToAddr(mask)))
				rd.sums[ospfSRKey{ospfSRScope{area: k.Area, adv: k.Adv}, ospfRTInter, p}] = m
			}
		}
		if k.Type == lsaExternal || k.Type == lsaNSSA {
			if e, ok := decodeExternalLSA(l.body()); ok && o.flexOn() != nil {
				sc, rt := ospfSRScope{as: true, adv: k.Adv}, uint8(ospfRTExt)
				if k.Type == lsaNSSA {
					sc, rt = ospfSRScope{area: k.Area, adv: k.Adv}, ospfRTNSSA
				}
				rd.exts[ospfSRKey{sc, rt, netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))}] = ospfExtMetric{e.Metric, e.E2}
			}
		}
		if isSROpaque(k) {
			keys = append(keys, k)
		}
	}
	// of several LSAs for one thing the one with the lowest ID counts (RFC 7684, 7770)
	slices.SortFunc(keys, func(a, b lsaKey) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Area, b.Area), cmp.Compare(a.Adv, b.Adv), cmp.Compare(a.ID, b.ID))
	})
	seen := map[ospfSRKey]bool{}
	for _, k := range keys {
		sc := ospfSRScope{area: k.Area, as: k.Type == lsaOpaqueAS, adv: k.Adv}
		body := o.lsdb[k].body()
		switch uint8(k.ID >> 24) {
		case ospfOpaqueRI:
			i, err := decodeOSPFRI(body)
			if err != nil {
				continue
			}
			for _, d := range i.Defs {
				if !slices.ContainsFunc(rd.defs[sc], func(x flexDef) bool { return x.Algo == d.Algo }) {
					rd.defs[sc] = append(rd.defs[sc], d)
				}
			}
			if i.Algos == nil && i.SRGB == nil {
				continue
			}
			if rd.info[k.Adv] == nil {
				rd.info[k.Adv] = &i
			}
		case ospfOpaquePfx:
			xs, err := decodeOSPFExtPrefix(body)
			if err != nil {
				continue
			}
			for _, x := range xs {
				if x.Range > 0 {
					for _, s := range x.SIDs {
						if s.Algo == 0 && !s.Absolute {
							rd.maps[sc] = append(rd.maps[sc], srMapping{Prefix: x.Prefix, Index: s.Index, Range: x.Range, Attach: x.Attached})
							break
						}
					}
					continue
				}
				q := ospfSRKey{sc, x.RouteType, x.Prefix}
				if seen[q] {
					continue
				}
				seen[q] = true
				if f := flexOnly(x); f != nil {
					rd.flex[q] = f // flexalgo_ospf.go
				}
				// several SIDs of one algorithm in one advertisement: none counts (RFC 8665 5)
				var sids []srPrefixSID
				for _, s := range x.SIDs {
					if s.Algo == 0 {
						sids = append(sids, s)
					}
				}
				if len(sids) == 1 && !sids[0].Absolute {
					rd.pfx[q] = sids[0]
				}
			}
		case ospfOpaqueLink:
			if l, err := decodeOSPFExtLink(body); err == nil && k.Type == lsaOpaqueArea {
				rd.links[k.Adv] = append(rd.links[k.Adv], l)
			}
		}
	}
	return rd
}

func bestAdvert(as []srAdvert) (srAdvert, bool) {
	if len(as) == 0 {
		return srAdvert{}, false
	}
	return slices.MinFunc(as, func(a, b srAdvert) int {
		return cmp.Or(cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Index, b.Index), cmp.Compare(a.Node, b.Node))
	}), true
}

// stubCost is the metric a router gives a prefix in its router LSA.
func stubCost(l *ospfLSA, p netip.Prefix) (uint32, bool) {
	_, links := decodeRouterLSA(l.body())
	for _, lk := range links {
		if lk.Type == linkStub && netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data))) == p {
			return uint32(lk.Metric), true
		}
	}
	return 0, false
}

// srAdverts lists the SIDs reachable routers advertise for the prefix of a route, with
// the kind of advertisement that belongs to the kind of route.
func (o *OSPF) srAdverts(r *areaRoute) []srAdvert {
	rd := o.srs.read
	if rd == nil {
		return nil
	}
	var out []srAdvert
	for q, sid := range rd.pfx {
		if q.p != r.pfx {
			continue
		}
		var cost uint32
		switch {
		case r.kind == routeIntra || r.kind == routeInter || r.t7:
			a := o.areas[r.area]
			if q.as || q.area != r.area || a == nil {
				continue
			}
			v := a.tree.routerVertex(q.adv)
			if v == nil {
				continue
			}
			cost = v.dist
			want := uint8(ospfRTIntra)
			switch {
			case r.t7:
				want = ospfRTNSSA
			case r.kind == routeInter:
				want = ospfRTInter
				m, ok := rd.sums[ospfSRKey{ospfSRScope{area: q.area, adv: q.adv}, ospfRTInter, r.pfx}]
				if !ok || m == 0xffffff {
					continue
				}
				cost += m
			default:
				m, _ := stubCost(v.lsa, r.pfx)
				cost += m
			}
			if q.rt != want && q.rt != ospfRTAny {
				continue
			}
		default:
			b := o.asbrs[q.adv]
			if !q.as || b == nil || q.rt != ospfRTExt && q.rt != ospfRTAny {
				continue
			}
			cost = b.cost
		}
		out = append(out, srAdvert{srPrefixSID: sid, Node: u32ToAddr(q.adv).String(), Cost: cost})
	}
	slices.SortFunc(out, func(a, b srAdvert) int { return cmp.Compare(a.Node, b.Node) })
	return out
}

// tiTopo gives TI-LFA (igp_tilfa.go) the SIDs of an area's routers.
func (o *OSPF) tiTopo(ar *ospfArea, a *lfaArea, rd *ospfSRRead) *tiTopo {
	t := newTITopo(len(a.idx))
	routers := map[uint32]int{}
	for k, i := range a.idx {
		v := k.(*spfVertex)
		if t.lan[i] = v.key.Type == lsaNetwork; t.lan[i] {
			t.ids[i] = "net " + u32ToAddr(v.key.ID).String()
			continue
		}
		t.ids[i], routers[v.key.Adv] = u32ToAddr(v.key.Adv).String(), i
	}
	for k, i := range a.idx {
		v := k.(*spfVertex)
		if t.lan[i] {
			continue
		}
		if inf := rd.info[v.key.Adv]; inf != nil {
			t.srgb[i] = inf.SRGB
		}
		_, links := decodeRouterLSA(v.lsa.body())
		for _, lk := range links {
			lan, dr := -1, uint32(0)
			switch lk.Type {
			case linkP2P:
			case linkTransit:
				w := ar.tree.verts[vkey{lsaNetwork, lk.ID}]
				j, ok := a.idx[w]
				if w == nil || !ok {
					continue
				}
				lan, dr = j, w.key.Adv
			default:
				continue
			}
			for _, e := range rd.links[v.key.Adv] {
				if e.Type != lk.Type || e.ID != lk.ID || e.Data != lk.Data {
					continue
				}
				for _, x := range e.SIDs {
					nbr := lk.ID
					if lan >= 0 {
						if nbr = dr; x.LAN {
							nbr = x.NbrRID
						}
					}
					if to, ok := routers[nbr]; ok {
						t.adjs[i] = append(t.adjs[i], tiAdj{to: to, lan: lan, cost: uint32(lk.Metric), label: x.Label, backup: x.Backup})
					}
				}
			}
		}
	}
	sids := newTISIDs()
	for q, sid := range rd.pfx {
		i, ok := routers[q.adv]
		if !ok || q.as || q.area != ar.id || q.rt != ospfRTIntra && q.rt != ospfRTAny {
			continue
		}
		sids.add(i, q.p.String(), sid.Index, sid.Node && q.p.IsSingleIP())
	}
	sids.into(t.sid[0])
	return t
}

// ---------------------------------------------------------------- the view

// srPublish hands the SR manager what this instance knows, before the routes go to the
// RIB.
func (o *OSPF) srPublish(tbl map[netip.Prefix]*areaRoute, routes map[netip.Prefix]*Route) {
	if o.sr == nil {
		return
	}
	ps := o.srOn()
	if ps == nil {
		o.srs.read, o.srs.adjs, o.srs.flex = nil, nil, nil
		o.sr.publish("ospf", nil, nil)
		return
	}
	rd := o.srReadLSDB()
	o.srs.read, o.srs.dirty = rd, true // what a border router passes on may change
	o.srs.flex = o.flexCompute(rd)     // flexalgo_ospf.go
	self := u32ToAddr(o.rid).String()
	v := &srView{Proto: "ospf", Distance: o.cfg.routeDistance(true, false), Self: self, Nodes: map[string]*srNode{},
		NbrNode: map[netip.Addr]string{}, Prefixes: map[netip.Prefix]*srPrefix{}}
	reach := map[ospfSRScope]bool{}
	attached := map[netip.Prefix][]string{} // who has a prefix on an interface
	ends := map[[2]string][]netip.Addr{}    // router's addresses on its point-to-point links to another
	for _, id := range slices.Sorted(maps.Keys(o.areas)) {
		a := o.areas[id]
		if len(a.ifaces) == 0 || a.tree == nil {
			continue
		}
		for _, x := range a.tree.verts {
			if !x.done {
				continue
			}
			if x.key.Type == lsaNetwork {
				mask, rs := decodeNetworkLSA(x.lsa.body())
				n := &srNode{ID: "net " + u32ToAddr(x.key.ID).String(), Pseudo: true, Cost: x.dist}
				p := netip.PrefixFrom(u32ToAddr(x.key.ID&mask), maskBits(u32ToAddr(mask)))
				for _, r := range rs {
					n.Links = append(n.Links, srLink{To: u32ToAddr(r).String()})
					attached[p] = append(attached[p], u32ToAddr(r).String())
				}
				v.Nodes[n.ID] = n
				continue
			}
			rid := x.key.Adv
			reach[ospfSRScope{area: id, adv: rid}] = true
			name := u32ToAddr(rid).String()
			n := v.Nodes[name]
			if n == nil {
				n = &srNode{ID: name, RouterID: u32ToAddr(rid), Cost: x.dist}
				if i := rd.info[rid]; i != nil {
					n.SR, n.SRGB, n.SRLB, n.Algos = len(i.SRGB) > 0, i.SRGB, i.SRLB, i.Algos
				}
				if rid == o.rid {
					n.SR, n.SRGB, n.Algos = true, []SRBlock{ps.Global}, append([]uint8{0}, o.srs.flex[id].active()...)
					if ps.HasLocal {
						n.SRLB = []SRBlock{ps.Local}
					}
				}
				v.Nodes[name] = n
			}
			n.Cost = min(n.Cost, x.dist)
			_, links := decodeRouterLSA(x.lsa.body())
			own := slices.ContainsFunc(links, func(k routerLink) bool { return k.Type == linkP2P && lineAddr(links, k.Data) })
			for _, lk := range links {
				l := srLink{Metric: uint32(lk.Metric)}
				switch lk.Type {
				case linkP2P:
					l.To = u32ToAddr(lk.ID).String()
					if !own || lineAddr(links, lk.Data) { // else the neighbor's address, of a multi-area adjacency (ospf_multiarea.go)
						ends[[2]string{name, l.To}] = append(ends[[2]string{name, l.To}], u32ToAddr(lk.Data))
					}
				case linkTransit:
					l.To = "net " + u32ToAddr(lk.ID).String()
				case linkStub:
					p := netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data)))
					attached[p] = append(attached[p], name)
					continue
				default:
					continue
				}
				for _, e := range rd.links[rid] {
					if e.Type == lk.Type && e.ID == lk.ID && e.Data == lk.Data {
						for _, s := range e.SIDs {
							l.Labels = append(l.Labels, s.Label)
						}
					}
				}
				n.Links = append(n.Links, l)
			}
		}
	}
	for name, n := range v.Nodes { // of several parallel links nobody says which end belongs to which
		for i := range n.Links {
			if as := ends[[2]string{n.Links[i].To, name}]; len(as) == 1 && !n.Pseudo {
				n.Links[i].Remote = as[0]
			}
		}
	}
	for sc, ms := range rd.maps {
		if o.cfg.SR.IgnoreMap || !(reach[sc] || sc.as && o.asbrs[sc.adv] != nil) {
			continue
		}
		pref := uint8(srDefaultPreference)
		if i := rd.info[sc.adv]; i != nil && i.Pref != nil {
			pref = *i.Pref
		}
		v.addMapping(u32ToAddr(sc.adv).String(), pref, ms)
	}
	if o.cfg.SR.AdvertiseMap {
		for _, m := range ps.Mapping {
			if m.Prefix.Addr().Is4() {
				v.addMapping(self, srDefaultPreference, []srMapping{m})
			}
		}
	}
	v.sortMapping()
	put := func(p netip.Prefix, pr *srPrefix) {
		if len(pr.Adverts) > 0 || len(v.Mapping) > 0 {
			v.Prefixes[p] = pr
		}
	}
	for p, r := range routes {
		t := tbl[p]
		if t == nil {
			continue // a discard route
		}
		pr := &srPrefix{Paths: r.paths(), Adverts: o.srAdverts(t)}
		pr.guard(r)
		if t.kind == routeIntra {
			pr.Owners = attached[p]
		}
		put(p, pr)
	}
	own := func(p netip.Prefix, sid srPrefixSID, ok bool) {
		pr := &srPrefix{Local: true}
		if ok {
			pr.Adverts = append(pr.Adverts, srAdvert{srPrefixSID: sid, Node: self})
		}
		if t := tbl[p]; t != nil {
			pr.Adverts = append(pr.Adverts, o.srAdverts(t)...) // an anycast address
		}
		put(p, pr)
	}
	for p, x := range o.redist {
		if x.Proto == "connected" {
			sid, ok := srOwnSID(ps, p, true)
			own(p, sid, ok)
		}
	}
	for _, x := range o.srOwn(ps) {
		own(x.p, x.sid, x.ok)
	}
	for _, i := range o.ifaces {
		if i.passive || i.virtual() {
			continue
		}
		v.Ifaces = append(v.Ifaces, i.ifc.Name)
		for _, n := range i.nbrs {
			if n.state >= nbrTwoWay {
				v.NbrNode[n.addr] = u32ToAddr(n.rid).String()
			}
		}
	}
	adjs, keys := o.srAdjs()
	v.Adjs, o.srs.adjs = adjs, adjs
	o.flexView(v) // flexalgo_ospf.go
	o.sr.publish("ospf", v, keys)
}

// srAttach follows the configuration of the instance. Caller holds o.mu.
func (o *OSPF) srAttach() {
	if o.cfg.SR.on() {
		o.sr.attach("ospf", o.srChanged)
	} else {
		o.sr.detach("ospf")
	}
}

// srChanged is called by the SR manager when its parameters changed.
func (o *OSPF) srChanged() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.dirty, o.spfDirty, o.srs.dirty = true, true, true
	o.throttleKick()
}
