package main

// What OSPFv2, OSPFv3 and IS-IS give to the computation of loop-free alternates
// (igp_lfa.go): the graph and the adjacencies, taken from the SPF tree that has just been
// computed, and per route the vertices that attach the prefix (lfaEnds, filled in while
// the routing table is built). An alternate is looked for in the area or level the route
// was computed in (RFC 5286 section 6). An external route whose AS boundary router is in
// several areas gets none: a neighbor may prefer another area than this router does.

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// lfaEnds are the vertices of an SPF tree a route's prefix is attached to, at the cost the
// route has.
type lfaEnds struct {
	at    []lfaAt
	multi bool // of an AS boundary router seen in several areas
}

type lfaAt struct {
	v    any // *spfVertex, *v6 or isisNode
	cost uint32
}

func endAt(v any, cost uint32) lfaEnds { return lfaEnds{at: []lfaAt{{v, cost}}} }

// join adds the ends of a route at equal cost.
func (e *lfaEnds) join(o lfaEnds) {
	e.multi = e.multi || o.multi
	for _, x := range o.at {
		if !slices.Contains(e.at, x) {
			e.at = append(slices.Clip(e.at), x)
		}
	}
}

func (e lfaEnds) shift(m uint32) lfaEnds {
	e.at = slices.Clone(e.at)
	for i := range e.at {
		e.at[i].cost += m
	}
	return e
}

func (e *lfaEnds) areas(several bool) { e.multi = e.multi || several }

// lfaArea is the computation of one area or level.
type lfaArea struct {
	calc *lfaCalc
	g    *lfaGraph
	name string
	id   uint32
	idx  map[any]int
}

// lfaResult is what the last SPF run left for the show commands.
type lfaResult struct {
	views []lfaView
	took  time.Duration
}

func (a *lfaArea) ends(e lfaEnds) []lfaEnd {
	var out []lfaEnd
	for _, x := range e.at {
		i, ok := a.idx[x.v]
		if !ok {
			return nil // attached in another area as well
		}
		out = append(out, lfaEnd{i, x.cost})
	}
	return out
}

func lfaAreaOf(as []*lfaArea, e lfaEnds) *lfaArea {
	if len(e.at) == 0 {
		return nil
	}
	i := slices.IndexFunc(as, func(a *lfaArea) bool { _, ok := a.idx[e.at[0].v]; return ok })
	if i < 0 {
		return nil
	}
	return as[i]
}

// lfaRun goes over the routes. wants says whether a route is protected and has priority high.
func lfaRun(as []*lfaArea, routes map[netip.Prefix]*Route, ends func(p netip.Prefix) lfaEnds, wants func(a *lfaArea, r *Route) (bool, bool),
	name func(int) string, permits func(netip.Prefix, PathNH) bool) []lfaView {
	var out []lfaView
	for _, p := range sortedPrefixes(routes) {
		r := routes[p]
		if r.Type != "" {
			continue // the discard route of a summary
		}
		e := ends(p)
		a := lfaAreaOf(as, e)
		if a == nil {
			continue
		}
		on, high := wants(a, r)
		if !on {
			continue
		}
		var v lfaView
		if at := a.ends(e); e.multi || at == nil {
			v = lfaView{Prefix: p.String(), Metric: r.Metric, Why: "reached through several areas"}
			for _, h := range r.paths() {
				v.Via = append(v.Via, lfaHop{h.Addr, name(h.Ifindex)})
			}
		} else {
			v = a.calc.protect(r, at, name, func(h PathNH) bool { return permits == nil || permits(p, h) })
		}
		v.Area, v.High = a.name, high
		out = append(out, v)
	}
	return out
}

// ---- OSPFv2

func (o *OSPF) fastReroute(tbl map[netip.Prefix]*areaRoute, routes map[netip.Prefix]*Route) {
	o.lfa, o.srs.lfa = nil, nil
	f := o.cfg.FastReroute
	if f == nil || len(f.Areas) == 0 {
		return
	}
	begin := time.Now()
	var as []*lfaArea
	for id, a := range o.areas {
		if f.area(id) != "" && len(a.ifaces) > 0 && a.tree != nil {
			if x := o.lfaArea(a); x != nil {
				as = append(as, x)
			}
		}
	}
	views := lfaRun(as, routes, func(p netip.Prefix) lfaEnds { return tbl[p].lfa },
		func(a *lfaArea, r *Route) (bool, bool) { return f.wants(a.id, r, o.qol.pol) },
		o.ifaceName, func(p netip.Prefix, h PathNH) bool { return o.cfg.permitsHop(p, h, o.qol.pol, o.ifaceName) })
	o.lfa = &lfaResult{views, time.Since(begin)}
}

func (o *OSPF) lfaArea(a *ospfArea) *lfaArea {
	g := &lfaGraph{}
	x := &lfaArea{g: g, name: u32ToAddr(a.id).String(), id: a.id, idx: map[any]int{}}
	at := map[vkey]int{}
	for k, v := range a.tree.verts {
		if v.done {
			at[k] = g.node(u32ToAddr(k.id).String())
			x.idx[v] = at[k]
		}
	}
	self, ok := at[vkey{lsaRouter, o.rid}]
	if !ok {
		return nil
	}
	var adjs []lfaAdj
	stub := map[int]bool{} // max-metric router-lsa: every link at the maximum
	for k, v := range a.tree.verts {
		n, ok := at[k]
		if !ok {
			continue
		}
		link := func(to vkey, cost uint32) bool {
			m, ok := at[to]
			if ok = ok && linksBack(a.tree.verts[to], v); ok {
				g.edge(n, m, cost)
			}
			return ok
		}
		if k.t == lsaNetwork {
			_, rs := decodeNetworkLSA(v.lsa.body())
			for _, r := range rs {
				link(vkey{lsaRouter, r}, 0)
			}
			continue
		}
		_, links := decodeRouterLSA(v.lsa.body())
		all, transit := true, false
		for _, lk := range links {
			to, lan := vkey{lsaRouter, lk.ID}, -1
			switch lk.Type {
			case linkP2P, linkVirtual:
			case linkTransit:
				to = vkey{lsaNetwork, lk.ID}
			default:
				continue
			}
			transit, all = true, all && lk.Metric == ospfMaxLinkMetric
			if !link(to, uint32(lk.Metric)) || !v.root || lk.Type == linkVirtual {
				continue
			}
			i := o.ifaceInArea(a, lk.Data)
			if i == nil || i.virtual() || lk.Metric == ospfMaxLinkMetric {
				continue
			}
			if lk.Type == linkTransit {
				lan = at[to]
			}
			for _, nb := range i.nbrs {
				m, ok := at[vkey{lsaRouter, nb.rid}]
				if !ok || nb.state != nbrFull || lk.Type == linkP2P && nb.rid != lk.ID {
					continue
				}
				adjs = append(adjs, lfaAdj{node: m, cost: uint32(lk.Metric), ifindex: i.ifc.Index, lan: lan, v4: nb.addr,
					onlink: nhOnlink([]ospfNH{{nb.addr, i}}), noCand: i.cfg.NoCandidate, noProt: i.cfg.NoProtection, noTI: i.cfg.NoTILFA})
			}
		}
		stub[n] = transit && all
	}
	for i := range adjs {
		adjs[i].noCand = adjs[i].noCand || stub[adjs[i].node]
	}
	x.calc = newLFACalc(g, self, adjs, o.cfg.FastReroute.ties(""))
	if o.cfg.FastReroute.tiArea(a.id) && o.srOn() != nil && o.sr.pushes() {
		if o.srs.lfa == nil {
			o.srs.lfa = o.srReadLSDB()
		}
		x.calc.useTI(o.tiTopo(a, x, o.srs.lfa), 0)
	}
	return x
}

// ---- OSPFv3

func (o *OSPF6) fastReroute(tbl map[netip.Prefix]*route6, routes map[netip.Prefix]*Route) {
	o.lfa = nil
	f := o.cfg.FastReroute
	if f == nil || len(f.Areas) == 0 {
		return
	}
	begin := time.Now()
	var as []*lfaArea
	for id, a := range o.areas {
		if f.area(id) != "" && len(a.ifaces) > 0 && a.tree != nil {
			if x := o.lfaArea(a); x != nil {
				as = append(as, x)
			}
		}
	}
	views := lfaRun(as, routes, func(p netip.Prefix) lfaEnds { return tbl[p].lfa },
		func(a *lfaArea, r *Route) (bool, bool) { return f.wants(a.id, r, o.qol.pol) },
		o.ifaceName, func(p netip.Prefix, h PathNH) bool { return o.cfg.permitsHop(p, h, o.qol.pol, o.ifaceName) })
	o.lfa = &lfaResult{views, time.Since(begin)}
}

func (o *OSPF6) lfaArea(a *ospf6Area) *lfaArea {
	g := &lfaGraph{}
	x := &lfaArea{name: u32ToAddr(a.id).String(), id: a.id, idx: map[any]int{}}
	at := map[vkey6]int{}
	for k, v := range a.tree.v {
		if v.done {
			at[k] = g.node(u32ToAddr(k.rid).String())
			x.idx[v] = at[k]
		}
	}
	self, ok := at[vkey6{rid: o.rid}]
	if !ok {
		return nil
	}
	var adjs []lfaAdj
	stub := map[int]bool{}
	for k := range a.tree.v {
		n, ok := at[k]
		if !ok {
			continue
		}
		if k.net {
			if nl := o.areaLSA(a, lsa6Network, k.id, k.rid); nl != nil {
				for _, r := range decodeNetwork6LSA(nl.body()) {
					if m, ok := at[vkey6{rid: r}]; ok && a.tree.rtrs[r].linksBack(k.rid, k.id) {
						g.edge(n, m, 0)
					}
				}
			}
			continue
		}
		rl := a.tree.rtrs[k.rid]
		if rl == nil {
			continue
		}
		g.noTransit[n] = !rl.transit()
		all, transit := true, false
		for _, l := range rl.links {
			to, lan := vkey6{rid: l.NbrRouterID}, -1
			back := false
			switch l.Type {
			case link6P2P, link6Virtual:
				w := a.tree.rtrs[l.NbrRouterID]
				back = w != nil && w.linksBack(k.rid, 0)
			case link6Transit:
				to = vkey6{net: true, rid: l.NbrRouterID, id: l.NbrIfaceID}
				if nl := o.areaLSA(a, lsa6Network, l.NbrIfaceID, l.NbrRouterID); nl != nil {
					back = slices.Contains(decodeNetwork6LSA(nl.body()), k.rid)
				}
			default:
				continue
			}
			transit, all = true, all && l.Metric == ospfMaxLinkMetric
			m, ok := at[to]
			if !ok || !back {
				continue
			}
			g.edge(n, m, uint32(l.Metric))
			if n != self || l.Type == link6Virtual || l.Metric == ospfMaxLinkMetric {
				continue
			}
			for _, i := range a.ifaces {
				if i.id != l.IfaceID || i.virtual() {
					continue
				}
				if l.Type == link6Transit {
					lan = m
				}
				for _, nb := range i.fullNbrs() {
					nh, ok := o.nhTo(i, nb.rid)
					y, in := at[vkey6{rid: nb.rid}]
					if !ok || !in || l.Type == link6P2P && nb.rid != l.NbrRouterID {
						continue
					}
					ad := lfaAdj{node: y, cost: uint32(l.Metric), ifindex: i.ifc.Index, lan: lan, onlink: o.onlink(i, nh.addr),
						noCand: i.cfg.NoCandidate, noProt: i.cfg.NoProtection}
					if nh.addr.Is4() {
						ad.v4 = nh.addr
					} else {
						ad.v6 = nh.addr
					}
					adjs = append(adjs, ad)
				}
			}
		}
		stub[n] = transit && all
	}
	for i := range adjs {
		adjs[i].noCand = adjs[i].noCand || stub[adjs[i].node] || g.noTransit[adjs[i].node]
	}
	x.calc = newLFACalc(g, self, adjs, o.cfg.FastReroute.ties(""))
	return x
}

// ---- IS-IS

func isisLevelName(n int) string { return fmt.Sprintf("level-%d", n) }

// lfaGraph is the graph of a level, as the SPF tree reaches it.
func (s *ISIS) lfaGraph(lv *isisLevel, nodes map[isisNode]*isisNodeInfo, tree map[isisNode]*isisVertex) (*lfaArea, *lfaGraph) {
	g := &lfaGraph{}
	a := &lfaArea{g: g, name: isisLevelName(lv.n), id: uint32(lv.n), idx: map[any]int{}}
	for n, v := range tree {
		if v.done && nodes[n] != nil {
			i := g.node(s.nodeName(n))
			a.idx[n], g.noTransit[i] = i, nodes[n].overload
		}
	}
	for n := range tree {
		i, ok := a.idx[n]
		if !ok {
			continue
		}
		for nb, m := range nodes[n].nbrs {
			if j, ok := a.idx[nb]; ok && m != isisMaxLinkMetric {
				if _, back := nodes[nb].nbrs[n]; back {
					g.edge(i, j, m)
				}
			}
		}
	}
	return a, g
}

// fastReroute adds the alternates of topology mt to lv.lfa, which spf clears: with
// multi-topology a neighbor forwards IPv6 by the IPv6 topology, so its alternates are
// looked for in that graph.
func (s *ISIS) fastReroute(lv *isisLevel, mt uint16, nodes map[isisNode]*isisNodeInfo, tree map[isisNode]*isisVertex, ends map[netip.Prefix]lfaEnds, routes map[netip.Prefix]*Route) {
	f := s.cfg.FastReroute
	level := isisLevelName(lv.n)
	if f == nil || f.Levels[level] == "" {
		return
	}
	begin := time.Now()
	a, g := s.lfaGraph(lv, nodes, tree)
	root := nodeOf(s.sys, 0)
	var adjs []lfaAdj
	for _, c := range s.circuits {
		if !c.hasLevel(lv.n) {
			continue
		}
		lan := -1
		if c.lan {
			i, ok := a.idx[isisNode(c.ls[lv.n].lanID)]
			if !ok {
				continue
			}
			lan = i
		}
		fr := c.cfg.FRR.level(lv.n)
		for _, ad := range c.topoAdjs(lv.n, mt) {
			i, ok := a.idx[nodeOf(ad.sys, 0)]
			if !ok || s.topoMetric(c, mt) == isisMaxLinkMetric {
				continue
			}
			nh := s.nhVia(ad, c)
			adjs = append(adjs, lfaAdj{node: i, cost: s.topoMetric(c, mt), ifindex: c.ifc.Index, lan: lan, v4: nh.v4, v6: nh.v6,
				noCand: fr.NoCandidate || g.noTransit[i], noProt: fr.NoProtection, noTI: fr.NoTILFA})
		}
	}
	a.calc = newLFACalc(g, a.idx[root], adjs, f.ties(level))
	if ti := f.TILFA[level]; ti != nil {
		a.calc.useTI(s.tiTopo(lv, a, mt), uint64(ti.MaxMetric))
	}
	name := func(ifindex int) string {
		for _, c := range s.circuits {
			if c.ifc.Index == ifindex {
				return c.ifc.Name
			}
		}
		return ""
	}
	views := lfaRun([]*lfaArea{a}, routes, func(p netip.Prefix) lfaEnds { return ends[p] },
		func(_ *lfaArea, r *Route) (bool, bool) { return f.wantsISIS(lv.n, r, s.pol), false }, name, nil)
	if lv.lfa == nil {
		lv.lfa = &lfaResult{}
	}
	lv.lfa.views, lv.lfa.took = append(lv.lfa.views, views...), lv.lfa.took+time.Since(begin)
}
