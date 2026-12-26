package main

import (
	"maps"
	"net/netip"
	"slices"
)

// "tunnel mpls traffic-eng autoroute announce": the IGP's routes to a tunnel's tail, and to
// what lies behind it, go through the tunnel. The IGP computes its routes as ever, and
// fast reroute, segment routing, summaries and redistribution work with those. Only what
// goes to the RIB is changed, here: a route whose shortest path passes a tail gets the
// tunnel, and keeps its own path as the backup, which the RIB takes the moment the tunnel
// is down (rib_pic.go). That path may have a repair path of its own (igp_lfa.go), which is
// taken when both have failed.
//
// Why this does not loop: the packet leaves the tunnel at the tail, and the tail is
// closer to the destination than this router: the tunnel's metric is at least 1 and the
// rest is the tail's own shortest path. So the distance shrinks with every hop and with
// every tunnel, whichever routers have tunnels (TestTEAutorouteLoopFree).

// teAuto is a tunnel with "autoroute announce" that is up, in the area its path is in.
type teAuto struct {
	Tail   netip.Addr
	Index  int
	Name   string
	Metric *TEAutoMetric
	Proto  string
	Area   string
	Node   string // the tail in that area's view
}

// autoroutes lists the tunnels for an area or level.
func (t *TE) autoroutes(proto, area string) []teAuto {
	if t == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(*t.auto.Load()), func(a teAuto) bool { return a.Proto != proto || a.Area != area })
}

// teAutoTree is the shortest path tree with the tunnels in it: per node the distance, and
// the tunnels to use (none: the IGP's own path).
type teAutoTree struct {
	plain, dist []uint64
	via         [][]int
}

func newTEAutoTree(g *lfaGraph, self int, tails []int, metric []*TEAutoMetric) *teAutoTree {
	x := &teAutoTree{plain: g.distances(self, nil), via: make([][]int, len(g.out))}
	// a tunnel is a link to its tail, unless the IGP's path is better
	cost := map[int]uint64{}
	at := map[int][]int{}
	for i, n := range tails {
		if n < 0 || n == self || x.plain[n] == lfaInf || x.plain[n] == 0 {
			continue
		}
		c := x.plain[n]
		if m := metric[i]; m != nil {
			if c = uint64(m.Value); m.Relative {
				c = uint64(max(1, int64(x.plain[n])+int64(m.Value)))
			}
		}
		if have, ok := cost[n]; c > x.plain[n] || ok && have < c {
			continue
		} else if have != c {
			at[n] = nil
		}
		cost[n], at[n] = c, append(at[n], i)
	}
	with := &lfaGraph{out: slices.Clone(g.out), noTransit: g.noTransit}
	for _, n := range slices.Sorted(maps.Keys(cost)) {
		with.out[self] = append(slices.Clip(with.out[self]), lfaEdge{n, uint32(cost[n])})
	}
	x.dist = with.distances(self, nil)
	in := make([][]lfaEdge, len(g.out))
	for u, es := range g.out {
		for _, e := range es {
			in[e.to] = append(in[e.to], lfaEdge{u, e.cost})
		}
	}
	state := make([]uint8, len(g.out)) // 1: being worked out (links of cost 0 may form a circle)
	var walk func(n int) []int
	walk = func(n int) []int {
		if n == self || state[n] != 0 || x.dist[n] == lfaInf {
			return x.via[n]
		}
		state[n] = 1
		if c, ok := cost[n]; ok && c == x.dist[n] {
			x.via[n] = at[n]
			return x.via[n]
		}
		for _, e := range in[n] {
			if g.noTransit[e.to] && e.to != self || x.dist[e.to] == lfaInf || x.dist[e.to]+uint64(e.cost) != x.dist[n] {
				continue
			}
			for _, i := range walk(e.to) {
				if !slices.Contains(x.via[n], i) {
					x.via[n] = append(slices.Clip(x.via[n]), i)
				}
			}
		}
		return x.via[n]
	}
	for n := range g.out {
		walk(n)
	}
	return x
}

// route returns the tunnels for a prefix attached at ends, and how much shorter the way is.
func (x *teAutoTree) route(ends []lfaEnd) (via []int, gain uint64) {
	d := lfaDist(x.dist, ends)
	if d == lfaInf {
		return nil, 0
	}
	for _, e := range ends {
		if x.dist[e.node] != lfaInf && x.dist[e.node]+uint64(e.cost) == d {
			for _, i := range x.via[e.node] {
				if !slices.Contains(via, i) {
					via = append(via, i)
				}
			}
		}
	}
	slices.Sort(via)
	return via, lfaDist(x.plain, ends) - d
}

// teAutoArea is one area or level with tunnels.
type teAutoArea struct {
	*lfaArea
	tree *teAutoTree
	tuns []teAuto
}

func newTEAutoArea(a *lfaArea, self int, tuns []teAuto, node func(name string) int) teAutoArea {
	var tails []int
	var ms []*TEAutoMetric
	for _, t := range tuns {
		tails, ms = append(tails, node(t.Node)), append(ms, t.Metric)
	}
	return teAutoArea{a, newTEAutoTree(a.g, self, tails, ms), tuns}
}

// teAutoroute returns the routes for the RIB. Where a route is shorter by a tunnel's metric
// its own metric says so, if that is the distance.
func teAutoroute(as []teAutoArea, routes map[netip.Prefix]*Route, ends func(netip.Prefix) lfaEnds) map[netip.Prefix]*Route {
	if len(as) == 0 {
		return routes
	}
	out := maps.Clone(routes)
	for p, r := range routes {
		e := ends(p)
		if r.Type != "" || e.multi || len(e.at) == 0 || !p.Addr().Is4() {
			continue
		}
		for _, a := range as {
			at := a.ends(e)
			if at == nil {
				continue
			}
			via, gain := a.tree.route(at)
			if len(via) == 0 {
				break
			}
			cp := *r
			cp.Backup, cp.repair, cp.Onlink, cp.Labels, cp.Alt = r, true, false, nil, nil // the RIB takes the backup when the tunnel is down
			for n, i := range via[:min(len(via), maxNextHops)] {
				if t := a.tuns[i]; n == 0 {
					cp.NextHop, cp.Ifindex = t.Tail, t.Index
				} else {
					cp.Alt = append(cp.Alt, PathNH{Addr: t.Tail, Ifindex: t.Index})
				}
			}
			if uint64(r.Metric) == lfaDist(a.tree.plain, at) {
				cp.Metric -= uint32(gain)
			}
			out[p] = &cp
			break
		}
	}
	return out
}

// teOver is r, a route through tunnels, over another path of its own: the one that
// microloop avoidance keeps for now.
func (r *Route) teOver(plain *Route) *Route {
	if r.Backup == plain {
		return r
	}
	cp := *r
	cp.Backup = plain
	return &cp
}

// ---- OSPFv2

func (o *OSPF) teAutoroute(tbl map[netip.Prefix]*areaRoute, routes map[netip.Prefix]*Route) map[netip.Prefix]*Route {
	if o.teOn() == nil {
		return routes
	}
	var as []teAutoArea
	for id, a := range o.areas {
		tuns := o.te.autoroutes("ospf", u32ToAddr(id).String())
		if len(tuns) == 0 || len(a.ifaces) == 0 || a.tree == nil {
			continue
		}
		if x := o.lfaArea(a); x != nil {
			as = append(as, newTEAutoArea(x, x.calc.self, tuns, func(name string) int {
				for k, v := range a.tree.verts {
					if i, ok := x.idx[v]; ok && k.t == lsaRouter && u32ToAddr(k.id).String() == name {
						return i
					}
				}
				return -1
			}))
		}
	}
	return teAutoroute(as, routes, func(p netip.Prefix) lfaEnds {
		if r := tbl[p]; r != nil {
			return r.lfa
		}
		return lfaEnds{}
	})
}

// ---- IS-IS

// teAutoLevel works out lv.auto, the routes of the level through tunnels.
func (s *ISIS) teAutoLevel(lv *isisLevel, nodes map[isisNode]*isisNodeInfo, tree map[isisNode]*isisVertex, ends map[netip.Prefix]lfaEnds, routes map[netip.Prefix]*Route) {
	lv.auto = nil
	if s.teOn(lv.n) == nil {
		return
	}
	tuns := s.te.autoroutes("isis", isisLevelName(lv.n))
	if len(tuns) == 0 {
		return
	}
	x, _ := s.lfaGraph(lv, nodes, tree)
	area := newTEAutoArea(x, x.idx[nodeOf(s.sys, 0)], tuns, func(name string) int {
		for v, i := range x.idx {
			if n := v.(isisNode); n[6] == 0 && isisNodeName(n) == name {
				return i
			}
		}
		return -1
	})
	lv.auto = teAutoroute([]teAutoArea{area}, routes, func(p netip.Prefix) lfaEnds { return ends[p] })
}
