package main

// TI-LFA (RFC 9855): a repair path for the prefixes no neighbor can repair, and the right
// one for the others. The repair is the path the network will use once it has converged
// without what failed (the post-convergence path), written down as segments: node SIDs as
// far as the routers still forward clear of the failure by themselves, adjacency SIDs over
// the links they would not take. At the end of the segments the packet goes on by its own
// destination, or by the destination's SID, which is put under them.
//
// The search goes over the shortest paths that avoid the failure, from router to router,
// one label a step, so the first way it finds to a router from which the destination is
// reached without help is the one with the fewest labels. It knows nothing of the
// protocol: tiTopo has the labels by graph node. What is known about the distances
// (igp_lfa.go) holds here too: a router that prefers an exit this one does not know of
// reaches it clear of the failure, because this router would have used it otherwise.

import (
	"cmp"
	"fmt"
	"slices"
)

// tiMaxSegments bounds the labels of a repair, without the destination's own. Real
// networks need two or three; the kernel would push more.
const tiMaxSegments = 8

// tiAdj is an adjacency SID: from a router to its neighbor, over a link or a LAN.
type tiAdj struct {
	to, lan int // lan is the pseudonode, -1 for a point-to-point link
	cost    uint32
	label   uint32
	v6      bool
	backup  bool // the neighbor may send it another way (the B flag)
}

// tiTopo is what segment routing adds to a graph.
type tiTopo struct {
	ids  []string    // the nodes as srView has them
	lan  []bool      // a pseudonode, which forwards nothing by itself
	srgb [][]SRBlock // by node; none for a router without segment routing
	sid  [2][]int64  // by family and node: the index that names the router, -1 for none
	adjs [][]tiAdj   // by node

	maxMetric uint64 // no repair path with a higher one; 0 for no limit
}

func newTITopo(n int) *tiTopo {
	t := &tiTopo{ids: make([]string, n), lan: make([]bool, n), srgb: make([][]SRBlock, n), adjs: make([][]tiAdj, n)}
	for f := range t.sid {
		t.sid[f] = slices.Repeat([]int64{-1}, n)
	}
	return t
}

// adj returns the label router u has for its link to v.
func (t *tiTopo) adj(u, v, lan int, cost uint32, v6 bool) (uint32, bool) {
	var best *tiAdj
	for i := range t.adjs[u] {
		a := &t.adjs[u][i]
		if a.to != v || a.lan != lan || a.cost != cost {
			continue
		}
		// one of the other family leads to the same router, but a router may have kept
		// that family off the link
		if a.v6 == v6 && (best == nil || best.backup && !a.backup) {
			best = a
		}
	}
	if best == nil {
		return 0, false
	}
	return best.label, true
}

// tiSIDs collects the node SIDs of a family and keeps those that name one router.
type tiSIDs struct {
	of   map[int]uint32
	by   map[uint32]string // index -> prefix
	node map[string]int    // prefix -> node
	bad  map[uint32]bool
}

func newTISIDs() *tiSIDs {
	return &tiSIDs{of: map[int]uint32{}, by: map[uint32]string{}, node: map[string]int{}, bad: map[uint32]bool{}}
}

// add notes that node advertises prefix with an index. usable tells that the index is a
// node SID; the others are only looked at for conflicts.
func (s *tiSIDs) add(node int, prefix string, index uint32, usable bool) {
	if p, ok := s.by[index]; ok && p != prefix {
		s.bad[index] = true // two prefixes: one of them does not have it (RFC 8660 2.5)
	}
	if n, ok := s.node[prefix]; ok && n != node {
		s.bad[index] = true // anycast, or a mistake: it may lead to the other router
	}
	s.by[index], s.node[prefix] = prefix, node
	if old, ok := s.of[node]; usable && (!ok || index < old) {
		s.of[node] = index
	}
}

func (s *tiSIDs) into(sid []int64) {
	for n, i := range s.of {
		if !s.bad[i] {
			sid[n] = int64(i)
		}
	}
}

// tiCalc computes the repairs of one area or level.
type tiCalc struct {
	c     *lfaCalc
	t     *tiTopo
	pred  [][]lfaEdge // the graph backwards
	from  map[int][]uint64
	posts map[string]*tiPost
}

// tiPost is the network after a failure: this router's interface, and the nodes gone.
type tiPost struct {
	gone  []bool // with this router: a repair never comes back
	dist  []uint64
	seeds []int // the adjacencies left
	bad   map[int]*tiTaint
}

// tiTaint says for a router which others it does not reach clear of the failure: ip on
// some shortest path of a packet, sr also when the path is no label switched one.
type tiTaint struct{ ip, sr []bool }

func newTICalc(c *lfaCalc, t *tiTopo) *tiCalc {
	x := &tiCalc{c: c, t: t, pred: make([][]lfaEdge, len(c.g.out)), from: map[int][]uint64{}, posts: map[string]*tiPost{}}
	for n, es := range c.g.out {
		for _, e := range es {
			x.pred[e.to] = append(x.pred[e.to], lfaEdge{n, e.cost})
		}
	}
	for n, d := range c.dnbr {
		x.from[n] = d
	}
	return x
}

// useTI turns TI-LFA on; t is nil while this router has no segment routing.
func (c *lfaCalc) useTI(t *tiTopo, maxMetric uint64) {
	if t != nil {
		t.maxMetric = maxMetric
		c.ti = newTICalc(c, t)
	}
}

func (x *tiCalc) distances(u int) []uint64 {
	if x.from[u] == nil {
		x.from[u] = x.c.g.distances(u, nil)
	}
	return x.from[u]
}

// tight reports whether edge u -> e lies on a shortest path of the distances d from root.
func (x *tiCalc) tight(d []uint64, root, u int, e lfaEdge) bool {
	return d[u] != lfaInf && (u == root || !x.c.g.noTransit[u]) && d[u]+uint64(e.cost) == d[e.to]
}

// post computes the network without the interface and the nodes in gone.
func (x *tiCalc) post(ifindex int, gone []int, v6 bool) *tiPost {
	key := fmt.Sprint(ifindex, v6, gone)
	if p := x.posts[key]; p != nil {
		return p
	}
	g := x.c.g
	p := &tiPost{gone: make([]bool, len(g.out)), bad: map[int]*tiTaint{}}
	x.posts[key] = p
	p.gone[x.c.self] = true
	for _, n := range gone {
		p.gone[n] = true
	}
	// the links of this router are the adjacencies: the graph does not tell two parallel
	// links apart. A router beyond them is the root of a graph of its own.
	root := len(g.out)
	sub := &lfaGraph{out: append(slices.Clone(g.out), nil), noTransit: append(slices.Clone(g.noTransit), false)}
	for i, a := range x.c.adjs {
		if a.ifindex != ifindex && !a.noCand && !p.gone[a.node] && a.addr(v6).IsValid() {
			p.seeds = append(p.seeds, i)
			sub.edge(root, a.node, a.cost)
		}
	}
	p.dist = sub.distances(root, func(_, to int) bool { return p.gone[to] })[:root]
	return p
}

// taint follows the shortest paths from u, as they are before anybody has noticed.
func (x *tiCalc) taint(p *tiPost, u int) *tiTaint {
	if t := p.bad[u]; t != nil {
		return t
	}
	d, n := x.distances(u), len(x.c.g.out)
	t := &tiTaint{make([]bool, n), make([]bool, n)}
	p.bad[u] = t
	spread := func(bad []bool, from []int) {
		todo := slices.Clone(from)
		for len(todo) > 0 {
			v := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			for _, e := range x.c.g.out[v] {
				if !bad[e.to] && x.tight(d, u, v, e) {
					bad[e.to] = true
					todo = append(todo, e.to)
				}
			}
		}
	}
	var gone, plain []int
	for v := range n {
		if d[v] == lfaInf {
			t.ip[v], t.sr[v] = true, true
		} else if p.gone[v] {
			t.ip[v], t.sr[v] = true, true
			gone = append(gone, v)
		} else if v != u && !x.t.lan[v] && len(x.t.srgb[v]) == 0 {
			plain = append(plain, v)
		}
	}
	spread(t.ip, gone)
	spread(t.sr, append(gone, plain...))
	return t
}

type tiStep struct {
	node   int
	adj    int
	labels []uint32
	segs   []string
}

// solve finds the segments for a route to ends after a failure. v6 says which SIDs and
// next hops count.
func (x *tiCalc) solve(ends []lfaEnd, ifindex int, gone []int, v6 bool) (lfaRepair, bool) {
	p := x.post(ifindex, gone, v6)
	total := lfaDist(p.dist, ends)
	if total == lfaInf || x.t.maxMetric > 0 && total > x.t.maxMetric {
		return lfaRepair{}, false
	}
	// the nodes on the shortest paths to an end that is one of the nearest
	on := map[int]bool{}
	var todo []int
	for _, e := range ends {
		if e.node >= 0 && p.dist[e.node] != lfaInf && p.dist[e.node]+uint64(e.cost) == total && !on[e.node] {
			on[e.node] = true
			todo = append(todo, e.node)
		}
	}
	for len(todo) > 0 {
		v := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, e := range x.pred[v] {
			if !on[e.to] && !p.gone[e.to] && x.tight(p.dist, -1, e.to, lfaEdge{v, e.cost}) {
				on[e.to] = true
				todo = append(todo, e.to)
			}
		}
	}
	order := make([]int, 0, len(on)) // the farthest first: the last segment then ends near the destination
	for v := range on {
		if !x.t.lan[v] {
			order = append(order, v)
		}
	}
	slices.SortFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(p.dist[b], p.dist[a]), cmp.Compare(x.t.ids[a], x.t.ids[b]))
	})

	seen := map[int]bool{}
	var queue []tiStep
	seeds := slices.DeleteFunc(slices.Clone(p.seeds), func(i int) bool {
		a := &x.c.adjs[i]
		return !on[a.node] || p.dist[a.node] != uint64(a.cost)
	})
	slices.SortStableFunc(seeds, func(i, j int) int {
		a, b := &x.c.adjs[i], &x.c.adjs[j]
		return cmp.Or(a.ifindex-b.ifindex, a.addr(v6).Compare(b.addr(v6)))
	})
	for _, i := range seeds {
		if n := x.c.adjs[i].node; !seen[n] {
			seen[n] = true
			queue = append(queue, tiStep{node: n, adj: i})
		}
	}
	name := func(n int) string { return x.c.g.names[n] }
	for ; len(queue) > 0; queue = queue[1:] {
		s := queue[0]
		u := s.node
		d, bad := x.distances(u), x.taint(p, u)
		dn := lfaDist(d, ends)
		if dn != lfaInf && !slices.ContainsFunc(ends, func(e lfaEnd) bool {
			return e.node >= 0 && d[e.node] != lfaInf && d[e.node]+uint64(e.cost) == dn && bad.ip[e.node]
		}) {
			return lfaRepair{adj: s.adj, labels: s.labels, segs: s.segs, end: x.t.ids[u], metric: total, iface: true}, true
		}
		if len(s.labels) == tiMaxSegments || len(x.t.srgb[u]) == 0 {
			continue
		}
		step := func(v int, label uint32, seg string) {
			if !seen[v] {
				seen[v] = true
				queue = append(queue, tiStep{v, s.adj, append(slices.Clone(s.labels), label), append(slices.Clone(s.segs), seg)})
			}
		}
		for _, v := range order {
			if i := x.t.sid[famIndex(v6)][v]; v != u && i >= 0 && !bad.sr[v] && p.dist[u]+d[v] == p.dist[v] {
				if l, ok := srLabelOf(x.t.srgb[u], uint32(i)); ok {
					step(v, l, name(v))
				}
			}
		}
		next := func(v, lan int, cost uint32) {
			if l, ok := x.t.adj(u, v, lan, cost, v6); ok && on[v] && v != u && p.dist[u]+uint64(cost) == p.dist[v] {
				step(v, l, name(u)+"-"+name(v))
			}
		}
		if x.c.g.noTransit[u] {
			continue
		}
		for _, e := range x.c.g.out[u] {
			switch {
			case p.gone[e.to]:
			case !x.t.lan[e.to]:
				next(e.to, -1, e.cost)
			default:
				for _, f := range x.c.g.out[e.to] {
					if !x.t.lan[f.to] {
						next(f.to, e.to, e.cost)
					}
				}
			}
		}
	}
	return lfaRepair{}, false
}

// repair picks the repair path for a route over the adjacencies prim, which leave through
// one interface. "tie-break node-protecting" and "broadcast-interface-disjoint" ask for the
// path that avoids the neighbor, or the LAN, as well; without them it is taken when it
// costs nothing.
func (x *tiCalc) repair(ends []lfaEnd, prim []int, v6 bool, ties []lfaTie) (lfaRepair, bool) {
	ifindex := x.c.adjs[prim[0]].ifindex
	var nodes, lans []int
	for _, p := range prim {
		a := &x.c.adjs[p]
		if a.noTI {
			return lfaRepair{}, false
		}
		if !slices.Contains(nodes, a.node) {
			nodes = append(nodes, a.node)
		}
		if a.lan >= 0 && !slices.Contains(lans, a.lan) {
			lans = append(lans, a.lan)
		}
	}
	slices.Sort(nodes)
	try := func(node, lan bool) (lfaRepair, bool) {
		var gone []int
		if node {
			gone = append(gone, nodes...)
		}
		if lan {
			gone = append(gone, lans...)
		}
		r, ok := x.solve(ends, ifindex, gone, v6)
		r.node, r.lan = node, lan || len(lans) == 0
		if ok && len(r.labels) == 0 {
			r.down = lfaDist(x.distances(x.c.adjs[r.adj].node), ends) < lfaDist(x.c.dself, ends)
		}
		return r, ok
	}
	// what is asked for, in the order of the ties
	var want []lfaTie
	for _, t := range ties {
		if t.attr == "node-protecting" || t.attr == "broadcast-interface-disjoint" && len(lans) > 0 {
			want = append(want, t)
		}
	}
	has := func(attr string) int { return slices.IndexFunc(want, func(t lfaTie) bool { return t.attr == attr }) }
	for {
		node, lan := has("node-protecting") >= 0, has("broadcast-interface-disjoint") >= 0
		if r, ok := try(node, lan); ok {
			if !node {
				if o, ok := try(true, lan); ok && o.metric == r.metric && len(o.labels) <= len(r.labels) {
					return o, true
				}
			}
			return r, true
		}
		// give up the least important wish that is not required
		i := len(want) - 1
		for i >= 0 && want[i].required {
			i--
		}
		if i < 0 {
			return lfaRepair{}, false
		}
		want = slices.Delete(want, i, i+1)
	}
}
