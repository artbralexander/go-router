package main

// Loop-free alternates (RFC 5286), shared by OSPFv2, OSPFv3 and IS-IS.
//
// The protocol hands over what its own SPF found: the graph of an area or level, its
// adjacencies, and for each route the nodes that attach the prefix and the adjacencies the
// route uses. From SPF runs rooted at each neighbor this file picks the neighbor that
// takes the traffic when the route's own next hop fails: one whose shortest path does not
// lead back through this router. The result goes into Route.Backup, the backup next hop
// the RIB has for BGP PIC (rib_pic.go): the kernel or VPP is switched by one write per
// prefix, on the loss of the link or when BFD reports the neighbor, before the protocol
// has noticed anything.
//
// Distances are exact here where RFC 5286 needs them to be. A route knows only the nodes
// that attach its prefix at the best cost for this router; a neighbor may reach another
// one more cheaply, so the distance computed for the neighbor is an upper bound. In every
// inequality that bound stands on the smaller side, so a chosen alternate is loop-free.
//
// TI-LFA (igp_tilfa.go) is asked first where it is configured: it repairs along the path
// after convergence, also where no neighbor is an alternate. Its repair has segments.

import (
	"cmp"
	"container/heap"
	"net/netip"
	"slices"
)

const lfaInf = ^uint64(0) >> 1

type lfaEdge struct {
	to   int
	cost uint32
}

// lfaGraph is a directed graph. A pseudonode or network LSA is a node of its own.
type lfaGraph struct {
	out       [][]lfaEdge
	noTransit []bool // an overloaded router: reached, not passed
	names     []string
}

func (g *lfaGraph) node(name string) int {
	g.out, g.noTransit, g.names = append(g.out, nil), append(g.noTransit, false), append(g.names, name)
	return len(g.out) - 1
}

func (g *lfaGraph) edge(from, to int, cost uint32) {
	g.out[from] = append(g.out[from], lfaEdge{to, cost})
}

func (g *lfaGraph) linked(from, to int) bool {
	return slices.ContainsFunc(g.out[from], func(e lfaEdge) bool { return e.to == to })
}

type lfaItem struct {
	d uint64
	n int
}

type lfaHeap []lfaItem

func (h lfaHeap) Len() int           { return len(h) }
func (h lfaHeap) Less(i, j int) bool { return h[i].d < h[j].d }
func (h lfaHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *lfaHeap) Push(x any)        { *h = append(*h, x.(lfaItem)) }
func (h *lfaHeap) Pop() any {
	o := *h
	x := o[len(o)-1]
	*h = o[:len(o)-1]
	return x
}

// distances runs SPF rooted at from. skip, when set, leaves out edges: the topology after
// a failure, for TI-LFA.
func (g *lfaGraph) distances(from int, skip func(from, to int) bool) []uint64 {
	d := make([]uint64, len(g.out))
	for i := range d {
		d[i] = lfaInf
	}
	d[from] = 0
	h := &lfaHeap{{0, from}}
	for h.Len() > 0 {
		x := heap.Pop(h).(lfaItem)
		if x.d > d[x.n] || g.noTransit[x.n] && x.n != from {
			continue
		}
		for _, e := range g.out[x.n] {
			if skip != nil && skip(x.n, e.to) {
				continue
			}
			if nd := x.d + uint64(e.cost); nd < d[e.to] {
				d[e.to] = nd
				heap.Push(h, lfaItem{nd, e.to})
			}
		}
	}
	return d
}

// lfaEnd is a node that attaches a prefix, with the cost from there on.
type lfaEnd struct {
	node int
	cost uint32
}

// lfaAdj is one adjacency of this router.
type lfaAdj struct {
	node    int    // the neighbor
	cost    uint32 // of the link to it
	ifindex int
	lan     int // the pseudonode of the link, -1 for point-to-point
	v4, v6  netip.Addr
	onlink  bool
	noCand  bool // "candidate disable", or the neighbor asks for no transit traffic
	noProt  bool // "protection disable"
	noTI    bool // no TI-LFA for routes over it
}

func (a *lfaAdj) addr(v6 bool) netip.Addr {
	if v6 {
		return a.v6
	}
	return a.v4
}

// lfaRepair is a repair path and what it protects against.
type lfaRepair struct {
	adj    int
	labels []uint32 // the segments of TI-LFA; none for a neighbor
	segs   []string // the same in words
	end    string   // the router the segments lead to, as srView names it
	metric uint64
	iface  bool // leaves through another interface
	lan    bool // avoids the LAN of the primary next hop too
	node   bool // avoids the primary neighbor
	down   bool // the neighbor is closer to the destination than this router
	ecmp   bool // on a shortest path of its own
}

func (r lfaRepair) attrs() []string {
	var out []string
	for _, x := range []struct {
		on   bool
		name string
	}{{r.iface, "interface-disjoint"}, {r.lan, "broadcast-interface-disjoint"}, {r.node, "node-protecting"}, {r.down, "downstream"}, {r.ecmp, "primary-path"}} {
		if x.on {
			out = append(out, x.name)
		}
	}
	return out
}

// lfaTie is one step of the choice between alternates.
type lfaTie struct {
	attr     string
	required bool
}

// lfaDefaultTies is what IOS does without "tie-break" lines, as far as it applies: there
// are no risk groups or line cards here.
var lfaDefaultTies = []lfaTie{{"primary-path", false}, {"interface-disjoint", false}, {"lowest-metric", false}, {"node-protecting", false}, {"broadcast-interface-disjoint", false}}

func (r lfaRepair) has(attr string) bool {
	switch attr {
	case "primary-path":
		return r.ecmp
	case "secondary-path":
		return !r.ecmp
	case "interface-disjoint":
		return r.iface
	case "broadcast-interface-disjoint":
		return r.lan
	case "node-protecting":
		return r.node
	case "downstream":
		return r.down
	}
	return true // lowest-metric
}

type lfaCalc struct {
	g     *lfaGraph
	self  int
	adjs  []lfaAdj
	ties  []lfaTie
	dself []uint64
	dnbr  map[int][]uint64 // SPF per neighbor
	ti    *tiCalc          // nil without TI-LFA
	asked []lfaTie         // the configured ties
}

func newLFACalc(g *lfaGraph, self int, adjs []lfaAdj, ties []lfaTie) *lfaCalc {
	asked := ties
	if len(ties) == 0 {
		ties = lfaDefaultTies
	}
	// An adjacency can be up before the neighbor's LSA or LSP has the link. Its distance to
	// this router then looks longer than it is, and an alternate that sends the packets
	// back looks loop-free.
	for i := range adjs {
		a := &adjs[i]
		if a.lan < 0 {
			a.noCand = a.noCand || !g.linked(a.node, self)
		} else {
			a.noCand = a.noCand || !g.linked(a.node, a.lan) || !g.linked(a.lan, self)
		}
	}
	c := &lfaCalc{g: g, self: self, adjs: adjs, ties: ties, asked: asked, dself: g.distances(self, nil), dnbr: map[int][]uint64{}}
	for _, a := range adjs {
		if c.dnbr[a.node] == nil {
			c.dnbr[a.node] = g.distances(a.node, nil)
		}
	}
	return c
}

func lfaDist(d []uint64, ends []lfaEnd) uint64 {
	best := lfaInf
	for _, e := range ends {
		if e.node >= 0 && d[e.node] != lfaInf {
			best = min(best, d[e.node]+uint64(e.cost))
		}
	}
	return best
}

// repair picks the alternate for a route to ends over the adjacencies prim, which all
// leave through one interface.
func (c *lfaCalc) repair(ends []lfaEnd, prim []int, v6 bool) (lfaRepair, bool) {
	ds := lfaDist(c.dself, ends)
	if ds == lfaInf || len(prim) == 0 {
		return lfaRepair{}, false
	}
	if c.ti != nil {
		if r, ok := c.ti.repair(ends, prim, v6, c.asked); ok {
			return r, true
		}
	}
	var cands []lfaRepair
	for i, a := range c.adjs {
		if a.noCand || slices.Contains(prim, i) || !a.addr(v6).IsValid() {
			continue
		}
		d := c.dnbr[a.node]
		dn := lfaDist(d, ends)
		if dn == lfaInf || d[c.self] == lfaInf || dn >= d[c.self]+ds { // RFC 5286, inequality 1
			continue
		}
		r := lfaRepair{adj: i, metric: uint64(a.cost) + dn, down: dn < ds, iface: true, lan: true, node: true}
		r.ecmp = r.metric == ds
		for _, p := range prim {
			e := &c.adjs[p]
			r.iface = r.iface && a.ifindex != e.ifindex
			// inequality 3; what is left behind the neighbor is exact, it is on our path
			if left := ds - min(ds, uint64(e.cost)); a.node == e.node || dn >= d[e.node]+left {
				r.node = false
			}
			// inequality 4
			if e.lan >= 0 {
				if left := ds - min(ds, uint64(e.cost)); dn >= d[e.lan]+left {
					r.lan = false
				}
			}
		}
		r.lan = r.lan && r.iface
		if !r.iface && !r.node {
			continue // through the same interface to the same neighbor in the end
		}
		cands = append(cands, r)
	}
	for _, t := range c.ties {
		ok := slices.DeleteFunc(slices.Clone(cands), func(r lfaRepair) bool { return !r.has(t.attr) })
		if t.attr == "lowest-metric" && len(ok) > 0 {
			best := slices.MinFunc(ok, func(a, b lfaRepair) int { return cmp.Compare(a.metric, b.metric) }).metric
			ok = slices.DeleteFunc(ok, func(r lfaRepair) bool { return r.metric != best })
		}
		if len(ok) > 0 || t.required {
			cands = ok
		}
	}
	if len(cands) == 0 {
		return lfaRepair{}, false
	}
	return slices.MinFunc(cands, func(a, b lfaRepair) int {
		x, y := &c.adjs[a.adj], &c.adjs[b.adj]
		return cmp.Or(cmp.Compare(a.metric, b.metric), x.ifindex-y.ifindex, x.addr(v6).Compare(y.addr(v6)))
	}), true
}

// lfaHop is a next hop with the name of its interface.
type lfaHop struct {
	Addr  netip.Addr `json:"address"`
	Iface string     `json:"interface,omitempty"`
}

func (h lfaHop) String() string {
	if h.Iface == "" {
		return h.Addr.String()
	}
	return h.Addr.String() + ", " + h.Iface
}

// lfaView is what the show commands print about one prefix.
type lfaView struct {
	Prefix    string   `json:"prefix"`
	Area      string   `json:"area,omitempty"`
	Metric    uint32   `json:"metric"`
	High      bool     `json:"high_priority,omitempty"`
	Via       []lfaHop `json:"via"`
	Repair    *lfaHop  `json:"repair,omitempty"`
	ECMP      bool     `json:"repaired_by_other_paths,omitempty"`
	Labels    []uint32 `json:"repair_labels,omitempty"`
	Segments  []string `json:"repair_segments,omitempty"` // TI-LFA: routers, and links as FROM-TO
	RepairVia string   `json:"repair_router,omitempty"`
	RMetric   uint64   `json:"repair_metric,omitempty"`
	Attrs     []string `json:"attributes,omitempty"`
	Why       string   `json:"unprotected,omitempty"` // why there is no repair path
	end       string   // see PathNH.end
}

// protect gives route r its repair path and says what it did. ends attach the prefix; via
// names an interface for the show commands.
func (c *lfaCalc) protect(r *Route, ends []lfaEnd, name func(ifindex int) string, permits func(PathNH) bool) lfaView {
	hop := func(h PathNH) lfaHop { return lfaHop{h.Addr, name(h.Ifindex)} }
	v := lfaView{Prefix: r.Prefix.String(), Metric: r.Metric}
	v6 := r.NextHop.Is6()
	var prim []int
	ifs := map[int]bool{}
	for _, h := range r.paths() {
		v.Via = append(v.Via, hop(h))
		i := slices.IndexFunc(c.adjs, func(a lfaAdj) bool { return a.ifindex == h.Ifindex && a.addr(v6) == h.Addr })
		if i < 0 {
			v.Why = "the next hop is no adjacency of this area"
			return v
		}
		if c.adjs[i].noProt {
			v.Why = "protection is disabled on " + name(h.Ifindex)
			return v
		}
		prim, ifs[h.Ifindex] = append(prim, i), true
	}
	r.repair = true // the RIB may leave out paths that failed
	if len(ifs) > 1 {
		v.ECMP = true
		return v
	}
	rp, ok := c.repair(ends, prim, v6)
	if !ok {
		v.Why = "no loop-free alternate"
		return v
	}
	a := &c.adjs[rp.adj]
	h := PathNH{Addr: a.addr(v6), Ifindex: a.ifindex}
	if len(rp.labels) > 0 { // to a neighbor the packet goes with the label that neighbor expects
		h.Labels, h.end = rp.labels, r.Proto+" "+rp.end
	}
	if permits != nil && !permits(h) {
		v.Why = "distribute-list"
		return v
	}
	b := *r
	b.NextHop, b.Ifindex, b.Labels, b.end, b.Alt, b.Onlink, b.Metric = h.Addr, h.Ifindex, h.Labels, h.end, nil, a.onlink, uint32(min(rp.metric, uint64(^uint32(0))))
	r.Backup = &b
	rh := hop(h)
	v.Repair, v.RepairVia, v.RMetric, v.Labels, v.Attrs = &rh, c.g.names[a.node], rp.metric, rp.labels, rp.attrs()
	v.Segments, v.end = rp.segs, h.end
	return v
}
