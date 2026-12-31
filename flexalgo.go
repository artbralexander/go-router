package main

import (
	"cmp"
	"container/heap"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Flexible algorithms (RFC 9350): shortest paths for a purpose, next to the ordinary ones.
// An algorithm, 128 to 255, has a definition: which metric counts (the IGP's, the delay or
// a traffic engineering metric) and which links are left out, by colour or shared risk.
// Some routers of an area advertise the definition; every router that takes part elects the
// same one, computes the paths over the routers that take part too, and forwards the labels
// of that algorithm's prefix SIDs along them.
//
// This file is what IS-IS, OSPFv2 and OSPFv3 share, without state or locks: definitions and their
// codec, the election, link attributes (RFC 9479, RFC 9492) and the shortest path
// computation. flexalgo_isis.go, flexalgo_ospf.go and flexalgo_ospf6.go read their databases
// into it and give the result to the SR manager in srView.Flex.

const (
	flexAlgoMin = 128
	flexAlgoMax = 255

	flexMetricIGP   = 0
	flexMetricDelay = 1
	flexMetricTE    = 2

	flexPriorityDefault = 128

	// the parts of a definition, the same numbers in IS-IS and OSPF
	flexSubExcludeAny  = 1
	flexSubIncludeAny  = 2
	flexSubIncludeAll  = 3
	flexSubFlags       = 4
	flexSubExcludeSRLG = 5

	aslaFlexAlgo = 0x10 // bit 3 of the standard application mask: flexible algorithms
	aslaBit      = 3
)

// flexGroup is an extended administrative group (RFC 7308): colour n is bit n%32 of word
// n/32, counted from the least significant one.
type flexGroup []uint32

func (g flexGroup) has(bit int) bool { return bit/32 < len(g) && g[bit/32]>>(bit%32)&1 != 0 }

func (g flexGroup) with(bit int) flexGroup {
	for len(g) <= bit/32 {
		g = append(g, 0)
	}
	g[bit/32] |= 1 << (bit % 32)
	return g
}

func (g flexGroup) any(o flexGroup) bool {
	for i := range min(len(g), len(o)) {
		if g[i]&o[i] != 0 {
			return true
		}
	}
	return false
}

// all reports whether every colour of o is in g.
func (g flexGroup) all(o flexGroup) bool {
	for i, w := range o {
		if i >= len(g) && w != 0 || i < len(g) && g[i]&w != w {
			return false
		}
	}
	return true
}

func (g flexGroup) bits() (out []int) {
	for i := range len(g) * 32 {
		if g.has(i) {
			out = append(out, i)
		}
	}
	return out
}

func appendWords(b []byte, ws []uint32) []byte {
	for _, w := range ws {
		b = binary.BigEndian.AppendUint32(b, w)
	}
	return b
}

func flexWords(v []byte) ([]uint32, bool) {
	if len(v)%4 != 0 {
		return nil, false
	}
	out := make([]uint32, 0, len(v)/4)
	for ; len(v) > 0; v = v[4:] {
		out = append(out, binary.BigEndian.Uint32(v))
	}
	return out, true
}

// flexDef is a definition. A rule that is nil is not there; an empty one is there and
// fits no link.
type flexDef struct {
	Algo, Metric, Calc, Priority       uint8
	ExcludeAny, IncludeAny, IncludeAll flexGroup
	ExcludeSRLG                        []uint32
	PrefixMetric                       bool   // the M flag: metrics of the algorithm for prefixes of other areas
	Unsupported                        string // what this router does not know: it must not take part
}

// subs are the definition's parts for the wire.
func (d *flexDef) subs() (out []otlv) {
	add := func(t uint16, ws []uint32) {
		if ws != nil {
			out = append(out, otlv{t, appendWords(nil, ws)})
		}
	}
	add(flexSubExcludeAny, d.ExcludeAny)
	add(flexSubIncludeAny, d.IncludeAny)
	add(flexSubIncludeAll, d.IncludeAll)
	if d.PrefixMetric {
		out = append(out, otlv{flexSubFlags, []byte{0x80, 0, 0, 0}})
	}
	add(flexSubExcludeSRLG, d.ExcludeSRLG)
	return out
}

// decodeFlexDef reads the four fixed octets and the parts. ok is false for one that a
// receiver ignores (RFC 9350 section 6): a part twice, or malformed.
func decodeFlexDef(head []byte, subs []otlv) (d flexDef, ok bool) {
	if len(head) < 4 || head[0] < flexAlgoMin {
		return d, false
	}
	d = flexDef{Algo: head[0], Metric: head[1], Calc: head[2], Priority: head[3]}
	unknown := func(f string, a ...any) {
		if d.Unsupported == "" {
			d.Unsupported = fmt.Sprintf(f, a...)
		}
	}
	if d.Metric > flexMetricTE {
		unknown("metric type %d", d.Metric)
	}
	if d.Calc != 0 {
		unknown("calculation type %d", d.Calc)
	}
	seen := map[uint16]bool{}
	for _, s := range subs {
		if s.t >= flexSubExcludeAny && s.t <= flexSubExcludeSRLG {
			if seen[s.t] {
				return d, false
			}
			seen[s.t] = true
		}
		ws, words := flexWords(s.v)
		switch s.t {
		case flexSubExcludeAny:
			d.ExcludeAny = ws
		case flexSubIncludeAny:
			d.IncludeAny = ws
		case flexSubIncludeAll:
			d.IncludeAll = ws
		case flexSubExcludeSRLG:
			d.ExcludeSRLG = ws
		case flexSubFlags: // of any length in IS-IS
			for i, b := range s.v {
				if i == 0 {
					d.PrefixMetric = b&0x80 != 0
					b &^= 0x80
				}
				if b != 0 {
					unknown("definition flags %x", s.v)
				}
			}
			continue
		default:
			unknown("definition sub-TLV %d", s.t)
			continue
		}
		if !words {
			return d, false
		}
	}
	return d, true
}

// merge adds another part of the same router's definition (IS-IS splits a long one). The
// first of everything counts, shared risk groups add up.
func (d *flexDef) merge(o flexDef) {
	first := func(a *flexGroup, b flexGroup) {
		if *a == nil {
			*a = b
		}
	}
	first(&d.ExcludeAny, o.ExcludeAny)
	first(&d.IncludeAny, o.IncludeAny)
	first(&d.IncludeAll, o.IncludeAll)
	for _, g := range o.ExcludeSRLG {
		if !slices.Contains(d.ExcludeSRLG, g) {
			d.ExcludeSRLG = append(d.ExcludeSRLG, g)
		}
	}
	d.PrefixMetric = d.PrefixMetric || o.PrefixMetric
	d.Unsupported = cmp.Or(d.Unsupported, o.Unsupported)
}

// flexOffer is a definition and the reachable router that advertises it.
type flexOffer struct {
	flexDef
	Node string
	ID   uint64 // the system ID or router ID as a number
}

// flexElect picks the definition of an algorithm: the highest priority, then the highest
// router (RFC 9350 section 5.3). Every router of the area comes to the same one.
func flexElect(offers []flexOffer, algo uint8) *flexOffer {
	var best *flexOffer
	for i := range offers {
		o := &offers[i]
		if o.Algo == algo && (best == nil || cmp.Or(cmp.Compare(o.Priority, best.Priority), cmp.Compare(o.ID, best.ID)) > 0) {
			best = o
		}
	}
	return best
}

// ---------------------------------------------------------------- link attributes

// flexAttr are the attributes of a link that flexible algorithms use.
type flexAttr struct {
	Group    flexGroup
	Delay    uint32 // microseconds
	HasDelay bool
	TE       uint32
	HasTE    bool
	SRLG     []uint32
}

func (a flexAttr) empty() bool {
	return len(a.Group) == 0 && !a.HasDelay && !a.HasTE && len(a.SRLG) == 0
}

// flexASLA is one application-specific advertisement of attributes (RFC 9479, RFC 9492).
type flexASLA struct {
	legacy bool // the L flag: the attributes outside of it count
	ours   bool // the mask has the bit of flexible algorithms
	all    bool // no mask: for every application that has none of its own
	subs   []otlv
}

// aslaMasks reads the lengths and masks that start v; rest is what follows them. skip is
// the number of reserved octets after the lengths.
func aslaMasks(v []byte, skip int) (a flexASLA, rest []byte, ok bool) {
	if len(v) < 2+skip {
		return a, nil, false
	}
	s, u := int(v[0]&0x7f), int(v[1]&0x7f)
	if s > 8 || u > 8 || len(v) < 2+skip+s+u {
		return a, nil, false
	}
	a.legacy, a.all = v[0]&0x80 != 0, s == 0 && u == 0
	v = v[2+skip:]
	a.ours = s > 0 && v[0]&aslaFlexAlgo != 0
	return a, v[s+u:], true
}

// flexChoose returns the attributes that count for flexible algorithms, the first ones
// first: the advertisements with our bit, or else those for every application. legacy says
// that those outside of them count instead.
func flexChoose(as []flexASLA) (subs []otlv, legacy bool) {
	pick := func(want func(flexASLA) bool) (found bool) {
		for _, a := range as {
			if want(a) {
				found, legacy = true, legacy || a.legacy
				subs = append(subs, a.subs...)
			}
		}
		return found
	}
	if !pick(func(a flexASLA) bool { return a.ours }) {
		pick(func(a flexASLA) bool { return a.all })
	}
	if legacy {
		return nil, true
	}
	return subs, false
}

// flexAttrTypes are the code points of the attributes, which differ between the protocols.
type flexAttrTypes struct{ group, extGroup, te, delay, srlg uint16 }

var (
	isisAttrTypes = flexAttrTypes{group: 3, extGroup: 14, te: 18, delay: 34}
	ospfAttrTypes = flexAttrTypes{group: 19, extGroup: 20, te: 22, delay: 13, srlg: 11}
	// the sub-TLVs of a link in OSPFv3 have numbers of their own (RFC 9492 section 16)
	ospf6AttrTypes = flexAttrTypes{group: 20, extGroup: 21, te: 22, delay: 14, srlg: 12}
)

// decode reads attributes; the first of each kind counts. The TE metric has three octets in
// IS-IS and four in OSPF.
func (t flexAttrTypes) decode(subs []otlv) (a flexAttr) {
	seen := map[uint16]bool{}
	var group *uint32
	for _, s := range subs {
		if s.t == 0 || seen[s.t] {
			continue
		}
		ok := true
		switch s.t {
		case t.group:
			if ok = len(s.v) == 4; ok {
				w := binary.BigEndian.Uint32(s.v)
				group = &w
			}
		case t.extGroup:
			var ws []uint32
			if ws, ok = flexWords(s.v); ok {
				a.Group = ws
			}
		case t.te:
			switch len(s.v) {
			case 3:
				a.TE, a.HasTE = srGet3(s.v), true
			case 4:
				a.TE, a.HasTE = binary.BigEndian.Uint32(s.v), true
			default:
				ok = false
			}
		case t.delay:
			if ok = len(s.v) == 8; ok {
				a.Delay, a.HasDelay = srGet3(s.v[1:]), true // the minimum; the maximum follows
			}
		case t.srlg:
			a.SRLG, ok = flexWords(s.v)
		}
		seen[s.t] = ok
	}
	if group != nil { // it goes before the first word of the extended one (RFC 7308 2.3.1)
		if len(a.Group) == 0 {
			a.Group = flexGroup{0}
		}
		a.Group[0] = *group
	}
	return a
}

// encode returns the attributes in the order of their code points in IS-IS.
func (t flexAttrTypes) encode(a flexAttr) (out []otlv) {
	if len(a.Group) == 1 { // as short as possible: older receivers know only this one
		out = append(out, otlv{t.group, appendWords(nil, a.Group)})
	} else if len(a.Group) > 1 {
		out = append(out, otlv{t.extGroup, appendWords(nil, a.Group)})
	}
	if t.srlg != 0 && len(a.SRLG) > 0 {
		out = append(out, otlv{t.srlg, appendWords(nil, a.SRLG)})
	}
	if a.HasTE {
		v := binary.BigEndian.AppendUint32(nil, a.TE)
		if t.te == isisAttrTypes.te {
			v = srLabel3(a.TE)
		}
		out = append(out, otlv{t.te, v})
	}
	if a.HasDelay {
		v := append([]byte{0}, srLabel3(a.Delay)...)
		out = append(out, otlv{t.delay, append(v, v...)})
	}
	return out
}

// ---------------------------------------------------------------- shortest paths

// flexGraph is an area's topology with the attributes of its links.
type flexGraph map[string]*flexNode

type flexNode struct {
	LAN       bool    // a pseudonode: in every algorithm, and its links have no attributes
	Algos     []uint8 // the algorithms the router takes part in
	NoTransit bool    // the overload bit
	Edges     []flexEdge
}

type flexEdge struct {
	To    string
	IGP   uint32
	NoUse bool // the IGP metric says: not for the IGP metric's paths
	Attr  flexAttr
}

// flexHop is a first hop: the root's edge and the neighbor at its other end.
type flexHop struct {
	Edge int
	Node string
}

type flexVertex struct {
	Dist  uint32
	First []flexHop // sorted
	node  string
	done  bool
	at    int // in the heap
}

// flexAdd adds metrics; too large ones stay at the maximum (RFC 9350 section 13.1).
func flexAdd(a, b uint32) uint32 {
	if s := uint64(a) + uint64(b); s < math.MaxUint32 {
		return uint32(s)
	}
	return math.MaxUint32
}

// cost is the metric of a link in the algorithm; ok is false when the link is left out.
// The order of the rules is that of RFC 9350 section 13.
func (d *flexDef) cost(e *flexEdge) (uint32, bool) {
	a := &e.Attr
	switch {
	case d.ExcludeAny != nil && a.Group.any(d.ExcludeAny):
		return 0, false
	case slices.ContainsFunc(d.ExcludeSRLG, func(g uint32) bool { return slices.Contains(a.SRLG, g) }):
		return 0, false
	case d.IncludeAny != nil && !a.Group.any(d.IncludeAny):
		return 0, false
	case d.IncludeAll != nil && !a.Group.all(d.IncludeAll):
		return 0, false
	}
	switch d.Metric {
	case flexMetricDelay:
		return a.Delay, a.HasDelay
	case flexMetricTE:
		return a.TE, a.HasTE
	}
	return e.IGP, !e.NoUse
}

// flexHeap orders vertices by distance, LANs before routers so that every path of equal
// cost to a router is found before the router is settled.
type flexHeap struct {
	v []*flexVertex
	g flexGraph
}

func (h *flexHeap) Len() int { return len(h.v) }
func (h *flexHeap) Less(i, j int) bool {
	a, b := h.v[i], h.v[j]
	if a.Dist != b.Dist {
		return a.Dist < b.Dist
	}
	if x, y := h.g[a.node].LAN, h.g[b.node].LAN; x != y {
		return x
	}
	return a.node < b.node
}
func (h *flexHeap) Swap(i, j int) {
	h.v[i], h.v[j] = h.v[j], h.v[i]
	h.v[i].at, h.v[j].at = i, j
}
func (h *flexHeap) Push(x any) {
	v := x.(*flexVertex)
	v.at = len(h.v)
	h.v = append(h.v, v)
}
func (h *flexHeap) Pop() any {
	v := h.v[len(h.v)-1]
	h.v = h.v[:len(h.v)-1]
	return v
}

// flexSPF computes the shortest paths of an algorithm from root, which takes part. Only
// routers that take part are in the result.
func flexSPF(g flexGraph, root string, d *flexDef) map[string]*flexVertex {
	tree := map[string]*flexVertex{}
	if g[root] == nil {
		return tree
	}
	back := map[[2]string]bool{} // the two-way check does not depend on the algorithm
	for n, x := range g {
		for i := range x.Edges {
			back[[2]string{n, x.Edges[i].To}] = true
		}
	}
	tree[root] = &flexVertex{node: root}
	h := &flexHeap{g: g}
	heap.Push(h, tree[root])
	for h.Len() > 0 {
		u := heap.Pop(h).(*flexVertex)
		u.done = true
		n := g[u.node]
		if n.NoTransit && u.node != root {
			continue
		}
		for i := range n.Edges {
			e := &n.Edges[i]
			to := g[e.To]
			if to == nil || e.To == u.node || !to.LAN && !slices.Contains(to.Algos, d.Algo) || !back[[2]string{e.To, u.node}] {
				continue
			}
			m, ok := uint32(0), true
			if !n.LAN {
				m, ok = d.cost(e)
			}
			if !ok {
				continue
			}
			dist := flexAdd(u.Dist, m)
			w := tree[e.To]
			if w != nil && (w.done || dist > w.Dist) {
				continue
			}
			var first []flexHop
			switch {
			case u.node == root && to.LAN:
				first = []flexHop{{Edge: i}} // the neighbor is chosen per member
			case u.node == root:
				first = []flexHop{{i, e.To}}
			default:
				for _, f := range u.First {
					if f.Node == "" {
						f.Node = e.To
					}
					first = append(first, f)
				}
			}
			switch {
			case w == nil:
				w = &flexVertex{node: e.To, Dist: dist, First: first}
				tree[e.To] = w
				heap.Push(h, w)
			case dist < w.Dist:
				w.Dist, w.First = dist, first
				heap.Fix(h, w.at)
			default:
				for _, f := range first {
					if !slices.Contains(w.First, f) {
						w.First = append(w.First, f)
					}
				}
			}
		}
	}
	for _, v := range tree {
		slices.SortFunc(v.First, func(a, b flexHop) int { return cmp.Or(a.Edge-b.Edge, cmp.Compare(a.Node, b.Node)) })
	}
	return tree
}

// ---------------------------------------------------------------- an area's result

// flexArea is what one IS-IS level or OSPF area gives; it is renewed by every SPF run.
type flexArea struct {
	offers  []flexOffer
	algos   map[uint8]*flexResult // the configured ones
	problem string
}

type flexResult struct {
	def    *flexOffer // the elected definition, or nil
	active bool       // this router takes part
	reason string     // why not
	nodes  map[string]*flexReach
	routes map[netip.Prefix]*flexRoute
	locs   map[netip.Prefix]*flexRoute // SRv6 locators of the algorithm (srv6_flex.go)
}

type flexReach struct {
	dist  uint32
	paths []PathNH
}

// flexRoute is the way to a prefix that has a SID of the algorithm.
type flexRoute struct {
	metric  uint32
	rank    int    // of the kind of advertisement: a lower one goes before any metric
	dist    uint32 // to the router, where metric is only the external one (OSPF type 2)
	extRank int    // 1 for those
	area    uint32 // of OSPF
	paths   []PathNH
	adverts []srAdvert
}

func (x *flexRoute) compare(o *flexRoute) int {
	return cmp.Or(cmp.Compare(x.rank, o.rank), cmp.Compare(x.metric, o.metric), cmp.Compare(x.dist, o.dist))
}

// flexDecide elects the definition of each configured algorithm. offers are those of
// reachable routers: what an unreachable one said no longer counts (RFC 7981, RFC 5250).
func flexDecide(conf []FlexAlgoConfig, offers []flexOffer) *flexArea {
	a := &flexArea{offers: offers, algos: map[uint8]*flexResult{}}
	for _, c := range conf {
		r := &flexResult{def: flexElect(offers, uint8(c.Algorithm)), nodes: map[string]*flexReach{}, routes: map[netip.Prefix]*flexRoute{}, locs: map[netip.Prefix]*flexRoute{}}
		switch {
		case r.def == nil:
			r.reason = "no router advertises a definition"
		case r.def.Unsupported != "":
			r.reason = "the definition of " + r.def.Node + " has an unknown part: " + r.def.Unsupported
		default:
			r.active = true
		}
		a.algos[uint8(c.Algorithm)] = r
	}
	return a
}

// active lists the algorithms this router takes part in, sorted.
func (a *flexArea) active() (out []uint8) {
	if a == nil {
		return nil
	}
	for n, r := range a.algos {
		if r.active {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// has reports whether this router takes part in an algorithm, and prefixMetric whether its
// definition wants metrics of the algorithm on prefixes from other areas.
func (a *flexArea) has(algo uint8) bool {
	return a != nil && a.algos[algo] != nil && a.algos[algo].active
}

func (a *flexArea) prefixMetric(algo uint8) bool {
	return a.has(algo) && a.algos[algo].def.PrefixMetric
}

// offer adds a way to p: the lower rank and then the lower metric wins, equal ones share.
func (r *flexResult) offer(p netip.Prefix, x flexRoute) { flexOfferTo(r.routes, p, x) }

func flexOfferTo(routes map[netip.Prefix]*flexRoute, p netip.Prefix, x flexRoute) {
	if len(x.paths) == 0 {
		return
	}
	o := routes[p]
	switch {
	case o == nil || x.compare(o) < 0:
		if o != nil {
			x.adverts = append(x.adverts, o.adverts...)
		}
		routes[p] = &x
	default:
		o.adverts = append(o.adverts, x.adverts...)
		if x.compare(o) == 0 {
			for _, h := range x.paths {
				if !slicesContainsPath(o.paths, h) {
					o.paths = append(o.paths, h)
				}
			}
		}
	}
}

// finish sorts what offer collected, limits the paths and drops prefixes without a SID.
func (r *flexResult) finish(maxPaths int) {
	flexFinish(r.routes, maxPaths)
	flexFinish(r.locs, maxPaths)
}

func flexFinish(routes map[netip.Prefix]*flexRoute, maxPaths int) {
	for p, x := range routes {
		if len(x.adverts) == 0 {
			delete(routes, p)
			continue
		}
		x.paths = slices.Clone(x.paths)
		sortPaths(x.paths)
		x.paths = x.paths[:min(len(x.paths), maxPaths)]
		slices.SortFunc(x.adverts, func(a, b srAdvert) int {
			return cmp.Or(cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Index, b.Index), cmp.Compare(a.Node, b.Node))
		})
	}
}

// passOn is the SID another area gets for a route of this one: the penultimate router
// must not pop its label, for the packet has another area to cross.
func (x *flexRoute) passOn() srPrefixSID {
	sid := x.adverts[0].srPrefixSID
	sid.NoPHP, sid.ExplNull = true, false
	return sid
}

// flexSameExports reports whether two results give the other areas the same.
func flexSameExports(a, b *flexArea) bool {
	la, lb := a.active(), b.active()
	if !slices.Equal(la, lb) {
		return false
	}
	for _, n := range la {
		x, y := a.algos[n], b.algos[n]
		if x.def.PrefixMetric != y.def.PrefixMetric || len(x.routes) != len(y.routes) {
			return false
		}
		for p, r := range x.routes {
			if o := y.routes[p]; o == nil || o.metric != r.metric || o.passOn() != r.passOn() {
				return false
			}
		}
		if len(x.locs) != len(y.locs) {
			return false
		}
		for p, r := range x.locs {
			if o := y.locs[p]; o == nil || o.metric != r.metric || o.rank != r.rank {
				return false
			}
		}
	}
	return true
}

// ---------------------------------------------------------------- status

// FlexAlgoStatus is a flexible algorithm in one IS-IS level or OSPF area.
type FlexAlgoStatus struct {
	Algorithm   uint8             `json:"algorithm"`
	Area        string            `json:"area"` // "level-2", "0.0.0.0"
	Active      bool              `json:"active"`
	Reason      string            `json:"reason,omitempty"` // why this router does not take part
	Definition  *FlexDefStatus    `json:"definition,omitempty"`
	Local       *FlexDefStatus    `json:"local_definition,omitempty"` // configured here
	Advertised  bool              `json:"advertise_definition"`
	LocalReason string            `json:"local_reason,omitempty"` // why it is not advertised
	Offers      []FlexDefStatus   `json:"definitions,omitempty"`  // all in the area
	Nodes       []FlexNodeStatus  `json:"nodes,omitempty"`
	Routes      []FlexRouteStatus `json:"prefixes,omitempty"`
	Locators    []FlexLocStatus   `json:"locators,omitempty"` // of SRv6
}

// FlexDefStatus is a definition in words.
type FlexDefStatus struct {
	Node         string   `json:"router"`
	Local        bool     `json:"local,omitempty"`
	Priority     uint8    `json:"priority"`
	MetricType   string   `json:"metric_type"`
	ExcludeAny   []string `json:"exclude_any,omitempty"`
	IncludeAny   []string `json:"include_any,omitempty"`
	IncludeAll   []string `json:"include_all,omitempty"`
	ExcludeSRLG  []uint32 `json:"exclude_srlg,omitempty"`
	PrefixMetric bool     `json:"prefix_metric,omitempty"`
	Unsupported  string   `json:"unsupported,omitempty"`
}

type FlexNodeStatus struct {
	Node   string     `json:"router"`
	Metric uint32     `json:"metric"`
	Paths  []lfibPath `json:"paths,omitempty"`
}

type FlexRouteStatus struct {
	Prefix netip.Prefix `json:"prefix"`
	Metric uint32       `json:"metric"`
	Index  uint32       `json:"index"`
	Node   string       `json:"router"`
	Flags  string       `json:"flags,omitempty"`
	Paths  []lfibPath   `json:"paths,omitempty"`
}

// FlexLocStatus is an SRv6 locator reached along the algorithm's paths.
type FlexLocStatus struct {
	Prefix netip.Prefix `json:"prefix"`
	Metric uint32       `json:"metric"`
	Node   string       `json:"router"`
	Unused string       `json:"unused,omitempty"` // why no route is installed for it
	Paths  []lfibPath   `json:"paths,omitempty"`
}

func flexMetricName(m uint8) string {
	switch m {
	case flexMetricIGP:
		return "IGP"
	case flexMetricDelay:
		return "Delay"
	case flexMetricTE:
		return "TE"
	}
	return "type " + strconv.Itoa(int(m))
}

func (d *flexDef) status(node, self string, names []AffinityBit) *FlexDefStatus {
	word := func(g flexGroup) (out []string) {
		for _, b := range g.bits() {
			n := "bit " + strconv.Itoa(b)
			if i := slices.IndexFunc(names, func(x AffinityBit) bool { return x.Bit == b }); i >= 0 {
				n = names[i].Name
			}
			out = append(out, n)
		}
		return out
	}
	return &FlexDefStatus{Node: node, Local: node == self, Priority: d.Priority, MetricType: flexMetricName(d.Metric),
		ExcludeAny: word(d.ExcludeAny), IncludeAny: word(d.IncludeAny), IncludeAll: word(d.IncludeAll),
		ExcludeSRLG: d.ExcludeSRLG, PrefixMetric: d.PrefixMetric, Unsupported: d.Unsupported}
}

func flexStatusPaths(ps []PathNH) (out []lfibPath) {
	for _, p := range ps {
		out = append(out, lfibPath{NextHop: p.Addr, Ifindex: p.Ifindex})
	}
	return out
}

// status describes an area's algorithms, in the order of their numbers.
func (a *flexArea) status(area, self string, c *FlexAlgoIGP) (out []FlexAlgoStatus) {
	for i := range c.FlexAlgos {
		f := &c.FlexAlgos[i]
		n := uint8(f.Algorithm)
		st := FlexAlgoStatus{Algorithm: n, Area: area, Advertised: f.Advertise}
		if def, why := c.definition(f); true {
			st.Local = def.status(self, self, c.Affinities)
			if why != "" {
				st.LocalReason = why
				st.Advertised = false
			}
		}
		var r *flexResult
		if a != nil {
			r = a.algos[n]
			for j := range a.offers {
				if o := &a.offers[j]; o.Algo == n {
					st.Offers = append(st.Offers, *o.status(o.Node, self, c.Affinities))
				}
			}
		}
		if r == nil {
			st.Reason = "segment routing does not run"
			out = append(out, st)
			continue
		}
		st.Active, st.Reason = r.active, r.reason
		if r.def != nil {
			st.Definition = r.def.status(r.def.Node, self, c.Affinities)
		}
		for _, name := range sortedKeys(r.nodes) {
			st.Nodes = append(st.Nodes, FlexNodeStatus{name, r.nodes[name].dist, flexStatusPaths(r.nodes[name].paths)})
		}
		for p, x := range r.routes {
			ad := x.adverts[0]
			st.Routes = append(st.Routes, FlexRouteStatus{p, x.metric, ad.Index, ad.Node, srFlagText(ad.srPrefixSID), flexStatusPaths(x.paths)})
		}
		for p, x := range r.locs {
			st.Locators = append(st.Locators, FlexLocStatus{Prefix: p, Metric: x.metric, Node: x.adverts[0].Node, Paths: flexStatusPaths(x.paths)})
		}
		slices.SortFunc(st.Locators, func(x, y FlexLocStatus) int {
			return cmp.Or(x.Prefix.Addr().Compare(y.Prefix.Addr()), x.Prefix.Bits()-y.Prefix.Bits())
		})
		slices.SortFunc(st.Routes, func(x, y FlexRouteStatus) int {
			return cmp.Or(x.Prefix.Addr().Compare(y.Prefix.Addr()), x.Prefix.Bits()-y.Prefix.Bits())
		})
		out = append(out, st)
	}
	return out
}

func flexList(l []string) string { return strings.Join(l, ", ") }

// flexIfNames fills in the interface names of the paths. The status is shared with the
// view, which never changes: what is written to is copied.
func flexIfNames(st *SRStatus, names map[int]string) {
	paths := func(in []lfibPath) []lfibPath {
		out := slices.Clone(in)
		for i := range out {
			x := out[i].Ifindex
			if _, ok := names[x]; !ok {
				names[x] = ifNameOf(x)
			}
			out[i].Iface = names[x]
		}
		return out
	}
	for i := range st.IGPs {
		fs := slices.Clone(st.IGPs[i].Flex)
		for j := range fs {
			fs[j].Nodes, fs[j].Routes = slices.Clone(fs[j].Nodes), slices.Clone(fs[j].Routes)
			for k := range fs[j].Nodes {
				fs[j].Nodes[k].Paths = paths(fs[j].Nodes[k].Paths)
			}
			for k := range fs[j].Routes {
				fs[j].Routes[k].Paths = paths(fs[j].Routes[k].Paths)
			}
			fs[j].Locators = slices.Clone(fs[j].Locators)
			for k := range fs[j].Locators {
				fs[j].Locators[k].Paths = paths(fs[j].Locators[k].Paths)
			}
		}
		st.IGPs[i].Flex = fs
	}
}
