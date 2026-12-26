package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
)

// The traffic engineering database, as an IGP publishes it for one area or level, and the
// constrained shortest path calculation (CSPF) on it. Everything here is a function of its
// arguments; nobody changes a view after it was published.

// teView is what the routers of one area or level advertise.
type teView struct {
	Proto string             `json:"protocol"` // ospf or isis
	Area  string             `json:"area"`     // 0.0.0.0, or level-2
	Self  string             `json:"self"`
	Nodes map[string]*teNode `json:"nodes"`
}

// teNode is a router: by its OSPF router ID or its IS-IS system ID.
type teNode struct {
	ID        string     `json:"id"`
	Addr      netip.Addr `json:"router_address"` // the TE router ID: where tunnels end
	NoTransit bool       `json:"overloaded,omitempty"`
	Links     []teLink   `json:"links,omitempty"`
}

// teLink is one direction of a link. To is the node, or a name every router on the LAN uses.
type teLink struct {
	To  string `json:"to"`
	LAN bool   `json:"lan,omitempty"`
	IGP uint32 `json:"igp_metric"`
	teAttrs
}

func (l *teLink) metric(igp bool) uint64 {
	if igp || !l.HasMetric {
		return uint64(l.IGP)
	}
	return uint64(l.Metric)
}

// teEdge is a link whose other end advertises it too.
type teEdge struct {
	to   string
	link *teLink
	in   netip.Addr // the other end's interface address
}

// edges lists the links out of a node that traffic engineering can use.
func (v *teView) edges(id string) []teEdge {
	n := v.Nodes[id]
	if n == nil {
		return nil
	}
	var out []teEdge
	for i := range n.Links {
		l := &n.Links[i]
		if !l.HasBW || !l.Local.IsValid() {
			continue
		}
		if !l.LAN {
			p := v.Nodes[l.To]
			if p == nil || l.To == id {
				continue
			}
			for j := range p.Links {
				r := &p.Links[j]
				if r.LAN || r.To != id || !r.Local.IsValid() || l.Remote.IsValid() && l.Remote != r.Local || r.Remote.IsValid() && r.Remote != l.Local {
					continue
				}
				out = append(out, teEdge{l.To, l, r.Local})
				break
			}
			continue
		}
		for pid, p := range v.Nodes {
			if pid == id {
				continue
			}
			for j := range p.Links {
				if r := &p.Links[j]; r.LAN && r.To == l.To && r.Local.IsValid() && r.Local != l.Local {
					out = append(out, teEdge{pid, l, r.Local})
					break
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b teEdge) int {
		return cmp.Or(cmp.Compare(a.to, b.to), a.link.Local.Compare(b.link.Local), a.in.Compare(b.in))
	})
	return out
}

// find returns the router with an address, its own or an interface's, or "".
func (v *teView) find(a netip.Addr) string {
	ids := slices.Sorted(maps.Keys(v.Nodes))
	for _, id := range ids {
		if v.Nodes[id].Addr == a {
			return id
		}
	}
	for _, id := range ids {
		if slices.ContainsFunc(v.Nodes[id].Links, func(l teLink) bool { return l.Local == a }) {
			return id
		}
	}
	return ""
}

// teRequest is what a path must fulfil.
type teRequest struct {
	To       netip.Addr // the tail's router address
	Bytes    uint64     // per second
	Setup    uint8
	Affinity TEAffinity
	IGP      bool // the IGP's metric counts, not the TE metric
	Hops     []TEHop
	// Avoid are addresses of links and routers not to use, besides the excluded ones among Hops.
	Avoid map[netip.Addr]bool
	// Own is what the tunnel holds already, by the sending interface's address: its new
	// path may share that (SE style).
	Own map[netip.Addr]uint64
}

// teStep is one link of a path.
type teStep struct {
	Node string     `json:"node"` // where it leads
	Out  netip.Addr `json:"out"`
	In   netip.Addr `json:"in"`
}

// tePathCost: the metric, then the most bandwidth left on the narrowest link, then hops.
type tePathCost struct {
	metric uint64
	width  uint64
	hops   int
}

func (a tePathCost) compare(b tePathCost) int {
	return cmp.Or(cmp.Compare(a.metric, b.metric), cmp.Compare(b.width, a.width), cmp.Compare(a.hops, b.hops))
}

var errTENotFound = errors.New("no path")

func (r *teRequest) free(l *teLink) uint64 { return l.Free[r.Setup&7] + r.Own[l.Local] }

func (r *teRequest) allows(v *teView, e teEdge, avoid map[netip.Addr]bool) bool {
	n := v.Nodes[e.to]
	return r.free(e.link) >= r.Bytes && (e.link.Flags^r.Affinity.Value)&r.Affinity.Mask == 0 &&
		!avoid[e.link.Local] && !avoid[e.in] && !avoid[n.Addr]
}

func (c tePathCost) plus(r *teRequest, l *teLink) tePathCost {
	return tePathCost{c.metric + l.metric(r.IGP), min(c.width, r.free(l)), c.hops + 1}
}

// shortest is Dijkstra's algorithm from one node to another without the nodes in used.
func (v *teView) shortest(r *teRequest, from, to string, start tePathCost, used map[string]bool, avoid map[netip.Addr]bool) ([]teStep, tePathCost, error) {
	type vertex struct {
		cost tePathCost
		prev string
		step teStep
		done bool
	}
	vs := map[string]*vertex{from: {cost: start}}
	for {
		cur := ""
		for id, x := range vs {
			if !x.done && (cur == "" || cmp.Or(x.cost.compare(vs[cur].cost), cmp.Compare(id, cur)) < 0) {
				cur = id
			}
		}
		if cur == "" {
			return nil, tePathCost{}, errTENotFound
		}
		x := vs[cur]
		x.done = true
		if cur == to {
			var path []teStep
			for id := to; id != from; id = vs[id].prev {
				path = append(path, vs[id].step)
			}
			slices.Reverse(path)
			return path, x.cost, nil
		}
		if v.Nodes[cur].NoTransit && cur != v.Self {
			continue
		}
		for _, e := range v.edges(cur) {
			if used[e.to] || !r.allows(v, e, avoid) {
				continue
			}
			c := x.cost.plus(r, e.link)
			if o := vs[e.to]; o == nil || !o.done && c.compare(o.cost) < 0 {
				vs[e.to] = &vertex{cost: c, prev: cur, step: teStep{e.to, e.link.Local, e.in}}
			}
		}
	}
}

// has reports whether an address is the router's.
func (n *teNode) has(a netip.Addr) bool {
	return n.Addr == a || slices.ContainsFunc(n.Links, func(l teLink) bool { return l.Local == a })
}

func (v *teView) attempt(r *teRequest) ([]teStep, tePathCost, error) {
	cost := tePathCost{width: math.MaxUint64}
	avoid := maps.Clone(r.Avoid)
	if avoid == nil {
		avoid = map[netip.Addr]bool{}
	}
	var hops []TEHop
	for _, h := range r.Hops {
		if h.Exclude {
			avoid[mustAddr(h.Addr)] = true
		} else {
			hops = append(hops, h)
		}
	}
	tail := v.find(r.To)
	if tail == v.Self {
		return nil, cost, fmt.Errorf("%s is this router", r.To)
	}
	if len(hops) == 0 {
		return v.shortest(r, v.Self, tail, cost, map[string]bool{v.Self: true}, avoid)
	}
	cur, used := v.Self, map[string]bool{v.Self: true}
	var path []teStep
	for _, h := range hops {
		a := mustAddr(h.Addr)
		if v.Nodes[cur].has(a) {
			continue // the router we are at, by another of its addresses
		}
		if h.Loose {
			to := v.find(a)
			if to == "" {
				return nil, cost, fmt.Errorf("%s of the explicit path is not in the topology", a)
			}
			p, c, err := v.shortest(r, cur, to, cost, used, avoid)
			if err != nil {
				return nil, cost, fmt.Errorf("%w to %s of the explicit path", err, a)
			}
			for _, s := range p {
				used[s.Node] = true
			}
			path, cost, cur = append(path, p...), c, to
			continue
		}
		var best *teEdge
		var bestCost tePathCost
		for _, e := range v.edges(cur) {
			if e.in != a && v.Nodes[e.to].Addr != a || used[e.to] || !r.allows(v, e, avoid) || v.Nodes[cur].NoTransit && cur != v.Self {
				continue
			}
			if c := cost.plus(r, e.link); best == nil || c.compare(bestCost) < 0 {
				best, bestCost = &e, c
			}
		}
		if best == nil {
			return nil, cost, fmt.Errorf("%w over the strict hop %s", errTENotFound, a)
		}
		used[best.to] = true
		path, cost, cur = append(path, teStep{best.to, best.link.Local, best.in}), bestCost, best.to
	}
	if cur != tail {
		return nil, cost, fmt.Errorf("the explicit path ends before %s", r.To)
	}
	return path, cost, nil
}

// cspf finds the best path from this router that fulfils the request. The error says which
// of the constraints is in the way.
func (v *teView) cspf(r teRequest) ([]teStep, tePathCost, error) {
	if v.Nodes[v.Self] == nil || v.find(r.To) == "" {
		return nil, tePathCost{}, fmt.Errorf("%s is not in the topology", r.To)
	}
	p, c, err := v.attempt(&r)
	if err == nil || !errors.Is(err, errTENotFound) {
		return p, c, err
	}
	relaxed := r
	relaxed.Bytes = 0
	if _, _, e := v.attempt(&relaxed); e == nil {
		return nil, c, errors.New("no path with enough bandwidth")
	}
	relaxed.Affinity = TEAffinity{}
	if _, _, e := v.attempt(&relaxed); e == nil {
		return nil, c, errors.New("no path whose links have the attribute flags")
	}
	if len(r.Avoid) > 0 {
		relaxed.Avoid = nil
		if _, _, e := v.attempt(&relaxed); e == nil {
			return nil, c, errors.New("no path without the links that failed")
		}
	}
	return nil, c, err
}

// igpCost is the IGP metric along a path.
func (v *teView) igpCost(path []teStep) uint64 {
	var c uint64
	cur := v.Self
	for _, s := range path {
		if n := v.Nodes[cur]; n != nil {
			for i := range n.Links {
				if n.Links[i].Local == s.Out {
					c += uint64(n.Links[i].IGP)
				}
			}
		}
		cur = s.Node
	}
	return c
}

func mustAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}
