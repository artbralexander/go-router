package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tiNet is a random network with segment routing: every router has its own global block, a
// node SID (index 1 + its number) and adjacency SIDs, unless it is a plain router.
type tiNet struct {
	*lfaNet
	t     *tiTopo
	plain map[int]bool
	adj   map[uint32]tiAdj // by label; labels are unique in the network
	at    map[uint32]int   // and the router that has it
}

func randomTINet(rnd *rand.Rand, whole bool) *tiNet {
	n := &tiNet{lfaNet: randomLFANet(rnd), plain: map[int]bool{}, adj: map[uint32]tiAdj{}, at: map[uint32]int{}}
	g := n.g
	n.t = newTITopo(len(g.out))
	for i := range g.out {
		n.t.ids[i], n.t.lan[i] = g.names[i], i >= n.nr
		if i >= n.nr {
			continue
		}
		if n.plain[i] = !whole && i != 0 && rnd.Intn(6) == 0; n.plain[i] {
			continue
		}
		n.t.srgb[i] = []SRBlock{{uint32(16000 + 1000*i), uint32(16000 + 1000*i + 4)}, {uint32(100000 + 1000*i), uint32(100000 + 1000*i + 99)}}
		if whole || rnd.Intn(8) != 0 {
			n.t.sid[0][i] = int64(i + 1)
		}
	}
	if rnd.Intn(4) == 0 { // a router that asks for no transit traffic
		o := 1 + rnd.Intn(n.nr-1)
		g.noTransit[o] = true
		for i := range n.adjs {
			n.adjs[i].noCand = n.adjs[i].noCand || n.adjs[i].node == o
		}
	}
	label := uint32(500000)
	add := func(u int, a tiAdj) {
		if a.to == u || n.plain[u] || !whole && rnd.Intn(8) == 0 {
			return
		}
		a.label = label
		label++
		n.t.adjs[u], n.adj[a.label], n.at[a.label] = append(n.t.adjs[u], a), a, u
	}
	for u := 0; u < n.nr; u++ {
		for _, e := range g.out[u] {
			if e.to < n.nr {
				add(u, tiAdj{to: e.to, lan: -1, cost: e.cost})
				continue
			}
			for _, f := range g.out[e.to] {
				add(u, tiAdj{to: f.to, lan: e.to, cost: e.cost})
			}
		}
	}
	return n
}

// walk follows a packet with a label stack along every path the routers may choose, which
// do not know of the failure: gone are the nodes it must not meet. The packet goes on to
// ends when the labels are used up. It returns what goes wrong.
func (n *tiNet) walk(u int, stack []uint32, ends []lfaEnd, gone []int) error {
	type state struct {
		u int
		s string
	}
	seen := map[state]bool{}
	dist := map[int][]uint64{}
	from := func(i int) []uint64 {
		if dist[i] == nil {
			dist[i] = n.g.distances(i, nil)
		}
		return dist[i]
	}
	// over is the distance over a neighbor: one that is overloaded is only good for itself
	over := func(v int, ends []lfaEnd) uint64 {
		if n.g.noTransit[v] {
			ends = slices.DeleteFunc(slices.Clone(ends), func(e lfaEnd) bool { return e.node != v })
		}
		return lfaDist(from(v), ends)
	}
	var at func(u int, stack []uint32) error
	// toward goes one hop on every shortest path to the ends; past a LAN to a router
	toward := func(u int, ends []lfaEnd, stack []uint32, then func(next int) []uint32) error {
		var hop func(v int) error
		hop = func(v int) error {
			for _, e := range n.g.out[v] {
				if d := over(e.to, ends); d == lfaInf || d+uint64(e.cost) != lfaDist(from(v), ends) {
					continue
				}
				if e.to >= n.nr {
					if slices.Contains(gone, e.to) {
						return fmt.Errorf("over a LAN that failed, at r%d", u)
					}
					if err := hop(e.to); err != nil {
						return err
					}
					continue
				}
				if err := at(e.to, then(e.to)); err != nil {
					return err
				}
			}
			return nil
		}
		return hop(u)
	}
	at = func(u int, stack []uint32) error {
		if slices.Contains(gone, u) {
			return fmt.Errorf("meets r%d, stack %v", u, stack)
		}
		k := state{u, fmt.Sprint(stack)}
		if seen[k] {
			return nil // the distances fall with every hop, so this is another way to the same place
		}
		seen[k] = true
		if len(stack) == 0 {
			if slices.ContainsFunc(ends, func(e lfaEnd) bool { return e.node == u && lfaDist(from(u), ends) == uint64(e.cost) }) {
				return nil
			}
			return toward(u, ends, nil, func(int) []uint32 { return nil })
		}
		if n.plain[u] {
			return fmt.Errorf("a label at r%d, which has no segment routing", u)
		}
		if a, ok := n.adj[stack[0]]; ok {
			if n.at[stack[0]] != u {
				return fmt.Errorf("adjacency SID of r%d at r%d", n.at[stack[0]], u)
			}
			if a.lan >= 0 && slices.Contains(gone, a.lan) {
				return fmt.Errorf("adjacency SID over the failed LAN")
			}
			return at(a.to, stack[1:])
		}
		idx := int64(-1)
		for i := uint32(0); i < uint32(n.nr+2); i++ {
			if l, _ := srLabelOf(n.t.srgb[u], i); l == stack[0] {
				idx = int64(i)
			}
		}
		v := slices.Index(n.t.sid[0], idx)
		if idx < 0 || v < 0 {
			return fmt.Errorf("r%d does not know label %d", u, stack[0])
		}
		if v == u {
			return fmt.Errorf("r%d gets its own SID", u)
		}
		return toward(u, []lfaEnd{{v, 0}}, stack, func(next int) []uint32 {
			if next == v {
				return stack[1:] // penultimate hop popping
			}
			l, _ := srLabelOf(n.t.srgb[next], uint32(idx))
			return append([]uint32{l}, stack[1:]...)
		})
	}
	return at(u, stack)
}

// TestTILFAProperties: every repair avoids what it says it avoids whatever equal-cost
// path the others choose, is as long as the path after convergence, and with SIDs
// everywhere there is one whenever a path is left.
func TestTILFAProperties(t *testing.T) {
	count := map[string]int{}
	for seed := int64(0); seed < 2500; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		whole := seed%3 != 0
		n := randomTINet(rnd, whole)
		var ties []lfaTie
		switch rnd.Intn(4) {
		case 0:
			ties = []lfaTie{{"node-protecting", rnd.Intn(2) == 0}}
		case 1:
			ties = []lfaTie{{"broadcast-interface-disjoint", rnd.Intn(2) == 0}, {"node-protecting", false}}
		}
		c := newLFACalc(n.g, 0, n.adjs, ties)
		c.useTI(n.t, 0)
		for dst := 1; dst < n.nr; dst++ {
			all := []lfaEnd{{dst, uint32(rnd.Intn(5))}}
			if rnd.Intn(3) == 0 {
				all = append(all, lfaEnd{1 + rnd.Intn(n.nr-1), uint32(rnd.Intn(5))})
			}
			ds := lfaDist(c.dself, all)
			known := slices.DeleteFunc(slices.Clone(all), func(e lfaEnd) bool { return c.dself[e.node]+uint64(e.cost) != ds })
			var prim []int
			for i, a := range n.adjs {
				at := known
				if n.g.noTransit[a.node] {
					at = slices.DeleteFunc(slices.Clone(known), func(e lfaEnd) bool { return e.node != a.node })
				}
				if d := lfaDist(c.dnbr[a.node], at); d != lfaInf && uint64(a.cost)+d == ds && (len(prim) == 0 || n.adjs[prim[0]].ifindex == a.ifindex) {
					prim = append(prim, i)
				}
			}
			if len(prim) == 0 {
				continue
			}
			where := fmt.Sprintf("seed %d dst %d ties %v", seed, dst, ties)
			// the path after convergence, worked out another way: over each adjacency left
			after := func(gone ...int) uint64 {
				best := lfaInf
				for _, a := range n.adjs {
					if a.ifindex == n.adjs[prim[0]].ifindex || a.noCand || slices.Contains(gone, a.node) {
						continue
					}
					d := n.g.distances(a.node, func(_, to int) bool { return to == 0 || slices.Contains(gone, to) })
					if x := lfaDist(d, known); x != lfaInf {
						best = min(best, x+uint64(a.cost))
					}
				}
				return best
			}
			r, ok := c.ti.repair(known, prim, false, c.asked)
			link := after()
			if !ok {
				count["none"]++
				if whole && link != lfaInf && !slices.ContainsFunc(ties, func(t lfaTie) bool { return t.required }) {
					t.Fatalf("%s: no repair, but a path of %d is left", where, link)
				}
				continue
			}
			a := n.adjs[r.adj]
			if a.ifindex == n.adjs[prim[0]].ifindex {
				t.Fatalf("%s: the same interface", where)
			}
			gone := []int{0}
			var avoid []int
			for _, p := range prim {
				if r.node {
					avoid = append(avoid, n.adjs[p].node)
				}
				if l := n.adjs[p].lan; r.lan && l >= 0 {
					avoid = append(avoid, l)
				}
			}
			if want := after(avoid...); r.metric != want || r.metric < link {
				t.Fatalf("%s: metric %d, after convergence %d", where, r.metric, want)
			}
			if err := n.walk(a.node, r.labels, all, append(gone, avoid...)); err != nil {
				t.Fatalf("%s: repair via r%d %v: %v", where, a.node, r.segs, err)
			}
			if len(ties) > 0 && ties[0].required && (ties[0].attr == "node-protecting" && !r.node || ties[0].attr != "node-protecting" && !r.lan) {
				t.Fatalf("%s: %+v lacks what is required", where, r)
			}
			count[fmt.Sprint(len(r.labels), " labels")]++
			if r.node {
				count["node"]++
			}
			// the segments end at a router with the prefix, or on the way to it
			if i := slices.Index(n.t.ids, r.end); i < 0 || len(r.labels) == 0 && i != a.node {
				t.Fatalf("%s: ends at %q", where, r.end)
			}
		}
	}
	t.Log(count)
	if count["2 labels"] < 50 || count["node"] < 500 || count["none"] < 100 {
		t.Error("the networks test too little")
	}
}

// tiRing is s - e - d - c - b - s with one dear link: what s uses when s-e fails.
func tiRing(ed uint32) (*lfaCalc, *tiTopo, map[string]int) {
	g := &lfaGraph{}
	at := map[string]int{}
	for _, n := range []string{"s", "e", "d", "c", "b"} {
		at[n] = g.node(n)
	}
	t := newTITopo(5)
	label := uint32(0)
	both := func(x, y string, c uint32) {
		for _, p := range [][2]string{{x, y}, {y, x}} {
			u, v := at[p[0]], at[p[1]]
			g.edge(u, v, c)
			t.adjs[u] = append(t.adjs[u], tiAdj{to: v, lan: -1, cost: c, label: 100 + label, backup: true}, tiAdj{to: v, lan: -1, cost: c, label: 200 + label}, tiAdj{to: v, lan: -1, cost: c, label: 300 + label, v6: true})
			label++
		}
	}
	both("s", "e", 10)
	both("e", "d", ed)
	both("d", "c", 10)
	both("c", "b", 10)
	both("b", "s", 10)
	for n, i := range at {
		t.ids[i], t.srgb[i], t.sid[0][i] = n, []SRBlock{{16000, 16999}}, int64(i+1)
	}
	adj := func(n string, i int) lfaAdj {
		return lfaAdj{node: at[n], cost: 10, ifindex: i, lan: -1, v4: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}
	}
	return newLFACalc(g, at["s"], []lfaAdj{adj("e", 1), adj("b", 2)}, nil), t, at
}

func TestTILFASegments(t *testing.T) {
	for _, x := range []struct {
		ed     uint32
		prefix string
		segs   string
		labels []uint32
		metric uint64
	}{
		{10, "e", "d", []uint32{16003}, 40},             // the farthest router b reaches clear of the failure
		{10, "d", "", nil, 30},                          // b does so for d by itself
		{100, "e", "d, d-e", []uint32{16003, 203}, 130}, // d would send it back: over the link, the SID without a backup
		{100, "d", "none", nil, 0},                      // not through e at all
	} {
		c, ti, at := tiRing(x.ed)
		c.useTI(ti, 0)
		prim := 0
		if x.segs == "none" {
			prim = 1
		}
		r, ok := c.ti.repair([]lfaEnd{{at[x.prefix], 0}}, []int{prim}, false, nil)
		if x.segs == "none" { // s - b fails: d behind e
			if !ok || strings.Join(r.segs, ", ") != "" && r.metric != 110 {
				t.Errorf("%+v: %+v %v", x, r, ok)
			}
			continue
		}
		if got := strings.Join(r.segs, ", "); !ok || got != x.segs || !slices.Equal(r.labels, x.labels) || r.metric != x.metric || r.adj != 1 {
			t.Errorf("e-d %d, prefix of %s: %+v %v", x.ed, x.prefix, r, ok)
		}
	}
	// a limit, no TI-LFA on the interface, no SIDs of the family
	c, ti, at := tiRing(10)
	ends := []lfaEnd{{at["e"], 0}}
	c.useTI(ti, 39)
	if _, ok := c.repair(ends, []int{0}, false); ok {
		t.Error("over the maximum metric")
	}
	c.useTI(ti, 0)
	if _, ok := c.repair(ends, []int{0}, false); !ok {
		t.Error("no repair")
	}
	if _, ok := c.ti.repair(ends, []int{0}, true, nil); ok {
		t.Error("IPv6 without next hops")
	}
	c.adjs[0].noTI = true
	if _, ok := c.repair(ends, []int{0}, false); ok {
		t.Error("disabled on the interface")
	}
	c.useTI(nil, 0)
	if c, _, _ := tiRing(10); c.ti != nil {
		t.Error("on by itself")
	}
	// an anycast SID and one two prefixes want name no router
	s := newTISIDs()
	s.add(1, "192.0.2.1/32", 1, true)
	s.add(2, "192.0.2.2/32", 2, true)
	s.add(3, "192.0.2.2/32", 2, true)
	s.add(4, "192.0.2.4/32", 1, false)
	s.add(5, "192.0.2.5/32", 9, true)
	s.add(5, "192.0.2.55/32", 5, true)
	sid := slices.Repeat([]int64{-1}, 6)
	if s.into(sid); !slices.Equal(sid, []int64{-1, -1, -1, -1, -1, 5}) {
		t.Errorf("node SIDs %v", sid)
	}
}

// ---------------------------------------------------------------- whole routers

// walk sends a packet for p with a stack into the network at a next hop and follows it
// through the label tables, and as IP where the labels end early. No next hop may be one
// of dead. It returns the names of the routers passed.
func (n srTestNet) walk(nh netip.Addr, stack []uint32, p netip.Prefix, dead ...string) (string, error) {
	var way []string
	for ttl := 20; ttl > 0; ttl-- {
		at := n.owner(nh)
		if at == nil || slices.Contains(dead, nh.String()) {
			return strings.Join(way, " "), fmt.Errorf("next hop %s is not there", nh)
		}
		way = append(way, at.name)
		for {
			if len(stack) == 0 || stack[0] == ldpExplicitNull {
				if slices.ContainsFunc(at.addrs, func(a netip.Prefix) bool { return a.Masked() == p }) {
					return strings.Join(way, " "), nil
				}
				r, ok := at.routes(p)
				if !ok {
					return strings.Join(way, " "), fmt.Errorf("%s has no route to %s", at.name, p)
				}
				nh, stack = r.NextHop, nil
				if l, ok := at.sr.label(p, srNH(r.paths()[0])); ok && l != ldpImplicitNull {
					stack = []uint32{l}
				}
				break
			}
			ps, ok := at.lfib.get(stack[0])
			if !ok || len(ps) == 0 || ps[0].Untagged {
				return strings.Join(way, " "), fmt.Errorf("%s has no way for label %d", at.name, stack[0])
			}
			stack = append(slices.Clone(ps[0].Out), stack[1:]...)
			if ps[0].NextHop.IsValid() {
				nh = ps[0].NextHop
				break
			}
		}
	}
	return strings.Join(way, " "), fmt.Errorf("a loop: %v", way)
}

// repairWay waits for the repair path of a route and returns the routers on it.
func (n srTestNet) repairWay(t *testing.T, at *srTestNode, p, want string, dead ...string) *Route {
	t.Helper()
	var last error
	var r Route
	way := ""
	eventually(t, 30*time.Second, at.name+"'s repair path for "+p, func() bool {
		var ok bool
		if r, ok = at.routes(pfx(p)); !ok || r.Backup == nil {
			last = fmt.Errorf("route %+v", r)
			return false
		}
		h := r.Backup.paths()[0]
		stack := slices.Clone(h.Labels)
		if h.end != "" {
			if l, ok := at.sr.endLabel(pfx(p), h.end); ok && l != ldpImplicitNull {
				stack = append(stack, l)
			}
		} else if l, ok := at.sr.label(pfx(p), srNH(h)); ok && l != ldpImplicitNull {
			stack = append(stack, l)
		}
		way, last = n.walk(h.Addr, stack, pfx(p), dead...)
		return last == nil && way == want
	})
	if last != nil || way != want {
		t.Fatalf("%s: the packet goes %q, want %q: %v", p, way, want, last)
	}
	return &r
}

// transit fails a link of at and checks where packets with p's label go now.
func (n srTestNet) transit(t *testing.T, at *srTestNode, rib *MainRIB, ifindex int, label uint32, p, want string, dead ...string) {
	t.Helper()
	rib.FailLink(ifindex, true)
	defer rib.FailLink(ifindex, false)
	var last error
	way := ""
	ok := false
	for i := 0; i < 200 && !ok; i++ {
		if ps, have := at.lfib.get(label); have && len(ps) == 1 {
			way, last = n.walk(ps[0].NextHop, ps[0].Out, pfx(p), dead...)
			ok = last == nil && way == want
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok {
		t.Errorf("label %d at %s goes %q, want %q: %v", label, at.name, way, want, last)
	}
}

// A ring s - e - d - c - b where the link d - e is dear, and s repairs its link to e: for
// packets it sends and for those that arrive with a label.
func TestTILFAISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	cost := func(name string, m int) ISISIfaceConf { c := fastIf(name); c.Metric = m; return c }
	one := func(i uint32) *SRMPLSConfig {
		return srLoopMap(map[string]uint32{fmt.Sprintf("192.0.2.%d/32", i): i, fmt.Sprintf("2001:db8::%d/128", i): 100 + i})
	}
	cs := isisCfg("s", "0001", "level-2-only", loopIf("lo"), cost("e1", 10), cost("e2", 10))
	cs.FastReroute = &FRRConfig{Levels: map[string]string{"level-2": "all"}, TILFA: map[string]*FRRTILFA{"level-2": {}}}
	s := n.srRouter(cs, one(1), isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "se", "10.0.1.1/24"}, isisIf{"e2", "bs", "10.0.5.1/24"})
	rs := n.rtrs[len(n.rtrs)-1]
	net := srTestNet{s,
		n.srRouter(isisCfg("e", "0002", "level-2-only", loopIf("lo"), cost("e1", 10), cost("e2", 100)), one(2), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "se", "10.0.1.2/24"}, isisIf{"e2", "ed", "10.0.2.2/24"}),
		n.srRouter(isisCfg("d", "0003", "level-2-only", loopIf("lo"), cost("e1", 100), cost("e2", 10)), one(3), isisIf{"lo", "", "192.0.2.3/32"}, isisIf{"e1", "ed", "10.0.2.3/24"}, isisIf{"e2", "dc", "10.0.3.3/24"}),
		n.srRouter(isisCfg("c", "0004", "level-2-only", loopIf("lo"), cost("e1", 10), cost("e2", 10)), one(4), isisIf{"lo", "", "192.0.2.4/32"}, isisIf{"e1", "dc", "10.0.3.4/24"}, isisIf{"e2", "cb", "10.0.4.4/24"}),
		n.srRouter(isisCfg("b", "0005", "level-2-only", loopIf("lo"), cost("e1", 10), cost("e2", 10)), one(5), isisIf{"lo", "", "192.0.2.5/32"}, isisIf{"e1", "cb", "10.0.4.5/24"}, isisIf{"e2", "bs", "10.0.5.5/24"}),
	}
	n.start()
	net.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32", "192.0.2.5/32")
	dead := []string{"10.0.1.1", "10.0.1.2"}
	r := net.repairWay(t, s, "192.0.2.2/32", "b c d e", dead...)
	if len(r.Backup.Labels) != 2 || r.Backup.Labels[0] != 16003 {
		t.Errorf("segments %v, want d's node SID and an adjacency SID", r.Backup.Labels)
	}
	net.transit(t, s, rs.rib, r.Ifindex, 16002, "192.0.2.2/32", "b c d e", dead...)
	if ps, _ := s.lfib.get(16002); len(ps) == 1 && len(ps[0].Out) != 0 {
		eventually(t, 5*time.Second, "the link is used again", func() bool {
			ps, _ := s.lfib.get(16002)
			return len(ps) == 1 && len(ps[0].Out) == 0
		})
	}
	for _, x := range rs.s.FRRStatus() {
		for _, v := range x.Routes {
			if v.Prefix == "192.0.2.2/32" && (x.TILFA != "on" || strings.Join(v.Segments, ", ") != "d, d-e" || len(v.Labels) != 2) {
				t.Errorf("status %+v", v)
			}
		}
	}
}

// OSPF, with a LAN between b, c and d: the adjacency SID over a LAN names a neighbor, the
// designated router or another one.
func TestTILFAOSPF(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	one := func(i uint32) *SRMPLSConfig { return srLoopMap(map[string]uint32{fmt.Sprintf("192.0.2.%d/32", i): i}) }
	lo := func(i int) labIf { return labIf{addr: fmt.Sprintf("192.0.2.%d/32", i), loop: true} }
	cs := OSPFConfig{}
	cs.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}, TIAreas: map[string]bool{"": true}}
	s, os := l.srRouter("s", "192.0.2.1", cs, one(1), lo(1), labIf{seg: "se", addr: "10.0.1.1/24", cost: 10}, labIf{seg: "bs", addr: "10.0.5.1/24", cost: 10})
	e, _ := l.srRouter("e", "192.0.2.2", OSPFConfig{}, one(2), lo(2), labIf{seg: "se", addr: "10.0.1.2/24", cost: 10}, labIf{seg: "lan", addr: "10.0.2.2/24", bcast: true, cost: 100})
	d, _ := l.srRouter("d", "192.0.2.3", OSPFConfig{}, one(3), lo(3), labIf{seg: "lan", addr: "10.0.2.3/24", bcast: true, cost: 100}, labIf{seg: "db", addr: "10.0.3.3/24", cost: 10})
	c, _ := l.srRouter("c", "192.0.2.4", OSPFConfig{}, one(4), lo(4), labIf{seg: "lan", addr: "10.0.2.4/24", bcast: true, cost: 300})
	b, _ := l.srRouter("b", "192.0.2.5", OSPFConfig{}, one(5), lo(5), labIf{seg: "db", addr: "10.0.3.5/24", cost: 10}, labIf{seg: "bs", addr: "10.0.5.5/24", cost: 10})
	net := srTestNet{s, e, d, c, b}
	net.mustForward(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32", "192.0.2.5/32")
	dead := []string{"10.0.1.1", "10.0.1.2"}
	r := net.repairWay(t, s, "192.0.2.2/32", "b d e", dead...)
	if len(r.Backup.Labels) != 2 {
		t.Errorf("segments %v", r.Backup.Labels)
	}
	net.transit(t, s, os.mrib, r.Ifindex, 16002, "192.0.2.2/32", "b d e", dead...)
	// off again, without a change of the paths: no neighbor is an alternate for e
	os.mu.Lock()
	cfg := *os.cfg
	os.mu.Unlock()
	cfg.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}}
	os.reconfigure(&cfg)
	eventually(t, 10*time.Second, "no repair path without TI-LFA", func() bool { r, ok := s.routes(pfx("192.0.2.2/32")); return ok && r.Backup == nil })
}

// ---------------------------------------------------------------- the RIB

// A repair path with segments in the RIB: the route itself, what resolves through it, and
// labelled transport to it, which needs the label the last router expects.
func TestTILFARIB(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	for i := 1; i <= 2; i++ {
		m.Set(&Route{Prefix: pfx(fmt.Sprintf("10.0.%d.0/24", i)), Proto: "connected", Ifindex: i})
	}
	ends := map[string]uint32{"192.0.2.2/32": 16002}
	m.SetSRLabeler(func(p netip.Prefix, nh netip.Addr) (uint32, bool) { return 16002, p == pfx("192.0.2.2/32") },
		func(p netip.Prefix, node string) (uint32, bool) {
			l, ok := ends[p.String()]
			return l, ok && node == "d"
		}, [2]bool{})
	route := func(p string) *Route {
		r := &Route{Prefix: pfx(p), Proto: "isis", Distance: 115, Metric: 10, NextHop: ip("10.0.1.2"), Ifindex: 1, repair: true}
		b := *r
		b.NextHop, b.Ifindex, b.Labels, b.end, b.Metric = ip("10.0.2.2"), 2, []uint32{16003, 24001}, "d", 130
		r.Backup = &b
		return r
	}
	m.Replace("isis", map[netip.Prefix]*Route{pfx("192.0.2.2/32"): route("192.0.2.2/32"), pfx("198.51.100.0/24"): route("198.51.100.0/24")})
	m.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "bgp", Distance: 200, NextHop: ip("192.0.2.2")})
	m.Set(&Route{Prefix: pfx("203.0.113.0/25"), Proto: "bgp", Distance: 200, NextHop: ip("198.51.100.9")})
	want := func(when string, p, dev string, labels ...uint32) {
		t.Helper()
		r, ok := fib.routes[pfx(p)]
		if !ok || !slices.Equal(r.Labels, labels) || fmt.Sprint(r.Ifindex) != dev || r.end != "" {
			t.Errorf("%s: %s is %+v, want device %s and %v", when, p, r, dev, labels)
		}
	}
	want("before", "192.0.2.2/32", "1", 16002)
	want("before", "203.0.113.0/24", "1", 16002)
	kicked := 0
	m.OnFailure(func() { kicked++ })
	if n := m.FailLink(1, true); n < 2 || kicked != 1 || !m.failures().has(ip("10.0.1.2"), 1) || m.failures().has(ip("10.0.2.2"), 2) {
		t.Errorf("%d switched, %d kicks", n, kicked)
	}
	want("repaired", "192.0.2.2/32", "2", 16003, 24001, 16002)
	want("repaired, without a SID", "198.51.100.0/24", "2", 16003, 24001)
	want("a BGP route through it", "203.0.113.0/24", "2", 16003, 24001, 16002)
	want("a BGP route through the one without a SID", "203.0.113.0/25", "2", 16003, 24001)
	if ps := m.Transport(ip("192.0.2.2")); len(ps) != 1 || !slices.Equal(ps[0].Labels, []uint32{16003, 24001, 16002}) || !m.Reaches(ip("192.0.2.2"), true) {
		t.Errorf("transport %+v", ps)
	}
	if ps := m.Transport(ip("198.51.100.9")); len(ps) != 0 || m.Reaches(ip("198.51.100.9"), true) {
		t.Errorf("a label would come out at the end of the segments: %+v", ps)
	}
	for _, f := range m.ForwardingRoutes() { // LDP
		switch f.Prefix {
		case pfx("192.0.2.2/32"):
			if len(f.Paths) != 1 || !slices.Equal(f.Paths[0].Labels, []uint32{16003, 24001, 16002}) {
				t.Errorf("LDP: %+v", f.Paths)
			}
		case pfx("198.51.100.0/24"):
			if len(f.Paths) != 1 || f.Paths[0].Ifindex != 1 || len(f.Paths[0].Labels) != 0 {
				t.Errorf("LDP, no SID: %+v", f.Paths)
			}
		}
	}
	for _, e := range m.All() {
		if e.Prefix == pfx("192.0.2.2/32") && (e.Backup == nil || !slices.Equal(e.Backup.Labels, []uint32{16003, 24001, 16002})) {
			t.Errorf("shown as %+v", e.Backup)
		}
	}
	// the destination's label changes: no SPF, no new route
	ends["192.0.2.2/32"] = 17002
	m.Relabel()
	want("another label", "192.0.2.2/32", "2", 16003, 24001, 17002)
	ends["192.0.2.2/32"] = ldpImplicitNull // d is the destination
	m.Relabel()
	want("popped before", "192.0.2.2/32", "2", 16003, 24001)
	if ps := m.Transport(ip("192.0.2.2")); len(ps) != 1 || len(ps[0].Labels) != 2 {
		t.Errorf("transport to d itself %+v", ps)
	}
	if m.FailLink(1, false); m.failures() != nil {
		t.Error("still failed")
	}
	want("back", "192.0.2.2/32", "1", 16002)
}

func TestTILFALabelTable(t *testing.T) {
	v := srTestView()
	v.Prefixes[pfx("192.0.2.3/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r3", 3, 20)}, Guard: true,
		Repair: &PathNH{Addr: ip("10.0.0.3"), Ifindex: 2, Labels: []uint32{16002, 24001}, end: srTestView().Proto + " r2"}}
	v.Prefixes[pfx("192.0.2.2/32")] = &srPrefix{Paths: via("10.0.0.2", "10.0.0.3"), Adverts: []srAdvert{srAd("r2", 2, 20)}, Guard: true}
	v.Prefixes[pfx("192.0.2.4/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r3", 4, 20)}, Guard: true,
		Repair: &PathNH{Addr: ip("10.0.0.3"), Ifindex: 2, Labels: []uint32{16002}, end: srTestView().Proto + " r4"}} // no segment routing there
	v.Prefixes[pfx("192.0.2.5/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r3", 5, 20)}, Guard: true,
		Repair: &PathNH{Addr: ip("10.0.0.3"), Ifindex: 2}} // a neighbor, no segments
	v.Prefixes[pfx("192.0.2.6/32")] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r3", 6, 20)}}
	res := srCompute(testSRParams(), []*srView{v}, nil, 1)
	dead := &failedPaths{ifs: map[int]bool{1: true}}
	after := res.repaired(dead)
	for l, want := range map[uint32][2]string{16003: {"16003", "16002/24001/16003"}, 16002: {"pop 16002", "16002"}, 16004: {"16004", "16004"}, 16005: {"16005", "pop"}, 16006: {"16006", "16006"}} {
		if got := [2]string{outText(res.lfib[l]), outText(after[l])}; got != want {
			t.Errorf("label %d: %q, want %q", l, got, want)
		}
	}
	if x := after[16003].Paths[0]; x.Ifindex != 2 {
		t.Errorf("repair %+v", x)
	}
	// one of the neighbors on a LAN is gone; both ways are gone
	if x := res.repaired(&failedPaths{nbs: map[PathKey]bool{{ip("10.0.0.2"), 1}: true}}); outText(x[16003]) != "16002/24001/16003" {
		t.Errorf("neighbor: %s", outText(x[16003]))
	}
	if x := res.repaired(&failedPaths{ifs: map[int]bool{1: true, 2: true}}); outText(x[16003]) != "16003" {
		t.Errorf("both: %s", outText(x[16003]))
	}
}

func TestMicroloopHold(t *testing.T) {
	p, q := pfx("192.0.2.2/32"), pfx("192.0.2.3/32")
	mk := func(p netip.Prefix, ifx int, metric uint32) *Route {
		return &Route{Prefix: p, Proto: "isis", NextHop: ip(fmt.Sprintf("10.0.%d.2", ifx)), Ifindex: ifx, Metric: metric, repair: true}
	}
	with := func(r, b *Route) *Route { r.Backup = b; return r }
	cost := func(_ netip.Prefix, r *Route) uint32 { return r.Metric }
	old := map[netip.Prefix]*Route{p: with(mk(p, 1, 10), mk(p, 2, 40)), q: with(mk(q, 1, 10), mk(q, 2, 50))}
	dead := &failedPaths{ifs: map[int]bool{1: true}}
	at := time.Unix(1000, 0)
	run := func(h *frrHold, d *failedPaths, delay time.Duration, qm uint32, now time.Time) string {
		next := map[netip.Prefix]*Route{p: mk(p, 2, 40), q: mk(q, 2, qm)}
		n := h.keep(delay, d, old, next, cost, now)
		return fmt.Sprint(n, next[p] == old[p], next[q] == old[q])
	}
	var h frrHold
	for _, x := range []struct {
		what  string
		dead  *failedPaths
		delay time.Duration
		qm    uint32
		after time.Duration
		want  string
	}{
		{"off", dead, 0, 50, 0, "0 false false"},
		{"nothing failed", nil, time.Second, 50, 0, "0 false false"},
		{"another link failed", &failedPaths{ifs: map[int]bool{7: true}}, time.Second, 50, 0, "0 false false"},
		{"the repair failed too", &failedPaths{ifs: map[int]bool{1: true, 2: true}}, time.Second, 50, 0, "0 false false"},
		{"both wait", dead, time.Second, 50, 0, "2 true true"},
		{"something else changed for q", dead, time.Second, 60, 500 * time.Millisecond, "1 true false"},
		{"over", dead, time.Second, 50, time.Second, "0 false false"},
	} {
		if got := run(&h, x.dead, x.delay, x.qm, at.Add(x.after)); got != x.want {
			t.Errorf("%s: %s, want %s", x.what, got, x.want)
		}
	}
	if !h.until.IsZero() {
		t.Error("the wait goes on")
	}
	if (&FRRConfig{Microloop: true}).hold() != 5*time.Second || (&FRRConfig{MicroloopDelay: 100}).hold() != 0 || (&FRRConfig{Microloop: true, MicroloopDelay: 100}).hold() != 100*time.Millisecond {
		t.Error("the configured delay")
	}
}

const tilfaConfigText = `router-id 192.0.2.1
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip router isis
 isis fast-reroute ti-lfa protection level-2 disable
interface eth1
 ip address 198.51.100.1 255.255.255.0
 ip ospf 1 area 0.0.0.0
 ip ospf fast-reroute per-prefix ti-lfa disable
router ospf 1
 fast-reroute per-prefix enable prefix-priority low
 fast-reroute per-prefix ti-lfa
 fast-reroute per-prefix ti-lfa area 0.0.0.1 disable
 fast-reroute per-prefix ti-lfa area 0.0.0.2
 microloop avoidance protected
 microloop avoidance rib-update-delay 2000
ipv6 router ospf 1
 microloop avoidance protected
router isis
 net 49.0001.0000.0000.0001.00
 fast-reroute per-prefix level-2 all
 fast-reroute ti-lfa level-1
 fast-reroute ti-lfa level-2 maximum-metric 500
 microloop avoidance protected
`

func TestTILFAConfig(t *testing.T) {
	c := mustIOS(t, tilfaConfigText)
	text := renderIOS(c)
	for _, l := range strings.Split(tilfaConfigText, "\n") {
		if (strings.Contains(l, "ti-lfa") || strings.Contains(l, "microloop")) && !strings.Contains(text, l+"\n") {
			t.Errorf("%q is not in\n%s", l, text)
		}
	}
	if again := renderIOS(mustIOS(t, text)); again != text {
		t.Error("the round trip changes the configuration")
	}
	f := c.OSPF.FastReroute
	if !f.tiArea(0) || f.tiArea(1) || !f.tiArea(2) || (*FRRConfig)(nil).tiArea(0) {
		t.Errorf("areas %v", f.TIAreas)
	}
	if _, err := parseIOS(strings.Replace(tilfaConfigText, "ipv6 router ospf 1\n", "ipv6 router ospf 1\n fast-reroute per-prefix ti-lfa\n", 1)); err == nil {
		t.Error("TI-LFA for OSPFv3, which has no SIDs")
	}
}

func TestTILFAShow(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/fast-reroute": []FRRStatus{{Protocol: "isis", Level: 2, Enabled: true, TILFA: "on", Routes: []lfaView{
		{Prefix: "192.0.2.2/32", Area: "level-2", Metric: 10, Via: []lfaHop{{ip("10.0.1.2"), "eth1"}}, Repair: &lfaHop{ip("10.0.2.2"), "eth2"},
			RepairVia: "b", RMetric: 130, Labels: []uint32{16003, 24001, 16002}, Segments: []string{"d", "d-e"}, Attrs: []string{"interface-disjoint"}}}},
		{Protocol: "isis", Level: 1, Enabled: true, TILFA: "segment routing is not running for this protocol"}}})
	wantLines(t, cliRun(t, c, out, "show isis fast-reroute"), "repair path via 10.0.2.2, eth2, label 16003/24001/16002, router b, metric 130",
		"TI-LFA segments: d, d-e", "TI-LFA is configured but not used: segment routing is not running")
	wantLines(t, cliRun(t, c, out, "show isis fast-reroute prefix-summary"), "With segments")
}

// TestMicroloopFarEnd: the router at the other end of a link says that it is gone while the
// adjacency still stands here. The routes go to their repair path and wait there.
func TestMicroloopFarEnd(t *testing.T) {
	k, other := PathKey{ip("10.0.1.2"), 1}, PathKey{ip("10.0.2.2"), 2}
	m := newMainRIB(nil)
	var h frrHold
	at := time.Unix(1000, 0)
	for _, x := range []struct {
		what  string
		delay time.Duration
		now   map[PathKey]bool
		dead  bool
	}{
		{"starting", time.Second, map[PathKey]bool{k: false, other: true}, false},
		{"both list the link", time.Second, map[PathKey]bool{k: true, other: true}, false},
		{"left out", time.Second, map[PathKey]bool{k: false, other: true}, true},
		{"still", time.Second, map[PathKey]bool{k: false, other: true}, true},
		{"back", time.Second, map[PathKey]bool{k: true, other: true}, false},
		{"without the delay", 0, map[PathKey]bool{k: false, other: true}, false},
		{"listed again", time.Second, map[PathKey]bool{k: true, other: true}, false},
		{"left out again", time.Second, map[PathKey]bool{k: false, other: true}, true},
		{"the feature goes away: the failure stays", 0, map[PathKey]bool{k: false, other: true}, true},
		{"until the link is back", 0, map[PathKey]bool{k: true, other: true}, false},
		{"left out once more", time.Second, map[PathKey]bool{k: false, other: true}, true},
		{"the adjacency ends: it says when the neighbor is back", time.Second, map[PathKey]bool{other: true}, true},
		{"up again, not listed yet", time.Second, map[PathKey]bool{k: false, other: true}, true},
	} {
		h.farEnd(x.delay, m, x.now, at)
		f := m.failures()
		if got := f.has(k.Addr, k.Ifindex); got != x.dead || f.has(other.Addr, other.Ifindex) {
			t.Errorf("%s: failed %v, want %v", x.what, got, x.dead)
		}
	}
}

// TestMicroloopAdjacencyEnds: an adjacency that ends for a reason that neither BFD nor the
// link has told is a failure too, but not for ever.
func TestMicroloopAdjacencyEnds(t *testing.T) {
	k := PathKey{ip("10.0.1.2"), 1}
	at := time.Unix(1000, 0)
	up, gone := map[PathKey]bool{k: true}, map[PathKey]bool{}
	start := func(delay time.Duration) (*MainRIB, *frrHold) {
		m, h := newMainRIB(nil), &frrHold{}
		h.farEnd(delay, m, map[PathKey]bool{k: false}, at)
		h.farEnd(delay, m, up, at)
		return m, h
	}
	dead := func(m *MainRIB) bool { return m.failures().has(k.Addr, k.Ifindex) }

	m, h := start(time.Second)
	h.farEnd(time.Second, m, gone, at)
	if !dead(m) {
		t.Error("the end of the adjacency is no failure")
	}
	h.farEnd(time.Second, m, gone, at.Add(time.Second)) // another SPF run changes nothing
	h.until = at.Add(3 * time.Second)
	h.release(m, at.Add(2500*time.Millisecond))
	if !dead(m) {
		t.Error("released while routes still wait on their repair paths")
	}
	h.until = time.Time{}
	h.release(m, at.Add(1500*time.Millisecond))
	if !dead(m) {
		t.Error("released too early")
	}
	h.release(m, at.Add(2*time.Second))
	if dead(m) || len(h.ended) > 0 {
		t.Error("never released")
	}

	// back before that: a failure that BFD reports afterwards is BFD's
	m, h = start(time.Second)
	h.farEnd(time.Second, m, gone, at)
	m.FailNeighbor(k.Ifindex, k.Addr, false) // the adjacency is up
	h.farEnd(time.Second, m, up, at.Add(time.Second))
	m.FailNeighbor(k.Ifindex, k.Addr, true)
	h.farEnd(time.Second, m, gone, at.Add(time.Second))
	h.release(m, at.Add(time.Minute))
	if !dead(m) {
		t.Error("BFD's failure was taken back")
	}

	m, h = start(0)
	h.farEnd(0, m, gone, at)
	if dead(m) {
		t.Error("a failure without microloop avoidance")
	}
}

// TestMicroloopReExchangeOSPF: the databases are exchanged again, and the link is not in the
// shortest paths meanwhile. The route stays where it is, on its repair path.
func TestMicroloopReExchangeOSPF(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	c := OSPFConfig{}
	c.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}, Microloop: true, MicroloopDelay: 60000}
	s := l.router("s", "192.0.2.1", c, labIf{seg: "se", addr: "10.0.1.1/24", cost: 10}, labIf{seg: "sb", addr: "10.0.2.1/24", cost: 10})
	l.router("e", "192.0.2.2", OSPFConfig{}, labIf{seg: "se", addr: "10.0.1.2/24", cost: 10}, labIf{seg: "be", addr: "10.0.3.2/24", cost: 10}, labIf{addr: "192.0.2.2/32", loop: true})
	l.router("b", "192.0.2.3", OSPFConfig{}, labIf{seg: "sb", addr: "10.0.2.3/24", cost: 10}, labIf{seg: "be", addr: "10.0.3.3/24", cost: 10})
	p := pfx("192.0.2.2/32")
	testConnected(s.mrib, "10.0.2.0/24")
	k := PathKey{ip("10.0.1.2"), 10}
	eventually(t, 30*time.Second, "a repair path", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.routes[p]
		return r != nil && r.Ifindex == 10 && r.Backup != nil && s.hold.listed[k]
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.routes[p]
	for _, i := range s.ifaces {
		for _, n := range i.nbrs {
			if n.addr == k.Addr {
				s.startExStart(n)
			}
		}
	}
	check := func(when string) {
		s.spf()
		if s.routes[p] != was || !s.mrib.BackupActive(p) || s.hold.until.IsZero() || s.hold.ended[k].IsZero() {
			t.Errorf("%s: the route did not stay on its repair path: %+v", when, s.routes[p])
		}
	}
	check("before our link state is out")
	time.Sleep(minLSInterval + 50*time.Millisecond)
	s.originateAll()
	check("after it")
	if _, links := decodeRouterLSA(s.findLSA(0, lsaRouter, s.rid).body()); slices.ContainsFunc(links, func(x routerLink) bool { return x.Type == linkP2P && x.ID == addrToU32(ip("192.0.2.2")) }) {
		t.Error("our link state still has the link")
	}
}

// farEndFails takes the link away at the other end only, and checks what the router here
// does with its route p over interface was: first the repair, then the path through b.
func farEndFails(t *testing.T, m *MainRIB, route func() (Route, bool), p netip.Prefix, fail func()) {
	t.Helper()
	testConnected(m, "10.0.1.0/24")
	testConnected(m, "10.0.2.0/24")
	// when the RIB heard of it: a look every 2 ms can miss the wait on a busy machine. An
	// adjacency that comes up may start again once, and is back a second later.
	var failed atomic.Int64
	m.OnFailure(func() {
		if m.failures() == nil {
			failed.Store(0)
		} else {
			failed.CompareAndSwap(0, time.Now().UnixNano())
		}
	})
	var was Route
	var since time.Time
	eventually(t, 30*time.Second, "a repair path, and rest", func() bool {
		r, ok := route()
		if !ok || r.Backup == nil || failed.Load() != 0 || r.Ifindex != was.Ifindex {
			was, since = r, time.Now()
			return false
		}
		return time.Since(since) > 1500*time.Millisecond
	})
	before, _ := route()
	fail()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		r, ok := route()
		switch {
		case !ok:
			t.Fatal("the route is gone")
		case r.Ifindex != was.Ifindex:
			if failed.Load() == 0 {
				t.Fatalf("the route went to the new path without its repair path and the wait: was %+v, backup %+v, now %+v", before, before.Backup, r)
			}
			if d := time.Since(time.Unix(0, failed.Load())); d < 700*time.Millisecond {
				t.Fatalf("the wait was %v, want 1 s: was %+v, backup %+v, now %+v", d, before, before.Backup, r)
			}
			return
		case failed.Load() != 0 && !m.BackupActive(p):
			// the wait may have ended between the two looks
			if r, _ := route(); r.Ifindex == was.Ifindex && !m.BackupActive(p) {
				t.Fatal("the failed route is not on its repair path")
			}
		}
	}
	t.Fatal("the route never went to the new path")
}

func TestMicroloopFarEndOSPF(t *testing.T) {
	t.Parallel()
	for _, bcast := range []bool{false, true} {
		t.Run(map[bool]string{false: "point-to-point", true: "broadcast"}[bcast], func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			c := OSPFConfig{}
			c.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}, Microloop: true, MicroloopDelay: 1000}
			s := l.router("s", "192.0.2.1", c, labIf{seg: "se", addr: "10.0.1.1/24", cost: 10, bcast: bcast}, labIf{seg: "sb", addr: "10.0.2.1/24", cost: 10})
			l.router("e", "192.0.2.2", OSPFConfig{}, labIf{seg: "se", addr: "10.0.1.2/24", cost: 10, bcast: bcast}, labIf{seg: "be", addr: "10.0.3.2/24", cost: 10}, labIf{addr: "192.0.2.2/32", loop: true})
			l.router("b", "192.0.2.3", OSPFConfig{}, labIf{seg: "sb", addr: "10.0.2.3/24", cost: 10}, labIf{seg: "be", addr: "10.0.3.3/24", cost: 10})
			p := pfx("192.0.2.2/32")
			farEndFails(t, s.mrib, func() (Route, bool) {
				r, ok := s.route(p.String())
				if !ok {
					return Route{}, false
				}
				return *r, true
			}, p, func() { l.setDown("e-a", true) })
		})
	}
}

// TestMicroloopFarEndDR: the designated router's network LSA goes before its router LSA
// changes, and an SPF run between the two already takes the routes elsewhere.
func TestMicroloopFarEndDR(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	c := OSPFConfig{}
	c.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}, Microloop: true, MicroloopDelay: 60000}
	s := l.router("s", "192.0.2.1", c, labIf{seg: "se", addr: "10.0.1.1/24", cost: 10, bcast: true}, labIf{seg: "sb", addr: "10.0.2.1/24", cost: 10})
	l.router("e", "192.0.2.2", OSPFConfig{}, labIf{seg: "se", addr: "10.0.1.2/24", cost: 10, bcast: true}, labIf{seg: "be", addr: "10.0.3.2/24", cost: 10}, labIf{addr: "192.0.2.2/32", loop: true})
	l.router("b", "192.0.2.3", OSPFConfig{}, labIf{seg: "sb", addr: "10.0.2.3/24", cost: 10}, labIf{seg: "be", addr: "10.0.3.3/24", cost: 10})
	p := pfx("192.0.2.2/32")
	testConnected(s.mrib, "10.0.2.0/24")
	eventually(t, 30*time.Second, "a repair path", func() bool { r, ok := s.route(p.String()); return ok && r.Backup != nil })
	time.Sleep(300 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.routes[p]
	n := 0
	for k := range s.lsdb {
		if k.Type == lsaNetwork {
			delete(s.lsdb, k)
			n++
		}
	}
	s.spf()
	if n == 0 || s.routes[p] != was || !s.mrib.BackupActive(p) || s.hold.until.IsZero() {
		t.Errorf("%d network LSAs; the route did not stay on its repair path: %+v", n, s.routes[p])
	}
}

func TestMicroloopFarEndOSPF6(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	c := OSPF6Config{}
	c.FastReroute = &FRRConfig{Areas: map[string]string{"": "low"}, Microloop: true, MicroloopDelay: 1000}
	s := l.router("s", "192.0.2.1", c, labIf6{seg: "se", ll: "fe80::1:1", cost: 10}, labIf6{seg: "sb", ll: "fe80::2:1", cost: 10})
	l.router("e", "192.0.2.2", OSPF6Config{}, labIf6{seg: "se", ll: "fe80::1:2", cost: 10}, labIf6{seg: "be", ll: "fe80::3:2", cost: 10}, labIf6{addr: "2001:db8::2/128", loop: true})
	l.router("b", "192.0.2.3", OSPF6Config{}, labIf6{seg: "sb", ll: "fe80::2:3", cost: 10}, labIf6{seg: "be", ll: "fe80::3:3", cost: 10})
	p := pfx("2001:db8::2/128")
	farEndFails(t, s.mrib, func() (Route, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r := s.routes[p]; r != nil {
			return *r, true
		}
		return Route{}, false
	}, p, func() { l.setDown("e-a", true) })
}

func TestMicroloopFarEndISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	cost := func(name string) ISISIfaceConf { c := fastIf(name); c.Metric = 10; return c }
	cs := isisCfg("s", "0001", "level-2-only", cost("e1"), cost("e2"))
	cs.FastReroute = &FRRConfig{Levels: map[string]string{"level-2": "all"}, Microloop: true, MicroloopDelay: 1000}
	s := n.router(cs, isisIf{"e1", "se", "10.0.1.1/24"}, isisIf{"e2", "sb", "10.0.2.1/24"})
	e := n.router(isisCfg("e", "0002", "level-2-only", loopIf("lo"), cost("e1"), cost("e2")), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "se", "10.0.1.2/24"}, isisIf{"e2", "be", "10.0.3.2/24"})
	n.router(isisCfg("b", "0003", "level-2-only", cost("e1"), cost("e2")), isisIf{"e1", "sb", "10.0.2.3/24"}, isisIf{"e2", "be", "10.0.3.3/24"})
	var gone atomic.Bool
	real := e.s.resolve
	e.s.resolve = func(name, vrf string) (*ifaceInfo, error) {
		if gone.Load() && name == "e1" {
			return nil, errors.New("no such interface")
		}
		return real(name, vrf)
	}
	n.start()
	p := pfx("192.0.2.2/32")
	farEndFails(t, s.rib, func() (Route, bool) {
		s.s.mu.Lock()
		defer s.s.mu.Unlock()
		if r := s.s.installed[p]; r != nil {
			return *r, true
		}
		return Route{}, false
	}, p, func() { gone.Store(true) })
}

// TestTILFAVPP: the repair with its label stack in VPP, for routes and for labelled packets.
func TestTILFAVPP(t *testing.T) {
	d, f, log := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(&vppTeeFIB{inner: orderFIB{log}, dp: d, table: 0})
	p := pfx("192.0.2.2/32")
	m.SetSRLabeler(func(q netip.Prefix, _ netip.Addr) (uint32, bool) { return 16002, q == p },
		func(q netip.Prefix, _ string) (uint32, bool) { return 16002, q == p }, [2]bool{})
	r := &Route{Prefix: p, Proto: "isis", Distance: 115, Metric: 10, NextHop: ip("10.1.0.2"), Ifindex: 5, repair: true}
	b := *r
	b.NextHop, b.Ifindex, b.Labels, b.end, b.Metric = ip("10.2.0.2"), 6, []uint32{16003, 24001}, "d", 130
	r.Backup = &b
	want := func(when string, sw uint32, labels ...uint32) {
		t.Helper()
		d.sync()
		if x := f.route(0, p.String()); x == nil || len(x.Paths) != 1 || x.Paths[0].SwIfIndex != sw || !slices.Equal(x.Paths[0].Labels, labels) {
			t.Errorf("%s: %+v, want interface %d and %v", when, x, sw, labels)
		}
	}
	m.Replace("isis", map[netip.Prefix]*Route{p: r})
	want("before", 1, 16002)
	m.FailLink(5, true)
	want("repaired", 2, 16003, 24001, 16002)
	m.FailLink(5, false)
	want("back", 1, 16002)

	ws, why := vppLabelRoutes(&mplsFwdEntry{Label: 16002, Paths: []lfibPath{{NextHop: ip("10.2.0.2"), Ifindex: 6, Out: []uint32{16003, 24001, 16002}}}},
		func(int) (string, bool) { return "eth2", true })
	if why != "" || len(ws) != 2 || !slices.Equal(ws[0].Paths[0].Labels, []uint32{16003, 24001, 16002}) || !slices.Equal(ws[1].Paths[0].Labels, []uint32{16003, 24001, 16002}) {
		t.Errorf("labelled packets: %+v %q", ws, why)
	}
}
