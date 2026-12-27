package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A network of bare DUAL engines. Messages take a random time but stay in order per
// direction of a link, as over the reliable transport. After every single message the
// successors of all routers are checked for loops, and once nothing is under way, every
// distance is compared with a shortest path calculation.

type dualMsg struct {
	kind int
	p    netip.Prefix
	dist uint64
	ext  bool
	inf  bool
}

type dualLink struct {
	a, b    int // routers
	cost    [2]uint64
	up      bool
	to      [2][]dualMsg // under way to a, to b
	horizon bool         // split horizon with poison
}

type dualNode struct {
	id   int
	d    *dual
	name string
	sent map[int]map[netip.Prefix]dualMsg // per link: what the other end believes
}

type dualNet struct {
	t     *testing.T
	rng   *rand.Rand
	nodes []*dualNode
	links []*dualLink
	local map[int]map[netip.Prefix]uint64 // what each router originates
	max   int
}

func linkPeer(l int) ePeer { return ePeer{If: fmt.Sprint(l), Addr: ip("10.0.0.1")} }

func newDualNet(t *testing.T, seed int64, n int) *dualNet {
	w := &dualNet{t: t, rng: rand.New(rand.NewSource(seed)), local: map[int]map[netip.Prefix]uint64{}}
	for i := range n {
		nd := &dualNode{id: i, sent: map[int]map[netip.Prefix]dualMsg{}}
		nd.d = newDual(func() (out []ePeer) {
			for k, l := range w.links {
				if l.up && (l.a == i || l.b == i) {
					out = append(out, linkPeer(k))
				}
			}
			return
		}, func() time.Time { return time.Unix(0, 0) })
		w.nodes = append(w.nodes, nd)
		w.local[i] = map[netip.Prefix]uint64{}
	}
	return w
}

func (w *dualNet) other(k, n int) (int, int) { // the far router, and the direction toward it
	if w.links[k].a == n {
		return w.links[k].b, 1
	}
	return w.links[k].a, 0
}

func (w *dualNet) path(k, n int, m dualMsg) *ePath {
	if m.inf {
		return nil
	}
	c := w.links[k].cost[0]
	if w.links[k].b == n {
		c = w.links[k].cost[1]
	}
	h := &ePath{rd: m.dist, dist: m.dist + c}
	h.rt.Vec.Delay = m.dist &^ eigrpExternal
	return h
}

// told is what router n tells the other end of link k about p now.
func (w *dualNet) told(n, k int, p netip.Prefix) dualMsg {
	e := w.nodes[n].d.dests[p]
	if e == nil || e.dist >= eigrpInfDist || w.links[k].horizon && e.succ == linkPeer(k) {
		return dualMsg{p: p, inf: true}
	}
	return dualMsg{p: p, dist: e.dist}
}

func (w *dualNet) post(n, k, kind int, p netip.Prefix) {
	m := w.told(n, k, p)
	nd := w.nodes[n]
	if nd.sent[k] == nil {
		nd.sent[k] = map[netip.Prefix]dualMsg{}
	}
	was, had := nd.sent[k][p]
	if kind == dualUpdate && (was == m || !had && m.inf) {
		return
	}
	nd.sent[k][p] = m
	m.kind = kind
	_, dir := w.other(k, n)
	w.links[k].to[dir] = append(w.links[k].to[dir], m)
}

func (w *dualNet) flush(n int) {
	nd := w.nodes[n]
	d := nd.d
	linkOf := func(q eQuery) int { return atoi(q.to.If) }
	for _, q := range d.queries {
		w.post(n, linkOf(q), dualQuery, q.p)
	}
	for _, q := range d.replies {
		w.post(n, linkOf(q), dualReply, q.p)
	}
	for p := range d.dirty {
		if e := d.dests[p]; e != nil && e.active {
			continue
		}
		for k, l := range w.links {
			if l.up && (l.a == n || l.b == n) {
				w.post(n, k, dualUpdate, p)
			}
		}
	}
	d.queries, d.replies = nil, nil
	clear(d.dirty)
}

func (w *dualNet) setLink(k int, up bool) {
	l := w.links[k]
	if l.up == up {
		return
	}
	l.up, l.to = up, [2][]dualMsg{}
	for _, n := range []int{l.a, l.b} {
		delete(w.nodes[n].sent, k)
		if !up {
			w.nodes[n].d.peerDown(linkPeer(k))
		}
	}
	for _, n := range []int{l.a, l.b} {
		w.flush(n)
		if up {
			for p, e := range w.nodes[n].d.dests {
				if !e.active {
					w.post(n, k, dualUpdate, p)
				}
			}
		}
	}
}

func (w *dualNet) setCost(k, end int, c uint64) {
	l := w.links[k]
	l.cost[end] = c
	n := []int{l.a, l.b}[end]
	for p, e := range w.nodes[n].d.dests {
		if h := e.paths[linkPeer(k)]; h != nil {
			w.nodes[n].d.event(dualUpdate, linkPeer(k), p, &ePath{rd: h.rd, dist: h.rd + c, rt: h.rt})
		}
	}
	w.flush(n)
}

func (w *dualNet) originate(n int, p netip.Prefix, dist uint64) { // eigrpInfDist: no more
	delete(w.local[n], p)
	if dist < eigrpInfDist {
		w.local[n][p] = dist
	}
	w.nodes[n].d.event(dualUpdate, ePeer{}, p, &ePath{dist: dist, kind: "connected"})
	w.flush(n)
}

// step delivers one message on a random link; false when none is under way.
func (w *dualNet) step() bool {
	var busy [][2]int
	for k, l := range w.links {
		for dir := range l.to {
			if len(l.to[dir]) > 0 {
				busy = append(busy, [2]int{k, dir})
			}
		}
	}
	if len(busy) == 0 {
		return false
	}
	c := busy[w.rng.Intn(len(busy))]
	l := w.links[c[0]]
	m := l.to[c[1]][0]
	l.to[c[1]] = l.to[c[1]][1:]
	n := []int{l.a, l.b}[c[1]]
	w.nodes[n].d.event(m.kind, linkPeer(c[0]), m.p, w.path(c[0], n, m))
	w.flush(n)
	return true
}

// loops follows every way that may carry traffic, also with a variance of 4.
func (w *dualNet) loops(p netip.Prefix) {
	state := make([]int, len(w.nodes))
	var walk func(n int, trail []int)
	walk = func(n int, trail []int) {
		if state[n] == 2 {
			return
		}
		if state[n] == 1 {
			w.t.Fatalf("%s: loop %v", p, append(trail, n))
		}
		state[n] = 1
		if e := w.nodes[n].d.dests[p]; e != nil {
			for _, k := range e.feasible(4, 8) {
				if k.Addr.IsValid() {
					far, _ := w.other(atoi(k.If), n)
					walk(far, append(trail, n))
				}
			}
		}
		state[n] = 2
	}
	for n := range w.nodes {
		walk(n, nil)
	}
}

// settle runs until nothing is under way and compares with the shortest paths.
func (w *dualNet) settle(prefixes []netip.Prefix) {
	n := 0
	for ; w.step(); n++ {
		for _, p := range prefixes {
			w.loops(p)
		}
		if n > 400000 {
			w.t.Fatal("does not settle")
		}
	}
	w.max = max(w.max, n)
	for _, p := range prefixes {
		best := make([]uint64, len(w.nodes))
		for i := range best {
			best[i] = eigrpInfDist
			if d, ok := w.local[i][p]; ok {
				best[i] = d
			}
		}
		for range w.nodes { // Bellman-Ford
			for _, l := range w.links {
				if l.up {
					best[l.a] = min(best[l.a], best[l.b]+l.cost[0])
					best[l.b] = min(best[l.b], best[l.a]+l.cost[1])
				}
			}
		}
		for i, nd := range w.nodes {
			e := nd.d.dests[p]
			got := uint64(eigrpInfDist)
			if e != nil {
				got = e.dist
				if e.active {
					w.t.Fatalf("router %d: %s is stuck in active, waiting for %v", i, p, e.waiting)
				}
				if e.fd > e.dist && e.dist < eigrpInfDist {
					w.t.Fatalf("router %d: fd %d above the distance %d", i, e.fd, e.dist)
				}
			}
			if got != min(best[i], eigrpInfDist) {
				w.t.Fatalf("router %d: %s at distance %d, the shortest is %d", i, p, got, best[i])
			}
		}
	}
}

func TestDUALRandomNetworks(t *testing.T) {
	t.Parallel()
	seeds := 150
	if testing.Short() {
		seeds = 20
	}
	most := 0
	for seed := range int64(seeds) {
		rng := rand.New(rand.NewSource(seed))
		n := 3 + rng.Intn(10)
		w := newDualNet(t, seed, n)
		cost := func() uint64 { return uint64(1 + rng.Intn(20)) }
		for i := 1; i < n; i++ {
			w.links = append(w.links, &dualLink{a: rng.Intn(i), b: i, cost: [2]uint64{cost(), cost()}, horizon: rng.Intn(3) > 0})
		}
		for range rng.Intn(2 * n) {
			a, b := rng.Intn(n), rng.Intn(n)
			if a != b {
				w.links = append(w.links, &dualLink{a: a, b: b, cost: [2]uint64{cost(), cost()}, horizon: rng.Intn(3) > 0})
			}
		}
		prefixes := []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.2.0.0/16")}
		w.originate(0, prefixes[0], 1)
		w.originate(rng.Intn(n), prefixes[1], 3)
		w.originate(rng.Intn(n), prefixes[1], eigrpExternal|2) // and once more, external
		for k := range w.links {
			w.setLink(k, true)
		}
		w.settle(prefixes)
		for range 12 {
			for range 1 + rng.Intn(4) { // several changes at once, some while DUAL is at work
				switch k := rng.Intn(len(w.links)); rng.Intn(7) {
				case 0, 1, 2:
					w.setLink(k, !w.links[k].up)
				case 3, 4, 5:
					w.setCost(k, rng.Intn(2), cost()*uint64(1+rng.Intn(3)))
				case 6:
					i, p := rng.Intn(n), prefixes[rng.Intn(2)]
					d := []uint64{eigrpInfDist, uint64(1 + rng.Intn(5)), eigrpExternal | uint64(1+rng.Intn(5))}[rng.Intn(3)]
					w.originate(i, p, d)
				}
				for range rng.Intn(3 * n) {
					if !w.step() {
						break
					}
					w.loops(prefixes[0])
					w.loops(prefixes[1])
				}
			}
			w.settle(prefixes)
		}
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
		most = max(most, w.max)
	}
	t.Logf("%d networks, at most %d messages after a change", seeds, most)
}

// One change after another in a square: which of them need a diffusing computation.
func TestDUALStateMachine(t *testing.T) {
	d := newDual(func() []ePeer { return []ePeer{linkPeer(1), linkPeer(2), linkPeer(3)} }, time.Now)
	p := pfx("10.0.0.0/8")
	via := func(rd, cost uint64) *ePath { return &ePath{rd: rd, dist: rd + cost} }
	take := func() (q, r []string) {
		for _, x := range d.queries {
			q = append(q, x.to.If)
		}
		for _, x := range d.replies {
			r = append(r, x.to.If)
		}
		d.queries, d.replies = nil, nil
		return
	}
	d.event(dualUpdate, linkPeer(1), p, via(10, 5))
	d.event(dualUpdate, linkPeer(2), p, via(12, 8)) // feasible: 12 < 15
	d.event(dualUpdate, linkPeer(3), p, via(16, 1)) // not feasible
	e := d.dests[p]
	if e.succ != linkPeer(1) || e.dist != 15 || e.fd != 15 || !slices.Equal(e.feasible(2, 8), []ePeer{linkPeer(1), linkPeer(2)}) {
		t.Fatalf("successor %+v", e)
	}
	// the successor goes: 3 is the shortest now (17) and not feasible, so the route goes active
	d.event(dualUpdate, linkPeer(1), p, nil)
	if q, _ := take(); !e.active || len(q) != 3 || e.dist != eigrpInfDist {
		t.Fatalf("active %v, queries %v", e.active, q)
	}
	d.event(dualQuery, linkPeer(2), p, via(12, 8)) // no successor asks: an answer at once
	if _, r := take(); !slices.Equal(r, []string{"2"}) {
		t.Errorf("replies %v", r)
	}
	d.event(dualReply, linkPeer(1), p, nil)
	d.event(dualReply, linkPeer(2), p, via(12, 8))
	if !e.active {
		t.Error("passive before the last reply")
	}
	d.event(dualReply, linkPeer(3), p, via(16, 1))
	if e.active || e.succ != linkPeer(3) || e.fd != 17 {
		t.Errorf("after the replies: %+v", e)
	}
	// the successor's query: active, and its answer waits for the end
	d.event(dualUpdate, linkPeer(2), p, via(30, 1))
	take()
	d.event(dualQuery, linkPeer(3), p, nil)
	if q, r := take(); !e.active || len(q) != 2 || len(r) != 0 {
		t.Errorf("queries %v replies %v", q, r)
	}
	d.event(dualReply, linkPeer(1), p, nil)
	d.event(dualReply, linkPeer(2), p, via(30, 1))
	if _, r := take(); e.active || !slices.Equal(r, []string{"3"}) || e.dist != 31 {
		t.Errorf("replies %v, %+v", r, e)
	}
	d.event(dualQuery, linkPeer(1), pfx("11.0.0.0/8"), nil) // unknown: answered, not kept
	if _, r := take(); len(r) != 1 || len(d.dests) != 1 {
		t.Errorf("unknown destination: %v", r)
	}
}

// TestDUALSuccessorReturns: the successor's adjacency is lost, the route goes active, and
// the neighbor comes back and asks before the others have replied. It gets its answer at once;
// to let it wait closed a ring of routers that all waited for each other.
func TestDUALSuccessorReturns(t *testing.T) {
	p, k, x := pfx("10.9.0.0/16"), ePeer{"eth0", ip("10.0.0.2")}, ePeer{"eth1", ip("10.1.0.2")}
	up := []ePeer{k, x}
	d := newDual(func() []ePeer { return up }, time.Now)
	d.event(dualUpdate, k, p, &ePath{rd: 10, dist: 20})
	if e := d.dests[p]; e.active || e.succ != k {
		t.Fatalf("%+v", e)
	}
	up = []ePeer{x}
	d.peerDown(k)
	if e := d.dests[p]; !e.active || e.waiting[x] == nil {
		t.Fatalf("not active: %+v", e)
	}
	up = []ePeer{k, x}
	d.event(dualQuery, k, p, nil)
	if want := []eQuery{{k, p}}; !slices.Equal(d.replies, want) || len(d.dests[p].owed) > 0 {
		t.Errorf("replies %v, owed %v", d.replies, d.dests[p].owed)
	}
	d.event(dualReply, x, p, nil)
	if e := d.dests[p]; e != nil && e.active {
		t.Errorf("still active: %+v", e)
	}
}
