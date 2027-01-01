package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"
)

// Babel through a live upgrade (babel_live.go).

// replace puts another process in the place of n's, which is away for the time gap. The
// kernel keeps the routes meanwhile.
func (n *babelNode) replace(gap time.Duration) {
	w := n.net
	l := liveRaw(w.t, n.handOver())
	w.run(gap)
	n.rib = newMainRIB(nil)
	n.startWith(l)
}

func (n *babelNode) routes() map[string]string {
	out := map[string]string{}
	for p := range n.table {
		if r, ok := n.rib.selectedExact(p); ok {
			out[p.String()] = fmt.Sprint(r.Type, r.NextHop, r.Ifindex, " ", r.Metric)
		}
	}
	return out
}

// Neighbors notice nothing: the same adjacencies and routes, no request for a sequence number;
// the new process has the same routes at once.
func TestLiveBabelUnnoticed(t *testing.T) {
	w := newBabelNet(t, 7)
	a, b, c, d := w.node(), w.node(), w.node(), w.node()
	w.wire(nil, a, b)
	bc := w.wire(nil, b, c)
	w.wire(babelCostOf(500), a, d)
	w.wire(babelCostOf(500), d, c)
	w.startAll()
	w.run(time.Minute)
	w.want("before")
	before := map[*babelNode]map[string]string{}
	since := map[*babelNbr]bool{}
	for _, n := range w.nodes {
		before[n] = n.routes()
		for _, i := range n.Babel.ifs {
			for _, x := range i.nbrs {
				since[x] = true
			}
		}
	}
	asked := map[*babelNode]uint64{a: a.stats.SeqnoRequests, c: c.stats.SeqnoRequests, d: d.stats.SeqnoRequests}
	id, seqno := b.id, b.seqno
	for round := range 2 { // a second upgrade, before the first one has settled
		b.late = 2 * round
		b.replace(2 * time.Second)
		if got := b.routes(); !maps.Equal(got, before[b]) {
			t.Errorf("round %d: the routes at once: %v\nwant %v", round, got, before[b])
		}
		if b.quiet || b.id != id || b.seqno != seqno || len(b.src) == 0 {
			t.Errorf("round %d: begins anew: quiet %v, id %v, seqno %d, %d sources", round, b.quiet, b.id, b.seqno, len(b.src))
		}
		w.run(3 * time.Second)
		for _, i := range b.Babel.ifs { // Hellos every 4 s: one or two came while nobody listened
			for _, x := range i.nbrs {
				if x.cost != 96 {
					t.Errorf("round %d: the link to %s costs %d", round, x.addr, x.cost)
				}
			}
		}
	}
	switches := a.stats.Switches + c.stats.Switches + d.stats.Switches
	w.run(5 * time.Minute)
	w.want("after")
	for _, n := range w.nodes {
		if got := n.routes(); !maps.Equal(got, before[n]) {
			t.Errorf("%s: %v\nwant %v", n.name, got, before[n])
		}
		if n.stats.SeqnoRequests > asked[n] {
			t.Errorf("%s asked for a sequence number", n.name)
		}
		for _, i := range n.Babel.ifs {
			for _, x := range i.nbrs {
				if n != b && !since[x] {
					t.Errorf("%s has lost its neighbor on %s", n.name, i.Name)
				}
			}
		}
	}
	if got := a.stats.Switches + c.stats.Switches + d.stats.Switches; got != switches {
		t.Errorf("%d route changes", got-switches)
	}
	if b.live != nil {
		t.Error("the takeover never ends")
	}
	bc.up = false
	w.run(30 * time.Second)
	w.want("after a failure")
}

// The counters of authenticated packets go on: no neighbor has to be challenged again.
func TestLiveBabelAuthenticated(t *testing.T) {
	setKeyChains([]KeyChain{{Name: "BABEL-LIVE", Keys: []KeyChainKey{{ID: 1, KeyString: "secret"}}}})
	defer setKeyChains(nil)
	w := newBabelNet(t, 8)
	a, b := w.node(), w.node()
	l := w.wire(func(i *BabelIface) { i.KeyChain = "BABEL-LIVE" }, a, b)
	w.startAll()
	w.run(30 * time.Second)
	w.want("before")
	challenges := 0
	w.tap = func(_ *babelWire, from *babelNode, p []byte) {
		if m, err := parseBabel(p, from.Babel.ifs[l.ends[from]].LL); err == nil && m.find(babelChallenge) != nil {
			challenges++
		}
	}
	b.replace(time.Second)
	w.run(time.Minute)
	w.want("after")
	if challenges > 0 {
		t.Errorf("%d challenges", challenges)
	}
}

// Routers are replaced at random moments, with packets lost, retractions not acknowledged and
// links that fail meanwhile: step looks for a loop after every event.
func TestLiveBabelRandomNetworks(t *testing.T) {
	for seed := range int64(envInt("LAB_ITER", 40)) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			w := newBabelNet(t, 3000+seed)
			w.loss = []float64{0, 0.05, 0.25}[seed%3]
			for range 4 + w.rng.Intn(5) {
				w.node()
			}
			for k, n := range w.nodes[1:] {
				w.wire(babelCostOf(1+w.rng.Intn(300)), n, w.nodes[w.rng.Intn(k+1)])
			}
			for range len(w.nodes) {
				p := w.rng.Perm(len(w.nodes))
				w.wire(babelCostOf(1+w.rng.Intn(300)), w.nodes[p[0]], w.nodes[p[1]])
			}
			w.startAll()
			w.run(20 * time.Second)
			held, acks := 0, 0
			for range 30 {
				n := w.nodes[w.rng.Intn(len(w.nodes))]
				l := w.links[w.rng.Intn(len(w.links))]
				if w.rng.Intn(2) == 0 {
					l.up = !l.up
					w.run(time.Duration(w.rng.Int63n(int64(4 * time.Second))))
				}
				for _, e := range n.table {
					held += int(btou(!e.hold.IsZero()))
				}
				acks += len(n.acks)
				n.late = w.rng.Intn(4)
				n.replace(time.Duration(w.rng.Int63n(int64(4 * time.Second))))
				w.run(time.Duration(w.rng.Int63n(int64(20 * time.Second))))
			}
			for _, l := range w.links {
				l.up = true
			}
			w.loss = 0
			w.run(5 * time.Minute)
			w.want("at rest")
			t.Logf("held %d, not acknowledged %d", held, acks)
		})
	}
}

func TestLiveBabelStartsAnew(t *testing.T) {
	for _, raw := range []string{"{", `{"id":[2,0,0,0,0,0,0,9]}`, `{"id":[2,0,0,0,0,0,0,2],"table":[{"p":"10.0.0.0/8","sel":0,"routes":[{"nbr":3}]}]}`} {
		w := newBabelNet(t, 9)
		a, b := w.node(), w.node()
		w.wire(nil, a, b)
		w.startAll()
		w.run(20 * time.Second)
		b.handOver()
		b.rib = newMainRIB(nil)
		l := &liveState{raw: json.RawMessage(raw)}
		b.startWith(l)
		if !l.fresh || !b.quiet || b.live != nil {
			t.Errorf("%s: taken over (fresh %v, quiet %v)", raw, l.fresh, b.quiet)
		}
		w.run(3 * time.Minute)
		w.want("after " + raw)
	}
}

func TestLiveBabelKeepsBFD(t *testing.T) {
	w := newBabelNet(t, 8)
	a, b := w.node(), w.node()
	w.wire(func(i *BabelIface) { i.BFD = "enable" }, a, b)
	bfd, _ := liveBFDNode()
	w.startAll()
	a.Babel.bfd = bfd
	w.run(30 * time.Second)
	n := a.Babel.ifs[a.ifs[1].Name].nbrs[b.ifs[1].LL]
	liveBFDStays(t, a.Babel.bfd, a.Babel.handOver, func() int { return int(n.cost) })
}
