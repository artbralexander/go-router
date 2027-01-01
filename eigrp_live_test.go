package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

// EIGRP through a live upgrade (eigrp_live.go).

// liveRaw is an instance's state on its way through the handover file; nil without one.
func liveRaw(t *testing.T, v any) *liveState {
	t.Helper()
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	h := liveCopy(t, &liveIGPs{State: map[string]json.RawMessage{"x": b}})
	return &liveState{key: "x", raw: h.State["x"]}
}

// replace puts another process in the place of n's, which is away for the time gap.
func (w *eigrpNet) replace(n *eigrpNode, gap time.Duration) {
	l := liveRaw(w.t, n.handOver())
	w.run(gap)
	w.process(n, n.cfg)
	n.live = l
	n.begin()
	n.flush()
	w.deliver()
}

// Neighbors notice nothing: no query, no update, the same adjacencies; the new process has
// the same routes at once.
func TestLiveEIGRPUnnoticed(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		w := newEIGRPNet(t, 3)
		mk := classicRun
		if v6 {
			mk = func() *eigrpRun { return namedRun(true) }
		}
		runs := []*eigrpRun{mk(), mk(), mk(), mk()}
		runs[1].AF.Redistribute = []string{"static"}
		runs[1].AF.DefaultMetric = &EIGRPMetric{Bandwidth: 100_000, Delay: 10, Reliability: 255, Load: 1, MTU: 1500}
		if !v6 {
			runs[1].Ifaces["eth2"] = EIGRPIface{Name: "eth2", Summaries: []EIGRPSummary{{Prefix: "10.0.0.0/8"}}}
		}
		eigrpChain(w, runs...)
		b := w.nodes[1]
		st := &Route{Prefix: pfx(map[bool]string{false: "192.0.2.0/24", true: "2001:db8:aaaa::/48"}[v6]), Proto: "static", Distance: 1, Type: "blackhole"}
		b.rib.Set(st)
		w.start()
		w.run(30 * time.Second)
		routes := func(n *eigrpNode) map[string]string {
			out := map[string]string{}
			for p := range n.d.dests {
				out[p.String()] = n.route(p.String())
			}
			return out
		}
		var before []map[string]string
		ages := map[string]time.Time{}
		for _, n := range w.nodes {
			before = append(before, routes(n))
			for k, x := range n.nbrs {
				ages[n.name+k.If] = x.upSince
			}
		}
		if len(before[3]) < 4 || len(ages) != 6 {
			t.Fatalf("the network is not ready: %v %v", before, ages)
		}
		w.sent = nil
		for round := range 2 { // a second upgrade, before the first one has settled
			l := liveRaw(t, b.handOver())
			held := b.rib.liveRedist()
			w.run(3 * time.Second)
			w.process(b, b.cfg)
			b.rib.hold(held) // the static route comes later
			b.live, b.late = l, 2
			b.begin()
			b.flush()
			want := maps.Clone(before[1])
			want[st.Prefix.String()] = ""
			if got := routes(b); !maps.Equal(got, want) {
				t.Errorf("v6 %v round %d: the routes at once: %v\nwant %v", v6, round, got, want)
			}
			w.deliver()
			w.run(2 * time.Second)
		}
		b.rib.Set(st)
		b.updateLocal()
		b.rib.dropHeld()
		b.updateLocal()
		w.run(60 * time.Second)
		for k, n := range w.nodes {
			if got := routes(n); !maps.Equal(got, before[k]) {
				t.Errorf("v6 %v, %s: %v\nwant %v", v6, n.name, got, before[k])
			}
			for e, x := range n.nbrs {
				if !x.upSince.Equal(ages[n.name+e.If]) || len(x.q) > 0 {
					t.Errorf("v6 %v: %s has lost its neighbor on %s", v6, n.name, e.If)
				}
			}
		}
		for _, s := range w.sent {
			if s.b[1] != eigrpHello {
				t.Errorf("v6 %v: %s sent a packet with opcode %d", v6, s.from.name, s.b[1])
			}
		}
		if b.live != nil {
			t.Error("the takeover never ends")
		}
		// it goes on as before: a change gets through, in both directions
		w.links[0].set(false)
		w.run(5 * time.Second)
		lo := map[bool]string{false: "10.255.0.0/32", true: "2001:db8:ffff::1/128"}[v6]
		w.nodes[3].want(t, lo, "")
		w.links[0].set(true)
		w.run(20 * time.Second)
		w.nodes[3].want(t, lo, before[3][lo])
	}
}

// Routers are replaced at random moments, with computations under way and packets lost: no
// loop in the meantime, and the right routes in the end.
func TestLiveEIGRPRandomNetworks(t *testing.T) {
	active, waiting, n := 0, 0, 0
	for seed := int64(1); seed <= int64(envInt("LAB_ITER", 30)); seed++ {
		eigrpRandomNetwork(t, seed, func(w *eigrpNet, loops func()) {
			for range 1 + w.rng.Intn(2) {
				w.run(time.Duration(w.rng.Intn(1500)) * time.Millisecond)
				x := w.nodes[w.rng.Intn(len(w.nodes))]
				n++
				for _, e := range x.d.dests {
					active += int(btou(e.active))
				}
				for _, y := range x.nbrs {
					waiting += int(btou(len(y.q) > 0))
				}
				if w.rng.Intn(3) == 0 { // a link fails while nobody is there
					l := w.links[w.rng.Intn(len(w.links))]
					l.set(!l.up)
				}
				x.late = w.rng.Intn(4)
				w.replace(x, time.Duration(w.rng.Intn(4000))*time.Millisecond)
				loops()
			}
		})
		if t.Failed() {
			return
		}
	}
	t.Logf("%d replacements, %d with active routes, %d neighbors with packets not acknowledged", n, active, waiting)
	if active == 0 || waiting == 0 {
		t.Error("the moments were not interesting")
	}
}

// State that does not fit is not used.
func TestLiveEIGRPStartsAnew(t *testing.T) {
	for name, x := range map[string]struct {
		cfg func(*eigrpRun)
		raw string
	}{
		"another AS":        {func(c *eigrpRun) { c.AF.AS = 7 }, ""},
		"another router ID": {func(c *eigrpRun) { c.RID = ip("9.9.9.9") }, ""},
		"no JSON":           {nil, "{"},
		"out of range":      {nil, `{"as":100,"rid":"1.1.1.1","metric":{"Wide":false,"K":[1,0,1,0,0,0]},"dests":[{"p":"10.0.0.0/8","succ":9}]}`},
	} {
		w := newEIGRPNet(t, 1)
		eigrpChain(w, classicRun(), classicRun())
		w.start()
		w.run(20 * time.Second)
		a := w.nodes[0]
		l := liveRaw(t, a.handOver())
		if x.raw != "" {
			l.raw = json.RawMessage(x.raw)
		}
		c := *a.cfg
		if x.cfg != nil {
			x.cfg(&c)
		}
		w.process(a, &c)
		a.live = l
		a.begin()
		a.flush()
		if !l.fresh || len(a.nbrs) != 0 || len(a.d.dests) != 2 {
			t.Errorf("%s: taken over: %d neighbors, %d prefixes", name, len(a.nbrs), len(a.d.dests))
		}
		w.deliver()
		w.run(40 * time.Second)
		if want := x.cfg == nil || c.AF.AS == 100; (a.up() == 1) != want {
			t.Errorf("%s: adjacent %v, want %v", name, a.up(), want)
		}
		if a.live != nil {
			t.Errorf("%s: the old routes stay for ever", name)
		}
	}
}

// The kernel keeps the old routes until the new process has written or dropped them.
func TestLiveStateSweep(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n")
	if err != nil {
		t.Fatal(err)
	}
	a, b, z := pfx("10.1.0.0/16"), pfx("10.2.0.0/16"), pfx("10.3.0.0/16")
	red := c.vrfTable("red")
	gone := make(chan string, 9)
	kernel := func(table uint32) func(string) ([]grKey, error) {
		return func(proto string) ([]grKey, error) {
			if proto == "rip" {
				return []grKey{{table, z}}, nil
			}
			return []grKey{{table, a}, {table, b}}, nil
		}
	}
	del := func(proto string) func(grKey) error {
		return func(k grKey) error { gone <- fmt.Sprint(proto, " ", k.Table == red, " ", k.Prefix); return nil }
	}
	setLiveStates(map[string]json.RawMessage{"eigrp vrf red": json.RawMessage("{}"), "rip": json.RawMessage("{}"), "rip vrf blue": json.RawMessage("{}")})
	liveStatesPrepare(c, kernel, del)
	l := takeLiveState("eigrp vrf red")
	if l == nil || takeLiveState("eigrp vrf red") != nil {
		t.Fatal("the state is there once")
	}
	if !igpRestarting() {
		t.Error("BGP does not wait for its next hops")
	}
	noteKernelWrite(red, a)
	dropLiveStates() // RIP is not configured any more
	l.done(nil)
	l.done(nil)
	got := []string{<-gone, <-gone}
	slices.Sort(got)
	if want := []string{"eigrp true 10.2.0.0/16", "rip false 10.3.0.0/16"}; !slices.Equal(got, want) {
		t.Errorf("deleted %q, want %q", got, want)
	}
	eventually(t, 5*time.Second, "BGP goes on", func() bool { return !igpRestarting() })
}

// liveBFDStays checks that the one session of b, which is up, is still there after handOver,
// for BFD to hand over, and that what it tells the old process changes nothing any more.
func liveBFDStays(t *testing.T, b *BFD, handOver func() any, state func() int) {
	t.Helper()
	set := func(st uint8) {
		b.mu.Lock()
		var notes []func()
		for _, s := range b.sessions {
			notes = append(notes, b.setState(s, st, 0, time.Now())...)
		}
		b.mu.Unlock()
		runAll(notes)
	}
	set(bfdUp)
	was := state()
	if len(b.sessions) != 1 || was == 0 {
		t.Fatalf("%d BFD sessions, state %d: this test proves nothing", len(b.sessions), was)
	}
	if handOver() == nil {
		t.Fatal("nothing is handed over")
	}
	if len(b.sessions) != 1 {
		t.Fatal("the BFD session has ended: the neighbor will see it expire")
	}
	set(bfdDown)
	if got := state(); got != was {
		t.Errorf("BFD down after the handover: %d, was %d", got, was)
	}
}

func TestLiveEIGRPKeepsBFD(t *testing.T) {
	w := newEIGRPNet(t, 8)
	run := classicRun()
	run.AF.BFD = true
	eigrpChain(w, run, classicRun())
	a := w.nodes[0]
	a.bfd, _ = liveBFDNode()
	w.start()
	w.run(30 * time.Second)
	liveBFDStays(t, a.bfd, a.handOver, func() int { return len(a.nbrs) })
}
