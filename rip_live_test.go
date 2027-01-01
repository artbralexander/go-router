package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"
)

// RIP and RIPng through a live upgrade (rip_live.go).

// replace puts another process in the place of n's, which is away for the time gap.
func (w *ripNet) replace(n *ripNode, gap time.Duration) {
	l := liveRaw(w.t, n.handOver())
	w.run(gap)
	w.process(n, n.cfg)
	n.live = l
	n.begin()
	w.deliver()
}

// The neighbors' routes stay as they were, the new process has its own at once, and what goes
// away later is withdrawn as if nothing had happened.
func TestLiveRIPUnnoticed(t *testing.T) {
	for _, ng := range []bool{false, true} {
		w := newRIPNet(t, 5)
		mk := func() *ripRun {
			if !ng {
				return v2run("10.0.0.0/8")
			}
			return &ripRun{NG: true, Conf: RIPConfig{Name: "X"}, Ifaces: map[string]ripIfRun{"eth0": {}, "eth1": {}, "lo0": {}, "lo9": {}}}
		}
		a, b, c := w.node(mk()), w.node(mk()), w.node(mk())
		adr := map[bool][5]string{false: {"10.9.0.1/32", "10.1.0.1/24", "10.1.0.2/24", "10.2.0.2/24", "10.2.0.3/24"},
			true: {"2001:db8:9::1/128", "2001:db8:1::1/64", "2001:db8:1::2/64", "2001:db8:2::2/64", "2001:db8:2::3/64"}}[ng]
		w.join(map[*ripNode]string{a: adr[1], b: adr[2]})
		w.join(map[*ripNode]string{b: adr[3], c: adr[4]})
		lo := a.addIf("lo9", adr[0])
		w.start()
		w.run(90 * time.Second)
		routes := func(n *ripNode) map[string]string {
			out := map[string]string{}
			for p := range n.table {
				out[p.String()] = n.route(p.String())
			}
			return out
		}
		ba, bb, bc := routes(a), routes(b), routes(c)
		if len(ba) != 3 || len(bb) != 3 || len(bc) != 3 || bc[adr[0]] == "" {
			t.Fatalf("ng %v: not ready: %v %v %v", ng, ba, bb, bc)
		}
		heard := map[string]time.Duration{}
		for p, e := range b.table {
			if len(e.paths) > 0 {
				heard[p.String()] = w.now.Sub(e.paths[0].Heard)
			}
		}
		flashes := a.flashes + c.flashes
		l := liveRaw(t, b.handOver())
		w.run(2 * time.Second)
		w.process(b, b.cfg)
		b.live, b.late = l, 2
		b.begin()
		if got := routes(b); !maps.Equal(got, bb) {
			t.Errorf("ng %v: the routes at once: %v\nwant %v", ng, got, bb)
		}
		for p, d := range heard {
			if got := w.now.Sub(b.table[pfx(p)].paths[0].Heard); got != d+2*time.Second {
				t.Errorf("ng %v: %s was heard %v ago, want %v", ng, p, got, d+2*time.Second)
			}
		}
		w.deliver()
		w.run(2 * time.Minute)
		for n, want := range map[*ripNode]map[string]string{a: ba, b: bb, c: bc} {
			if got := routes(n); !maps.Equal(got, want) {
				t.Errorf("ng %v, %s: %v\nwant %v", ng, n.name, got, want)
			}
		}
		if got := a.flashes + c.flashes; got != flashes {
			t.Errorf("ng %v: %d triggered updates of the neighbors", ng, got-flashes)
		}
		if b.live != nil {
			t.Error("the takeover never ends")
		}
		b.handOver()
		w.replace(a, time.Second) // and one while another is away
		if b.started {
			t.Error("it goes on after the handover")
		}
		// b is gone for good: what it has told is forgotten in time
		w.run(5 * time.Minute)
		wantRIPRoute(t, c, adr[0], "")
		_ = lo
	}
}

// A prefix that disappears while nobody is there is withdrawn by the next process.
func TestLiveRIPWithdraws(t *testing.T) {
	w := newRIPNet(t, 6)
	a, b := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	k := a.addIf("lo9", "10.9.0.1/32")
	w.join(map[*ripNode]string{a: "10.1.0.1/24", b: "10.1.0.2/24"})
	w.start()
	w.run(60 * time.Second)
	wantRIPRoute(t, b, "10.9.0.1/32", "rip 120/1 10.1.0.1")
	l := liveRaw(t, a.handOver())
	a.ifs[k].Up = false
	w.process(a, a.cfg)
	a.live = l
	a.begin()
	w.deliver()
	w.run(10 * time.Second)
	wantRIPRoute(t, b, "10.9.0.1/32", "")
}

// Routers are replaced at random moments, with messages lost: the right routes in the end.
func TestLiveRIPRandomNetworks(t *testing.T) {
	t.Parallel()
	dead := 0
	ripRandomNetworks(t, func(w *ripNet) {
		for range 1 + w.rng.Intn(3) {
			w.run(time.Duration(w.rng.Intn(20)) * time.Second)
			n := w.nodes[w.rng.Intn(len(w.nodes))]
			for _, e := range n.table {
				dead += int(btou(e.dead))
			}
			n.late = w.rng.Intn(3)
			w.replace(n, time.Duration(w.rng.Intn(4))*time.Second)
		}
	})
	t.Logf("%d dead prefixes handed over", dead)
	if dead == 0 {
		t.Error("the moments were not interesting")
	}
}

func TestLiveRIPStartsAnew(t *testing.T) {
	for _, raw := range []string{"{", `{"table":[{"p":"10.9.0.0/16","m":2}]}`, `{"table":[{"p":"10.9.0.0/16","m":2,"paths":[{"If":"eth7"}]}]}`} {
		w := newRIPNet(t, 6)
		a, b := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
		a.addIf("lo9", "10.9.0.1/32")
		w.join(map[*ripNode]string{a: "10.1.0.1/24", b: "10.1.0.2/24"})
		w.start()
		w.run(60 * time.Second)
		b.handOver()
		w.process(b, b.cfg)
		l := &liveState{raw: json.RawMessage(raw)}
		b.live = l
		b.begin()
		if !l.fresh || fmt.Sprint(len(b.table)) != "1" {
			t.Errorf("%s: taken over: %d prefixes", raw, len(b.table))
		}
		w.deliver()
		w.run(40 * time.Second)
		wantRIPRoute(t, b, "10.9.0.1/32", "rip 120/1 10.1.0.1")
		if b.live != nil {
			t.Errorf("%s: the old routes stay for ever", raw)
		}
	}
}

func TestLiveRIPKeepsBFD(t *testing.T) {
	w := newRIPNet(t, 8)
	run := v2run("10.0.0.0/8")
	run.Conf.BFD = true
	a, b := w.node(run), w.node(v2run("10.0.0.0/8"))
	w.join(map[*ripNode]string{a: "10.1.0.1/24", b: "10.1.0.2/24"})
	b.addIf("lo9", "10.9.0.1/32")
	a.bfd, _ = liveBFDNode()
	w.start()
	w.run(time.Minute)
	liveBFDStays(t, a.bfd, a.handOver, func() int { return len(a.table[pfx("10.9.0.1/32")].paths) })
}
