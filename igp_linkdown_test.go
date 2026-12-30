package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// testLinks is the link state of interfaces by ifindex, as followLinks asks for it.
type testLinks struct {
	mu   sync.Mutex
	down map[int]bool
	slow *stall // a kernel that may not answer (late_test.go)
}

func (l *testLinks) set(index int, up bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down == nil {
		l.down = map[int]bool{}
	}
	l.down[index] = !up
}

func (l *testLinks) up(index int) bool {
	if l.slow != nil {
		l.slow.wait()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.down[index]
}

// Two links to one neighbor. The better one loses its link: everything has happened when
// linkEvent returns, and the interface starts at once when the link returns.
func TestOSPFLinkDown(t *testing.T) {
	t.Parallel()
	for _, bcast := range []bool{false, true} {
		t.Run(map[bool]string{false: "point-to-point", true: "broadcast, DR"}[bcast], func(t *testing.T) {
			t.Parallel()
			steady(t, ospfLabDead, ospfLabSlack, func() error { return ospfLinkDown(t, bcast) })
		})
	}
}

// ospfSettled: a and b, with two links between them, know both of them from each other, and a
// may originate its LSAs again at once and has nothing left to do.
func ospfSettled(a, b *OSPF) bool {
	if ospfFull(a) != 2 || ospfFull(b) != 2 {
		return false
	}
	seqs := map[lsaKey]int32{}
	b.mu.Lock()
	for k, l := range b.lsdb {
		seqs[k] = l.Seq
	}
	b.mu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range []uint32{a.rid, b.rid} {
		l := a.lsdb[lsaKey{lsaRouter, r, r, 0}]
		if l == nil {
			return false
		}
		_, ls := decodeRouterLSA(l.body())
		if ls = slices.DeleteFunc(ls, func(x routerLink) bool { return x.Type == linkStub }); len(ls) != 2 {
			return false
		}
	}
	for k, l := range a.lsdb {
		if seqs[k] != l.Seq || time.Since(a.lastOrig[k]) < minLSInterval {
			return false
		}
	}
	return len(seqs) == len(a.lsdb) && !a.dirty && !a.spfDirty
}

func ospfLinkDown(t *testing.T, bcast bool) error {
	l := newOSPFLab(t)
	links := &testLinks{}
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24", cost: 10, bcast: bcast},
		labIf{seg: "y", addr: "10.0.2.2/24", cost: 50}, labIf{addr: "10.2.2.2/32", loop: true})
	l.prep = func(o *OSPF) {
		o.followLinks(links.up)
		// This kernel answers at once. On a busy machine its goroutine may still not run within
		// lateGrace, and then the interface starts a tick later, rightly.
		o.links.opens.wait, o.links.facts.wait = time.Minute, time.Minute
	}
	if err := within(10*time.Second, "r2 to run", func() bool { return len(r2.Status().Interfaces) == 3 }); err != nil {
		return err
	}
	r1 := l.router("r1", "3.3.3.3", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.1/24", cost: 10, bcast: bcast},
		labIf{seg: "y", addr: "10.0.2.1/24", cost: 50}, labIf{addr: "10.1.1.1/32", loop: true}, labIf{addr: "10.9.0.1/32", loop: true})
	metric10 := func(r *OSPF, prefix string) bool {
		x, ok := r.route(prefix)
		return ok && x.Metric == 10
	}
	if err := within(30*time.Second, "both adjacencies, and r1 as the DR", func() bool {
		return ospfSettled(r1, r2) && metric10(r1, "10.2.2.2/32") && metric10(r2, "10.9.0.1/32") && (!bcast || r1.Status().Interfaces[0].State == "DR")
	}); err != nil {
		return err
	}

	seq := func() int32 {
		r1.mu.Lock()
		defer r1.mu.Unlock()
		return r1.lsdb[lsaKey{lsaRouter, r1.rid, r1.rid, 0}].Seq
	}
	was := seq()
	r1.linkEvent(10, "r1-a", true) // reported up as it was: nothing happens
	if s := seq(); s != was || ospfFull(r1) != 2 {
		return fmt.Errorf("a repeated report changed something: seq %x, was %x", s, was)
	}

	links.set(10, false)
	r1.linkEvent(10, "r1-a", false)
	if r, ok := r1.route("10.2.2.2/32"); !ok || r.NextHop != ip("10.0.2.2") {
		return fmt.Errorf("not over the other link at once: %+v", r)
	}
	st := r1.Status()
	if len(st.Neighbors) != 1 || !slices.ContainsFunc(st.Interfaces, func(i OSPFIfaceStatus) bool { return i.Name == "r1-a" && i.State == "Down" }) {
		return fmt.Errorf("neighbors %+v, interfaces %+v", st.Neighbors, st.Interfaces)
	}
	r1.mu.Lock()
	_, ls := decodeRouterLSA(r1.lsdb[lsaKey{lsaRouter, r1.rid, r1.rid, 0}].body())
	n := r1.lsdb[lsaKey{lsaNetwork, addrToU32(ip("10.0.1.1")), r1.rid, 0}]
	r1.mu.Unlock()
	if slices.ContainsFunc(ls, func(x routerLink) bool {
		return x.Data == addrToU32(ip("10.0.1.1")) || x.Type == linkStub && x.ID == addrToU32(ip("10.0.1.0"))
	}) {
		return fmt.Errorf("the router LSA still has the link: %+v", ls)
	}
	if n != nil && n.Age() != maxAge {
		return errors.New("the network LSA was not flushed")
	}

	// a passive interface: its network goes, and nothing else
	links.set(13, false)
	r1.linkEvent(13, "r1-d", false)
	if err := within(10*time.Second, "r2 to be without the passive interface's network", func() bool {
		_, gone := r2.route("10.9.0.1/32")
		_, kept := r2.route("10.1.1.1/32")
		return !gone && kept
	}); err != nil {
		return err
	}

	links.set(10, true)
	r1.linkEvent(10, "r1-a", true)
	r1.mu.Lock()
	i := r1.ifaceByAddr(addrToU32(ip("10.0.1.1")))
	hello := i != nil && !i.helloAt.IsZero()
	r1.mu.Unlock()
	if !hello {
		return errors.New("no hello at once")
	}
	return within(30*time.Second, "the better link again", func() bool { return metric10(r1, "10.2.2.2/32") })
}

func ospfFull(o *OSPF) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, i := range o.ifaces {
		for _, x := range i.nbrs {
			if x.full() {
				n++
			}
		}
	}
	return n
}

func TestOSPF6LinkDown(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	links := &testLinks{}
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "x", ll: "fe80::2:1", cost: 10, bcast: true},
		labIf6{seg: "y", ll: "fe80::2:2", cost: 50}, labIf6{addr: "2001:db8::2/128", loop: true})
	l.prep = func(o *OSPF6) { o.followLinks(links.up) }
	r1 := l.router("r1", "3.3.3.3", OSPF6Config{}, labIf6{seg: "x", ll: "fe80::1:1", cost: 10, bcast: true},
		labIf6{seg: "y", ll: "fe80::1:2", cost: 50}, labIf6{addr: "2001:db8::1/128", loop: true})
	ospf6WantRoute(t, r1, "2001:db8::2/128", 10)
	ospf6WantRoute(t, r2, "2001:db8::1/128", 10)
	eventually(t, 20*time.Second, "both adjacencies", func() bool { return ospf6Full(r1) == 2 })
	time.Sleep(2 * minLSInterval)
	links.set(10, false)
	r1.linkEvent(10, "", false) // a deleted interface has no name any more
	if r, ok := r1.route("2001:db8::2/128"); !ok || r.NextHop != ip("fe80::2:2") {
		t.Errorf("not over the other link at once: %+v", r)
	}
	if n := ospf6Full(r1); n != 1 {
		t.Errorf("%d adjacencies", n)
	}
	if st := r1.Status(); !slices.ContainsFunc(st.Interfaces, func(i OSPF6IfaceStatus) bool { return i.Name == "r1-a" && i.State == "Down" }) {
		t.Errorf("interfaces %+v", st.Interfaces)
	}
	links.set(10, true)
	r1.linkEvent(10, "r1-a", true)
	r1.mu.Lock()
	if i := r1.ifaceByID(10); i == nil || i.helloAt.IsZero() {
		t.Error("no hello at once")
	}
	r1.mu.Unlock()
	ospf6WantRoute(t, r1, "2001:db8::2/128", 10)
}

func TestISISLinkDown(t *testing.T) {
	t.Parallel()
	for _, nw := range []string{"", "point-to-point"} {
		t.Run(orStr(nw, "broadcast"), func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			links := &testLinks{}
			conf := func() []ISISIfaceConf {
				a, b := fastIf("eth0"), fastIf("eth1")
				a.Network, b.Network, b.Metric = nw, nw, 50
				return []ISISIfaceConf{a, b, {Name: "lo"}}
			}
			r1 := n.router(isisCfg("r1", "0000.0000.0001", "", conf()...), isisIf{"eth0", "x", "10.0.1.1/24"}, isisIf{"eth1", "y", "10.0.2.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
			n.router(isisCfg("r2", "0000.0000.0002", "", conf()...), isisIf{"eth0", "x", "10.0.1.2/24"}, isisIf{"eth1", "y", "10.0.2.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
			r1.s.followLinks(links.up)
			n.start()
			wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
			up := func() (n int) {
				for _, a := range r1.s.Status().Adjacency {
					if a.State == "Up" {
						n++
					}
				}
				return n
			}
			eventually(t, 20*time.Second, "the adjacencies on both links", func() bool { return up() >= 2 })
			time.Sleep(2 * time.Second) // the LSPs are older than the generation interval
			links.set(1, false)
			r1.s.linkEvent(1, "eth0", false)
			if x, ok := r1.route("2.2.2.2/32"); !ok || x.NextHop != ip("10.0.2.2") {
				t.Errorf("not over the other link at once: %+v", x)
			}
			if st := r1.s.Status(); !slices.ContainsFunc(st.Circuits, func(c ISISCircuitStatus) bool { return c.Name == "eth0" && c.State == "Down" }) {
				t.Errorf("circuits %+v", st.Circuits)
			}
			links.set(1, true)
			r1.s.linkEvent(1, "eth0", true)
			wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
		})
	}
}

// wantWatched: alerts still know the interface that lost its link, so that its neighbor is
// lost and not taken for removed from the configuration (callhome_collect.go).
func wantWatched(t *testing.T, name string, states func() ([]string, []igpAdj)) {
	t.Helper()
	ifs, as := states()
	if !slices.Contains(ifs, name) || slices.ContainsFunc(as, func(a igpAdj) bool { return a.Interface == name }) {
		t.Errorf("%s without link: interfaces %v, neighbors %+v", name, ifs, as)
	}
}

// wantAsking checks what a graceful restart waits for without a limit (grTick): interfaces
// the kernel does not tell about, but not those that are known to have lost their link.
func wantAsking(t *testing.T, mu sync.Locker, asking *bool, want bool, what string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if *asking != want {
		t.Errorf("%s, and a kernel that does not answer: asking %v, want %v", what, *asking, want)
	}
}

// The kernel does not answer while the link goes, as when a container is taken down: the event
// alone must be enough. The last answer about the interface, which had link, must not count.
func TestIGPLinkDownStuckKernel(t *testing.T) {
	t.Parallel()
	event := func(t *testing.T, links *testLinks, index int, f func()) {
		t.Helper()
		links.slow.stick()
		links.set(index, false)
		start := time.Now()
		f()
		if d := time.Since(start); d > time.Second {
			t.Errorf("the event waited %v for the kernel", d)
		}
	}
	t.Run("OSPF", func(t *testing.T) {
		t.Parallel()
		l := newOSPFLab(t)
		links := &testLinks{slow: newStall(t)}
		l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24", cost: 10},
			labIf{seg: "y", addr: "10.0.2.2/24", cost: 50}, labIf{addr: "10.2.2.2/32", loop: true})
		l.prep = func(o *OSPF) { o.followLinks(links.up) }
		r1 := l.router("r1", "3.3.3.3", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.1/24", cost: 10},
			labIf{seg: "y", addr: "10.0.2.1/24", cost: 50})
		eventually(t, 20*time.Second, "both adjacencies", func() bool { return ospfFull(r1) == 2 })
		ospfWantRoute(t, r1, "10.2.2.2/32", 10)
		time.Sleep(2 * minLSInterval)
		event(t, links, 10, func() { r1.linkEvent(10, "r1-a", false) })
		if r, ok := r1.route("10.2.2.2/32"); !ok || r.NextHop != ip("10.0.2.2") || ospfFull(r1) != 1 {
			t.Errorf("not over the other link at once: %+v, %d adjacencies", r, ospfFull(r1))
		}
		wantWatched(t, "r1-a", r1.adjStates)
		wantAsking(t, &r1.mu, &r1.asking, false, "a lost link")
		links.set(10, true)
		r1.linkEvent(10, "r1-a", true)
		wantAsking(t, &r1.mu, &r1.asking, true, "a link that is back")
		links.slow.release()
		ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	})
	t.Run("OSPFv3", func(t *testing.T) {
		t.Parallel()
		l := newOSPF6Lab(t)
		links := &testLinks{slow: newStall(t)}
		l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "x", ll: "fe80::2:1", cost: 10},
			labIf6{seg: "y", ll: "fe80::2:2", cost: 50}, labIf6{addr: "2001:db8::2/128", loop: true})
		l.prep = func(o *OSPF6) { o.followLinks(links.up) }
		r1 := l.router("r1", "3.3.3.3", OSPF6Config{}, labIf6{seg: "x", ll: "fe80::1:1", cost: 10},
			labIf6{seg: "y", ll: "fe80::1:2", cost: 50})
		eventually(t, 20*time.Second, "both adjacencies", func() bool { return ospf6Full(r1) == 2 })
		ospf6WantRoute(t, r1, "2001:db8::2/128", 10)
		time.Sleep(2 * minLSInterval)
		event(t, links, 10, func() { r1.linkEvent(10, "", false) })
		if r, ok := r1.route("2001:db8::2/128"); !ok || r.NextHop != ip("fe80::2:2") || ospf6Full(r1) != 1 {
			t.Errorf("not over the other link at once: %+v, %d adjacencies", r, ospf6Full(r1))
		}
		wantAsking(t, &r1.mu, &r1.asking, false, "a lost link")
		wantWatched(t, "r1-a", r1.adjStates)
		links.set(10, true)
		r1.linkEvent(10, "r1-a", true)
		wantAsking(t, &r1.mu, &r1.asking, true, "a link that is back")
		links.slow.release()
		ospf6WantRoute(t, r1, "2001:db8::2/128", 10)
	})
	t.Run("IS-IS", func(t *testing.T) {
		t.Parallel()
		n := newISISNet(t)
		links := &testLinks{slow: newStall(t)}
		conf := func() []ISISIfaceConf {
			a, b := fastIf("eth0"), fastIf("eth1")
			a.Network, b.Network, b.Metric = "point-to-point", "point-to-point", 50
			return []ISISIfaceConf{a, b, {Name: "lo"}}
		}
		r1 := n.router(isisCfg("r1", "0000.0000.0001", "", conf()...), isisIf{"eth0", "x", "10.0.1.1/24"}, isisIf{"eth1", "y", "10.0.2.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
		n.router(isisCfg("r2", "0000.0000.0002", "", conf()...), isisIf{"eth0", "x", "10.0.1.2/24"}, isisIf{"eth1", "y", "10.0.2.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
		r1.s.followLinks(links.up)
		n.start()
		eventually(t, 20*time.Second, "both adjacencies", func() bool { return len(r1.s.Status().Adjacency) == 2 })
		wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
		time.Sleep(2 * time.Second) // the LSPs are older than the generation interval
		event(t, links, 1, func() { r1.s.linkEvent(1, "eth0", false) })
		if x, ok := r1.route("2.2.2.2/32"); !ok || x.NextHop != ip("10.0.2.2") {
			t.Errorf("not over the other link at once: %+v", x)
		}
		wantAsking(t, &r1.s.mu, &r1.s.asking, false, "a lost link")
		wantWatched(t, "eth0", r1.s.adjStates)
		links.set(1, true)
		r1.s.linkEvent(1, "eth0", true)
		wantAsking(t, &r1.s.mu, &r1.s.asking, true, "a link that is back")
		links.slow.release()
		wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
	})
}

// Without any report an instance finds out by itself, at the start and later.
func TestIGPLinkDownWithoutEvent(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	links := &testLinks{}
	links.set(10, false)
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24"})
	l.prep = func(o *OSPF) { o.followLinks(links.up) }
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.1/24"}, labIf{addr: "10.1.1.1/32", loop: true})
	state := func(want string) func() bool {
		return func() bool {
			return slices.ContainsFunc(r1.Status().Interfaces, func(i OSPFIfaceStatus) bool { return i.Name == "r1-a" && i.State == want })
		}
	}
	eventually(t, 10*time.Second, "down at the start", state("Down"))
	links.set(10, true)
	eventually(t, 10*time.Second, "up", state("Point-To-Point"))
	eventually(t, 20*time.Second, "adjacent", func() bool { return ospfFull(r1) == 1 })
	links.set(10, false)
	eventually(t, 10*time.Second, "down", state("Down"))
}

// A link that flaps for seconds: SPF runs as often as the back-off lets it, not once per
// flap, and the routes are right when it ends.
func TestOSPFLinkFlapNoSPFStorm(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	links := &testLinks{}
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	l.prep = func(o *OSPF) { o.followLinks(links.up) }
	cfg := OSPFConfig{}
	cfg.SPFThrottle = &OSPFThrottleTimers{Start: 0, Hold: 200, Max: 1000}
	r1 := l.router("r1", "1.1.1.1", cfg, labIf{seg: "x", addr: "10.0.1.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	time.Sleep(2500 * time.Millisecond) // quiet: the back-off starts over
	runs := func() int { return r1.Status().SPF.Runs }
	before, begin, flaps := runs(), time.Now(), 0
	for time.Since(begin) < 3*time.Second {
		flaps++
		links.set(10, false)
		r1.linkEvent(10, "r1-a", false)
		time.Sleep(5 * time.Millisecond)
		links.set(10, true)
		r1.linkEvent(10, "r1-a", true)
		time.Sleep(5 * time.Millisecond)
	}
	// 0, 0.2, 0.6, 1.4 s and then once a second
	n, most := runs()-before, 4+int(time.Since(begin)/time.Second)
	if n < 1 || n > most {
		t.Errorf("%d SPF runs for %d flaps in %v, want at most %d", n, flaps, time.Since(begin), most)
	}
	t.Logf("%d flaps, %d SPF runs", flaps, n)
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
}

// Without "timers throttle spf": how often link events start a run of their own.
func TestLinkBackoff(t *testing.T) {
	var l igpLinks
	t0 := time.Now()
	runs := 0
	for ms := 0; ms < 60000; ms += 10 {
		if l.ready(t0.Add(time.Duration(ms)*time.Millisecond), nil) {
			runs++
		}
	}
	// 0, 0.2, 0.6, 1.4, 3, 6.2 s and then every 5 s
	if runs < 14 || runs > 17 {
		t.Errorf("%d runs in a minute of events every 10 ms", runs)
	}
	if !l.ready(t0.Add(90*time.Second), nil) {
		t.Error("after a quiet time a run must not wait")
	}
}

// Two links that fail together: the second does not wait for the instance's tick.
func TestSecondLinkDownWaitsForBackoffOnly(t *testing.T) {
	var l igpLinks
	now := time.Now()
	woken := make(chan bool, 2)
	if !l.ready(now, func() { woken <- true }) || l.ready(now, func() { woken <- true }) {
		t.Fatal("the first run is at once, the second is not")
	}
	select {
	case <-woken:
	case <-time.After(30 * time.Second):
		t.Fatal("nothing runs what is pending")
	}
	if !l.ready(now.Add(200*time.Millisecond), nil) {
		t.Error("the hold time has passed")
	}
}

// Helping a neighbor restart ends with the link to it (RFC 3623 3.2).
func TestLinkDownEndsHelper(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	links := &testLinks{}
	l.prep = func(o *OSPF) { o.followLinks(links.up) }
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.1/24"})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24"}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 0)
	r2.graceStop(30*time.Second, graceReasonRestart, time.Second)
	eventually(t, 5*time.Second, "r1 helps", func() bool { return r1.Status().GR.Helping == 1 })
	r1.linkEvent(10, "r1-a", false)
	if st := r1.Status(); st.GR != nil && st.GR.Helping != 0 || len(st.Neighbors) != 0 {
		t.Errorf("still helping: %+v %+v", st.GR, st.Neighbors)
	}
	if _, ok := r1.route("10.2.2.2/32"); ok {
		t.Error("the route through the dead link stays")
	}
}

// flapWatched takes the link away so that the instance's own look finds it (watchIfaces), before
// any report comes.
func flapWatched(t *testing.T, mu sync.Locker, lastWatch *time.Time, down func() []OSPFIfaceStatus) error {
	mu.Lock()
	*lastWatch = time.Time{}
	mu.Unlock()
	return within(10*time.Second, "the interface to be taken down", func() bool { mu.Lock(); defer mu.Unlock(); return len(down()) == 1 })
}

// A restarting router whose link flaps goes on restarting until its adjacencies are back;
// it does not wait for a link that stays away. The link is the only one of the area.
func TestLinkFlapWhileRestarting(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"quick kernel", "stuck kernel", "seen before the report"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			steady(t, ospfLabDead, ospfLabSlack, func() error { return linkFlapWhileRestarting(t, how) })
		})
	}
}

func linkFlapWhileRestarting(t *testing.T, how string) error {
	l := newOSPFLab(t)
	gr := &OSPFGRConfig{Restart: true, GracePeriod: 60}
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "x", addr: "10.0.1.2/24", bcast: true}, labIf{addr: "10.2.2.2/32", loop: true})
	if err := within(10*time.Second, "r2 to run", func() bool { return len(r2.Status().Interfaces) == 2 }); err != nil {
		return err
	}
	l1, stop1 := grSubLab(t, l)
	r1 := l1.router("r1", "1.1.1.1", OSPFConfig{GR: gr}, labIf{seg: "x", addr: "10.0.1.1/24", bcast: true})
	k := lsaKey{lsaRouter, r1.rid, r1.rid, 0}
	var old *ospfLSA // r1's router LSA from before the restart, as r2 has it
	if err := within(30*time.Second, "the adjacency", func() bool {
		if _, ok := r1.route("10.2.2.2/32"); !ok || ospfFull(r1) != 1 || ospfFull(r2) != 1 {
			return false
		}
		r2.mu.Lock()
		defer r2.mu.Unlock()
		if old = r2.lsdb[k]; old == nil {
			return false
		}
		_, ls := decodeRouterLSA(old.body())
		return slices.ContainsFunc(ls, func(x routerLink) bool { return x.Type == linkTransit })
	}); err != nil {
		return err
	}
	r1.graceStop(gr.period(), graceReasonRestart, time.Second)
	if err := within(5*time.Second, "r2 to help", func() bool { return r2.Status().GR.Helping == 1 }); err != nil {
		return err
	}
	stop1()
	l1.wg.Wait()

	// The link flaps when r1 has its old router LSA back, but not its adjacency. A neighbor
	// gives both within moments, so the test gives the LSA, and nobody hears r1's first socket.
	links := &testLinks{slow: newStall(t)}
	defer links.slow.release() // the routers of a failed attempt stop, too
	l2, _ := grSubLab(t, l)
	l2.prep = func(o *OSPF) {
		o.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(gr.period()), sweep: newIGPSweep("ospf", nil, nil)}
		o.lsdb[k] = buildLSA(k, old.Options, old.Seq, old.body())
		o.followLinks(links.up)
		open, silent := o.openSock, true
		o.openSock = func(i *ifaceInfo) (pktConn, error) {
			if silent {
				silent = false
				return &memPkt{seg: &ospfSeg{}, addr: i.Addr, ch: make(chan memMsg), done: make(chan struct{})}, nil
			}
			return open(i)
		}
	}
	r1b := l2.router("r1", "1.1.1.1", OSPFConfig{GR: gr}, labIf{seg: "x", addr: "10.0.1.1/24", bcast: true})
	if err := within(10*time.Second, "r1 to run again", func() bool {
		r1b.mu.Lock()
		defer r1b.mu.Unlock()
		return len(r1b.ifaces) == 1
	}); err != nil {
		return err
	}
	if st := r1b.Status().GR; !st.Restarting {
		return fmt.Errorf("the restart is over without a neighbor: %+v", st)
	}
	links.set(10, false)
	if how == "seen before the report" {
		if err := flapWatched(t, &r1b.mu, &r1b.lastWatch, r1b.downIfaces); err != nil {
			return err
		}
	}
	if how == "stuck kernel" {
		links.slow.stick()
	}
	r1b.linkEvent(10, "r1-a", false)
	time.Sleep(500 * time.Millisecond)
	if st := r1b.Status().GR; !st.Restarting {
		return fmt.Errorf("the flap ended the restart: %+v", st)
	}
	r1b.mu.Lock()
	asking, now, later := r1b.asking, r1b.grReformed(time.Now()), r1b.grReformed(time.Now().Add(grLinkWait))
	r1b.mu.Unlock()
	if asking {
		return errors.New("the restart waits for a lost link as long as the kernel is silent")
	}
	if now || !later {
		return fmt.Errorf("a lost link must be waited for, but not for long: over now %v, later %v", now, later)
	}
	links.set(10, true)
	r1b.linkEvent(10, "r1-a", true)
	if how == "stuck kernel" {
		r1b.mu.Lock()
		asking := r1b.asking
		r1b.mu.Unlock()
		if !asking {
			return errors.New("the restart does not wait for the kernel's answer about a link that is back")
		}
		links.slow.release()
	}
	if err := within(30*time.Second, "the end of the restart", func() bool { return !r1b.Status().GR.Restarting }); err != nil {
		return err
	}
	if st := r1b.Status().GR; st.ExitReason != "adjacencies re-formed" || ospfFull(r1b) != 1 {
		return fmt.Errorf("%d adjacencies, %+v", ospfFull(r1b), st)
	}
	return nil
}

// OSPFv3 the same, with a link that flaps before a neighbor was heard.
func TestOSPF6LinkFlapWhileRestarting(t *testing.T) {
	t.Parallel()
	for _, watched := range []bool{false, true} {
		t.Run(map[bool]string{false: "reported", true: "seen before the report"}[watched], func(t *testing.T) {
			t.Parallel()
			steady(t, ospfLabDead, ospfLabSlack, func() error {
				l := newOSPF6Lab(t)
				links := &testLinks{}
				l.prep = func(o *OSPF6) {
					o.gr = igpGR{restarting: true, restarted: true, started: time.Now(), until: time.Now().Add(time.Minute), sweep: newIGPSweep("ospf6", nil, nil)}
					o.followLinks(links.up)
				}
				r := l.router("r1", "1.1.1.1", OSPF6Config{GR: &OSPFGRConfig{Restart: true, GracePeriod: 60}}, labIf6{seg: "x", ll: "fe80::1", cost: 10})
				if err := within(10*time.Second, "r1 to run", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.ifaces) == 1 }); err != nil {
					return err
				}
				links.set(10, false)
				if watched {
					if err := flapWatched(t, &r.mu, &r.lastWatch, func() (out []OSPFIfaceStatus) {
						for _, i := range r.downIfaces() {
							out = append(out, i.OSPFIfaceStatus)
						}
						return out
					}); err != nil {
						return err
					}
				}
				r.linkEvent(10, "r1-a", false)
				time.Sleep(500 * time.Millisecond)
				r.mu.Lock()
				defer r.mu.Unlock()
				if now, later := !r.gr.restarting || r.grReformed(time.Now()), r.grReformed(time.Now().Add(grLinkWait)); now || !later {
					return fmt.Errorf("a lost link must be waited for, but not for long: over now %v, later %v", now, later)
				}
				return nil
			})
		})
	}
}

// What the event does not touch, and what else hangs on the interface.
func TestLinkEventScope(t *testing.T) {
	o, err := newOSPF(&OSPFConfig{Area: "0.0.0.0"}, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	o.log, o.ctx = discardLogger(), t.Context()
	o.resolve = func(string, string) (*ifaceInfo, error) { return &ifaceInfo{Name: "eth0", Index: 7}, nil }
	vl := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Index: 7, Addr: ip("10.0.0.1"), Prefix: pfx("10.0.0.0/24"), Bits: 24}, virt: &ospfVLink{}, state: "Point-To-Point", nbrs: map[netip.Addr]*ospfNbr{}, helloAt: time.Now().Add(time.Hour)}
	o.attach(vl, 0)
	o.linkEvent(7, "eth0", false)
	if !slices.Contains(o.ifaces, vl) {
		t.Error("a virtual link depends on the route to its end, not on an interface")
	}
	un := &ospfIface{ifc: &ifaceInfo{Name: "eth1", Index: 8, Addr: ip("10.0.0.1"), Prefix: pfx("10.0.0.1/32"), Bits: 32}, cfg: OSPFIfaceConf{Name: "eth1"}, unnum: true, p2p: true,
		state: "Point-To-Point", nbrs: map[netip.Addr]*ospfNbr{}, helloAt: time.Now().Add(time.Hour)}
	o.attach(un, 0)
	o.ldps.since = map[string]time.Time{"eth1": time.Now().Add(-time.Hour)}
	o.followLinks(func(int) bool { return false })
	o.linkEvent(8, "eth1", false)
	if slices.Contains(o.ifaces, un) || len(o.pending) != 1 {
		t.Error("the unnumbered link is still there")
	}
	if len(o.ldps.since) != 0 {
		t.Error("the holddown of LDP-IGP synchronization goes on without the link")
	}
	if lost, wait := o.grLinkGone(8, time.Now()); !lost || !wait {
		t.Error("an unnumbered link is known by its ifindex:", lost, wait)
	}
	for _, c := range []struct {
		conf, addr, name string
		want             bool
	}{{"eth1", "", "eth1", true}, {"eth1", "", "eth2", false}, {"", "10.0.0.1", "eth2", true}, {"2001:db8::1", "", "eth2", true}, {"eth1", "10.0.0.1", "eth2", false}} {
		if pendingIface(c.conf, c.addr, c.name) != c.want {
			t.Errorf("pendingIface%+v", c)
		}
	}
}

// Reports reach every instance, those in VRFs too.
func TestLinkEventReachesVRFs(t *testing.T) {
	r := &Router{vrfIGPs: map[string]*vrfIGP{}, mrib: newMainRIB(nil)}
	mk := func() *OSPF {
		o, err := newOSPF(&OSPFConfig{Area: "0.0.0.0"}, ip("1.1.1.1"), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		o.log, o.ctx = discardLogger(), t.Context()
		o.attach(&ospfIface{ifc: &ifaceInfo{Name: "gone0", Index: 1 << 30, Addr: ip("10.0.0.1"), Prefix: pfx("10.0.0.0/24"), Bits: 24}, cfg: OSPFIfaceConf{Name: "gone0"}, passive: true, nbrs: map[netip.Addr]*ospfNbr{}}, 0)
		return o
	}
	r.ospf, r.vrfIGPs["red"] = mk(), &vrfIGP{ospf: mk()}
	r.noteLinkTargets()
	r.stateMu.Lock() // a configuration change in progress holds nothing up
	r.portLinkChanged(1<<30, false)
	r.stateMu.Unlock()
	if len(r.ospf.ifaces) != 0 || len(r.vrfIGPs["red"].ospf.ifaces) != 0 {
		t.Error("an instance did not hear of the link")
	}
	if n := len(r.igps()); n != 2 {
		t.Errorf("%d instances", n)
	}
}

// Reading the counters may take long: a link notification does not wait for it, and the
// state read before the notification does not undo it.
func TestLinkEventDuringSample(t *testing.T) {
	st := newIfStats(time.Now)
	ctx, cancel := context.WithCancel(t.Context())
	events, heard := make(chan linkEvent), make(chan bool, 1)
	reading, read, done := make(chan bool), make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		followIfStats(ctx, st, events, func() ([]ifaceView, error) {
			reading <- true
			<-read
			return []ifaceView{{Name: "eth1", Index: 5, Up: true, Oper: "up"}}, nil
		}, func(_ int, up bool) { heard <- up })
	}()
	<-reading
	events <- linkEvent{name: "eth1", index: 5, admin: true}
	select {
	case up := <-heard:
		if up {
			t.Error("reported as up")
		}
	case <-time.After(20 * time.Second):
		t.Error("the notification waits for the sample")
	}
	cancel()
	close(read)
	<-done
	if h := st.links["eth1"]; h == nil || h.up {
		t.Errorf("the old sample won: %+v", h)
	}
}

// VPP reports a port; the subinterfaces on it go with it.
func TestVPPLinksSubinterfaces(t *testing.T) {
	l := newVPPLinks()
	l.lower = func(i int) int { return map[int]int{20: 11, 21: 20, 30: 12}[i] }
	l.index = func(dev string) int { return map[string]int{"vpp1": 11, "vpp2": 12, "veth2": 32}[dev] }
	l.alive = func(i int) bool { return i != 32 }
	if got := l.over(11, []int{11, 12, 20, 21, 30}); !slices.Equal(got, []int{20, 21}) {
		t.Error("over the port:", got)
	}
	l.learn([]VPPPort{{Name: "vpp1"}, {Name: "vpp2", AFPacket: "veth2"}})
	if !l.isDown(12) || !l.isDown(30) || l.isDown(11) {
		t.Error("a port that starts without a link")
	}
	l.set(11, false)
	for _, i := range []int{11, 20, 21} {
		if !l.isDown(i) {
			t.Error("up:", i)
		}
		if _, up := l.translate(i, true); up {
			t.Error("the kernel's report about the mirror counts:", i)
		}
	}
}

// isisTwoLinks is r1 and r2 with two links, the first one better, for IPv4 and IPv6 with a
// topology of its own.
func isisTwoLinks(t *testing.T, o ISISOptions) (r1 *isisRouter, links *testLinks) {
	n := newISISNet(t)
	links = &testLinks{}
	o.MultiTopology = "on"
	conf := func(host, id string) ISISConfig {
		a, b := fastIf("eth0"), fastIf("eth1")
		a.Network, b.Network, b.Metric = "point-to-point", "point-to-point", 50
		c := isisCfg(host, "0000.0000."+id, "", a, b, ISISIfaceConf{Name: "lo"})
		c.ISISOptions = o
		if o.SPFSecond > 0 {
			c.SPFInt = 1
		}
		return c
	}
	r1 = n.router(conf("r1", "0001"), isisIf{"eth0", "x", "10.0.1.1/24"}, isisIf{"eth1", "y", "10.0.2.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(conf("r2", "0002"), isisIf{"eth0", "x", "10.0.1.2/24"}, isisIf{"eth1", "y", "10.0.2.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r1.v6("eth0", "fe80::1:1")
	r1.v6("eth1", "fe80::1:2")
	r2.v6("eth0", "fe80::2:1")
	r2.v6("eth1", "fe80::2:2")
	r1.v6("lo", "", "2001:db8::1/128")
	r2.v6("lo", "", "2001:db8::2/128")
	// these tests look right after an event: on a busy machine, too, it must have its answer
	r1.s.links.facts.wait, r1.s.links.opens.wait = time.Minute, time.Minute
	r1.s.followLinks(links.up)
	n.start()
	wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
	wantRoute(t, r1, "2001:db8::2/128", "fe80::2:1")
	eventually(t, 20*time.Second, "both adjacencies", func() bool { return len(r1.s.Status().Adjacency) == 2 })
	return r1, links
}

// With each kind of back-off the first link event runs SPF at once, for both topologies, and
// the next ones follow that back-off alone.
func TestISISLinkEventsOneBackoff(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		name string
		o    ISISOptions
		most func(d time.Duration) int // SPF runs while the link flaps for d
	}{
		// 0, 0.2, 0.6, 1.4, 3 s, and the engine's tick twice a second
		{"default", ISISOptions{}, func(d time.Duration) int { return 6 + int(d/(500*time.Millisecond)) }},
		// 0, 0.05, 0.15, 0.35, 0.75 s, then once a second
		{"spf-interval", ISISOptions{SPFSecond: 50}, func(d time.Duration) int { return 6 + int(d/time.Second) }},
		// 0, then every 50 ms for 500 ms, then once a second
		{"spf-delay-ietf", ISISOptions{SPFDelay: &ISISSPFDelay{Short: 50, Long: 1000, Holddown: 1500, Learn: 500}},
			func(d time.Duration) int { return 13 + int(d/time.Second) }},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			r1, links := isisTwoLinks(t, x.o)
			s := r1.s
			quiet := func() { // every back-off has started over, and the LSPs are older than the generation interval
				eventually(t, 60*time.Second, "no SPF for a while", func() bool {
					s.mu.Lock()
					defer s.mu.Unlock()
					return time.Since(s.lv[2].spfAt) > 3*time.Second && time.Since(s.lv[2].ownAt) > 1500*time.Millisecond
				})
			}
			quiet()
			event := func(up bool) {
				links.set(1, up)
				s.linkEvent(1, "eth0", up)
			}
			runs := func() int {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.lv[2].spfRuns
			}
			before := runs()
			event(false)
			if r, ok := r1.route("2.2.2.2/32"); !ok || r.NextHop != ip("10.0.2.2") {
				t.Errorf("IPv4 is not over the other link at once: %+v", r)
			}
			if r, ok := r1.route("2001:db8::2/128"); !ok || r.NextHop != ip("fe80::2:2") {
				t.Errorf("IPv6 is not over the other link at once: %+v", r)
			}
			if n := runs() - before; n != 1 {
				t.Errorf("%d SPF runs for the first event", n)
			}
			event(true)
			s.mu.Lock()
			due, own := s.lv[2].sched.spfDue, s.carrier.timer != nil
			if s.lv[2].spfRuns != before+1 {
				t.Log("slow machine: the second event ran as well")
			} else if x.name == "default" {
				if !own || !due.IsZero() {
					t.Errorf("the second event must wait for linkBackoff: timer %v, due %v", own, due)
				}
			} else if own || due.IsZero() || time.Until(due) > 50*time.Millisecond {
				t.Errorf("the second event must wait for the configured back-off only: timer %v, due in %v", own, time.Until(due))
			}
			s.mu.Unlock()

			quiet()
			before, begin, flaps := runs(), time.Now(), 0
			for time.Since(begin) < 3*time.Second {
				flaps++
				event(false)
				time.Sleep(5 * time.Millisecond)
				event(true)
				time.Sleep(5 * time.Millisecond)
			}
			d := time.Since(begin)
			n := runs() - before
			if n < 2 || n > x.most(d) {
				t.Errorf("%d SPF runs for %d flaps in %v, want at most %d", n, flaps, d, x.most(d))
			}
			t.Logf("%d flaps, %d SPF runs", flaps, n)
			wantRoute(t, r1, "2.2.2.2/32", "10.0.1.2")
			wantRoute(t, r1, "2001:db8::2/128", "fe80::2:1")
		})
	}
}

// The LDP holddown of a link that returns starts over: it expired the last time.
func TestISISLinkDownRestartsLDPHolddown(t *testing.T) { // not parallel: LDP's state is one for the process
	old, oldConf := ldpSyncState.Load(), ldpSyncCfg.Load()
	defer func() { ldpSyncState.Store(old); ldpSyncCfg.Store(oldConf) }()
	ldpSyncCfg.Store(&ldpSyncConf{holddown: time.Minute})
	ldpSyncState.Store(&map[string]bool{"eth0": false})
	n := newISISNet(t)
	c := isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"))
	c.LDPSync = true
	s := n.router(c, isisIf{"eth0", "x", "10.0.1.1/24"}).s
	links := &testLinks{}
	s.followLinks(links.up)
	s.mu.Lock()
	s.ctx = n.ctx
	if _, err := s.openCircuit(n.ctx, s.cfg.Interfaces[0], 1); err != nil {
		t.Fatal(err)
	}
	s.ldps.since = map[string]time.Time{"eth0": time.Now().Add(-time.Hour)}
	s.ldpSyncTick(time.Now())
	if m := s.circMetric(s.circuits[0]); m != 10 {
		t.Errorf("metric %d after the holddown", m)
	}
	s.mu.Unlock()
	links.set(1, false)
	s.linkEvent(1, "eth0", false)
	links.set(1, true)
	s.linkEvent(1, "eth0", true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.circuits) != 1 {
		t.Fatal("the circuit is not back")
	}
	if m := s.circMetric(s.circuits[0]); m != isisMaxLinkMetric-1 {
		t.Errorf("metric %d on a link that waits for LDP again", m)
	}
}

func TestISISLinkDownEndsHelper(t *testing.T) {
	t.Parallel()
	g := newGRRig(t, "", true)
	links := &testLinks{}
	g.r1.s.followLinks(links.up)
	g.r2.s.graceStop(30*time.Second, 1, time.Second)
	eventually(t, 5*time.Second, "r1 helps", func() bool { return g.r1.s.Status().GR.Helping == 1 })
	links.set(1, false)
	g.r1.s.linkEvent(1, "eth0", false)
	if st := g.r1.s.Status(); st.GR.Helping != 0 || len(st.Adjacency) != 0 {
		t.Errorf("still helping: %+v %+v", st.GR, st.Adjacency)
	}
	if _, ok := g.r1.route("3.3.3.3/32"); ok {
		t.Error("the route through the dead link stays")
	}
}

// A restarting router waits for a link that goes away meanwhile, but not for long, and a
// flap does not end the restart.
func TestISISLinkFlapWhileRestarting(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"", "broadcast"} {
		t.Run(orStr(network, "p2p"), func(t *testing.T) {
			t.Parallel()
			g := newGRRig(t, network, true)
			g.r2.s.graceStop(60*time.Second, 1, time.Second) // a plain stop says goodbye instead
			g.stop()
			time.Sleep(300 * time.Millisecond)
			r := g.newR2(network)
			s, links, open, silent := r.s, &testLinks{}, r.s.openSock, true
			s.openSock = func(i *ifaceInfo) (frameConn, error) {
				if i.Name == "eth1" && silent { // r3 is not heard at first: the restart cannot end
					silent = false
					return &memConn{hub: &memHub{}, mac: i.MAC, in: make(chan memFrame), closed: make(chan struct{})}, nil
				}
				return open(i)
			}
			s.followLinks(links.up)
			s.gr.begin(&igpBoot{until: time.Now().Add(60 * time.Second), sweep: newIGPSweep("isis", nil, nil)}, discardLogger())
			go s.Run(g.n.ctx)
			synced := func(after time.Duration) bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				now, ok := time.Now().Add(after), true
				s.eachLevel(func(lv *isisLevel) { ok = ok && s.grSynced(lv, now) })
				return ok
			}
			eventually(t, 10*time.Second, "r1 adjacent", func() bool { return len(s.Status().Adjacency) > 0 })
			time.Sleep(time.Second)
			if !s.Status().GR.Restarting || synced(grLinkWait) {
				t.Fatal("the restart is over without r3")
			}
			links.set(2, false)
			s.linkEvent(2, "eth1", false)
			eventually(t, 20*time.Second, "nothing to wait for but the link", func() bool { return synced(grLinkWait) || !s.Status().GR.Restarting })
			if !s.Status().GR.Restarting || synced(0) {
				t.Fatal("the flap ended the restart")
			}
			links.set(2, true)
			s.linkEvent(2, "eth1", true)
			eventually(t, 40*time.Second, "restart over", func() bool { return !s.Status().GR.Restarting })
			if st := s.Status().GR; st.ExitReason != "databases synchronized" {
				t.Errorf("%+v", st)
			}
			wantRoute(t, r, "3.3.3.3/32", "10.0.23.3")
		})
	}
}

// Two links to one neighbor in two areas, with a virtual link through area 1. (Both areas on
// one link, RFC 5185, is not implemented.) Whichever link fails, the area border router
// uses the other area at once, tells its neighbors, and goes back when the link returns.
func TestOSPFLinkDownBetweenAreas(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	links := &testLinks{}
	vl := func(rid string) OSPFConfig {
		return OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", VirtualLinks: []string{rid}}}}
	}
	l.router("r2", "2.2.2.2", vl("1.1.1.1"), labIf{seg: "x", addr: "10.0.1.2/24", cost: 10}, labIf{seg: "y", addr: "10.0.2.2/24", area: "0.0.0.1", cost: 20},
		labIf{addr: "10.2.0.2/32", loop: true}, labIf{addr: "10.2.1.2/32", area: "0.0.0.1", loop: true})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "z", addr: "10.0.3.3/24", cost: 10})
	l.prep = func(o *OSPF) { o.followLinks(links.up) }
	r1 := l.router("r1", "1.1.1.1", vl("2.2.2.2"), labIf{seg: "x", addr: "10.0.1.1/24", cost: 10}, labIf{seg: "y", addr: "10.0.2.1/24", area: "0.0.0.1", cost: 20},
		labIf{seg: "z", addr: "10.0.3.1/24", cost: 10})
	settled := func() {
		t.Helper()
		ospfWantRoute(t, r1, "10.2.0.2/32", 10)
		ospfWantRoute(t, r1, "10.2.1.2/32", 20)
		eventually(t, 30*time.Second, "all adjacencies, the virtual link's too", func() bool { return ospfFull(r1) == 4 })
		ospfWantRoute(t, r3, "10.2.0.2/32", 20)
		ospfWantRoute(t, r3, "10.2.1.2/32", 20) // r2 is an area border router as well
		time.Sleep(2 * minLSInterval)
	}
	via := func(what, prefix, nh string) {
		t.Helper()
		if r, ok := r1.route(prefix); !ok || r.NextHop != ip(nh) {
			t.Errorf("%s: %s not over %s at once: %+v", what, prefix, nh, r)
		}
	}
	settled()
	links.set(10, false)
	r1.linkEvent(10, "r1-a", false)
	via("backbone link lost", "10.2.0.2/32", "10.0.2.2")
	via("backbone link lost", "10.2.1.2/32", "10.0.2.2")
	ospfWantRoute(t, r3, "10.2.0.2/32", 30)
	ospfWantRoute(t, r3, "10.2.1.2/32", 30)
	links.set(10, true)
	r1.linkEvent(10, "r1-a", true)
	settled()
	links.set(11, false)
	r1.linkEvent(11, "r1-b", false)
	via("area 1 link lost", "10.2.0.2/32", "10.0.1.2")
	via("area 1 link lost", "10.2.1.2/32", "10.0.1.2")
	ospfWantRoute(t, r3, "10.2.1.2/32", 20)
	links.set(11, true)
	r1.linkEvent(11, "r1-b", true)
	settled()
}

// A restarting router waits for a lost multi-area adjacency until its neighbor is back, and no
// longer: the link has the neighbor's address in the router LSA, not one of the interface.
func TestLinkLostWithMultiArea(t *testing.T) {
	o := &OSPF{log: slog.New(slog.DiscardHandler)}
	n := &ospfNbr{rid: 2, addr: netip.MustParseAddr("10.0.1.2")}
	i := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Index: 3, Addr: netip.MustParseAddr("10.0.1.1")}, nbrs: map[netip.Addr]*ospfNbr{}}
	x := &ospfIface{ifc: i.ifc, parent: i, nbrs: map[netip.Addr]*ospfNbr{n.addr: n}}
	i.multis = []*ospfIface{x}
	o.linkLost(i) // both links of the old router LSA are lost
	now := time.Now()
	if !o.grLinkWaits(now) || o.grLinkWaits(now.Add(grLinkWait)) {
		t.Fatal("the lost links are not waited for, or for too long")
	}
	o.ifaces = []*ospfIface{i} // the interface is back, the multi-area neighbor is not
	if lost, wait := o.grLinkGone(addrToU32(i.ifc.Addr), now); lost || wait {
		t.Error("the interface is back and still counts as lost")
	}
	if !o.grLinkWaits(now) {
		t.Error("the multi-area adjacency is not waited for")
	}
	o.ifaces = []*ospfIface{i, x}
	if o.grLinkWaits(now) {
		t.Error("everything is back, and the restart still waits")
	}
}
