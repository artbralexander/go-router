package main

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func pfxRoute(p, nh, ifn string) pimRoute { return pimRoute{netip.MustParsePrefix(p), ip(nh), ifn} }

// pimDiamond is a source LAN with R1 and R2, both also on the LAN "mid", where R3 and R4
// receive for a LAN each. R3 routes to the source through R1 and R4 through R2, so both
// upstream routers are asked for the same traffic on "mid".
func pimDiamond(t *testing.T, rp string) (l *pimLab, r [5]*pimLabRouter, h3, h4 *pimHost) {
	l = newPIMLab(t)
	cfg := PIMConfig{JoinPruneInterval: 60} // only triggered messages count in these tests
	if rp != "" {
		cfg.RPs = []PIMRPConf{{Address: rp}}
	}
	r[1] = l.router("R1", "1.1.1.1", cfg, nil, pimLabIf{seg: "src", addr: "10.1.0.1/24"}, pimLabIf{seg: "mid", addr: "10.2.0.1/24"})
	r[2] = l.router("R2", "2.2.2.2", cfg, nil, pimLabIf{seg: "src", addr: "10.1.0.2/24"}, pimLabIf{seg: "mid", addr: "10.2.0.2/24"})
	r[3] = l.router("R3", "3.3.3.3", cfg, []pimRoute{pfxRoute("10.1.0.0/24", "10.2.0.1", "R3-a")},
		pimLabIf{seg: "mid", addr: "10.2.0.3/24"}, pimLabIf{seg: "rcv3", addr: "10.3.0.3/24"})
	r[4] = l.router("R4", "4.4.4.4", cfg, []pimRoute{pfxRoute("10.1.0.0/24", "10.2.0.2", "R4-a")},
		pimLabIf{seg: "mid", addr: "10.2.0.4/24"}, pimLabIf{seg: "rcv4", addr: "10.4.0.4/24"})
	waitFor(t, 10*time.Second, "neighbors", func() bool {
		return len(r[3].status().Neighbors) == 3 && len(r[4].status().Neighbors) == 3 && len(r[1].status().Neighbors) == 4
	})
	return l, r, l.host("rcv3", "10.3.0.100"), l.host("rcv4", "10.4.0.100")
}

// oneCopy checks that a segment carries each packet of the source LAN once.
func (l *pimLab) oneCopy(seg, from, s, g string, h *pimHost) {
	l.t.Helper()
	if err := l.copiedOnce(seg, from, s, g, h); err != nil {
		l.t.Error(err)
	}
}

func (l *pimLab) copiedOnce(seg, from, s, g string, h *pimHost) error {
	ratio := func() (sent, copies, got int) {
		a, b, c := l.wire(from, s, g), l.wire(seg, s, g), h.got(s, g)
		time.Sleep(time.Second)
		return l.wire(from, s, g) - a, l.wire(seg, s, g) - b, h.got(s, g) - c
	}
	var sent, copies, got int
	for n := 0; n < 15; n++ {
		if sent, copies, got = ratio(); sent >= 5 && abs(copies-sent) <= 1 && abs(got-sent) <= 1 {
			return nil
		}
	}
	return fmt.Errorf("%s carries %d copies of %d packets, the receiver got %d", seg, copies, sent, got)
}

func abs(a int) int { return max(a, -a) }

func TestPIMAssertOneForwarder(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, group, rp string }{{"ssm", "232.5.5.5", ""}, {"shared tree", "239.5.5.5", "10.1.0.1"}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l, r, h3, h4 := pimDiamond(t, c.rp)
			var srcs []string
			if c.rp == "" {
				srcs = []string{"10.1.0.100"}
			}
			h3.join(c.group, true, srcs...)
			h4.join(c.group, true, srcs...)
			l.stream("src", "10.1.0.100", c.group)
			waitFor(t, 15*time.Second, "data at both receivers", func() bool {
				return h3.got("10.1.0.100", c.group) > 3 && h4.got("10.1.0.100", c.group) > 3
			})
			l.oneCopy("mid", "src", "10.1.0.100", c.group, h3)
			l.oneCopy("mid", "src", "10.1.0.100", c.group, h4)
			// equal routes: the higher address forwards, and R3 has moved its Join there
			waitFor(t, 5*time.Second, "R2 wins", func() bool {
				win := func(x PIMAssertStatus) bool { return x.State == "Winner" }
				return slices.ContainsFunc(r[2].status().Asserts, win) && !slices.ContainsFunc(r[1].status().Asserts, win)
			})
			// the winner leaves: the other takes over at once
			before3, before4 := h3.got("10.1.0.100", c.group), h4.got("10.1.0.100", c.group)
			if c.rp == "" {
				r[2].pim.mu.Lock()
				r[2].ifs = map[string]*ifaceInfo{}
				r[2].pim.scanIfaces(time.Now())
				r[2].pim.mu.Unlock()
				r[4].pim.mu.Lock()
				r[4].routes = []pimRoute{pfxRoute("10.1.0.0/24", "10.2.0.1", "R4-a")}
				r[4].pim.recompute()
				r[4].pim.mu.Unlock()
				waitFor(t, 6*time.Second, "data after the winner left", func() bool {
					return h3.got("10.1.0.100", c.group) > before3+5 && h4.got("10.1.0.100", c.group) > before4+5
				})
			}
		})
	}
}

func TestPIMAssertMetricOrder(t *testing.T) {
	a := func(rpt bool, pref, metric uint32, addr string) assertMetric {
		return assertMetric{rpt: rpt, pref: pref, metric: metric, addr: ip(addr)}
	}
	order := []assertMetric{a(false, 0, 0, "10.0.0.1"), a(false, 20, 100, "10.0.0.1"), a(false, 110, 5, "10.0.0.9"), a(false, 110, 5, "10.0.0.1"),
		a(false, 110, 6, "10.0.0.9"), a(true, 0, 0, "10.0.0.1"), a(true, 110, 1, "10.0.0.1"), infiniteMetric()}
	for x := range order {
		for y := range order {
			if got := order[x].better(order[y]); got != (x < y) {
				t.Errorf("%d better than %d = %v", x, y, got)
			}
		}
	}
	m := &pimAssertMsg{Group: ip("239.1.2.3"), Source: ip("10.0.0.1"), RPT: true, Pref: 110, Metric: 20}
	typ, body, err := pimParse(m.encode())
	if got, err2 := parsePIMAssert(body); err != nil || err2 != nil || typ != pimAssert || *got != *m {
		t.Errorf("round trip: %v %v %+v", err, err2, got)
	}
}

// TestPIMPruneOnLeave: with long holdtimes the tree must go by Prune messages.
func TestPIMPruneOnLeave(t *testing.T) {
	t.Parallel()
	steady(t, time.Second, 200*time.Millisecond, func() error {
		l, r, h3, h4 := pimDiamond(t, "")
		h3.join("232.6.6.6", true, "10.1.0.100")
		h4.join("232.6.6.6", true, "10.1.0.100")
		l.stream("src", "10.1.0.100", "232.6.6.6")
		if err := within(15*time.Second, "data at both receivers", func() bool {
			return h3.got("10.1.0.100", "232.6.6.6") > 3 && h4.got("10.1.0.100", "232.6.6.6") > 3
		}); err != nil {
			return err
		}
		if err := l.copiedOnce("mid", "src", "10.1.0.100", "232.6.6.6", h4); err != nil {
			return err
		}
		// one receiver leaves: its Prune is overridden and the other sees no gap
		h3.leave("232.6.6.6")
		for n := 0; n < 4; n++ {
			if err := l.copiedOnce("mid", "src", "10.1.0.100", "232.6.6.6", h4); err != nil {
				return err
			}
		}
		h4.leave("232.6.6.6")
		if err := within(5*time.Second, "nothing on the link", func() bool {
			a := l.wire("mid", "10.1.0.100", "232.6.6.6")
			time.Sleep(500 * time.Millisecond)
			return l.wire("mid", "10.1.0.100", "232.6.6.6") == a
		}); err != nil {
			return err
		}
		_ = r
		return nil
	})
}

// TestPIMWakesForEveryDeadline: a deadline set while an earlier one is pending is not left
// to the tick. An override Join that late (up to 2.5 s and a tick of 1 s) comes after the
// upstream's prune delay of 3 s: other receivers lose packets when a router leaves.
func TestPIMWakesForEveryDeadline(t *testing.T) {
	t.Parallel()
	p, err := newPIM(&PIMConfig{}, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	todo := []time.Duration{40 * time.Millisecond, 90 * time.Millisecond, 91 * time.Millisecond, 200 * time.Millisecond}
	for _, n := range []int{1, 0, 3, 2, 1} { // any order, one of them twice
		p.wakeAt(start.Add(todo[n]))
	}
	for len(todo) > 0 {
		select {
		case <-p.wake.C:
			now := time.Now()
			p.woken(now)
			for len(todo) > 0 && !now.Before(start.Add(todo[0])) {
				todo = todo[1:]
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("nobody wakes for %v", todo)
		}
	}
	if len(p.wakes) != 0 {
		t.Errorf("left over: %v", p.wakes)
	}
}

// TestPIMLateReceiver: the RP remembers a source nobody wanted, so that a receiver that
// joins later does not wait for the next probe of the first-hop router.
func TestPIMLateReceiver(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.l.stream("src", "10.1.0.100", "239.7.7.7")
	waitFor(t, 10*time.Second, "register-stop", func() bool {
		x.r1.pim.mu.Lock()
		defer x.r1.pim.mu.Unlock()
		sg := x.r1.pim.sgs[sgKey{ip("10.1.0.100"), ip("239.7.7.7")}]
		if sg == nil || sg.regStop.IsZero() {
			return false
		}
		sg.regStop = time.Now().Add(time.Hour) // no more registers or probes
		return true
	})
	x.rcv.join("239.7.7.7", true)
	waitFor(t, 5*time.Second, "data without another register", func() bool { return x.rcv.got("10.1.0.100", "239.7.7.7") > 3 })
}

func TestPIMSPTThresholdInfinity(t *testing.T) {
	t.Parallel()
	l, r, h3, _ := pimDiamond(t, "10.1.0.1")
	r[3].pim.mu.Lock()
	r[3].pim.cfg.SPTThreshold = "infinity"
	r[3].pim.mu.Unlock()
	h3.join("239.8.8.8", false)
	l.stream("src", "10.1.0.100", "239.8.8.8")
	waitFor(t, 10*time.Second, "data", func() bool { return h3.got("10.1.0.100", "239.8.8.8") > 3 })
	time.Sleep(time.Second)
	r[3].pim.mu.Lock()
	defer r[3].pim.mu.Unlock()
	if sg := r[3].pim.sgs[sgKey{ip("10.1.0.100"), ip("239.8.8.8")}]; sg == nil || sg.spt {
		t.Errorf("source tree joined despite spt-threshold infinity: %+v", sg)
	}
}

// TestPIMIgnoresStrangers: Join/Prune and Assert count only from a neighbor.
func TestPIMIgnoresStrangers(t *testing.T) {
	t.Parallel()
	l := newPIMLab(t)
	a := l.router("A", "1.1.1.1", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.1/24"})
	waitFor(t, 5*time.Second, "started", func() bool { return a.ifst().Name != "" })
	a.pim.mu.Lock()
	defer a.pim.mu.Unlock()
	i := a.pim.ifaces[0]
	jp := &pimJoinPruneMsg{Upstream: ip("10.9.0.1"), Holdtime: 210, Groups: []pimJPGroup{{Group: ip("232.1.1.1"), Joins: []pimSrc{{Addr: ip("10.1.1.1")}}}}}
	rx := pimRx{ifc: i, src: ip("10.9.0.7"), dst: allPIMRouters, data: jp.encode()}
	a.pim.receive(rx)
	if len(a.pim.sgs) != 0 {
		t.Error("Join from an unknown router accepted")
	}
	a.pim.receive(pimRx{ifc: i, src: ip("10.9.0.7"), dst: allPIMRouters, data: (&pimHelloMsg{Holdtime: 105}).encode()})
	a.pim.receive(rx)
	if len(a.pim.sgs) != 1 {
		t.Error("Join from a neighbor ignored")
	}
}

// TestPIMInterfaceFollowsKernel: an interface that goes, returns or changes its address.
func TestPIMInterfaceFollowsKernel(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, false)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	set := func(info *ifaceInfo) {
		x.r2.pim.mu.Lock()
		defer x.r2.pim.mu.Unlock()
		if info == nil {
			delete(x.r2.ifs, "R2-b")
			return
		}
		x.r2.ifs["R2-b"] = info
	}
	was := *x.r2.ifs["R2-b"]
	set(nil)
	waitFor(t, 5*time.Second, "goodbye at R3", func() bool { return len(x.r3.status().Neighbors) == 0 && len(x.r2.status().Interfaces) == 1 })
	was.Addr, was.Index = ip("10.23.0.22"), 99
	set(&was)
	waitFor(t, 5*time.Second, "back with the new address", func() bool {
		n := x.r3.status().Neighbors
		return len(n) == 1 && n[0].Address == "10.23.0.22" && len(x.r2.status().Neighbors) == 2
	})
}

func TestPIMSplitGroup(t *testing.T) {
	jg := pimJPGroup{Group: ip("239.1.1.1"), Joins: []pimSrc{{Addr: ip("1.1.1.1"), Wildcard: true}}}
	for n := 0; n < 200; n++ {
		s := netip.AddrFrom4([4]byte{10, 0, 0, byte(n)})
		jg.Joins = append(jg.Joins, pimSrc{Addr: s})
		jg.Prunes = append(jg.Prunes, pimSrc{Addr: s, RPT: true})
	}
	joins, prunes := 0, 0
	for n, part := range splitJPGroup(jg) {
		if len(part.Joins)+len(part.Prunes) >= pimJPMax {
			t.Errorf("part %d has %d sources", n, len(part.Joins)+len(part.Prunes))
		}
		if n == 0 && !part.Joins[0].Wildcard {
			t.Error("the (*,G) Join is not first")
		}
		joins, prunes = joins+len(part.Joins), prunes+len(part.Prunes)
	}
	if joins != 201 || prunes != 200 {
		t.Errorf("%d joins, %d prunes", joins, prunes)
	}
}

// igmpBed is one router interface whose IGMP state is driven by hand.
func igmpBed(t *testing.T) (*PIM, *pimIface) {
	l := newPIMLab(t)
	r := l.router("A", "1.1.1.1", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.1/24"})
	waitFor(t, 5*time.Second, "started", func() bool { return r.ifst().Name != "" })
	r.pim.mu.Lock()
	t.Cleanup(r.pim.mu.Unlock)
	return r.pim, r.pim.ifaces[0]
}

func TestIGMPStateTable(t *testing.T) {
	g, h1, h2 := ip("239.1.1.1"), ip("10.9.0.50"), ip("10.9.0.51")
	a, b := ip("10.1.0.1"), ip("10.1.0.2")
	p, i := igmpBed(t)
	rep := func(from netip.Addr, typ byte, srcs ...netip.Addr) {
		p.igmpReceive(pimRx{ifc: i, src: from, dst: igmpV3ReportDest, data: encodeIGMPReportV3([]igmpRecord{{Type: typ, Group: g, Sources: srcs}})})
	}
	later := func(d time.Duration) { p.igmpTimers(i, time.Now().Add(d)) }
	want := func(what string, star, srcA, srcB, exclA bool) {
		t.Helper()
		if i.localStar(g) != star || i.localSource(g, a) != srcA || i.localSource(g, b) != srcB || i.localExclude(g, a) != exclA {
			t.Errorf("%s: star %v, A %v, B %v, A excluded %v", what, i.localStar(g), i.localSource(g, a), i.localSource(g, b), i.localExclude(g, a))
		}
	}
	rep(h1, igmpAllowNew, a, b)
	want("INCLUDE {A,B}", false, true, true, false)
	// one host drops B: it stays for the last member query time, then goes
	rep(h1, igmpBlockOld, b)
	want("BLOCK {B}, asked", false, true, true, false)
	later(i.igmp.lmqt() + 50*time.Millisecond)
	want("BLOCK {B}, no answer", false, true, false, false)
	// everything but A: A is still wanted by the first host
	rep(h2, igmpToExclude, a)
	want("EXCLUDE {A}, A requested", true, false, false, false)
	rep(h1, igmpToInclude)
	// h2 answers the query, nobody asks for A
	rep(h2, igmpIsExclude, a)
	later(i.igmp.membership() - 100*time.Millisecond)
	want("EXCLUDE {A}", true, false, false, true)
	rep(h1, igmpAllowNew, a)
	want("EXCLUDE, A requested again", true, false, false, false)
	// a v2 host in the same group: sources no longer count
	p.igmpReceive(pimRx{ifc: i, src: h1, dst: g, data: encodeIGMPReportV2(g)})
	rep(h2, igmpToExclude, a)
	want("with a v2 host", true, false, false, false)
	p.igmpReceive(pimRx{ifc: i, src: h1, dst: allRoutersGroup, data: encodeIGMPLeave(g)})
	want("leave, asked", true, false, false, false)
	later(i.igmp.lmqt() + 50*time.Millisecond)
	if i.igmp.groups[g] != nil && i.localStar(g) {
		t.Error("the group stays after the last member left")
	}
}

// TestIGMPLeaveKeepsOtherMember: when one of two members leaves, the other keeps
// receiving, because the router asks before it stops.
func TestIGMPLeaveKeepsOtherMember(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	other := x.l.host("rcv", "10.3.0.101")
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.rcv.join("239.1.1.9", true)
	other.join("239.1.1.9", true)
	x.l.stream("src", "10.1.0.100", "239.1.1.9")
	waitFor(t, 10*time.Second, "data", func() bool { return other.got("10.1.0.100", "239.1.1.9") > 5 })
	x.rcv.leave("239.1.1.9")
	x.l.oneCopy("rcv", "src", "10.1.0.100", "239.1.1.9", other)
}

func TestIGMPFloatCode(t *testing.T) {
	for v := 0; v < 31744; v += 7 {
		got := igmpMaxRespTime(igmpFloatCode(v))
		if got > v || v < 128 && got != v || float64(v-got) > float64(v)*0.07 {
			t.Fatalf("%d encodes as %d", v, got)
		}
	}
}

// The RP is one of two routers that forward onto a LAN, and loses the Assert for a source.
// Routers behind the LAN prune the source from the tree of the RP, in the message that
// joins it: FRR as the RP goes by that Prune, not by the lost Assert.
func TestPIMAssertPrunesAtRP(t *testing.T) {
	t.Parallel()
	l, r, h3, h4 := pimDiamond(t, "10.2.0.1")
	h3.join("239.1.1.1", false)
	h4.join("239.1.1.1", false)
	l.stream("src", "10.1.0.100", "239.1.1.1")
	prune := jpEntry{ip("239.1.1.1"), ip("10.1.0.100"), jpRPT}
	for _, n := range []int{3, 4} {
		p := r[n].pim
		waitFor(t, 20*time.Second, "Prune(S,G,rpt) to the RP", func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			to, ok := p.sent[prune]
			return ok && to.nbr == ip("10.2.0.1")
		})
	}
	l.oneCopy("mid", "src", "10.1.0.100", "239.1.1.1", h3)
}
