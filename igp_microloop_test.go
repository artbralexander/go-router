package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// What fast reroute and microloop avoidance do together with goodbyes, graceful restarts,
// traffic engineering, SRv6 and a second IGP with the same prefixes.

func microloopOn() *FRRConfig {
	return &FRRConfig{Areas: map[string]string{"": "low"}, Microloop: true, MicroloopDelay: 1000}
}

// noFailure watches a table: the returned function fails the test if a link or a neighbor
// was reported as failed since.
func noFailure(t *testing.T, m *MainRIB) func() {
	hit := make(chan struct{}, 1)
	m.OnFailure(func() {
		select {
		case hit <- struct{}{}:
		default:
		}
	})
	return func() {
		t.Helper()
		m.OnFailure(nil)
		select {
		case <-hit:
			t.Error("microloop avoidance took a graceful restart for a failure")
		default:
		}
	}
}

// A neighbor that stops cleanly says goodbye. Its routes take their repair path at once and
// stay there for the wait, as after any failure of the link.
func TestMicroloopGoodbyeOSPF(t *testing.T) {
	t.Parallel()
	for _, bcast := range []bool{false, true} {
		t.Run(map[bool]string{false: "point-to-point", true: "broadcast"}[bcast], func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			s := l.router("s", "192.0.2.1", OSPFConfig{IGPOptions: IGPOptions{FastReroute: microloopOn()}}, labIf{seg: "se", addr: "10.0.1.1/24", cost: 10, bcast: bcast}, labIf{seg: "sb", addr: "10.0.2.1/24", cost: 15})
			all := l.ctx
			var stop context.CancelFunc
			l.ctx, stop = context.WithCancel(all)
			l.router("e", "192.0.2.2", OSPFConfig{}, labIf{seg: "se", addr: "10.0.1.2/24", cost: 10, bcast: bcast}, labIf{seg: "ed", addr: "10.0.3.2/24", cost: 10})
			l.ctx = all
			l.router("b", "192.0.2.3", OSPFConfig{}, labIf{seg: "sb", addr: "10.0.2.3/24", cost: 15}, labIf{seg: "bd", addr: "10.0.4.3/24", cost: 10})
			l.router("d", "192.0.2.4", OSPFConfig{}, labIf{seg: "ed", addr: "10.0.3.4/24", cost: 10}, labIf{seg: "bd", addr: "10.0.4.4/24", cost: 10}, labIf{addr: "192.0.2.4/32", loop: true})
			p := pfx("192.0.2.4/32")
			farEndFails(t, s.mrib, func() (Route, bool) {
				r, ok := s.route(p.String())
				if !ok {
					return Route{}, false
				}
				return *r, true
			}, p, stop)
		})
	}
}

func TestMicroloopGoodbyeOSPF6(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	s := l.router("s", "192.0.2.1", OSPF6Config{IGPOptions: IGPOptions{FastReroute: microloopOn()}}, labIf6{seg: "se", ll: "fe80::1:1", cost: 10}, labIf6{seg: "sb", ll: "fe80::2:1", cost: 15})
	all := l.ctx
	var stop context.CancelFunc
	l.ctx, stop = context.WithCancel(all)
	l.router("e", "192.0.2.2", OSPF6Config{}, labIf6{seg: "se", ll: "fe80::1:2", cost: 10}, labIf6{seg: "ed", ll: "fe80::3:2", cost: 10})
	l.ctx = all
	l.router("b", "192.0.2.3", OSPF6Config{}, labIf6{seg: "sb", ll: "fe80::2:3", cost: 15}, labIf6{seg: "bd", ll: "fe80::4:3", cost: 10})
	l.router("d", "192.0.2.4", OSPF6Config{}, labIf6{seg: "ed", ll: "fe80::3:4", cost: 10}, labIf6{seg: "bd", ll: "fe80::4:4", cost: 10}, labIf6{addr: "2001:db8::4/128", loop: true})
	p := pfx("2001:db8::4/128")
	farEndFails(t, s.mrib, func() (Route, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r := s.routes[p]; r != nil {
			return *r, true
		}
		return Route{}, false
	}, p, stop)
}

func TestMicroloopGoodbyeISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	cost := func(name string, m int) ISISIfaceConf { c := fastIf(name); c.Metric = m; return c }
	cs := isisCfg("s", "0001", "level-2-only", cost("e1", 10), cost("e2", 15))
	cs.FastReroute = &FRRConfig{Levels: map[string]string{"level-2": "all"}, Microloop: true, MicroloopDelay: 1000}
	s := n.router(cs, isisIf{"e1", "se", "10.0.1.1/24"}, isisIf{"e2", "sb", "10.0.2.1/24"})
	e := n.router(isisCfg("e", "0002", "level-2-only", cost("e1", 10), cost("e2", 10)), isisIf{"e1", "se", "10.0.1.2/24"}, isisIf{"e2", "ed", "10.0.3.2/24"})
	b := n.router(isisCfg("b", "0003", "level-2-only", cost("e1", 15), cost("e2", 10)), isisIf{"e1", "sb", "10.0.2.3/24"}, isisIf{"e2", "bd", "10.0.4.3/24"})
	d := n.router(isisCfg("d", "0004", "level-2-only", loopIf("lo"), cost("e1", 10), cost("e2", 10)), isisIf{"lo", "", "192.0.2.4/32"}, isisIf{"e1", "ed", "10.0.3.4/24"}, isisIf{"e2", "bd", "10.0.4.4/24"})
	ctx, stop := context.WithCancel(n.ctx)
	for _, r := range []*isisRouter{s, b, d} {
		go r.s.Run(n.ctx)
	}
	go e.s.Run(ctx)
	p := pfx("192.0.2.4/32")
	farEndFails(t, s.rib, func() (Route, bool) {
		s.s.mu.Lock()
		defer s.s.mu.Unlock()
		if r := s.s.installed[p]; r != nil {
			return *r, true
		}
		return Route{}, false
	}, p, stop)
}

// A tunnel, the IGP's own path and its repair path on one prefix: packets take the first
// that works, and labelled ones that the tail would not know never the tunnel.
func TestTILFAUnderAutoroute(t *testing.T) {
	m, f, tun := teRIB()
	testConnected(m, "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24")
	p := pfx("192.0.2.5/32")
	m.SetSRLabeler(func(q netip.Prefix, nh netip.Addr) (uint32, bool) { return 16005, q == p && nh != ip("192.0.2.4") },
		func(q netip.Prefix, end string) (uint32, bool) { return 16005, q == p && end == "ospf d" }, [2]bool{})
	tunnel := func(ifindex int) {
		x := teForward{Name: "Tunnel1", Tail: ip("192.0.2.4")}
		if ifindex != 0 {
			x.Path = lfibPath{NextHop: ip("10.0.3.2"), Ifindex: ifindex, Out: []uint32{100}}
		}
		*tun = map[int]teForward{9: x}
		m.TunnelsChanged()
	}
	ifOf := func(net string) int { r, _ := m.Lookup(ip(net)); return r.Ifindex }
	i1, i2, i3 := ifOf("10.0.1.1"), ifOf("10.0.2.1"), ifOf("10.0.3.1")
	plain := &Route{Prefix: p, NextHop: ip("10.0.1.2"), Ifindex: i1, Proto: "ospf", Distance: 110, Metric: 20, repair: true}
	plain.Backup = &Route{Prefix: p, NextHop: ip("10.0.2.2"), Ifindex: i2, Labels: []uint32{16003, 24001}, end: "ospf d", Proto: "ospf", Distance: 110, Metric: 40, repair: true}
	auto := *plain
	auto.NextHop, auto.Ifindex, auto.Backup = ip("192.0.2.4"), 9, plain
	tunnel(i3)
	m.Replace("ospf", map[netip.Prefix]*Route{p: &auto})
	m.Set(&Route{Prefix: pfx("203.0.113.0/24"), NextHop: ip("192.0.2.5"), Proto: "bgp", Distance: 200, Labels: []uint32{77}, lu: true})
	want := func(when, pre, nh string, labels ...uint32) {
		t.Helper()
		if r := f.route(pre); r == nil || r.NextHop != ip(nh) || !slices.Equal(r.Labels, labels) {
			t.Errorf("%s: %s is %+v, want %s with %v", when, pre, r, nh, labels)
		}
	}
	want("tunnel up", p.String(), "10.0.3.2", 100)
	want("tunnel up", "203.0.113.0/24", "10.0.1.2", 16005, 77)
	m.FailLink(i1, true)
	want("the IGP's link failed, not the tunnel's", p.String(), "10.0.3.2", 100)
	want("the IGP's link failed, not the tunnel's", "203.0.113.0/24", "10.0.2.2", 16003, 24001, 16005, 77)
	tunnel(0)
	want("both failed", p.String(), "10.0.2.2", 16003, 24001, 16005)
	want("both failed", "203.0.113.0/24", "10.0.2.2", 16003, 24001, 16005, 77)
	m.FailLink(i1, false)
	want("the link is back", p.String(), "10.0.1.2", 16005)
	want("the link is back", "203.0.113.0/24", "10.0.1.2", 16005, 77)
	tunnel(i3)
	want("all back", p.String(), "10.0.3.2", 100)

	// what the IGP hands over: its own path with the repair is kept under the tunnel, and so
	// is one that microloop avoidance holds
	held := *plain
	if r := auto.teOver(&held); r.Backup != &held || r.Ifindex != 9 || auto.Backup != plain || auto.teOver(plain) != &auto {
		t.Errorf("held: %+v", r)
	}
	g := &lfaGraph{out: [][]lfaEdge{{{1, 10}, {2, 10}}, {{0, 10}, {2, 10}}, {{1, 10}, {0, 10}}}, noTransit: make([]bool, 3), names: []string{"s", "e", "b"}}
	a := newTEAutoArea(&lfaArea{g: g, idx: map[any]int{"e": 1}}, 0, []teAuto{{Tail: ip("192.0.2.4"), Index: 9, Node: "e"}}, func(string) int { return 1 })
	out := teAutoroute([]teAutoArea{a}, map[netip.Prefix]*Route{p: plain}, func(netip.Prefix) lfaEnds { return endAt("e", 0) })
	if r := out[p]; r.Ifindex != 9 || r.Backup == nil || r.Backup.Backup != plain.Backup {
		t.Errorf("the tunnel's route lost the repair path: %+v", r)
	}
}

// The end of a repair is a router of the IGP that computed it: OSPFv3 with IPv4 may know the
// same prefix, the same router ID, and another label block behind it.
func TestTILFAEndOfAnotherIGP(t *testing.T) {
	p := pfx("192.0.2.3/32")
	mk := func(proto string, dist int, lo uint32) *srView {
		v := srTestView()
		v.Proto, v.Distance = proto, uint8(dist)
		v.Nodes["r3"].SRGB = []SRBlock{{lo, lo + 999}}
		v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r5", 3, 20)}, Guard: true}
		return v
	}
	two, three := mk("ospf", 110, 17000), mk("ospf6", 110, 18000)
	two.Prefixes[p].Repair = &PathNH{Addr: ip("10.0.0.3"), Ifindex: 2, Labels: []uint32{16002}, end: "ospf r3"}
	s := &SR{}
	for _, vs := range [][]*srView{{two, three}, {three, two}} {
		s.res.Store(srCompute(testSRParams(), vs, nil, 1))
		for end, want := range map[string]uint32{"ospf r3": 17003, "ospf6 r3": 18003, "isis r3": 0} {
			if l, ok := s.endLabel(p, end); l != want || ok != (want != 0) {
				t.Errorf("%s: label %d %v, want %d", end, l, ok, want)
			}
		}
	}
	// a repair of OSPFv2 is not one for a prefix that only OSPFv3 gives a label
	delete(two.Prefixes, p)
	res := srCompute(testSRParams(), []*srView{two, three}, nil, 1)
	s.res.Store(res)
	if l, ok := s.endLabel(p, "ospf r3"); ok {
		t.Errorf("label %d of OSPFv3 under OSPFv2's segments", l)
	}
	if x := res.repaired(&failedPaths{ifs: map[int]bool{1: true}})[16003]; outText(x) != "16003" {
		t.Errorf("OSPFv3's label goes %s", outText(x))
	}
}

// Labelled packets on the repair path to a neighbor, as on any path: the neighbor's own
// label, LDP's where it has no segment routing, none where it has neither.
func TestSRRepairToAnyNeighbor(t *testing.T) {
	v := srTestView()
	for i, nh := range []string{"10.0.0.3", "10.0.0.4", "10.0.0.4"} {
		p := netip.PrefixFrom(ip("198.51.100.1"), 32)
		for range i {
			p = netip.PrefixFrom(p.Addr().Next(), 32)
		}
		v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", uint32(i+1), 20)}, Guard: true, Repair: &PathNH{Addr: ip(nh), Ifindex: 2}}
	}
	ldp := func(p netip.Prefix, nh netip.Addr) (uint32, bool) {
		return 55, p == pfx("198.51.100.2/32") && nh == ip("10.0.0.4")
	}
	x := srCompute(testSRParams(), []*srView{v}, ldp, 1).repaired(&failedPaths{ifs: map[int]bool{1: true}})
	if a, b, c := x[16001].Paths[0], x[16002].Paths[0], x[16003].Paths[0]; !slices.Equal(a.Out, []uint32{16001}) || a.NextHop != ip("10.0.0.3") ||
		!slices.Equal(b.Out, []uint32{55}) || !c.Untagged || c.NextHop != ip("10.0.0.4") {
		t.Errorf("%+v, %+v, %+v", a, b, c)
	}
}

// A repair path of TI-LFA to a locator of SRv6: what counts is the interface the packets
// leave on, as for a plain one. The labels end at a router of the same IGP, whose own border
// decides what it takes.
func TestSRv6OverTILFARepair(t *testing.T) {
	m := newMainRIB(nil)
	st := &srv6State{Ready: true, Domain: map[int]string{1: "eth0"}}
	sid := ip("fc00:0:2:41::")
	loc := &Route{Prefix: pfx("fc00:0:2::/48"), NextHop: ip("fe80::2"), Ifindex: 1, Proto: "isis", Distance: 115, repair: true}
	loc.Backup = &Route{Prefix: loc.Prefix, NextHop: ip("fe80::3"), Ifindex: 2, Labels: []uint32{16003, 24001}, end: "isis d", Proto: "isis", Distance: 115, repair: true}
	m.Set(loc)
	if why := srv6Reach(m, st, sid); why != "" {
		t.Errorf("before: %s", why)
	}
	m.FailLink(1, true)
	if why := srv6Reach(m, st, sid); !strings.Contains(why, "leaves the SR domain") {
		t.Errorf("repair outside of the domain: %q", why)
	}
	st.Domain[2] = "eth1"
	// a locator has no prefix SID: after the segments the packet goes on by its address
	if why := srv6Reach(m, st, sid); why != "" {
		t.Errorf("repair inside the domain: %s", why)
	}
	if g, _ := m.Gateways(sid, ribKey{}); len(g) != 1 || g[0].Ifindex != 2 || !slices.Equal(g[0].Labels, []uint32{16003, 24001}) {
		t.Errorf("gateways %+v", g)
	}
}

// The repair starts when the adjacency ends, not with the next SPF run: the lock is held all
// the time here, so nothing else can have run.
func TestMicroloopAtOnce(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, h *frrHold, m *MainRIB, k PathKey, listed bool, end func()) {
		t.Helper()
		if h.listed[k] != listed || m.failures().has(k.Addr, k.Ifindex) {
			t.Fatal("not at rest", h.listed, k)
		}
		end()
		if m.failures().has(k.Addr, k.Ifindex) != listed {
			t.Errorf("reported as failed: %v, want %v", !listed, listed)
		}
		if _, ok := h.ended[k]; ok != listed {
			t.Error("the report is never taken back")
		}
	}
	for _, on := range []bool{true, false} {
		name := map[bool]string{true: "", false: " without microloop avoidance"}[on]
		frr := microloopOn()
		frr.Microloop = on
		t.Run("ospf"+name, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			s := l.router("s", "192.0.2.1", OSPFConfig{IGPOptions: IGPOptions{FastReroute: frr}}, labIf{seg: "se", addr: "10.0.1.1/24", cost: 10})
			l.router("e", "192.0.2.2", OSPFConfig{}, labIf{seg: "se", addr: "10.0.1.2/24", cost: 10}, labIf{addr: "192.0.2.2/32", loop: true})
			var n *ospfNbr
			eventually(t, 30*time.Second, "an adjacency, and rest", func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, i := range s.ifaces {
					for _, n = range i.nbrs {
						return n.full() && !s.dirty && !s.spfDirty && s.table[pfx("192.0.2.2/32")] != nil && (!on || len(s.hold.listed) > 0)
					}
				}
				return false
			})
			s.mu.Lock()
			defer s.mu.Unlock()
			check(t, &s.hold, s.mrib, PathKey{n.addr, n.ifc.ifc.Index}, on, func() { s.setNbrState(n, nbrInit) })
		})
		t.Run("ospf6"+name, func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			s := l.router("s", "192.0.2.1", OSPF6Config{IGPOptions: IGPOptions{FastReroute: frr}}, labIf6{seg: "se", ll: "fe80::1:1", cost: 10})
			l.router("e", "192.0.2.2", OSPF6Config{}, labIf6{seg: "se", ll: "fe80::1:2", cost: 10}, labIf6{addr: "2001:db8::2/128", loop: true})
			var n *ospf6Nbr
			eventually(t, 30*time.Second, "an adjacency, and rest", func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, i := range s.ifaces {
					for _, n = range i.nbrs {
						return n.full() && !s.dirty && !s.spfDirty && s.routes[pfx("2001:db8::2/128")] != nil && (!on || len(s.hold.listed) > 0)
					}
				}
				return false
			})
			s.mu.Lock()
			defer s.mu.Unlock()
			check(t, &s.hold, s.mrib, PathKey{s.nextHopOf(n), n.ifc.ifc.Index}, on, func() { s.setNbrState(n, nbrInit) })
		})
		t.Run("isis"+name, func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			cs := isisCfg("s", "0001", "level-2-only", fastIf("e1"))
			cs.FastReroute = frr
			s := n.router(cs, isisIf{"e1", "se", "10.0.1.1/24"})
			e := n.router(isisCfg("e", "0002", "level-2-only", loopIf("lo"), fastIf("e1")), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "se", "10.0.1.2/24"})
			go s.s.Run(n.ctx)
			go e.s.Run(n.ctx)
			eventually(t, 30*time.Second, "an adjacency, and rest", func() bool {
				s.s.mu.Lock()
				defer s.s.mu.Unlock()
				return s.s.installed[pfx("192.0.2.2/32")] != nil && !s.s.lv[2].spfDirty && (!on || len(s.s.hold.listed) > 0)
			})
			s.s.mu.Lock()
			defer s.s.mu.Unlock()
			c := s.s.circuits[0]
			a := c.adjs[0]
			check(t, &s.s.hold, s.s.mrib, PathKey{a.ipv4[0], c.ifc.Index}, on, func() { s.s.adjDown(c, a) })
		})
	}
}
