package main

import (
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

// recFam gives the recursion tests their addresses in either family.
type recFam struct {
	name                   string
	link, gw, gw2          string // connected, and two gateways on it
	loop, loopNH           string // the IGP's route and an address in it
	mid, midNH             string // a BGP prefix and a next hop in it
	top, topNH             string // what resolves through mid, and an address in it
	def, igpProto, nowhere string
}

var recFams = []recFam{
	{"ipv4", "10.0.0.0/24", "10.0.0.1", "10.0.0.2", "10.255.0.5/32", "10.255.0.5", "192.0.2.0/24", "192.0.2.254",
		"198.51.100.0/24", "198.51.100.7", "0.0.0.0/0", "ospf", "203.0.113.9"},
	{"ipv6", "2001:db8:0:1::/64", "2001:db8:0:1::1", "2001:db8:0:1::2", "2001:db8:ff::5/128", "2001:db8:ff::5", "2001:db8:a::/48", "2001:db8:a::254",
		"2001:db8:b::/48", "2001:db8:b::7", "::/0", "ospf6", "2001:db8:dead::9"},
}

func eachFam(t *testing.T, f func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB)) {
	for _, a := range recFams {
		t.Run(a.name, func(t *testing.T) {
			fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
			m := newMainRIB(fib)
			m.Set(&Route{Prefix: pfx(a.link), Proto: "connected", Ifindex: 3})
			f(t, a, m, fib)
		})
	}
}

func (a recFam) igp(p, gw string, metric uint32) *Route {
	return &Route{Prefix: pfx(p), Proto: a.igpProto, Distance: distOSPF, Metric: metric, NextHop: ip(gw), Ifindex: 3}
}

func ibgp(p, nh string) *Route {
	return &Route{Prefix: pfx(p), Proto: "bgp", Distance: distIBGP, Metric: 777, NextHop: ip(nh)}
}

func wantVia(t *testing.T, fib *fakeFIB, p, gw string) {
	t.Helper()
	r, ok := fib.routes[pfx(p)]
	switch {
	case gw == "" && ok:
		t.Fatalf("%s is installed: %+v", p, r)
	case gw != "" && (!ok || r.NextHop != ip(gw) || r.Ifindex != 3):
		t.Fatalf("%s: %+v (%v), want via %s ifindex 3", p, r, ok, gw)
	}
}

// BGP over BGP over the IGP, with changes at every level.
func TestResolveTwoLevels(t *testing.T) {
	eachFam(t, func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB) {
		m.Set(ibgp(a.top, a.midNH)) // the dependent first
		m.Set(ibgp(a.mid, a.loopNH))
		wantVia(t, fib, a.top, "")
		m.Set(a.igp(a.loop, a.gw, 10))
		wantVia(t, fib, a.mid, a.gw)
		wantVia(t, fib, a.top, a.gw)
		if st := m.NextHopState(ip(a.midNH), false); !st.ok || st.metric != 10 {
			t.Fatalf("metric %+v, want the IGP's 10 and not the MED", st)
		}
		// the IGP reroutes: the middle route is selected as before, the top one must follow
		m.Set(a.igp(a.loop, a.gw2, 30))
		wantVia(t, fib, a.top, a.gw2)
		if st := m.NextHopState(ip(a.midNH), false); st.metric != 30 {
			t.Fatalf("metric %+v", st)
		}
		// the IGP route goes and returns
		m.Delete(a.igpProto, pfx(a.loop))
		wantVia(t, fib, a.mid, "")
		wantVia(t, fib, a.top, "")
		m.Set(a.igp(a.loop, a.gw, 10))
		wantVia(t, fib, a.top, a.gw)
		// the covering BGP route goes and returns
		m.Delete("bgp", pfx(a.mid))
		wantVia(t, fib, a.top, "")
		if ribSelected(m, a.top) != nil {
			t.Fatal("selected without its covering route")
		}
		m.Set(ibgp(a.mid, a.loopNH))
		wantVia(t, fib, a.top, a.gw)
		// withdrawing the top route forgets what it depended on
		m.Delete("bgp", pfx(a.top))
		if len(m.deps[ip(a.midNH)]) != 0 {
			t.Fatalf("dependency left: %v", m.deps)
		}
	})
}

// A route whose next hop lies in its own prefix uses the less specific route, if there
// is one, whatever the order in which they arrive, and is never used without one.
func TestResolveSelfCover(t *testing.T) {
	eachFam(t, func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB) {
		for _, r := range []*Route{ibgp(a.mid, a.midNH), {Prefix: pfx(a.mid), Proto: "static", Distance: 1, NextHop: ip(a.midNH)}} {
			m.Set(r)
			wantVia(t, fib, a.mid, "")
			m.Set(a.igp(a.def, a.gw, 1)) // an IGP default route counts, as before
			wantVia(t, fib, a.mid, a.gw)
			m.Delete(a.igpProto, pfx(a.def))
			wantVia(t, fib, a.mid, "")
			m.Set(ibgp(a.def, a.gw)) // a BGP default route does not
			wantVia(t, fib, a.mid, "")
			m.Delete("bgp", pfx(a.def))
			m.Delete(r.Proto, r.Prefix)
		}
		// a loopback in the IGP and in iBGP, with itself as the next hop: the IGP route
		// forwards, and the BGP path is valid as long as it does
		b := ibgp(a.loop, a.loopNH)
		m.Set(a.igp(a.loop, a.gw, 10))
		m.Set(b)
		if _, own := m.PathState(b); !own.ok || ribSelected(m, a.loop).Proto != a.igpProto {
			t.Fatalf("iBGP path under the IGP route: %+v", own)
		}
		// as eBGP it would replace the route it needs: not used, and no flapping
		b.Distance = distEBGP
		m.Set(b)
		if _, own := m.PathState(b); own.ok || ribSelected(m, a.loop).Proto != a.igpProto {
			t.Fatalf("eBGP path over the IGP route it replaces: %+v", own)
		}
		wantVia(t, fib, a.loop, a.gw)
	})
}

// Two routes whose next hops lie in each other are not used by themselves, resolve
// through what is below them, and do not keep each other alive when that goes.
func TestResolveMutualCycle(t *testing.T) {
	eachFam(t, func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB) {
		m.Set(ibgp(a.top, a.midNH))
		m.Set(ibgp(a.mid, a.topNH))
		wantVia(t, fib, a.top, "")
		wantVia(t, fib, a.mid, "")
		m.Set(a.igp(a.def, a.gw, 5))
		wantVia(t, fib, a.top, a.gw)
		wantVia(t, fib, a.mid, a.gw)
		m.Delete(a.igpProto, pfx(a.def))
		wantVia(t, fib, a.top, "")
		wantVia(t, fib, a.mid, "")
	})
}

// A next hop on a connected network is a neighbor, even with a more specific BGP route.
func TestResolveConnectedBeforeBGP(t *testing.T) {
	eachFam(t, func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB) {
		m.Set(a.igp(a.loop, a.gw2, 10))
		host := netip.PrefixFrom(ip(a.gw), ip(a.gw).BitLen())
		m.Set(ibgp(host.String(), a.loopNH))
		m.Set(ibgp(a.top, a.gw))
		if r := fib.routes[pfx(a.top)]; r.NextHop != ip(a.gw) {
			t.Fatalf("a neighbor is reached through BGP: %+v", r)
		}
	})
}

// A discard route covering the next hop makes it unreachable; the less specific route is
// not used. A chain that is too long does the same.
func TestResolveStops(t *testing.T) {
	eachFam(t, func(t *testing.T, a recFam, m *MainRIB, fib *fakeFIB) {
		m.Set(a.igp(a.def, a.gw, 5))
		m.Set(ibgp(a.top, a.midNH))
		wantVia(t, fib, a.top, a.gw)
		m.Set(&Route{Prefix: pfx(a.mid), Proto: "static", Distance: 1, Type: "blackhole"})
		wantVia(t, fib, a.top, "")
	})
	m, fib := recRIB()
	m.Set(&Route{Prefix: pfx("0.0.0.0/0"), NextHop: ip("10.100.5.11"), Ifindex: 3, Proto: "ospf", Distance: distOSPF})
	m.Set(&Route{Prefix: pfx("10.1.0.0/24"), NextHop: ip("10.100.5.12"), Ifindex: 3, Proto: "ospf", Distance: distOSPF})
	last := 0
	for i := 1; i < 60; i++ {
		p := pfx(fmt.Sprintf("10.1.%d.0/24", i))
		m.Set(ibgp(p.String(), fmt.Sprintf("10.1.%d.1", i-1)))
		if r, ok := fib.routes[p]; ok {
			if last = i; r.NextHop != ip("10.100.5.12") {
				t.Fatalf("level %d took another way: %+v", i, r)
			}
		} else {
			break // the next one falls back to the default route: this one is not selected
		}
	}
	if last < 8 || last > maxResolveDepth {
		t.Fatalf("resolved %d levels", last)
	}
}

// A plain route over a labeled unicast one gets its label under the LDP label, and is
// not sent without. Labelled packets do not follow plain BGP routes.
func TestResolveOverLabeledUnicast(t *testing.T) {
	m, fib := recRIB()
	labels := map[netip.Prefix]uint32{pfx("10.255.0.9/32"): 55, pfx("10.1.0.0/16"): 99}
	m.labeler = func(fec netip.Prefix, _ netip.Addr) (uint32, bool) { v, ok := labels[fec]; return v, ok }
	m.Set(&Route{Proto: "ospf", Distance: distOSPF, Prefix: pfx("10.255.0.9/32"), NextHop: ip("10.100.5.1"), Ifindex: 3})
	lu := ibgp("10.255.1.0/24", "10.255.0.9")
	lu.lu, lu.Labels = true, []uint32{77}
	m.Set(lu)
	m.Set(ibgp("198.51.100.0/24", "10.255.1.1"))
	check := func(p string, want ...uint32) {
		t.Helper()
		if r := fib.routes[pfx(p)]; r.NextHop != ip("10.100.5.1") || fmt.Sprint(r.Labels) != fmt.Sprint(want) {
			t.Fatalf("%s: %+v, want labels %v", p, r, want)
		}
	}
	check("198.51.100.0/24", 55, 77)
	if gws, _ := m.Gateways(ip("10.255.1.1"), ribKey{"red", pfx("203.0.113.0/24")}); len(gws) != 1 || fmt.Sprint(gws[0].Labels) != "[55 77]" {
		t.Fatalf("for another table: %+v", gws)
	}
	delete(labels, pfx("10.255.0.9/32"))
	m.Relabel()
	if r, ok := fib.routes[pfx("198.51.100.0/24")]; ok {
		t.Fatalf("installed without a transport label: %+v", r)
	}
	labels[pfx("10.255.0.9/32")] = 56
	m.Relabel()
	check("198.51.100.0/24", 56, 77)

	// plain BGP over plain BGP: the label toward the last BGP next hop, never one that a
	// neighbor bound to the BGP prefix
	m.Set(ibgp("10.1.0.0/16", "10.255.0.9"))
	m.Set(ibgp("198.51.101.0/24", "10.1.0.1"))
	check("198.51.101.0/24", 56)
	// a static route over BGP forwards with those labels, also what LDP sends it
	m.Set(&Route{Prefix: pfx("172.16.0.0/16"), Proto: "static", Distance: 1, NextHop: ip("10.1.0.1")})
	labels[pfx("172.16.0.0/16")] = 88
	m.Relabel()
	check("172.16.0.0/16", 56)
	for _, r := range m.ForwardingRoutes() {
		if r.Proto == "bgp" {
			t.Fatalf("LDP is offered a BGP route: %+v", r)
		}
		if r.Prefix == pfx("172.16.0.0/16") && (len(r.Paths) != 1 || fmt.Sprint(r.Paths[0].Labels) != "[56]") {
			t.Fatalf("LDP paths of the static route: %+v", r.Paths)
		}
	}

	lu2 := ibgp("10.255.2.0/24", "10.1.0.1") // the next hop is behind a plain BGP route
	lu2.lu, lu2.Labels = true, []uint32{78}
	m.Set(lu2)
	if ribSelected(m, "10.255.2.0/24") != nil {
		t.Fatal("a labelled packet would follow a plain BGP route")
	}
	if p := m.Transport(ip("10.1.0.1")); len(p) != 0 {
		t.Fatalf("VPN transport over a plain BGP route: %+v", p)
	}
}

// Random tables: after every change the state is what a fresh evaluation gives, no
// chain leads back to itself, and nothing hangs or flips without end.
func TestResolveSettles(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 400; round++ {
		fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
		m := newMainRIB(fib)
		m.Set(&Route{Prefix: pfx("10.0.0.0/24"), Proto: "connected", Ifindex: 3})
		var ps []netip.Prefix
		for i := 1; i <= 6; i++ {
			ps = append(ps, pfx(fmt.Sprintf("10.%d.0.0/16", i)), pfx(fmt.Sprintf("10.%d.0.0/17", i)))
		}
		ps = append(ps, pfx("10.0.0.0/13"), pfx("0.0.0.0/0"))
		for step := 0; step < 60; step++ {
			p := ps[rng.Intn(len(ps))]
			proto := []string{"bgp", "static", "ospf"}[rng.Intn(3)]
			if rng.Intn(3) == 0 {
				m.Delete(proto, p)
			} else {
				r := &Route{Prefix: p, Proto: proto, Distance: []uint8{1, 20, 110, 200}[rng.Intn(4)], NextHop: ip(fmt.Sprintf("10.%d.0.1", rng.Intn(7)))}
				if proto == "ospf" {
					r.NextHop, r.Ifindex = ip("10.0.0.9"), 3
				}
				m.Set(r)
			}
			for q, e := range m.table {
				var best *Route
				for _, r := range e.cands {
					if m.usable(r) && (best == nil || r.better(best)) {
						best = r
					}
				}
				if best != e.sel {
					t.Fatalf("round %d step %d: %s has %+v selected, want %+v", round, step, q, e.sel, best)
				}
				if e.sel != nil && e.sel.Proto != "connected" {
					if want := e.sel; want.needsResolve() {
						if want, _ = m.resolveRoute(q, want); want == nil || e.inst == nil || !want.same(e.inst) {
							t.Fatalf("round %d step %d: %s installed %+v, want %+v", round, step, q, e.inst, want)
						}
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------- across tables

func vrfPair(t *testing.T, a recFam) (g, red *MainRIB, fib *fakeFIB, s *staticLinks) {
	t.Helper()
	g = newMainRIB(nil)
	g.Set(&Route{Prefix: pfx(a.link), Proto: "connected", Ifindex: 3})
	fib = &fakeFIB{routes: map[netip.Prefix]Route{}}
	red = newMainRIB(fib)
	red.name = "red"
	red.Set(&Route{Prefix: pfx(a.def), Proto: "static", Distance: 1, Ifindex: 7}) // the VRF's own way out
	s = newStaticLinks(red, nil)
	s.vrf = "red"
	s.ribOf = func(v string) *MainRIB {
		if v == "red" {
			return red
		}
		return g
	}
	return g, red, fib, s
}

// "nexthop-vrf default" over OSPF, then over iBGP over OSPF, then over nothing. The
// global table has a default route out of an interface, which used to take over (and
// showed as the next hop itself out of the internet link) once the route was BGP's.
func TestNextHopVRFOverBGP(t *testing.T) {
	for _, a := range recFams {
		t.Run(a.name, func(t *testing.T) {
			g, red, fib, s := vrfPair(t, a)
			g.Set(&Route{Prefix: pfx(a.def), Proto: "static", Distance: 1, Ifindex: 9})
			g.Set(a.igp(a.loop, a.gw, 10))
			g.Set(a.igp(a.mid, a.gw, 20))
			s.set([]StaticRoute{{Prefix: a.mid, NextHop: a.midNH, NextHopVRF: "default"}})
			wantVia(t, fib, a.mid, a.gw)
			g.Set(ibgp(a.mid, a.loopNH))
			g.Delete(a.igpProto, pfx(a.mid))
			s.sync()
			wantVia(t, fib, a.mid, a.gw)
			g.Set(a.igp(a.loop, a.gw2, 10)) // two levels down
			s.sync()
			wantVia(t, fib, a.mid, a.gw2)
			// without a route for it in the global table: unusable, not the VRF's default
			g.Delete("static", pfx(a.def))
			g.Delete("bgp", pfx(a.mid))
			s.sync()
			wantVia(t, fib, a.mid, "")
			if ribSelected(red, a.mid) != nil || s.status()[0].Reason != "next hop unreachable in vrf default" {
				t.Fatalf("status %+v", s.status())
			}
			// the route returns but its own next hop does not resolve
			g.Delete(a.igpProto, pfx(a.loop))
			g.Set(ibgp(a.mid, a.loopNH))
			s.sync()
			wantVia(t, fib, a.mid, "")
			g.Set(a.igp(a.loop, a.gw, 10))
			s.sync()
			wantVia(t, fib, a.mid, a.gw)
		})
	}
}

// Changes in the other table are taken up at once, not at the next poll.
func TestNextHopVRFFollowsOtherTable(t *testing.T) {
	a := recFams[0]
	g, red, _, s := vrfPair(t, a)
	stop := s.follow(context.Background())
	defer stop()
	s.set([]StaticRoute{{Prefix: a.mid, NextHop: a.midNH, NextHopVRF: "default"}})
	g.Set(a.igp(a.loop, a.gw, 10))
	g.Set(ibgp(a.mid, a.loopNH))
	waitFor(t, 5*time.Second, "the first resolution", func() bool { return ribSelected(red, a.mid) != nil })
	time.Sleep(100 * time.Millisecond) // the follower is waiting now
	start := time.Now()
	for i := 0; i < 5; i++ {
		g.Delete("bgp", pfx(a.mid))
		waitFor(t, 5*time.Second, "the withdrawal", func() bool { return ribSelected(red, a.mid) == nil })
		g.Set(ibgp(a.mid, a.loopNH))
		waitFor(t, 5*time.Second, "the return", func() bool { return ribSelected(red, a.mid) != nil })
	}
	if d := time.Since(start); d > 5*time.Second { // polling would take 10 changes x 2 s
		t.Fatalf("ten changes took %v", d)
	}
}

// Two tables whose static routes lead into each other: they work while a real route is
// below them, and do not keep each other alive after it has gone.
func TestNextHopVRFCycle(t *testing.T) {
	a := recFams[0]
	g, red, fib, s := vrfPair(t, a)
	gs := newStaticLinks(g, nil)
	gs.ribOf = s.ribOf
	s.set([]StaticRoute{{Prefix: a.mid, NextHop: a.topNH, NextHopVRF: "default"}}) // red: mid -> top in the global table
	gs.set([]StaticRoute{{Prefix: a.top, NextHop: a.midNH, NextHopVRF: "red"}})    // global: top -> mid in red
	red.Delete("static", pfx(a.def))
	settle := func() {
		for i := 0; i < 6; i++ {
			gs.sync()
			s.sync()
		}
	}
	settle()
	wantVia(t, fib, a.mid, "")
	red.Set(a.igp(a.def, a.gw, 5))
	settle()
	wantVia(t, fib, a.mid, a.gw)
	if r := ribSelected(g, a.top); r == nil || r.NextHop != ip(a.gw) {
		t.Fatalf("global: %+v", r)
	}
	before := red.resGen
	settle()
	if red.resGen != before {
		t.Fatal("the tables do not settle")
	}
	red.Delete(a.igpProto, pfx(a.def))
	settle()
	wantVia(t, fib, a.mid, "")
	if r := ribSelected(g, a.top); r != nil {
		t.Fatalf("the routes keep each other alive: %+v", r)
	}
}

// ---------------------------------------------------------------- BGP

// An iBGP path whose next hop another iBGP route covers is valid, takes the IGP metric
// from the end of the chain, and follows the covering route.
func TestBGPPathOverBGP(t *testing.T) {
	b, _, si := nhBGP(t)
	testConnected(b.mrib, "10.0.0.0/24")
	igp := func(metric uint32) {
		b.mrib.Set(&Route{Prefix: pfx("10.255.0.5/32"), NextHop: ip("10.0.0.9"), Ifindex: 900, Proto: "ospf", Distance: distOSPF, Metric: metric})
	}
	igp(10)
	feedPath(b, si, "198.51.100.0/24", "192.0.2.254")
	if bestOf(b, "198.51.100.0/24") != nil {
		t.Fatal("best without a route to the next hop")
	}
	feedPath(b, si, "192.0.2.0/24", "10.255.0.5")
	b.nextHopScan()
	if x := bestOf(b, "198.51.100.0/24"); x == nil || x.igp != 10 {
		t.Fatalf("path over BGP: %+v", x)
	}
	igp(20)
	b.nextHopScan()
	if x := bestOf(b, "198.51.100.0/24"); x == nil || x.igp != 20 {
		t.Fatalf("metric not followed: %+v", x)
	}
	b.mu.Lock()
	b.withdrawPath(si, prefixNLRI(pfx("192.0.2.0/24")))
	b.mu.Unlock()
	b.nextHopScan()
	if bestOf(b, "198.51.100.0/24") != nil || ribSelected(b.mrib, "198.51.100.0/24") != nil {
		t.Fatal("still best after the covering route went")
	}
}

// Two prefixes that would each rather go through the other must settle on one of the
// stable outcomes, not switch together for ever; and lose both when nothing is below.
func TestBGPMutualPathsSettle(t *testing.T) {
	b, se, si := nhBGP(t)
	testConnected(b.mrib, "10.0.0.0/24")
	const p, q = "192.0.2.0/24", "198.51.100.0/24"
	feedPath(b, si, p, "198.51.100.1")          // preferred: shorter AS path
	feedPath(b, se, p, "10.0.0.2", 65002, 2, 3) // reachable
	feedPath(b, si, q, "192.0.2.1")             // preferred
	feedPath(b, se, q, "10.0.0.2", 65002, 2, 3) // reachable
	scans := 0
	for ; scans < 20 && b.nextHopScan() > 0; scans++ {
	}
	if scans == 20 {
		t.Fatal("the scans do not settle")
	}
	x, y := bestOf(b, p), bestOf(b, q)
	if x == nil || y == nil || (x.src == si) == (y.src == si) {
		t.Fatalf("best %+v and %+v: want one through the other", x, y)
	}
	for _, d := range []string{p, q} {
		if r := ribSelected(b.mrib, d); r == nil {
			t.Fatalf("%s is not in the RIB", d)
		}
	}
	b.mrib.Delete("connected", pfx("10.0.0.0/24"))
	for i := 0; i < 20 && b.nextHopScan() > 0; i++ {
	}
	if bestOf(b, p) != nil || bestOf(b, q) != nil {
		t.Fatal("the paths keep each other alive")
	}
}

// A path is not reached through its own prefix, and one that the IGP carries as well is.
func TestBGPPathSelfCover(t *testing.T) {
	b, _, si := nhBGP(t)
	testConnected(b.mrib, "10.0.0.0/24")
	feedPath(b, si, "10.255.0.7/32", "10.255.0.7")
	b.nextHopScan()
	if bestOf(b, "10.255.0.7/32") != nil {
		t.Fatal("reached through itself")
	}
	b.mrib.Set(&Route{Prefix: pfx("10.255.0.7/32"), NextHop: ip("10.0.0.9"), Ifindex: 900, Proto: "ospf", Distance: distOSPF, Metric: 7})
	b.nextHopScan()
	if x := bestOf(b, "10.255.0.7/32"); x == nil || x.igp != 7 {
		t.Fatalf("loopback in the IGP and iBGP: %+v", x)
	}
	b.mrib.Delete("ospf", pfx("10.255.0.7/32"))
	b.nextHopScan()
	if bestOf(b, "10.255.0.7/32") != nil {
		t.Fatal("still best without the IGP route")
	}
}
