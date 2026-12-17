package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// A candidate whose next hop is unreachable is passed over: the next one is used, and
// the first takes over as soon as its next hop resolves.
func TestRIBFallsBackFromUnresolvedRoute(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	p := pfx("10.9.0.0/16")
	m.Set(&Route{Prefix: p, NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	if r := ribSelected(m, "10.9.0.0/16"); r != nil {
		t.Fatalf("a route without a reachable next hop was selected: %+v", r)
	}
	if got := m.RedistSet("bgp", []string{"static"}); len(got) != 0 {
		t.Fatalf("an unusable route is redistributed: %v", got)
	}
	for _, e := range m.All() {
		if e.Prefix == p && !e.Unresolved {
			t.Fatalf("not reported as unresolved: %+v", e)
		}
	}
	m.Set(&Route{Prefix: p, NextHop: ip("10.0.5.2"), Ifindex: 5, Proto: "ospf", Distance: distOSPF, Metric: 20})
	if r := ribSelected(m, "10.9.0.0/16"); r == nil || r.Proto != "ospf" || fib.routes[p].Proto != "ospf" {
		t.Fatalf("the usable route was not taken: selected %+v, fib %+v", r, fib.routes[p])
	}

	testConnected(m, "192.0.2.0/24") // the static route's gateway appears
	if r := ribSelected(m, "10.9.0.0/16"); r == nil || r.Proto != "static" || fib.routes[p].Proto != "static" {
		t.Fatalf("the better route did not take over: selected %+v, fib %+v", r, fib.routes[p])
	}
	m.Delete("connected", pfx("192.0.2.0/24")) // and goes away again
	if r := ribSelected(m, "10.9.0.0/16"); r == nil || r.Proto != "ospf" || fib.routes[p].Proto != "ospf" {
		t.Fatalf("no fallback when the gateway was lost: selected %+v, fib %+v", r, fib.routes[p])
	}
	m.Delete("ospf", p)
	if _, ok := fib.routes[p]; ok || ribSelected(m, "10.9.0.0/16") != nil {
		t.Fatalf("a route is left: %+v", fib.routes[p])
	}
}

// A route that resolves through a route that resolves through a connected subnet
// follows it, in both directions; routes that only resolve through each other are
// never used and do not hang the RIB.
func TestRIBUnresolvedChain(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	m.Set(&Route{Prefix: pfx("10.2.0.0/16"), NextHop: ip("10.1.0.1"), Proto: "static", Distance: 1})
	m.Set(&Route{Prefix: pfx("10.1.0.0/16"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	if ribSelected(m, "10.2.0.0/16") != nil || ribSelected(m, "10.1.0.0/16") != nil {
		t.Fatal("selected without a connected gateway")
	}
	testConnected(m, "192.0.2.0/24")
	if r := ribSelected(m, "10.2.0.0/16"); r == nil || fib.routes[pfx("10.2.0.0/16")].NextHop != ip("192.0.2.1") {
		t.Fatalf("the chain did not resolve: %+v, fib %+v", r, fib.routes)
	}
	m.Delete("connected", pfx("192.0.2.0/24"))
	if ribSelected(m, "10.2.0.0/16") != nil || ribSelected(m, "10.1.0.0/16") != nil || len(fib.routes) != 0 {
		t.Fatalf("still in use after the gateway was lost: %+v", fib.routes)
	}

	m.Set(&Route{Prefix: pfx("172.16.1.0/24"), NextHop: ip("172.16.2.1"), Proto: "static", Distance: 1})
	m.Set(&Route{Prefix: pfx("172.16.2.0/24"), NextHop: ip("172.16.1.1"), Proto: "static", Distance: 1})
	if ribSelected(m, "172.16.1.0/24") != nil || ribSelected(m, "172.16.2.0/24") != nil {
		t.Fatal("routes that resolve through each other were selected")
	}
}

// nhBGP is softBGP with next hop tracking, as newBGP turns it on.
func nhBGP(t *testing.T) (*BGP, *session, *session) {
	t.Helper()
	b, se, si := softBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.nhTrack = true
	return b, se, si
}

func bestOf(b *BGP, p string) *bgpPath {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.dests[prefixNLRI(pfx(p))]; d != nil {
		return d.best
	}
	return nil
}

func feedPath(b *BGP, s *session, p, nh string, as ...uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := &pathAttrs{Origin: originIGP, NextHop: ip(nh)}
	if len(as) > 0 {
		a.ASPath = []asSegment{{asSequence, as}}
	}
	b.addPath(s, prefixNLRI(pfx(p)), a, nil)
}

// A path with an unreachable next hop is not best, not installed and not advertised;
// a reachable one for the same prefix is used, even if it would lose otherwise.
func TestBGPIgnoresPathWithUnreachableNextHop(t *testing.T) {
	b, se, si := nhBGP(t)
	testConnected(b.mrib, "10.0.1.0/24") // the iBGP neighbor's subnet only
	const p = "10.50.0.0/16"
	n := prefixNLRI(pfx(p))

	feedPath(b, se, p, "10.0.0.2", 65002)
	if best := bestOf(b, p); best != nil {
		t.Fatalf("an unreachable path is best: %+v", best)
	}
	if _, ok := si.adjOut[n]; ok || ribSelected(b.mrib, p) != nil {
		t.Fatal("an unreachable path was advertised or installed")
	}
	var st *BGPRouteStatus
	for _, r := range b.RIBStatus() {
		if r.Prefix == p {
			st = &r
		}
	}
	if st == nil || !st.Inaccessible || st.Best {
		t.Fatalf("status %+v", st)
	}
	if bgpStatus(*st, false)[0] != ' ' {
		t.Errorf("shown as valid: %q", bgpStatus(*st, false))
	}

	// the iBGP path loses to eBGP on every count, but it is the one that works
	feedPath(b, si, p, "10.0.1.2", 65009, 65008)
	if best := bestOf(b, p); best == nil || best.src != si {
		t.Fatalf("the reachable path was not selected: %+v", best)
	}
	if r := ribSelected(b.mrib, p); r == nil || r.NextHop != ip("10.0.1.2") {
		t.Fatalf("installed %+v", r)
	}
	if _, ok := se.adjOut[n]; !ok {
		t.Error("the reachable path was not advertised to the eBGP neighbor")
	}

	// the eBGP next hop becomes reachable: the better path takes over
	testConnected(b.mrib, "10.0.1.0/24", "10.0.0.0/24")
	if b.nextHopScan() != 1 {
		t.Fatal("the destination was not selected again")
	}
	if best := bestOf(b, p); best == nil || best.src != se {
		t.Fatalf("the eBGP path did not take over: %+v", best)
	}
	if r := ribSelected(b.mrib, p); r == nil || r.NextHop != ip("10.0.0.2") {
		t.Fatalf("installed %+v", r)
	}
	// and is lost again
	b.mrib.Delete("connected", pfx("10.0.0.0/24"))
	b.nextHopScan()
	if best := bestOf(b, p); best == nil || best.src != si {
		t.Fatalf("no fallback after the next hop was lost: %+v", best)
	}
	if b.nextHopScan() != 0 {
		t.Error("a scan without a change selected again")
	}
}

// Between otherwise equal iBGP paths, the one with the lowest IGP metric to its next
// hop wins, and the choice follows the IGP.
func TestBGPPrefersLowestIGPMetric(t *testing.T) {
	b, _, s1 := nhBGP(t)
	s2 := &session{peer: &Peer{addr: ip("10.0.2.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}}, local4: ip("10.0.2.1"),
		families: s1.families, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1)}
	s1.remoteID, s2.remoteID = ip("1.1.1.1"), ip("2.2.2.2")
	b.sessions[s2] = struct{}{}
	igp := func(lo string, metric uint32) {
		b.mrib.Set(&Route{Prefix: pfx(lo), NextHop: ip("10.0.9.2"), Ifindex: 7, Proto: "ospf", Distance: distOSPF, Metric: metric})
	}
	igp("192.168.0.1/32", 10)
	igp("192.168.0.2/32", 20)
	const p = "10.60.0.0/16"
	feedPath(b, s2, p, "192.168.0.2", 65010)
	feedPath(b, s1, p, "192.168.0.1", 65010)
	if best := bestOf(b, p); best == nil || best.src != s1 || best.igp != 10 {
		t.Fatalf("best %+v", best)
	}
	igp("192.168.0.1/32", 30) // the IGP now prefers the other exit
	b.nextHopScan()
	if best := bestOf(b, p); best == nil || best.src != s2 || best.igp != 20 {
		t.Fatalf("best did not follow the IGP: %+v", best)
	}
	// equal metrics: both exits may be used together with maximum-paths
	b.cfg.MaximumPathsIBGP = 2
	igp("192.168.0.1/32", 20)
	b.nextHopScan()
	b.mu.Lock()
	multi := len(b.dests[prefixNLRI(pfx(p))].multi)
	b.mu.Unlock()
	if multi != 1 {
		t.Fatalf("%d extra paths with equal IGP metric, want 1", multi)
	}
	igp("192.168.0.1/32", 21)
	b.nextHopScan()
	b.mu.Lock()
	multi = len(b.dests[prefixNLRI(pfx(p))].multi)
	b.mu.Unlock()
	if multi != 0 {
		t.Fatalf("%d extra paths with a different IGP metric, want 0", multi)
	}
}

// The speaker follows the main RIB by itself: no scan is called here.
func TestBGPNextHopLoopFollowsRIB(t *testing.T) {
	b, se, _ := nhBGP(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.nextHopLoop(ctx)
	const p = "10.70.0.0/16"
	feedPath(b, se, p, "10.0.0.2", 65002)
	if bestOf(b, p) != nil {
		t.Fatal("best without a route to the next hop")
	}
	// The loop subscribes when it starts; signal until it has reacted.
	waitFor(t, 5*time.Second, "the path to become usable", func() bool {
		testConnected(b.mrib, "10.0.0.0/24")
		b.mrib.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "connected", Ifindex: int(time.Now().UnixNano()%1000) + 1})
		return bestOf(b, p) != nil
	})
	waitFor(t, 5*time.Second, "the path to be dropped", func() bool {
		b.mrib.Delete("connected", pfx("10.0.0.0/24"))
		b.mrib.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "connected", Ifindex: int(time.Now().UnixNano()%1000) + 1})
		return bestOf(b, p) == nil
	})
}

// Next hops no path uses any more are forgotten.
func TestBGPNextHopStateIsDropped(t *testing.T) {
	b, se, _ := nhBGP(t)
	testConnected(b.mrib, "10.0.0.0/24")
	feedPath(b, se, "10.80.0.0/16", "10.0.0.2", 65002)
	b.mu.Lock()
	b.withdrawPath(se, prefixNLRI(pfx("10.80.0.0/16")))
	tracked := len(b.nh)
	b.mu.Unlock()
	if tracked != 1 {
		t.Fatalf("%d next hops tracked, want 1", tracked)
	}
	b.mrib.Delete("connected", pfx("10.0.0.0/24")) // a change makes the scan look at the table
	b.nextHopScan()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.nh) != 0 {
		t.Fatalf("unused next hop kept: %v", b.nh)
	}
}
