package main

import (
	"net/netip"
	"testing"
)

func recRIB() (*MainRIB, *fakeFIB) {
	f := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(f)
	m.Set(&Route{Prefix: pfx("10.100.5.0/24"), Proto: "connected", Distance: 0, Ifindex: 3})
	return m, f
}

func TestRIBRecursiveNextHop(t *testing.T) {
	m, f := recRIB()
	bgp := &Route{Prefix: pfx("100.1.0.0/16"), NextHop: ip("10.255.0.5"), Proto: "bgp", Distance: distIBGP}
	m.Set(bgp)
	if _, ok := f.routes[bgp.Prefix]; ok {
		t.Fatal("route installed although its next hop is unreachable")
	}
	// the IGP learns the loopback: the pending BGP route is programmed through its gateway
	m.Set(&Route{Prefix: pfx("10.255.0.5/32"), NextHop: ip("10.100.5.11"), Ifindex: 3, Proto: "ospf", Distance: distOSPF, Metric: 10})
	got, ok := f.routes[bgp.Prefix]
	if !ok || got.NextHop != ip("10.100.5.11") || got.Ifindex != 3 {
		t.Fatalf("recursive route: %+v %v", got, ok)
	}
	// IGP reroute
	m.Set(&Route{Prefix: pfx("10.255.0.5/32"), NextHop: ip("10.100.5.99"), Ifindex: 3, Proto: "ospf", Distance: distOSPF, Metric: 20})
	if got := f.routes[bgp.Prefix]; got.NextHop != ip("10.100.5.99") {
		t.Fatalf("not re-resolved: %+v", got)
	}
	// ECMP in the IGP becomes ECMP for the BGP route
	m.Set(&Route{Prefix: pfx("10.255.0.5/32"), NextHop: ip("10.100.5.11"), Ifindex: 3, Proto: "ospf", Distance: distOSPF, Metric: 20,
		Alt: []PathNH{{Addr: ip("10.100.5.12"), Ifindex: 3}}})
	if got := f.routes[bgp.Prefix]; len(got.Alt) != 1 {
		t.Fatalf("multipath lost: %+v", got)
	}
	// IGP route withdrawn: the BGP route leaves the FIB but stays in the RIB
	m.Delete("ospf", pfx("10.255.0.5/32"))
	if _, ok := f.routes[bgp.Prefix]; ok {
		t.Fatal("route left in the FIB without a path to its next hop")
	}
	if len(m.Selected()) == 0 {
		t.Fatal("selection lost")
	}
}

func TestRIBDirectNextHopUnchanged(t *testing.T) {
	m, f := recRIB()
	m.Set(&Route{Prefix: pfx("100.2.0.0/16"), NextHop: ip("10.100.5.77"), Proto: "bgp", Distance: distEBGP})
	if got := f.routes[pfx("100.2.0.0/16")]; got.NextHop != ip("10.100.5.77") || got.Ifindex != 0 {
		t.Fatalf("directly connected next hop altered: %+v", got)
	}
}

// A route resolves through a BGP route, but not through one learned default route.
func TestRIBRecursiveOverBGP(t *testing.T) {
	m, f := recRIB()
	m.Set(&Route{Prefix: pfx("0.0.0.0/0"), NextHop: ip("10.100.5.11"), Proto: "bgp", Distance: distEBGP})
	m.Set(&Route{Prefix: pfx("100.3.0.0/16"), NextHop: ip("10.255.0.5"), Proto: "bgp", Distance: distIBGP})
	if _, ok := f.routes[pfx("100.3.0.0/16")]; ok {
		t.Fatal("resolved through a BGP default route")
	}
	m.Set(&Route{Prefix: pfx("10.255.0.0/16"), NextHop: ip("10.100.5.11"), Proto: "bgp", Distance: distEBGP})
	if got := f.routes[pfx("100.3.0.0/16")]; got.NextHop != ip("10.100.5.11") || got.Ifindex != 3 {
		t.Fatalf("not resolved through the BGP route: %+v", got)
	}
}

func TestRIBRecursiveStaticAndDepth(t *testing.T) {
	m, f := recRIB()
	m.Set(&Route{Prefix: pfx("10.255.0.5/32"), NextHop: ip("10.100.5.11"), Ifindex: 3, Proto: "ospf", Distance: distOSPF})
	// static through the loopback, which is itself reached through a gateway
	m.Set(&Route{Prefix: pfx("172.20.0.0/16"), NextHop: ip("10.255.0.5"), Proto: "static", Distance: 1})
	if got := f.routes[pfx("172.20.0.0/16")]; got.NextHop != ip("10.100.5.11") {
		t.Fatalf("static recursion: %+v", got)
	}
	// IPv6: global next hop resolved through a link-local IGP gateway
	m.Set(&Route{Prefix: pfx("fd00:255::5/128"), NextHop: ip("fe80::5"), Ifindex: 3, Proto: "ospf6", Distance: distOSPF})
	m.Set(&Route{Prefix: pfx("2001:db8:1::/48"), NextHop: ip("fd00:255::5"), Proto: "bgp", Distance: distIBGP})
	if got := f.routes[pfx("2001:db8:1::/48")]; got.NextHop != ip("fe80::5") || got.Ifindex != 3 {
		t.Fatalf("v6 recursion: %+v", got)
	}
}
