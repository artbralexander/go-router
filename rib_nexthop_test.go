package main

import (
	"net/netip"
	"testing"
)

// testConnected gives a test RIB attached subnets. A route whose next hop is in none
// of them, and that no other route leads to, is not selected.
func testConnected(m *MainRIB, subnets ...string) {
	for i, s := range subnets {
		m.Set(&Route{Prefix: netip.MustParsePrefix(s), Proto: "connected", Ifindex: 900 + i})
	}
}

// loopRIB is a RIB without a FIB for speakers that peer over 127.0.0.0/8.
func loopRIB() *MainRIB {
	m := newMainRIB(nil)
	testConnected(m, "127.0.0.0/8", "2001:db8::/32")
	return m
}

func ribSelected(m *MainRIB, p string) *Route {
	for _, r := range m.Selected() {
		if r.Prefix == netip.MustParsePrefix(p) {
			return &r
		}
	}
	return nil
}

// When several interfaces have the next hop's subnet, the route names the one the RIB chose:
// the kernel would take the one that got its address first. It follows when that changes.
func TestRIBSharedSubnet(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	conn := func(ifindex int, shared bool) {
		m.Replace("connected", map[netip.Prefix]*Route{pfx("10.2.0.0/24"): {Prefix: pfx("10.2.0.0/24"), Ifindex: ifindex, shared: shared}})
	}
	p := pfx("10.77.0.0/16")
	expect := func(what string, ifindex int) {
		t.Helper()
		m.mu.Lock()
		defer m.mu.Unlock()
		e := m.table[p]
		if _, ok := fib.routes[p]; !ok || e.inst == nil {
			t.Fatalf("%s: not installed", what)
		}
		if e.inst.Ifindex != ifindex || e.inst.NextHop != ip("10.2.0.9") {
			t.Errorf("%s: installed through interface %d, want %d", what, e.inst.Ifindex, ifindex)
		}
	}
	conn(5, false)
	m.Set(&Route{Prefix: p, NextHop: ip("10.2.0.9"), Proto: "static", Distance: 1})
	expect("one interface", 0) // the kernel cannot choose wrongly
	conn(5, true)
	expect("a second one", 5)
	conn(3, true)
	expect("a better one", 3)
	conn(3, false)
	expect("one again", 0)
}
