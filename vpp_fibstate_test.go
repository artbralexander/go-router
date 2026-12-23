package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// "bgp suppress-fib-pending" on VPP: the writer runs behind the RIB, so a route is
// pending first, and the RIB hears when it is in or refused. The RIB waits for the
// writer while it removes a route, with its lock held: the report must not need it.
func TestVPPFIBState(t *testing.T) {
	d, f, _ := vppRig(t)
	log := &[]string{}
	m := newMainRIB(&vppTeeFIB{inner: orderFIB{log}, dp: d})
	m.Set(&Route{Prefix: pfx("192.0.2.0/24"), Proto: "connected", Ifindex: 5})
	m.TrackFIB(true)
	route := func(p string) *Route {
		return &Route{Prefix: pfx(p), Proto: "bgp", NextHop: ip("192.0.2.2"), Ifindex: 5, Distance: 20}
	}
	good, bad := pfx("198.51.100.0/24"), pfx("203.0.113.0/24")
	f.fail["route add 0 "+bad.String()] = vppErrno(-7)
	m.Set(route(good.String()))
	m.Set(route(bad.String()))
	if m.FIBState(good) != fibPending || m.FIBState(bad) != fibPending {
		t.Fatal("VPP is not connected yet: nothing is installed")
	}
	m.takeFIBChanges()
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if a, b := m.FIBState(good), m.FIBState(bad); a != fibOK || b != fibFailed {
		t.Fatal(a, b)
	}
	heard := map[netip.Prefix]bool{}
	waitFor(t, 5*time.Second, "the report", func() bool {
		for _, p := range m.takeFIBChanges() {
			heard[p] = true
		}
		return heard[good] && heard[bad]
	})
	// removals wait for the writer with the RIB's lock held
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			m.Set(route(good.String()))
			m.Delete("bgp", good)
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the RIB and VPP's writer wait for each other")
	}
	m.TrackFIB(false)
	m.Set(route(good.String()))
	d.sync()
	if got := m.takeFIBChanges(); len(got) != 0 || slices.Contains(got, good) {
		t.Fatalf("still tracked: %v", got)
	}
}
