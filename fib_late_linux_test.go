//go:build linux

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestLateFIBFailover measures how long the kernel has no working route after a link goes down,
// with the RIB writing to the kernel itself and through the queue (fib_late.go), and fails when
// the queue is much slower. It needs root and iproute2; LATE_FIB_N=100000 is a large table:
//
//	docker run --rm --privileged -v "$PWD:/src:ro" -w /src -e GOCACHE=/tmp/gocache -e GOFLAGS=-buildvcs=false golang:1.24 \
//	  sh -c 'apt-get update -qq && apt-get install -y -qq iproute2 >/dev/null && LATE_FIB_N=100000 go test -count=1 -v -run TestLateFIBFailover .'
func TestLateFIBFailover(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	big := 1000
	if s := os.Getenv("LATE_FIB_N"); s != "" {
		if _, err := fmt.Sscan(s, &big); err != nil {
			t.Fatal(err)
		}
	}
	const table = 4217 // nothing else looks there, so that the routes disturb nobody
	idx := map[string]int{}
	for i, dev := range []string{"latefib0", "latefib1"} {
		_ = exec.Command("ip", "link", "del", dev).Run()
		if out, err := exec.Command("ip", "link", "add", dev, "type", "dummy").CombinedOutput(); err != nil {
			t.Skipf("no dummy interfaces here: %s", out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", dev).Run() })
		for _, a := range [][]string{{"addr", "add", fmt.Sprintf("198.18.%d.1/24", i), "dev", dev}, {"link", "set", dev, "up"}} {
			if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
				t.Fatalf("ip %v: %s", a, out)
			}
		}
		ifc, err := net.InterfaceByName(dev)
		if err != nil {
			t.Fatal(err)
		}
		idx[dev] = ifc.Index
	}
	a, b := idx["latefib0"], idx["latefib1"]

	// one run: n routes with a backup, from the failure of the link to the last write
	// fresh new routes are given to the RIB right before the failure
	run := func(n, fresh int, late bool) (load, all time.Duration) {
		inner, err := newTableFIB(table)
		if err != nil {
			t.Fatal(err)
		}
		fib := inner
		if late {
			fib = newLateFIB(inner)
		}
		m := newMainRIB(fib)
		defer m.Close()
		m.Set(&Route{Prefix: pfx("198.18.0.0/24"), Proto: "connected", Ifindex: a})
		m.Set(&Route{Prefix: pfx("198.18.1.0/24"), Proto: "connected", Ifindex: b})
		start := time.Now()
		for i := 0; i < n; i++ {
			p := benchPrefix(i)
			m.Set(&Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("198.18.0.2"), Ifindex: a, repair: true,
				Backup: &Route{Prefix: p, Proto: "ospf", Distance: 110, NextHop: ip("198.18.1.2"), Ifindex: b}})
		}
		m.flushFIB()
		load = time.Since(start)
		for i := n; i < n+fresh; i++ {
			m.Set(&Route{Prefix: benchPrefix(i), Proto: "ospf", Distance: 110, NextHop: ip("198.18.1.2"), Ifindex: b})
		}
		start = time.Now()
		if got := m.FailLink(a, true); got != n {
			t.Fatalf("%d of %d routes switched", got, n)
		}
		if fresh > 0 {
			for kernelRouteVia(t, table, benchPrefix(n-1)) != b {
				if time.Since(start) > time.Minute {
					t.Fatal("the route does not switch")
				}
			}
			all = time.Since(start)
		}
		m.flushFIB()
		if fresh == 0 {
			all = time.Since(start)
		}
		// the kernel really has the last ones
		for _, i := range []int{0, n / 2, n - 1} {
			if got := kernelRouteVia(t, table, benchPrefix(i)); got != b {
				t.Fatalf("route %d leaves through interface %d, want %d", i, got, b)
			}
		}
		return load, all
	}
	for _, n := range []int{1, 1000, big} {
		best := map[bool][2]time.Duration{}
		rounds := 5
		if n > 10000 {
			rounds = 3
		}
		for i := 0; i < rounds; i++ {
			for _, late := range []bool{false, true} {
				l, s := run(n, 0, late)
				if o, ok := best[late]; !ok || s < o[1] {
					best[late] = [2]time.Duration{l, s}
				}
			}
		}
		d, q := best[false], best[true]
		t.Logf("%6d routes: loading %v direct, %v queued; link down to the last route in the kernel %v direct, %v queued",
			n, d[0].Round(time.Microsecond), q[0].Round(time.Microsecond), d[1].Round(time.Microsecond), q[1].Round(time.Microsecond))
		if q[1] > 2*d[1]+5*time.Millisecond {
			t.Errorf("%d routes: %v through the queue, %v without", n, q[1], d[1])
		}
	}
	// a link fails while a new table is on its way: the time until the routes in use have
	// switched does not depend on it
	var alone, during time.Duration
	for i := 0; i < 5; i++ {
		_, x := run(1000, 1, true)
		_, y := run(1000, 20000, true)
		if i == 0 || x < alone {
			alone = x
		}
		if i == 0 || y < during {
			during = y
		}
	}
	t.Logf("1000 routes in use: %v, and %v behind 20000 new ones", alone.Round(time.Microsecond), during.Round(time.Microsecond))
	if during > 3*alone+50*time.Millisecond {
		t.Errorf("the routes in use wait for the new ones: %v, alone %v", during, alone)
	}
}

// kernelRouteVia is the interface of a route of the table, read from the kernel.
func kernelRouteVia(t *testing.T, table int, p netip.Prefix) int {
	t.Helper()
	out, err := exec.Command("ip", "route", "show", "table", fmt.Sprint(table), "exact", p.String()).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"latefib0", "latefib1"} {
		if ifc, err := net.InterfaceByName(dev); err == nil && strings.Contains(string(out), dev) {
			return ifc.Index
		}
	}
	return 0
}

// TestLateFIBTruthInKernel: what the RIB calls written is in the kernel, in a real table that
// changes all the time.
func TestLateFIBTruthInKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	inner, err := newTableFIB(4218)
	if err != nil {
		t.Skip(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	probe := &Route{Prefix: benchPrefix(0), Proto: "static", Distance: 1, Ifindex: lo.Index}
	if err := inner.Replace(probe); err != nil { // root in a container without the capability
		inner.(*netlinkFIB).Close()
		t.Skip(err)
	}
	_ = inner.Delete(probe)
	m := newMainRIB(newLateFIB(inner))
	defer m.Close()
	for round := 0; round < 5; round++ {
		for i := 0; i < 500; i++ {
			r := &Route{Prefix: benchPrefix(i), Proto: "static", Distance: 1, Ifindex: lo.Index}
			if (i+round)%3 == 0 {
				m.Delete("static", r.Prefix)
			} else {
				m.Set(r)
			}
		}
	}
	m.flushFIB()
	f, err := newTableFIB(4218)
	if err != nil {
		t.Fatal(err)
	}
	defer f.(*netlinkFIB).Close()
	have := map[netip.Prefix]bool{}
	for _, e := range m.All() {
		have[e.Prefix] = e.FIB
	}
	for i := 0; i < 500; i++ {
		p := benchPrefix(i)
		// deleting tells whether it was there
		err := f.Delete(&Route{Prefix: p, Proto: "static", Distance: 1, Ifindex: lo.Index})
		if err != nil && err != syscall.ESRCH {
			t.Fatal(err)
		}
		if (err == nil) != have[p] {
			t.Errorf("%s: in the kernel %v, in the FIB according to the RIB %v", p, err == nil, have[p])
		}
	}
}
