//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestFIBMonitorKernel runs the monitor against a real kernel: routes that Linux
// drops, or that are deleted by hand, come back. It needs root and iproute2:
//
//	docker run --rm --privileged -v "$PWD:/src:ro" -w /src -e GOCACHE=/tmp/gocache -e GOFLAGS=-buildvcs=false golang:1.24 \
//	  sh -c 'apt-get update -qq && apt-get install -y -qq iproute2 >/dev/null && go test -count=1 -v -run TestFIBMonitorKernel .'
func TestFIBMonitorKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", cmd, err, out)
		}
		return string(out)
	}
	_ = exec.Command("ip", "link", "del", "fibmon0").Run()
	if out, err := exec.Command("ip", "link", "add", "fibmon0", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("no dummy interfaces here: %s", out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "fibmon0").Run() })
	sh("ip addr add 198.51.100.1/24 dev fibmon0 && ip link set fibmon0 up")
	ifc, err := net.InterfaceByName("fibmon0")
	if err != nil {
		t.Fatal(err)
	}

	fib, err := newFIB()
	if err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(fib)
	t.Cleanup(m.Close)
	r := &Router{mrib: m}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.watchKernel(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("monitor: %v", err)
		}
	})
	m.scanConnected()

	const byIf, byGW = "203.0.113.0/24", "192.0.2.0/24"
	m.Set(&Route{Prefix: pfx(byIf), NextHop: ip("198.51.100.2"), Ifindex: ifc.Index, Proto: "ospf", Distance: distOSPF})
	m.Set(&Route{Prefix: pfx(byGW), NextHop: ip("198.51.100.3"), Proto: "static", Distance: 1})
	inKernel := func(p string) bool {
		out, _ := exec.Command("ip", "route", "show", p).Output()
		return strings.Contains(string(out), "fibmon0")
	}
	both := func() bool { return inKernel(byIf) && inKernel(byGW) }
	if !both() {
		t.Fatalf("not installed:\n%s", sh("ip route"))
	}
	time.Sleep(300 * time.Millisecond) // the monitor is listening before anything is taken away

	sh("ip route del " + byIf)
	waitFor(t, 5*time.Second, "a route deleted by hand", both)

	sh("ip link set fibmon0 down")
	if inKernel(byIf) {
		t.Fatal("the kernel kept a route through a down interface: the test assumes it does not")
	}
	time.Sleep(500 * time.Millisecond) // long enough for the monitor to see it down
	sh("ip link set fibmon0 up")
	waitFor(t, 5*time.Second, "the routes after the interface came back", both)

	sh("ip link set fibmon0 down && ip link set fibmon0 up") // quicker than the monitor settles
	waitFor(t, 5*time.Second, "the routes after a quick bounce", both)

	sh("ip addr del 198.51.100.1/24 dev fibmon0")
	time.Sleep(500 * time.Millisecond)
	sh("ip addr add 198.51.100.1/24 dev fibmon0")
	waitFor(t, 5*time.Second, "the routes after the address came back", both)

	// what the router removes itself stays removed
	m.Delete("ospf", pfx(byIf))
	time.Sleep(time.Second)
	if inKernel(byIf) {
		t.Fatal("a withdrawn route was installed again")
	}
	if !inKernel(byGW) {
		t.Fatal("the other route was lost")
	}
}
