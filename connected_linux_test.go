//go:build linux

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestSharedSubnetKernel: two interfaces with one subnet, in both orders, in the main table
// and in a VRF. It needs root and iproute2 (see TestFIBMonitorKernel for the command).
func TestSharedSubnetKernel(t *testing.T) {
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
	const all = "cona conb convrf"
	clean := func() {
		for _, d := range strings.Fields(all) {
			_ = exec.Command("ip", "link", "del", d).Run()
		}
	}
	clean()
	t.Cleanup(clean)
	if out, err := exec.Command("ip", "link", "add", "cona", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("no dummy interfaces here: %s", out)
	}
	for _, vrf := range []bool{false, true} {
		for _, order := range []string{"cona conb", "conb cona"} {
			clean()
			table, get := uint32(rtTableMain), "ip route get "
			sh("ip link add cona type dummy; ip link add conb type dummy; ip link set cona up; ip link set conb up")
			if vrf {
				if out, err := exec.Command("ip", "link", "add", "convrf", "type", "vrf", "table", "4711").CombinedOutput(); err != nil {
					t.Skipf("no VRFs here: %s", out)
				}
				sh("ip link set convrf up; ip link set cona master convrf; ip link set conb master convrf")
				table, get = 4711, "ip route get vrf convrf "
			}
			fib, err := newTableFIB(table)
			if err != nil {
				t.Fatal(err)
			}
			m := newMainRIB(fib)
			m.connected = func(n string) bool { return strings.HasPrefix(n, "con") }
			m.Set(&Route{Prefix: pfx("203.0.113.0/24"), NextHop: ip("198.51.100.9"), Proto: "static", Distance: 1})
			m.Set(&Route{Prefix: pfx("2001:db8:f::/48"), NextHop: ip("2001:db8:77::9"), Proto: "static", Distance: 1})
			through := func(dev, why string) {
				t.Helper()
				m.scanConnected()
				for _, to := range []string{"198.51.100.9", "203.0.113.1", "2001:db8:77::9", "2001:db8:f::1"} {
					if out := sh(get + to); !strings.Contains(out, "dev "+dev+" ") {
						t.Errorf("vrf %v, %s, %s: %s not through %s: %s\n%s", vrf, order, why, to, dev, out, sh("ip route show table all; ip -6 route show table all"))
					}
				}
			}
			for i, d := range strings.Fields(order) {
				sh("ip addr add 198.51.100." + string(rune('1'+i)) + "/24 dev " + d + "; ip addr add 2001:db8:77::" + string(rune('1'+i)) + "/64 dev " + d + " nodad")
				if i == 0 {
					through(d, "one interface")
				}
			}
			through("cona", "both")
			sh("ip addr flush dev cona scope global")
			through("conb", "the first one gone")
			sh("ip addr add 198.51.100.1/24 dev cona; ip addr add 2001:db8:77::1/64 dev cona nodad")
			through("cona", "back")
			sh("ip addr flush dev conb scope global") // the kernel must take back the route that was appended
			through("cona", "the second one gone")
			if out := sh("ip route show table all; ip -6 route show table all"); strings.Contains(out, "dev conb proto kernel scope link src") || strings.Contains(out, "2001:db8:77::/64 dev conb") {
				t.Errorf("a connected route is left:\n%s", out)
			}
			m.Close()
		}
	}
}

// TestConnectedRouteComesBackKernel: a link goes down, a protocol has a way around for its
// subnet, and writes that route once more when the link is up again but the RIB has not seen it
// yet. The kernel's connected route must be there in the end. Root, as above.
func TestConnectedRouteComesBackKernel(t *testing.T) {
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
	clean := func() {
		for _, d := range []string{"cbka", "cbkb"} {
			_ = exec.Command("ip", "link", "del", d).Run()
		}
	}
	clean()
	t.Cleanup(clean)
	if out, err := exec.Command("ip", "link", "add", "cbka", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("no dummy interfaces here: %s", out)
	}
	sh("ip link add cbkb type dummy; ip link set cbka up; ip link set cbkb up")
	sh("ip addr add 198.51.100.1/24 dev cbka; ip addr add 203.0.113.1/24 dev cbkb")
	fib, err := newTableFIB(rtTableMain)
	if err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(newLateFIB(fib))
	defer m.Close()
	m.connected = func(n string) bool { return strings.HasPrefix(n, "cbk") }
	settle := func() { m.scanConnected(); lateOf(m.fib).flush() }
	around := func(metric uint32) {
		m.Set(&Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("203.0.113.9"), Proto: "ospf", Distance: 110, Metric: metric})
		lateOf(m.fib).flush()
	}
	const show = "ip route show exact 198.51.100.0/24"
	settle()
	around(20)
	for _, noroute := range []bool{false, true} {
		if noroute { // then the operator wants no such route, and gets none
			sh("ip addr del 198.51.100.1/24 dev cbka; ip addr add 198.51.100.1/24 dev cbka noprefixroute")
		}
		sh("ip link set cbka down")
		settle()
		if out := sh(show); !strings.Contains(out, "via 203.0.113.9") {
			t.Fatalf("no way around: %q", out)
		}
		sh("ip link set cbka up")
		m.Reinstall(func(r *Route) bool { return r.Proto == "ospf" }) // before the RIB has seen the link
		lateOf(m.fib).flush()
		settle()
		out := sh(show)
		if strings.Contains(out, "via") || strings.Contains(out, "dev cbka proto kernel scope link src 198.51.100.1") == noroute {
			t.Errorf("noprefixroute %v: %q", noroute, out)
		}
	}
}
