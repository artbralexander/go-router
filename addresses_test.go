package main

import (
	"slices"
	"strings"
	"testing"
)

func TestStaleAddresses(t *testing.T) {
	had := appliedIface{Addrs: []string{"10.0.0.1/24", "2001:db8::1/64"}}
	if got := staleAddresses(had, had); len(got) != 0 {
		t.Fatal(got)
	}
	if got := staleAddresses(had, appliedIface{Addrs: []string{"10.0.0.2/24", "2001:db8::1/64"}}); !slices.Equal(got, []string{"10.0.0.1/24"}) {
		t.Fatal(got)
	}
	// the interface is no longer configured at all
	if got := staleAddresses(had, appliedIface{}); !slices.Equal(got, had.Addrs) {
		t.Fatal(got)
	}
}

func TestCLIVRFForwardingRemovesAddresses(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nvrf definition red\nvrf definition blue\n")
	const v4, v6 = "ip address 10.0.0.1 255.255.255.0", "ipv6 address 2001:db8::1/64"
	e.mustApply(t, "interface eth0", v4, v6, "end")

	got := e.session(t, "interface eth0", "vrf forwarding nosuch", "end")
	wantLines(t, got, "% VRF nosuch not configured")
	wantLines(t, e.r.runningIOS(), " "+v4)

	got = e.session(t, "interface eth0", "vrf forwarding red", "end")
	wantLines(t, got, "% Interface eth0 IPv4 and IPv6 disabled and address(es) removed due to enabling VRF red")
	if run := e.r.runningIOS(); strings.Contains(run, v4) || strings.Contains(run, v6) {
		t.Fatal(run)
	}

	// entering the same VRF again changes nothing
	e.mustApply(t, "interface eth0", v4, "end")
	if got = e.session(t, "interface eth0", "vrf forwarding red", "end"); strings.Contains(got, "removed") {
		t.Fatal(got)
	}
	wantLines(t, e.r.runningIOS(), " "+v4)

	got = e.session(t, "interface eth0", "vrf forwarding blue", "end")
	wantLines(t, got, "% Interface eth0 IPv4 disabled and address(es) removed due to enabling VRF blue")
	e.mustApply(t, "interface eth0", v4, "end")
	got = e.session(t, "interface eth0", "no vrf forwarding", "end")
	wantLines(t, got, "% Interface eth0 IPv4 disabled and address(es) removed due to disabling VRF blue")
	if run := e.r.runningIOS(); strings.Contains(run, v4) || strings.Contains(run, "vrf forwarding") {
		t.Fatal(run)
	}
}

// The "ip pim" of an interface that leaves its VRF does not turn multicast routing on in
// the default table; where it runs already, the line stays.
func TestCLIVRFChangeKeepsMulticastOff(t *testing.T) {
	const base = "router-id 1.1.1.1\nvrf definition red\nvrf definition blue\nip multicast-routing vrf red\n%sinterface eth0\n vrf forwarding red\n ip pim sparse-mode\n ip igmp version 2\n"
	const pim, on = " ip pim sparse-mode\n", "ip multicast-routing\n"
	for _, x := range []struct {
		global, cmd string
		keeps, on   bool
	}{
		{"", "no vrf forwarding", false, false},
		{"", "vrf forwarding blue", false, false},
		{"ip multicast-routing vrf blue\n", "vrf forwarding blue", true, false},
		{on, "no vrf forwarding", true, true},
	} {
		g := newModelRig(t, strings.Replace(base, "%s", x.global, 1), "eth0")
		out := g.session(t, "interface eth0", x.cmd, "end")
		run := g.state().running
		if strings.Contains(run, pim) != x.keeps || strings.Contains(run, on) != x.on || strings.Contains(out, "lines removed due to") == x.keeps {
			t.Errorf("%q %s:\n%s\n%s", x.global, x.cmd, out, run)
		}
	}
	// an instance stays while an interface of its table uses it, and only then
	g := newModelRig(t, strings.Replace(base, "%s", on, 1), "eth0")
	if out := g.session(t, "no ip multicast-routing vrf red", "end"); !strings.Contains(out, "% Multicast routing stays on") {
		t.Errorf("the VRF's instance went from under its interface:\n%s", out)
	}
	g.mustApply(t, "no ip multicast-routing", "end")
	if run := g.state().running; strings.Contains(run, on) || !strings.Contains(run, "ip multicast-routing vrf red\n") || !strings.Contains(run, pim) {
		t.Errorf("no ip multicast-routing with PIM in a VRF only:\n%s", run)
	}
	// a file is taken as before
	c, err := parseIOS("router-id 1.1.1.1\ninterface eth0\n ip pim sparse-mode\n")
	if err != nil || c.PIM == nil {
		t.Errorf("a file with ip pim and no ip multicast-routing: %v", err)
	}
}
