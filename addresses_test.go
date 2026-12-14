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
