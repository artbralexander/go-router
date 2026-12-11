package main

import (
	"strings"
	"testing"
)

// A process turned on without configuring anything under it ("router bgp 65000") must
// survive: applied at once, shown by show running-config, and still accepted when the
// whole text is posted back by a later session.
func TestCLIE2EEmptyBlocksAreKept(t *testing.T) {
	cases := []struct{ name, lines, want string }{
		{"bgp", "router bgp 65000", "router bgp 65000"},
		{"ospf", "router ospf 1", "router ospf 1"},
		{"ospfv3", "ipv6 router ospf 1", "ipv6 router ospf 1"},
		{"isis", "router isis", "router isis"},
		{"bfd", "bfd", "\nbfd\n"},
		{"vrf", "vrf definition red", "vrf definition red"},
		{"nested", "router bgp 65000\naddress-family ipv4\nexit-address-family", "router bgp 65000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newE2ERig(t, "router-id 1.1.1.1\n")
			out := e.session(t, append(strings.Split(tc.lines, "\n"), "end")...)
			if strings.Contains(out, "%") && !strings.Contains(out, "differs from the saved") {
				t.Fatalf("unexpected output: %s", out)
			}
			e.out.Reset()
			if err := e.c.showRunning(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(e.out.String(), tc.want) {
				t.Fatalf("running-config lost the block:\n%s", e.out.String())
			}
			// a later session posts the whole text back
			e.mustApply(t, "hostname h2", "end")
			e.out.Reset()
			e.c.showRunning()
			if !strings.Contains(e.out.String(), tc.want) || !strings.Contains(e.out.String(), "hostname h2") {
				t.Fatalf("after a second session:\n%s", e.out.String())
			}
		})
	}
	t.Run("isis then net", func(t *testing.T) {
		e := newE2ERig(t, "router-id 1.1.1.1\n")
		e.mustApply(t, "router isis", "end")
		e.mustApply(t, "router isis", "net 49.0001.0000.0000.0001.00", "end")
		if e.r.config().ISIS == nil || e.r.config().ISIS.NET == "" {
			t.Fatal("net not set")
		}
	})
	t.Run("a refused block does not hide the next line's error", func(t *testing.T) {
		e := newE2ERig(t, "router-id 1.1.1.1\n")
		out := e.session(t, "router bgp 65000", "neighbor 10.0.0.1 remote-as 65000", "bogus-command", "end")
		if !strings.Contains(out, "Invalid input") {
			t.Fatalf("bogus line not rejected: %s", out)
		}
		if e.r.config().BGP == nil || len(e.r.config().BGP.Neighbors) != 1 {
			t.Fatalf("neighbor lost: %+v", e.r.config().BGP)
		}
	})
}
