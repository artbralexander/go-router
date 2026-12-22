package main

import (
	"slices"
	"strings"
	"testing"
)

// A typed line finds and replaces the configured one whatever way areas and masks are spelt.
func TestCLIOSPFAreaSpelling(t *testing.T) {
	e := newE2ERig(t, `router-id 1.1.1.1
interface eth0
 ip address 192.0.2.1/24
 ip ospf 1 area 1
router ospf 1
 area 1 range 10.1.0.0/16 cost 5
 area 2 nssa no-summary no-redistribution
 area 2 nssa range 203.0.113.0/24
 area 3 stub no-summary
 summary-address 198.18.0.0/15
`)
	lines := func() string {
		var out []string
		for _, l := range strings.Split(renderIOS(e.r.config()), "\n") {
			if strings.HasPrefix(l, " area ") || strings.HasPrefix(l, " summary") {
				out = append(out, strings.TrimSpace(l))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	want := func(s string) {
		t.Helper()
		if got := lines(); got != s {
			t.Errorf("got:\n%s\nwant:\n%s", got, s)
		}
	}
	e.mustApply(t, "router ospf 1", "area 1 range 10.1.0.0 255.255.0.0 not-advertise", "summary-address 198.18.0.0 255.254.0.0 tag 4",
		"area 2 nssa range 203.0.113.0 255.255.255.0 cost 7", "end")
	want(`area 0.0.0.1 range 10.1.0.0/16 not-advertise
area 0.0.0.2 nssa no-summary no-redistribution
area 0.0.0.2 nssa range 203.0.113.0/24 cost 7
area 0.0.0.3 stub no-summary
summary-address 198.18.0.0 255.254.0.0 tag 4`)
	// removing an option keeps the area's type
	e.mustApply(t, "router ospf 1", "no area 1 range 10.1.0.0 255.255.0.0", "no area 2 nssa no-redistribution", "no area 3 stub no-summary",
		"no area 0.0.0.2 nssa range 203.0.113.0 255.255.255.0", "no summary-address 198.18.0.0/15", "end")
	want("area 0.0.0.2 nssa no-summary\narea 0.0.0.3 stub")
	e.mustApply(t, "router ospf 1", "area 2 nssa default-information-originate metric 5 metric-type 2", "no area 2 nssa default-information-originate", "end")
	want("area 0.0.0.2 nssa\narea 0.0.0.3 stub")
	e.mustApply(t, "router ospf 1", "no area 2 nssa", "no area 3 stub", "end")
	want("")
	e.mustApply(t, "interface eth0", "no ip ospf 1 area 1", "end")
	if c := e.r.config(); c.OSPF != nil && len(c.OSPF.Interfaces) > 0 && c.OSPF.Interfaces[0].Area != "" {
		t.Errorf("interface still in OSPF: %+v", c.OSPF.Interfaces)
	}
}
