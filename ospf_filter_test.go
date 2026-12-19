package main

import (
	"strings"
	"testing"
)

func TestOSPFFilterListConfig(t *testing.T) {
	base := "router-id 1.1.1.1\nip prefix-list NO-TWO seq 5 deny 10.2.0.0/16 le 32\nip prefix-list NO-TWO seq 10 permit 0.0.0.0/0 le 32\n"
	c, err := parseIOS(base + "router ospf 1\n area 1 filter-list prefix NO-TWO in\n area 0.0.0.0 filter-list prefix NO-TWO out\n area 0.0.0.1 range 10.9.0.0/16\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.OSPF.Areas) != 2 || c.OSPF.Areas[0].FilterIn != "NO-TWO" || c.OSPF.Areas[1].FilterOut != "NO-TWO" || len(c.OSPF.Areas[0].Ranges) != 1 {
		t.Fatalf("%+v", c.OSPF.Areas)
	}
	text := renderIOS(c)
	for _, l := range []string{" area 0.0.0.1 filter-list prefix NO-TWO in\n", " area 0.0.0.0 filter-list prefix NO-TWO out\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("render lacks %q\n%s", l, text)
		}
	}
	if back, err := parseIOS(text); err != nil || renderIOS(back) != text {
		t.Errorf("round trip %v", err)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n area 1 filter-list prefix NOPE in\n"); err == nil {
		t.Error("undefined prefix list accepted")
	}
	old := &OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1"}}}
	if ospfRestartReason(old, &OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", FilterIn: "X"}}}) != "" {
		t.Error("a filter change restarts OSPF")
	}
	if ospfRestartReason(old, &OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", Type: "stub"}}}) == "" {
		t.Error("an area type change must restart")
	}
	if got := ospfFilterLists(c.OSPF); len(got) != 2 {
		t.Errorf("lists %v", got)
	}
}

// R1 (area 0) -- R2 (ABR) -- R3 (area 1): R2's filters in and out, changed in place.
func TestOSPFFilterListLab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true}, labIf{addr: "10.2.2.2/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{seg: "s23", addr: "10.0.23.1/24", area: "0.0.0.1", cost: 10})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{Area: "0.0.0.1"},
		labIf{seg: "s23", addr: "10.0.23.2/24", cost: 10}, labIf{addr: "10.3.3.3/32", loop: true})
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	ospfWantRoute(t, r3, "10.2.2.2/32", 0)
	ospfWantRoute(t, r1, "10.3.3.3/32", 0)

	pol := mustPolicy(t, &PolicyConfig{PrefixLists: map[string][]PrefixListEntry{
		"NO-TWO": {{Seq: 5, Action: "deny", Prefix: "10.2.2.2/32"}, {Seq: 10, Action: "permit", Prefix: "0.0.0.0/0", LE: 32}},
		"NO-ONE": {{Seq: 5, Action: "deny", Prefix: "10.1.1.1/32"}, {Seq: 10, Action: "permit", Prefix: "0.0.0.0/0", LE: 32}},
	}})
	r2.setPolicy(pol)
	cfg := *r2.cfg
	cfg.Areas = []OSPFAreaConf{{ID: "0.0.0.1", FilterIn: "NO-TWO"}}
	r2.reconfigure(&cfg)
	ospfWantNoRoute(t, r3, "10.2.2.2/32")
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	ospfWantRoute(t, r1, "10.3.3.3/32", 0) // into area 0: not filtered
	// out of area 0
	cfg2 := cfg
	cfg2.Areas = []OSPFAreaConf{{ID: "0.0.0.1", FilterIn: "NO-TWO"}, {ID: "0.0.0.0", FilterOut: "NO-ONE"}}
	r2.reconfigure(&cfg2)
	ospfWantNoRoute(t, r3, "10.1.1.1/32")
	// removed: both come back
	cfg3 := cfg
	cfg3.Areas = nil
	r2.reconfigure(&cfg3)
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	ospfWantRoute(t, r3, "10.2.2.2/32", 0)
}

func TestCLIConfigureOSPFFilterList(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter ospf 1\n network 10.0.0.0 0.0.0.255 area 0\nend\n")
	e.mustApply(t, "ip prefix-list NO-95 seq 5 deny 10.95.0.0/24", "ip prefix-list NO-95 seq 10 permit 0.0.0.0/0 le 32",
		"router ospf 1", "area 1 filter-list prefix NO-95 in", "end")
	if c := e.r.config(); len(c.OSPF.Areas) != 1 || c.OSPF.Areas[0].FilterIn != "NO-95" {
		t.Fatalf("%+v", c.OSPF.Areas)
	}
	e.mustApply(t, "router ospf 1", "no area 0.0.0.1 filter-list prefix NO-95 in", "exit", "no ip prefix-list NO-95", "end")
	if c := e.r.config(); len(c.OSPF.Areas) != 0 && c.OSPF.Areas[0].FilterIn != "" {
		t.Fatalf("filter stays: %+v", c.OSPF.Areas)
	}
}

// Adding the first filter to an area that had no settings changes it in place.
func TestOSPFFilterListNoRestart(t *testing.T) {
	old := &OSPFConfig{Area: "0.0.0.0", Areas: []OSPFAreaConf{{ID: "0.0.0.2", Type: "stub"}}}
	add := &OSPFConfig{Area: "0.0.0.0", Areas: []OSPFAreaConf{{ID: "0.0.0.1", FilterIn: "L"}, {ID: "0.0.0.2", Type: "stub", FilterOut: "L"}}}
	if r := ospfRestartReason(old, add); r != "" {
		t.Fatalf("filter-list restarts OSPF: %s", r)
	}
	stub := &OSPFConfig{Area: "0.0.0.0", Areas: []OSPFAreaConf{{ID: "0.0.0.1", Type: "stub"}, {ID: "0.0.0.2", Type: "stub"}}}
	if ospfRestartReason(add, stub) == "" {
		t.Fatal("a new stub area must still restart OSPF")
	}
}
