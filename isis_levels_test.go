package main

import (
	"strings"
	"testing"
	"time"
)

func TestISISLevelsIOS(t *testing.T) {
	text := "router-id 1.1.1.1\nip prefix-list THREE seq 5 permit 3.3.3.3/32\nroute-map LEAK permit 10\n match ip address prefix-list THREE\n set metric 77\n" +
		"router isis\n net 49.0001.0000.0000.0001.00\n is-type level-1-2\n redistribute static level-1 metric 50 route-map LEAK\n redistribute bgp level-1-2\n redistribute connected\n" +
		" redistribute isis ip level-2 into level-1 route-map LEAK\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	is := c.ISIS
	if is.RedistLevels["static"] != "level-1" || is.RedistLevels["bgp"] != "level-1-2" || is.RedistLevels["connected"] != "" ||
		*is.RedistOptions["static"].Metric != 50 || is.RedistOptions["static"].RouteMap != "LEAK" || !is.LeakL2L1 || is.LeakRouteMap != "LEAK" {
		t.Fatalf("%+v", is)
	}
	out := renderIOS(c)
	wantLines(t, out, " redistribute static level-1 metric 50 route-map LEAK", " redistribute bgp level-1-2", " redistribute connected",
		" redistribute isis level-2 into level-1 route-map LEAK")
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(back) != out {
		t.Errorf("round trip differs\n%s\n---\n%s", out, renderIOS(back))
	}
	for name, bad := range map[string]string{
		"level-2 on a level-1 router": strings.Replace(text, "is-type level-1-2", "is-type level-1", 1),
		"level-1 on level-2-only":     strings.Replace(text, " is-type level-1-2\n", "", 1),
		"undefined leak route-map":    strings.Replace(text, "into level-1 route-map LEAK", "into level-1 route-map NOPE", 1),
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the level goes away with a line without it
	c2, err := parseIOS(text + " redistribute static metric 50\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c2.ISIS.RedistLevels["static"]; ok {
		t.Errorf("level kept: %+v", c2.ISIS.RedistLevels)
	}
}

// r1 (L1) -- r2 (L1/L2) -- r3 (L2). r2 redistributes static into Level 1 and bgp
// into Level 2, and leaks only 3.3.3.3/32 from Level 2 into Level 1 with metric 77.
func TestISISLevelsLab(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	c1 := isisCfg("r1", "0000.0000.0001", "level-1", fastIf("eth0"), ISISIfaceConf{Name: "lo"})
	c1.IgnoreAttached = true
	c2 := isisCfg("r2", "0000.0000.0002", "level-1-2", fastIf("eth0"), fastIf("eth1"), ISISIfaceConf{Name: "lo"})
	c2.Interfaces[0].CircuitType, c2.Interfaces[1].CircuitType = "level-1", "level-2-only"
	c2.Redistribute = []string{"static", "bgp"}
	c2.RedistLevels = map[string]string{"static": "level-1", "bgp": "level-2"}
	c2.LeakL2L1, c2.LeakRouteMap = true, "LEAK"
	c3 := isisCfg("r3", "0000.0000.0003", "level-2-only", fastIf("eth0"), ISISIfaceConf{Name: "lo"}, ISISIfaceConf{Name: "lo2"})
	c3.NET = "49.0002.0000.0000.0003.00"
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(c2, isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r3 := n.router(c3, isisIf{"eth0", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"}, isisIf{"lo2", "", "30.0.0.3/32"})
	r2.s.pol = mustPolicy(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"THREE": {{Seq: 5, Action: "permit", Prefix: "3.3.3.3/32"}}},
		RouteMaps:   map[string][]RouteMapEntry{"LEAK": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "THREE"}, Set: RouteMapSet{Metric: "77"}}}},
	})
	testConnected(r2.rib, "192.0.2.0/24")
	r2.rib.Set(&Route{Prefix: pfx("172.16.1.0/24"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	r2.rib.Set(&Route{Prefix: pfx("172.16.2.0/24"), NextHop: ip("192.0.2.1"), Proto: "bgp", Distance: 20})
	n.start()
	wantRoute(t, r1, "172.16.1.0/24", "10.0.12.2") // static: Level 1
	wantRoute(t, r3, "172.16.2.0/24", "10.0.23.2") // bgp: Level 2
	wantRoute(t, r1, "3.3.3.3/32", "10.0.12.2")    // leaked: the route-map permits it
	if x, _ := r1.route("3.3.3.3/32"); x.Metric < 77 || x.Metric > 77+20 {
		t.Errorf("leaked metric %d, want 77 plus the link", x.Metric)
	}
	time.Sleep(2 * time.Second)
	if _, ok := r1.route("30.0.0.3/32"); ok {
		t.Error("the leak route-map denied 30.0.0.3/32, but Level 1 has it")
	}
	if _, ok := r1.route("172.16.2.0/24"); ok {
		t.Error("bgp went into Level 1")
	}
	if _, ok := r3.route("172.16.1.0/24"); ok {
		t.Error("static (level-1) went into Level 2")
	}
	// live change: static into both levels
	cfg := *r2.s.cfg
	cfg.RedistLevels = map[string]string{"static": "level-1-2", "bgp": "level-2"}
	r2.s.reconfigure(&cfg)
	wantRoute(t, r3, "172.16.1.0/24", "10.0.23.2")
}
