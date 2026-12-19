package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestISISRedistOptionsConfig(t *testing.T) {
	c, err := parseIOS(`router-id 1.1.1.1
route-map ISIS-STATIC permit 10
 set metric 300
router isis
 net 49.0001.0000.0000.0001.00
 redistribute static metric 50 route-map ISIS-STATIC
 redistribute connected metric 7
 redistribute ospf
`)
	if err != nil {
		t.Fatal(err)
	}
	o := c.ISIS.RedistOptions
	if o["static"].Metric == nil || *o["static"].Metric != 50 || o["static"].RouteMap != "ISIS-STATIC" || *o["connected"].Metric != 7 {
		t.Fatalf("%+v", o)
	}
	if _, ok := o["ospf"]; ok {
		t.Error("ospf has no options")
	}
	text := renderIOS(c)
	for _, l := range []string{" redistribute static metric 50 route-map ISIS-STATIC\n", " redistribute connected metric 7\n", " redistribute ospf\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("render lacks %q:\n%s", l, text)
		}
	}
	if back, err := parseIOS(text); err != nil || renderIOS(back) != text {
		t.Errorf("round trip %v", err)
	}
	for _, bad := range []string{
		"router isis\n net 49.0001.0000.0000.0001.00\n redistribute static metric 16777216\n",
		"router isis\n net 49.0001.0000.0000.0001.00\n redistribute static route-map NOPE\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","isis":{"net":"49.0001.0000.0000.0001.00","redistribute":["static"],"redistribute_options":{"static":{"metric_type":1}}}}`)); err == nil {
		t.Error("metric-type accepted for IS-IS")
	}
	if isisRestartReason(&ISISConfig{}, &ISISConfig{RedistOptions: o}) != "" {
		t.Error("redistribute options restart IS-IS")
	}
	if got := isisRouteMaps(c.ISIS); len(got) != 1 || got[0] != "ISIS-STATIC" {
		t.Errorf("route-maps %v", got)
	}
}

func TestISISRedistRoutes(t *testing.T) {
	pol := mustPolicy(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"TEN": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", LE: 32}}},
		RouteMaps: map[string][]RouteMapEntry{"RM": {
			{Seq: 10, Action: "deny", Match: RouteMapMatch{Tag: u32p("666")}},
			{Seq: 20, Action: "permit", Match: RouteMapMatch{PrefixList: "TEN"}, Set: RouteMapSet{Metric: "+5"}},
		}}})
	set := map[netip.Prefix]Route{
		pfx("10.1.0.0/16"):    {Prefix: pfx("10.1.0.0/16"), Proto: "static"},
		pfx("10.2.0.0/16"):    {Prefix: pfx("10.2.0.0/16"), Proto: "static", Tag: 666},
		pfx("192.0.2.0/24"):   {Prefix: pfx("192.0.2.0/24"), Proto: "static"},
		pfx("198.51.0.0/16"):  {Prefix: pfx("198.51.0.0/16"), Proto: "connected"},
		pfx("2001:db8::/32"):  {Prefix: pfx("2001:db8::/32"), Proto: "ospf6", Metric: 99},
		pfx("203.0.113.0/24"): {Prefix: pfx("203.0.113.0/24"), Proto: "bgp"},
	}
	m := u32(40)
	big := u32(isisRedistMaxMetric)
	got := isisRedistRoutes(set, map[string]IGPRedist{"static": {Metric: m, RouteMap: "RM"}, "bgp": {Metric: big}}, pol)
	want := map[string]uint32{"10.1.0.0/16": 45, "198.51.0.0/16": 10, "2001:db8::/32": 10, "203.0.113.0/24": isisRedistMaxMetric}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for p, w := range want {
		if r, ok := got[pfx(p)]; !ok || r.Metric != w {
			t.Errorf("%s: %+v, want metric %d", p, r, w)
		}
	}
}

// r2 learns r1's redistributed static with the configured metric, which
// changes in place.
func TestISISRedistMetricLab(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	r2 := n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0"), ISISIfaceConf{Name: "lo"}),
		isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	r1.s.cfg.Redistribute = []string{"static"}
	r1.s.cfg.RedistOptions = map[string]IGPRedist{"static": {Metric: u32(100)}}
	testConnected(r1.rib, "192.0.2.0/24")
	r1.rib.Set(&Route{Prefix: pfx("172.16.1.0/24"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1})
	n.start()
	wantRoute(t, r2, "172.16.1.0/24", "10.0.12.1")
	metric := func() uint32 { x, _ := r2.route("172.16.1.0/24"); return x.Metric }
	eventually(t, 10*time.Second, "metric 100 + link", func() bool { return metric() > 100 && metric() < 200 })
	before := metric()
	cfg := *r1.s.cfg
	cfg.RedistOptions = map[string]IGPRedist{"static": {Metric: u32(1000)}}
	r1.s.reconfigure(&cfg)
	eventually(t, 10*time.Second, "metric 1000 + link", func() bool { return metric() == before+900 })
}

func TestCLIConfigureISISRedist(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter isis\n net 49.0001.0000.0000.0001.00\n redistribute static\nend\n")
	e.mustApply(t, "router isis", "redistribute static metric 500", "end")
	if c := e.r.config(); c.ISIS.RedistOptions["static"].Metric == nil || *c.ISIS.RedistOptions["static"].Metric != 500 {
		t.Fatalf("%+v", c.ISIS.RedistOptions)
	}
	e.mustApply(t, "router isis", "redistribute static", "end")
	if c := e.r.config(); len(c.ISIS.RedistOptions) != 0 || len(c.ISIS.Redistribute) != 1 {
		t.Fatalf("options stay: %+v", c.ISIS)
	}
}
