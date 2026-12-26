package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// "show ip route PREFIX" prints every next hop of a multipath route, for both families and VRFs.
func TestShowRouteDetailMultipath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, req *http.Request) {
		dist := uint8(90)
		if req.URL.Query().Get("vrf") == "red" {
			dist = 120
		}
		_ = json.NewEncoder(w).Encode([]RIBEntry{
			{Route: Route{Prefix: pfx("10.9.0.0/16"), Proto: "eigrp", Distance: dist, Metric: 7, NextHop: ip("10.0.1.2"), Weight: 3,
				Alt: []PathNH{{Addr: ip("10.0.2.2"), Iface: "eth2", Weight: 1}, {Addr: ip("10.0.3.2"), Iface: "eth3", Weight: 1, Labels: []uint32{17}}}}, Iface: "eth1", Selected: true, FIB: true},
			{Route: Route{Prefix: pfx("10.8.0.0/16"), Proto: "static", Distance: 1, Alt: []PathNH{{Iface: "tun2"}}}, Iface: "tun1", Selected: true, FIB: true},
			{Route: Route{Prefix: pfx("2001:db8:9::/48"), Proto: "ospf6", Distance: 110, NextHop: ip("fe80::1"), Alt: []PathNH{{Addr: ip("fe80::2"), Iface: "eth2"}}}, Iface: "eth1", Selected: true, FIB: true},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for cmd, want := range map[string][]string{
		"show ip route 10.9.1.1":                {"distance 90, metric 7, best", "  * 10.0.1.2, via eth1, weight 3", "  * 10.0.2.2, via eth2", "  * 10.0.3.2, via eth3, label 17"},
		"show ip route 10.9.0.0/16":             {"  * 10.0.1.2, via eth1, weight 3", "  * 10.0.2.2, via eth2"},
		"show ip route vrf red 10.9.1.1":        {"distance 120", "  * 10.0.1.2, via eth1, weight 3", "  * 10.0.2.2, via eth2"},
		"show ip route 10.8.0.1":                {"  * directly connected, via tun1", "  * directly connected, via tun2"},
		"show ipv6 route 2001:db8:9::1":         {"  * fe80::1, via eth1", "  * fe80::2, via eth2"},
		"show ipv6 route vrf red 2001:db8:9::1": {"  * fe80::1, via eth1", "  * fe80::2, via eth2"},
	} {
		out := &strings.Builder{}
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
		wantLines(t, cliRun(t, c, out, cmd), want...)
	}
}

// A new command adds pairs to TestNoOverwriteInTheBlock and leaves the others alone.
func TestOverwritePairsAreStable(t *testing.T) {
	a, b := pairHash(1, modeIf, "ip mtu 1400", "ip ospf cost 5"), pairHash(1, modeIf, "ip mtu 1400", "ip ospf cost 5")
	if a != b || a == pairHash(2, modeIf, "ip mtu 1400", "ip ospf cost 5") || a == pairHash(1, modeBGP, "ip mtu 1400", "ip ospf cost 5") ||
		pairHash(1, modeIf, "a", "bc") == pairHash(1, modeIf, "ab", "c") {
		t.Error("a pair must be chosen by its seed, mode and commands, and by nothing else")
	}
}

// The five values of a route-map win over the redistribute line and default-metric.
func TestEIGRPRouteMapMetric(t *testing.T) {
	cfg := mustIOS(t, `router-id 1.1.1.1
ip prefix-list ONE seq 5 permit 192.0.2.0/24
route-map RM permit 10
 match ip address prefix-list ONE
 set metric 5000 200 255 1 1500
route-map RM permit 20
!
router eigrp 100
 network 10.0.0.0
 redistribute ospf route-map RM
`)
	text := renderIOS(cfg)
	if !strings.Contains(text, " set metric 5000 200 255 1 1500\n") || !jsonEqual(cfg, mustIOS(t, text)) {
		t.Errorf("round trip:\n%s", text)
	}
	m := newMainRIB(nil)
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24"} {
		m.Set(&Route{Prefix: pfx(p), Proto: "ospf", Ifindex: 9, Distance: 110})
	}
	r := newEIGRP("", eigrpRunOf(cfg, "", false), m)
	r.scan, r.sync, r.started, r.pol = func() []dvIface { return []dvIface{} }, true, true, cfg.policy
	r.updateLocal()
	want := (&EIGRPMetric{Bandwidth: 5000, Delay: 200, Reliability: 255, Load: 1, MTU: 1500}).vec()
	if h := r.local[pfx("192.0.2.0/24")]; h == nil || h.vec != want {
		t.Errorf("metric of the route-map: %+v, want %+v", h, want)
	}
	if h := r.local[pfx("198.51.100.0/24")]; h != nil || !r.noMet["ospf"] {
		t.Errorf("a route without any metric is advertised: %+v", h)
	}
	r.cfg.AF.RedistOptions = map[string]EIGRPRedist{"ospf": {RouteMap: "RM", Metric: &EIGRPMetric{Bandwidth: 1000, Delay: 1, Reliability: 255, Load: 1, MTU: 1500}}}
	r.updateLocal()
	if h := r.local[pfx("192.0.2.0/24")]; h == nil || h.vec != want {
		t.Errorf("the redistribute line wins: %+v", h)
	}
	if h := r.local[pfx("198.51.100.0/24")]; h == nil || h.vec == want {
		t.Errorf("the redistribute line's metric: %+v", h)
	}
	// one value and five replace each other
	for lines, want := range map[string]string{" set metric 5\n set metric 10 20 255 1 1500\n": " set metric 10 20 255 1 1500\n", " set metric 10 20 255 1 1500\n set metric +5\n": " set metric +5\n"} {
		if got := renderIOS(mustIOS(t, "router-id 1.1.1.1\nroute-map X permit 10\n"+lines)); strings.Count(got, "set metric") != 1 || !strings.Contains(got, want) {
			t.Errorf("%q gives\n%s", lines, got)
		}
	}
	for _, bad := range []string{"0 1 255 1 1500", "x 1 255 1 1500", "1 1 256 1 1500", "1 1 255 1"} {
		if _, err := parseIOS("router-id 1.1.1.1\nroute-map X permit 10\n set metric " + bad + "\n"); err == nil {
			t.Errorf("accepted: set metric %s", bad)
		}
	}
}

// "distribute-list gateway": what neighbors outside the list send is ignored, also when the
// list is typed while their routes are in use.
func TestRIPDistributeListGateway(t *testing.T) {
	cfg := mustIOS(t, `router-id 1.1.1.1
ip prefix-list GW seq 5 permit 10.0.0.2/32
ip prefix-list NET seq 5 permit 172.16.0.0/12 le 32
router rip
 version 2
 network 10.0.0.0
 distribute-list gateway GW in
 distribute-list prefix NET gateway GW in eth0
`)
	text := renderIOS(cfg)
	if !strings.Contains(text, " distribute-list gateway GW in\n") || !strings.Contains(text, " distribute-list prefix NET gateway GW in eth0\n") || !jsonEqual(cfg, mustIOS(t, text)) {
		t.Fatalf("round trip:\n%s", text)
	}
	for _, bad := range []string{"router rip\n distribute-list gateway GW out\n", "ipv6 router rip A\n distribute-list gateway GW in\n", "router eigrp 1\n distribute-list gateway GW in\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	w := newRIPNet(t, 5)
	a, good, other := w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8")), w.node(v2run("10.0.0.0/8"))
	w.join(map[*ripNode]string{a: "10.0.0.1/24", good: "10.0.0.2/24", other: "10.0.0.3/24"})
	for n, nets := range map[*ripNode][]string{good: {"172.16.2.0/24", "198.51.100.0/24"}, other: {"172.16.3.0/24"}} {
		n.cfg.Conf.Redistribute = []string{"static"}
		for _, p := range nets {
			n.rib.Set(&Route{Prefix: pfx(p), Proto: "static", Distance: 1, Ifindex: 99})
		}
	}
	a.setPolicy(cfg.policy)
	w.start()
	w.run(40 * time.Second)
	for _, p := range []string{"172.16.2.0/24", "172.16.3.0/24", "198.51.100.0/24"} {
		if a.route(p) == "" {
			t.Fatalf("no route to %s before the filter", p)
		}
	}
	n := *a.cfg
	n.Conf.DistributeLists = []DistributeList{{Gateway: "GW"}}
	a.reconfigure(&n)
	w.run(5 * time.Second)
	if a.route("172.16.3.0/24") != "" || a.route("172.16.2.0/24") == "" || a.route("198.51.100.0/24") == "" {
		t.Errorf("gateway GW: %q %q %q", a.route("172.16.3.0/24"), a.route("172.16.2.0/24"), a.route("198.51.100.0/24"))
	}
	n2 := n
	n2.Conf.DistributeLists = []DistributeList{{Prefix: "NET", Gateway: "GW"}}
	a.reconfigure(&n2)
	w.run(40 * time.Second)
	if a.route("172.16.3.0/24") != "" || a.route("172.16.2.0/24") == "" || a.route("198.51.100.0/24") != "" {
		t.Errorf("prefix NET gateway GW: %q %q %q", a.route("172.16.3.0/24"), a.route("172.16.2.0/24"), a.route("198.51.100.0/24"))
	}

}
