package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestInterfaceStaticRouteParse(t *testing.T) {
	cfg := "router-id 1.1.1.1\n" +
		"vrf definition overlay\n rd 65000:1\n" +
		"ip route 192.168.8.0 255.255.255.0 wg6\n" +
		"ip route 10.1.0.0/16 wg6 10.0.0.1 5\n" +
		"ip route 10.2.0.0/16 10.0.0.1 wg6\n" +
		"ipv6 route 2001:db8:2::/64 wg1 nexthop-vrf overlay\n" +
		"ipv6 route 2001:db8:3::/64 wg2 7 nexthop-vrf overlay\n" +
		"ipv6 route vrf overlay 2001:db8:4::/64 wg2\n" +
		"router bgp 65000\n"
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []StaticRoute{
		{Prefix: "192.168.8.0/24", Interface: "wg6"},
		{Prefix: "10.1.0.0/16", Interface: "wg6", NextHop: "10.0.0.1", Distance: 5},
		{Prefix: "10.2.0.0/16", Interface: "wg6", NextHop: "10.0.0.1"},
		{Prefix: "2001:db8:2::/64", Interface: "wg1", NextHopVRF: "overlay"},
		{Prefix: "2001:db8:3::/64", Interface: "wg2", NextHopVRF: "overlay", Distance: 7},
	}
	if len(c.StaticRoutes) != len(want) {
		t.Fatalf("got %+v", c.StaticRoutes)
	}
	for i, w := range want {
		if c.StaticRoutes[i] != w {
			t.Errorf("route %d: got %+v want %+v", i, c.StaticRoutes[i], w)
		}
	}
	text := renderIOS(c)
	for _, l := range []string{"ip route 192.168.8.0 255.255.255.0 wg6\n", "ip route 10.2.0.0 255.255.0.0 wg6 10.0.0.1\n",
		"ipv6 route 2001:db8:3::/64 wg2 7 nexthop-vrf overlay\n", "ipv6 route vrf overlay 2001:db8:4::/64 wg2\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil || renderIOS(c2) != text {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{
		"ip route 10.0.0.0/8 10.0.0.1 nexthop-vrf x", "ip route 10.0.0.0/8 wg0 bfd", "ip route 10.0.0.0/8 2001:db8::1",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInterfaceStaticRouteFollowsLink(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	testConnected(m, "10.0.0.0/24")
	links := map[string]struct {
		idx    int
		up     bool
		master string
	}{}
	lookup := func(n string) (int, bool, string) { l := links[n]; return l.idx, l.up, l.master }
	p := netip.MustParsePrefix("192.168.8.0/24")
	routes := []StaticRoute{
		{Prefix: p.String(), Interface: "wg6"},
		{Prefix: p.String(), NextHop: "10.0.0.9", Distance: 20}, // floating backup
		{Prefix: "2001:db8:2::/64", Interface: "wg1", NextHopVRF: "overlay"},
	}
	stop := startStaticRoutes(t.Context(), m, routes, lookup)
	stop() // drive sync by hand
	s := &staticLinks{mrib: m, lookup: lookup, wrongVRF: map[string]bool{}, prefixes: []netip.Prefix{p, netip.MustParsePrefix("2001:db8:2::/64")},
		routes: map[netip.Prefix][]StaticRoute{p: routes[:2], netip.MustParsePrefix("2001:db8:2::/64"): routes[2:]}}
	get := func(pfx netip.Prefix) (Route, bool) {
		for _, r := range m.Selected() {
			if r.Prefix == pfx {
				return r, true
			}
		}
		return Route{}, false
	}
	if r, ok := get(p); !ok || r.NextHop.String() != "10.0.0.9" {
		t.Fatalf("backup expected while the link is missing: %+v %v", r, ok)
	}
	link := links["wg6"]
	link.idx, link.up = 7, true
	links["wg6"] = link
	wg1 := links["wg1"]
	wg1.idx, wg1.up = 8, true // up, but not in the vrf
	links["wg1"] = wg1
	s.sync()
	if r, _ := get(p); r.Ifindex != 7 || r.NextHop.IsValid() || !m.Installed(p) {
		t.Fatalf("interface route not installed: %+v", r)
	}
	if _, ok := get(netip.MustParsePrefix("2001:db8:2::/64")); ok {
		t.Fatal("installed through an interface outside the vrf")
	}
	wg1.master = "overlay"
	links["wg1"] = wg1
	s.sync()
	if r, ok := get(netip.MustParsePrefix("2001:db8:2::/64")); !ok || r.Ifindex != 8 {
		t.Fatalf("vrf interface route: %+v %v", r, ok)
	}
	link.up = false
	links["wg6"] = link
	s.sync()
	if r, _ := get(p); r.NextHop.String() != "10.0.0.9" {
		t.Fatalf("did not fall back: %+v", r)
	}
}

func TestRouteMsgInterfaceOnly(t *testing.T) {
	r := &Route{Prefix: netip.MustParsePrefix("192.168.8.0/24"), Ifindex: 7, Proto: "static"}
	if got := routeMsg(rtmNewRoute, r, rtTableMain); got[6] != rtScopeLink {
		t.Fatalf("scope %d", got[6])
	}
}

func TestDefaultTableSkipsForeignVRFMembers(t *testing.T) {
	masters := map[string]string{"wg1": "overlay", "eth1": "br0", "red0": "red"}
	keep := defaultTableFilter(map[string]bool{"red": true}, func(n string) string { return masters[n] },
		func(n string) bool { return n == "overlay" || n == "red" })
	for name, want := range map[string]bool{"eth0": true, "eth1": true, "wg1": false, "red0": false, "red": false} {
		if keep(name) != want {
			t.Errorf("%s: kept=%v", name, !want)
		}
	}
}

func TestLinkKind(t *testing.T) {
	attrs := rtattr(rtattr(nil, 3, []byte("overlay\x00")), 18, rtattr(nil, 1, []byte("vrf\x00")))
	if got := linkKind(attrs); got != "vrf" {
		t.Errorf("kind %q", got)
	}
	if got := linkKind(rtattr(nil, 3, []byte("eth0\x00"))); got != "" {
		t.Errorf("kind of a plain link %q", got)
	}
}
