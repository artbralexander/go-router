package main

import (
	"encoding/binary"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStaticRouteOptionsIOS(t *testing.T) {
	cfg := `router-id 1.1.1.1
vrf definition red
!
vrf definition blue
!
track 1 interface eth1 line-protocol
ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 3 tag 100 name isp-a track 1
ip route 0.0.0.0 0.0.0.0 198.51.100.1 250 name backup permanent
ip route 10.99.0.0 255.255.0.0 Null0
ip route 10.98.0.0/16 null0 200
ip route 10.97.0.0/16 unreachable
ipv6 route 2001:db8:dead::/48 prohibit tag 7
ip route vrf red 10.50.0.0 255.255.0.0 10.0.0.1 nexthop-vrf blue
ip route vrf red 0.0.0.0 0.0.0.0 192.0.2.1 nexthop-vrf default
ipv6 route vrf blue ::/0 2001:db8::1 track 1 5
`
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := c.StaticRoutes
	if len(r) != 6 {
		t.Fatalf("%+v", r)
	}
	if r[0].Weight != 3 || r[0].Tag != 100 || r[0].Name != "isp-a" || r[0].Track != 1 {
		t.Errorf("route 0 %+v", r[0])
	}
	if r[1].Distance != 250 || !r[1].Permanent || r[1].Name != "backup" {
		t.Errorf("route 1 %+v", r[1])
	}
	if r[2].Type != "blackhole" || r[3].Type != "blackhole" || r[3].Distance != 200 || r[4].Type != "unreachable" || r[5].Type != "prohibit" || r[5].Tag != 7 {
		t.Errorf("discard routes %+v", r[2:])
	}
	red := c.VRFs[0].StaticRoutes
	if len(red) != 2 || red[0].NextHopVRF != "blue" || red[0].Interface != "" || red[1].NextHopVRF != "default" {
		t.Errorf("vrf red %+v", red)
	}
	if b := c.VRFs[1].StaticRoutes; len(b) != 1 || b[0].Track != 1 || b[0].Distance != 5 {
		t.Errorf("vrf blue %+v", b)
	}
	out := renderIOS(c)
	for _, l := range []string{
		"ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 3 tag 100 name isp-a track 1\n",
		"ip route 0.0.0.0 0.0.0.0 198.51.100.1 250 name backup permanent\n",
		"ip route 10.98.0.0 255.255.0.0 Null0 200\n",
		"ipv6 route 2001:db8:dead::/48 prohibit tag 7\n",
		"ip route vrf red 10.50.0.0 255.255.0.0 10.0.0.1 nexthop-vrf blue\n",
	} {
		if !strings.Contains(out, l) {
			t.Errorf("render lacks %q\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	for _, bad := range []string{
		"ip route 10.0.0.0/8 10.0.0.1 track 9",                      // no such track
		"ip route 10.0.0.0/8 10.0.0.1 nexthop-vrf nope",             // no such VRF
		"ip route vrf red 10.0.0.0/8 10.0.0.1 nexthop-vrf red",      // its own table
		"ip route 10.0.0.0/8 10.0.0.1 permanent track 1",            // both
		"ip route 10.0.0.0/8 10.0.0.1 weight 0",                     // range
		"ip route 10.0.0.0/8 10.0.0.1 multi-hop",                    // BFD option without bfd
		"ip route 10.0.0.0/8 Null0 nexthop-vrf blue",                // discard with next hop VRF
		"ip route 10.0.0.0/8 Null0 weight 2",                        // discard with weight
		"ipv6 route vrf red 2001:db8::/32 fe80::1 nexthop-vrf blue", // link-local in another table
	} {
		if _, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n!\nvrf definition blue\n!\ntrack 1 interface eth1 line-protocol\n" + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// staticRig is a RIB with a connected network, links and a tracker driven by hand.
type staticRig struct {
	m     *MainRIB
	fib   *fakeFIB
	s     *staticLinks
	links map[string][3]any
	tr    *Tracker
}

func newStaticRig(t *testing.T) *staticRig {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	testConnected(m, "192.0.2.0/24")
	testConnected(m, "198.51.100.0/24")
	g := &staticRig{m: m, fib: fib, links: map[string][3]any{}}
	g.s = newStaticLinks(m, func(n string) (int, bool, string) {
		l, ok := g.links[n]
		if !ok {
			return 0, false, ""
		}
		return l[0].(int), l[1].(bool), l[2].(string)
	})
	g.tr, _ = newFakeTracker(t, m)
	g.s.tracker = func() *Tracker { return g.tr }
	return g
}

func (g *staticRig) sel(p string) (Route, bool) {
	for _, r := range g.m.Selected() {
		if r.Prefix.String() == p {
			return r, true
		}
	}
	return Route{}, false
}

func TestStaticFloatingAndECMP(t *testing.T) {
	g := newStaticRig(t)
	routes := []StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "192.0.2.1", Weight: 3},
		{Prefix: "0.0.0.0/0", NextHop: "192.0.2.2", Weight: 1},
		{Prefix: "0.0.0.0/0", NextHop: "198.51.100.1", Distance: 250},
		{Prefix: "0.0.0.0/0", NextHop: "203.0.113.1", Distance: 5}, // not resolvable: skipped
	}
	g.s.set(routes)
	r, ok := g.sel("0.0.0.0/0")
	if !ok || r.NextHop.String() != "192.0.2.1" || r.Weight != 3 || len(r.Alt) != 1 || r.Alt[0].Addr.String() != "192.0.2.2" || r.Alt[0].Weight != 1 {
		t.Fatalf("ECMP route %+v", r)
	}
	if got := g.fib.routes[r.Prefix]; len(got.Alt) != 1 {
		t.Fatalf("kernel %+v", got)
	}
	// the floating backup was the bug: the last line used to win whatever its distance
	g.s.set(routes[2:])
	if r, _ := g.sel("0.0.0.0/0"); r.NextHop.String() != "198.51.100.1" || r.Distance != 250 || r.Alt != nil || r.Weight != 0 {
		t.Fatalf("backup %+v", r)
	}
	// the unresolvable distance-5 line takes over when its next hop becomes reachable
	testConnected(g.m, "203.0.113.0/24")
	g.s.sync()
	if r, _ := g.sel("0.0.0.0/0"); r.NextHop.String() != "203.0.113.1" {
		t.Fatalf("resolvable line not used: %+v", r)
	}
	g.s.set(routes[:1])
	g.s.set(nil)
	if _, ok := g.sel("0.0.0.0/0"); ok || len(g.fib.routes) != 0 {
		t.Fatalf("left behind: %+v", g.fib.routes)
	}
}

func TestStaticTrackAndDiscard(t *testing.T) {
	g := newStaticRig(t)
	g.tr.Configure(nil, []TrackConfig{{ID: 1, Type: "interface", Interface: "wan0"}})
	g.s.set([]StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "192.0.2.1", Track: 1, Tag: 9, Name: "isp-a"},
		{Prefix: "0.0.0.0/0", NextHop: "198.51.100.1", Distance: 10},
		{Prefix: "10.0.0.0/8", Type: "blackhole", Distance: 250},
		{Prefix: "10.0.0.0/8", Interface: "lan0", Permanent: true},
	})
	if r, _ := g.sel("0.0.0.0/0"); r.NextHop.String() != "198.51.100.1" {
		t.Fatalf("track down: %+v", r)
	}
	if r, _ := g.sel("10.0.0.0/8"); r.Type != "blackhole" {
		t.Fatalf("discard backup while lan0 is missing: %+v", r)
	}
	if k := g.fib.routes[netip.MustParsePrefix("10.0.0.0/8")]; k.Type != "blackhole" {
		t.Fatalf("blackhole not in the kernel: %+v", k)
	}
	g.links["lan0"] = [3]any{4, false, ""} // down, but permanent
	g.tr.mu.Lock()
	g.tr.link = func(string) (bool, bool) { return true, true }
	g.tr.mu.Unlock()
	g.tr.Evaluate()
	g.s.sync()
	if r, _ := g.sel("0.0.0.0/0"); r.NextHop.String() != "192.0.2.1" || r.Tag != 9 || r.Name != "isp-a" {
		t.Fatalf("track up: %+v", r)
	}
	if r, _ := g.sel("10.0.0.0/8"); r.Ifindex != 4 || r.Type != "" {
		t.Fatalf("permanent interface route: %+v", r)
	}
	st := g.s.status()
	if len(st) != 4 || !st[0].Active || st[1].Active || !strings.HasPrefix(st[1].Reason, "backup") || st[2].Active {
		t.Errorf("status %+v", st)
	}
	if !strings.Contains(g.tr.TrackStatus()[0].TrackedBy[0], "static routes") {
		t.Error("tracked by")
	}
	g.s.set(nil)
	if len(g.tr.TrackStatus()[0].TrackedBy) != 0 {
		t.Error("subscription kept after the lines went")
	}
}

func TestStaticNextHopVRF(t *testing.T) {
	g := newStaticRig(t)
	blue := newMainRIB(nil)
	blue.Set(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Proto: "connected", Ifindex: 12})
	blue.Set(&Route{Prefix: netip.MustParsePrefix("10.9.0.0/16"), Proto: "static", NextHop: netip.MustParseAddr("10.0.0.7"), Distance: 1})
	g.s.ribOf = func(v string) *MainRIB {
		if v == "blue" {
			return blue
		}
		return nil
	}
	g.s.set([]StaticRoute{
		{Prefix: "10.50.0.0/16", NextHop: "10.0.0.1", NextHopVRF: "blue"},
		{Prefix: "10.51.0.0/16", NextHop: "10.9.1.1", NextHopVRF: "blue"},
		{Prefix: "10.52.0.0/16", NextHop: "10.77.0.1", NextHopVRF: "blue"},
	})
	if r, _ := g.sel("10.50.0.0/16"); r.NextHop.String() != "10.0.0.1" || r.Ifindex != 12 || !r.Onlink {
		t.Fatalf("connected in blue: %+v", r)
	}
	if r, _ := g.sel("10.51.0.0/16"); r.NextHop.String() != "10.0.0.7" || r.Ifindex != 12 || !r.Onlink {
		t.Fatalf("recursive in blue: %+v", r)
	}
	if _, ok := g.sel("10.52.0.0/16"); ok {
		t.Fatal("unreachable in blue but installed")
	}
}

func TestRouteMsgDiscardAndWeights(t *testing.T) {
	for typ, want := range map[string]uint8{"blackhole": rtnBlackhole, "unreachable": rtnUnreachable, "prohibit": rtnProhibit} {
		r := &Route{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Proto: "static", Type: typ}
		for _, op := range []uint16{rtmNewRoute, rtmDelRoute} {
			b := routeMsg(op, r, rtTableMain)
			if b[7] != want {
				t.Errorf("%s: rtm_type %d", typ, b[7])
			}
			if a := parseAttrs(b[12:]); a[rtaGateway] != nil || a[rtaOif] != nil || a[rtaMultipath] != nil {
				t.Errorf("%s: next hop attributes %v", typ, a)
			}
		}
	}
	r := &Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Proto: "static", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 3,
		Alt: []PathNH{{Ifindex: 5}}}
	mp := parseAttrs(routeMsg(rtmNewRoute, r, rtTableMain)[12:])[rtaMultipath]
	if len(mp) != 16+8 || mp[3] != 2 {
		t.Fatalf("first nexthop % x", mp)
	}
	second := mp[16:]
	if binary.NativeEndian.Uint16(second) != 8 || second[3] != 0 || binary.NativeEndian.Uint32(second[4:]) != 5 {
		t.Errorf("gateway-less second nexthop % x", second)
	}
}

func TestVPPStaticDiscardAndWeight(t *testing.T) {
	d := newVPPDP()
	w := d.want(&Route{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Type: "unreachable"})
	b, why := d.build(vppKey{0, netip.MustParsePrefix("10.0.0.0/8")}, w)
	if why != "" || len(b.Paths) != 1 || b.Paths[0].Type != vppPathUnreach {
		t.Fatalf("%+v %s", b, why)
	}
	w = d.want(&Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 3,
		Alt: []PathNH{{Addr: netip.MustParseAddr("192.0.2.2"), Weight: 1}}})
	b, _ = d.build(vppKey{0, netip.MustParsePrefix("0.0.0.0/0")}, w)
	if len(b.Paths) != 2 || b.Paths[0].Weight != 3 || b.Paths[1].Weight != 1 {
		t.Fatalf("weights %+v", b.Paths)
	}
}

func TestShowStaticRoutes(t *testing.T) {
	r := &Router{mrib: newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}), st: newUnitState(), ctx: t.Context()}
	testConnected(r.mrib, "192.0.2.0/24")
	c, err := parseIOS("router-id 1.1.1.1\nip route 0.0.0.0 0.0.0.0 192.0.2.1 tag 5 name isp\nip route 0.0.0.0 0.0.0.0 192.0.2.9 200\n" +
		"ip route 10.0.0.0 255.0.0.0 203.0.113.1\nip route 10.66.0.0 255.255.0.0 Null0\nipv6 route 2001:db8::/32 unreachable\nipv6 route 2001:db8:1::/48 2001:db8:ffff::1\n")
	if err != nil {
		t.Fatal(err)
	}
	r.applyStatic(c)
	defer r.dropStatic()
	srv := httptest.NewServer(r.apiHandler())
	defer srv.Close()
	out := &strings.Builder{}
	cc := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r", clock: time.Now}
	got := cliRun(t, cc, out, "show ip static route")
	wantLines(t, got, "> ip route 0.0.0.0 0.0.0.0 192.0.2.1 tag 5 name isp", "B ip route 0.0.0.0 0.0.0.0 192.0.2.9 200", "backup: distance 200",
		"> ip route 10.0.0.0 255.0.0.0 203.0.113.1", "> ip route 10.66.0.0 255.255.0.0 Null0") // resolved through the default route
	if strings.Contains(got, "2001:db8") {
		t.Error("IPv6 line in show ip")
	}
	wantLines(t, cliRun(t, cc, out, "show ipv6 static route"), "> ipv6 route 2001:db8::/32 unreachable",
		"D ipv6 route 2001:db8:1::/48 2001:db8:ffff::1", "next hop unreachable")
	wantLines(t, cliRun(t, cc, out, "show ip route"), "S>* 10.66.0.0/16", "is directly connected, Null0")
	wantLines(t, cliRun(t, cc, out, "show ip route 0.0.0.0/0"), "Tag 5, name isp")
	wantLines(t, cliRun(t, cc, out, "show ip static route vrf nope"), "not found")
}

// TestStaticNextHopVRFOfTheHost: older releases loaded a nexthop-vrf the configuration does
// not define (a VRF the operating system created) and one that names the route's own
// table next to an interface. The router must still boot with them.
func TestStaticNextHopVRFOfTheHost(t *testing.T) {
	c, err := loadConfig("lab/parity/hub.conf")
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(c.StaticRoutes, func(sr StaticRoute) bool { return sr.NextHopVRF == "overlay" }); i < 0 || c.StaticRoutes[i].Interface != "wg1" {
		t.Errorf("static routes %+v", c.StaticRoutes)
	}
	for _, line := range []string{
		"ip route 10.1.0.0/16 eth1 nexthop-vrf host",
		"ip route 10.1.0.0/16 eth1 10.0.0.1 nexthop-vrf host",
		"ip route 10.1.0.0/16 eth1 nexthop-vrf default",
		"vrf definition red\n!\nip route vrf red 10.1.0.0/16 eth1 nexthop-vrf red",
	} {
		c, err := parseIOS("router-id 192.0.2.1\n" + line + "\n")
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		out := renderIOS(c)
		if again, err := parseIOS(out); err != nil || renderIOS(again) != out {
			t.Errorf("%q does not survive a save: %v\n%s", line, err, out)
		}
	}
}
