package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pppRig struct {
	m       *MainRIB
	fib     *kernelFIB
	d       *pppDefaultRoute
	s       pppSession
	mwan    bool
	foreign bool // the kernel has a default route of somebody else
	claims  int
}

func newPPPRig() *pppRig {
	g := &pppRig{fib: newKernelFIB()}
	g.m = newMainRIB(g.fib)
	g.d = &pppDefaultRoute{device: "dial0", ipv6: true, rib: func() *MainRIB { return g.m },
		session:   func() pppSession { return g.s },
		elsewhere: func(bool) bool { return g.mwan },
		claim:     func(*Route, uint32) bool { g.claims++; return !g.foreign }}
	return g
}

var dflt4, dflt6 = pfx("0.0.0.0/0"), pfx("::/0")

func (g *pppRig) want(t *testing.T, what string, p netip.Prefix, proto string, ifindex int) {
	t.Helper()
	r, ok := g.fib.routes[p]
	if proto == "" {
		if ok {
			t.Errorf("%s: kernel has %+v, want no route", what, r)
		}
		return
	}
	if !ok || r.Proto != proto || r.Ifindex != ifindex {
		t.Errorf("%s: kernel has %+v (%v), want %s via %d", what, r, ok, proto, ifindex)
	}
}

// The default follows the session, and beats what leaking and dynamic protocols offer.
func TestPPPoEDefaultRoute(t *testing.T) {
	g := newPPPRig()
	leak := func() {
		for _, p := range []netip.Prefix{dflt4, dflt6} {
			g.m.Set(&Route{Prefix: p, Proto: "leak", Distance: leakDistance, Ifindex: 9, LeakFrom: "LAN"})
		}
	}
	g.d.sync()
	g.want(t, "no session", dflt4, "", 0)
	g.s = pppSession{index: 5, v4: true}
	g.d.sync()
	g.want(t, "IPCP up", dflt4, protoPPPoE, 5)
	g.want(t, "IPv6CP not up", dflt6, "", 0)
	g.s.v6 = true
	g.d.sync()
	g.want(t, "IPv6CP up", dflt6, protoPPPoE, 5)

	leak()
	g.want(t, "a leaked default", dflt4, protoPPPoE, 5)
	g.want(t, "a leaked IPv6 default", dflt6, protoPPPoE, 5)
	g.m.Delete("leak", dflt4)
	g.want(t, "the leak ends", dflt4, protoPPPoE, 5)
	leak()
	for _, r := range []*Route{
		{Proto: "bgp", Distance: distEBGP, Ifindex: 7, NextHop: ip("192.0.2.1")},
		{Proto: "ospf", Distance: distOSPF, Ifindex: 7, NextHop: ip("192.0.2.1")},
		{Proto: "static", Distance: 250, Ifindex: 7},
	} {
		r.Prefix = dflt4
		g.m.Set(r)
		g.want(t, r.Proto, dflt4, protoPPPoE, 5)
		g.m.Delete(r.Proto, dflt4)
	}
	g.m.Set(&Route{Prefix: dflt4, Proto: "static", Distance: distStatic, Ifindex: 7})
	g.want(t, "a static default", dflt4, "static", 7)
	g.m.Delete("static", dflt4)
	g.want(t, "the static removed", dflt4, protoPPPoE, 5)

	// a redial makes a new device; a lost session leaves the leaked default
	g.s.index = 6
	g.d.sync()
	g.want(t, "redial", dflt4, protoPPPoE, 6)
	g.s = pppSession{}
	g.d.sync()
	g.want(t, "session down", dflt4, "leak", 9)
	g.want(t, "session down", dflt6, "leak", 9)
	g.s = pppSession{index: 8, v4: true, v6: true}
	g.d.ipv6 = false
	g.d.sync()
	g.want(t, "back, without ppp ipv6", dflt4, protoPPPoE, 8)
	g.want(t, "back, without ppp ipv6", dflt6, "leak", 9)

	// multi-WAN installs the default itself, whatever its distance
	g.m.Set(&Route{Prefix: dflt4, Proto: "wan", Distance: 100, Ifindex: 8})
	g.mwan = true
	g.d.sync()
	g.want(t, "multi-WAN uplink", dflt4, "wan", 8)
}

// A default route that is not the router's stays, unless the RIB has already replaced it.
func TestPPPoEDefaultForeignRoute(t *testing.T) {
	g := newPPPRig()
	g.foreign, g.s = true, pppSession{index: 5, v4: true}
	g.d.sync()
	g.d.sync()
	g.want(t, "foreign default", dflt4, "", 0)
	g.foreign = false
	g.d.sync()
	g.want(t, "foreign default gone", dflt4, protoPPPoE, 5)
	n := g.claims
	g.d.sync()
	if g.claims != n {
		t.Error("asks the kernel again although nothing changed")
	}
	// the RIB's own default is not a foreign one
	g = newPPPRig()
	g.m.Set(&Route{Prefix: dflt4, Proto: "leak", Distance: leakDistance, Ifindex: 9})
	g.foreign, g.s = true, pppSession{index: 5, v4: true}
	g.d.sync()
	g.want(t, "over a leaked default", dflt4, protoPPPoE, 5)
}

// A route the RIB did not know before must not change what the router advertises, leaks,
// resolves or tracks.
func TestPPPoEDefaultIsNotAdvertised(t *testing.T) {
	g := newPPPRig()
	g.s = pppSession{index: 5, v4: true}
	remote := &Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("203.0.113.9"), Proto: "bgp", Distance: distIBGP}
	g.m.Set(remote)
	g.d.sync()
	if leakable(Route{Prefix: dflt4, Proto: protoPPPoE, Ifindex: 5}) {
		t.Error("leaked to other VRFs")
	}
	if r := ribDefault(g.m, dflt4, "ospf"); r != nil {
		t.Errorf("default-information originate would use %+v", r)
	}
	if slices.Contains(redistProtos, protoPPPoE) {
		t.Error("redistributed")
	}
	if _, ok := g.fib.routes[remote.Prefix]; ok {
		t.Error("a BGP next hop resolves through the PPPoE default")
	}
	if g.m.Usable(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "static", NextHop: ip("203.0.113.9")}) {
		t.Error("a static next hop resolves through the PPPoE default")
	}
	if _, ok := g.m.covering(pfx("198.51.100.0/24")); !ok { // the BGP route itself is selected only if usable
		if _, ok := g.m.covering(dflt4); !ok {
			t.Error("track ip route 0.0.0.0/0 does not see the default")
		}
	} else {
		t.Error("a tracked prefix is reachable through the PPPoE default")
	}

	// where another default did these before, it goes on, through the session
	g.m.Set(&Route{Prefix: dflt4, Proto: "ospf", Distance: distOSPF, Ifindex: 7, NextHop: ip("192.0.2.1")})
	if r, ok := g.fib.routes[remote.Prefix]; !ok || r.Ifindex != 5 {
		t.Errorf("with an OSPF default behind it the BGP route is %+v (%v)", r, ok)
	}
	if r := ribDefault(g.m, dflt4, "bgp"); r == nil || r.Proto != "ospf" {
		t.Errorf("default-information originate uses %+v, want the OSPF default", r)
	}
	if r := ribDefault(g.m, dflt4, "ospf"); r != nil {
		t.Errorf("OSPF would originate its own default: %+v", r)
	}
	if _, ok := g.m.covering(pfx("198.51.100.0/24")); !ok {
		t.Error("tracked prefix lost")
	}
	// a default whose gateway only the PPPoE default reaches does not stand on its own
	g.m.Set(&Route{Prefix: dflt4, Proto: "static", Distance: 250, NextHop: ip("203.0.113.1")})
	g.m.Delete("ospf", dflt4)
	if _, ok := g.fib.routes[remote.Prefix]; ok {
		t.Error("the BGP route stays when the OSPF default goes")
	}
}

// Changing one VRF redials only the sessions that stand on it.
func TestPPPoEUnitDependencies(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition WAN
!
vrf definition LAN
!
vrf definition transit
!
interface eth0
 vrf forwarding transit
!
interface dial0
 vrf forwarding WAN
 source interface eth0
 ppp chap hostname alice
!
interface dial1
 source interface eth1
 ppp chap hostname bob
`)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{st: newUnitState()}
	got := map[string]string{}
	for _, u := range r.units(nil, c) {
		if strings.HasPrefix(u.name, "pppoe ") {
			got[u.name] = strings.Join(u.deps, ", ")
		}
	}
	if len(got) != 2 || got["pppoe eth0"] != "vrf WAN, vrf transit" || got["pppoe eth1"] != "" {
		t.Errorf("dependencies %q", got)
	}
}

// Other VRFs, and the route targets of the client's own, leave the session alone.
func TestPPPoEStaysWhenVRFsChange(t *testing.T) {
	g := newModelRig(t, `router-id 192.0.2.1
vrf definition WAN
 rd 65001:2
 route-target import 65001:200
!
interface dial0
 vrf forwarding WAN
 source interface eth0
 ppp chap hostname alice
!
router bgp 65001
 neighbor 192.0.2.9 remote-as 65001
 address-family vpnv4
  neighbor 192.0.2.9 activate
 exit-address-family
 address-family ipv4 vrf WAN
  redistribute connected
 exit-address-family
`)
	for _, lines := range [][]string{
		{"vrf definition A", "rd 65001:3", "route-target both 65001:3", "end"}, // sorts before WAN
		{"vrf definition WAN", "route-target import 65001:3", "end"},
		{"vrf definition WAN", "route-target export 65001:200", "end"},
		{"vrf definition WAN", "no route-target import 65001:200", "end"},
		{"vrf definition A", "export static", "end"},
		{"no vrf definition A", "end"},
	} {
		g.m.take()
		g.mustApply(t, lines...)
		log := g.m.take()
		if len(log) == 0 {
			t.Errorf("%q: no unit changed", lines)
		}
		for _, l := range log {
			if strings.Contains(l, "pppoe") || strings.Contains(l, "vrf WAN") && !strings.HasPrefix(l, "update") {
				t.Errorf("%q: %s", lines, l)
			}
		}
	}
}

func TestMWANOwnsPPPoEDefault(t *testing.T) {
	c := &Config{MultiWAN: &MultiWANConfig{Uplinks: []WANUplink{{Name: "A", Interface: "dial0", NextHop: "interface"}}}}
	if !mwanOwnsDefault(c, "dial0", false) || mwanOwnsDefault(c, "dial0", true) || mwanOwnsDefault(c, "dial1", false) || mwanOwnsDefault(&Config{}, "dial0", false) {
		t.Error("only the family the uplink has a gateway for")
	}
}

func TestShowPPPoEDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]RIBEntry{
			{Route: Route{Prefix: dflt4, Proto: protoPPPoE, Distance: distPPPoE, Ifindex: 5}, Selected: true, FIB: true, Iface: "dial0"},
			{Route: Route{Prefix: dflt4, Proto: "leak", Distance: leakDistance, Ifindex: 9, LeakFrom: "LAN"}, Iface: "eth1"},
		})
	}))
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	wantLines(t, cliRun(t, c, out, "show ip route"), "Gateway of last resort is 0.0.0.0 to network 0.0.0.0/0",
		"P>* 0.0.0.0/0 is directly connected, dial0", "P - PPPoE")
	wantLines(t, cliRun(t, c, out, "show ip route pppoe"), "P>* 0.0.0.0/0")
	wantLines(t, cliRun(t, c, out, "show ip route 0.0.0.0/0"), fmt.Sprintf(`Known via "pppoe", distance %d, metric 0, best`, distPPPoE), "directly connected, dial0")
}

// On VPP the default goes to the kernel, which has the session.
func TestVPPPPPoEDefault(t *testing.T) {
	d, f, _ := vppRig(t)
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	m := newMainRIB(&vppTeeFIB{inner: newKernelFIB(), dp: d})
	if table, port, ok := m.kernelTable(); !ok || table != rtTableMain || port != 4242 {
		t.Errorf("the tee hides the kernel table: %d %d %v", table, port, ok)
	}
	m.Set(&Route{Prefix: dflt4, Proto: protoPPPoE, Distance: distPPPoE, Ifindex: 9}) // 9: a kernel interface
	d.sync()
	if r := f.route(0, "0.0.0.0/0"); r == nil || len(r.Paths) != 1 || r.Paths[0].SwIfIndex != 11 || r.Paths[0].NextHop != vppKernelNH4 {
		t.Errorf("default in VPP: %+v", r)
	}
}

// The import map of docs/vrf-vpn.md keeps the defaults out and lets the rest in.
func TestVRFLeakWithoutDefaults(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition LAN
 export static
 route-target export 65000:200
vrf definition WAN
 import map NO-DEFAULT
 route-target import 65000:200
ip prefix-list DEFAULT seq 5 permit 0.0.0.0/0
ipv6 prefix-list DEFAULT6 seq 5 permit ::/0
route-map NO-DEFAULT deny 10
 match ip address prefix-list DEFAULT
route-map NO-DEFAULT deny 20
 match ipv6 address prefix-list DEFAULT6
route-map NO-DEFAULT permit 30
`)
	if err != nil {
		t.Fatal(err)
	}
	ribs := map[string]*MainRIB{"LAN": newMainRIB(nil), "WAN": newMainRIB(nil)}
	for _, p := range []string{"0.0.0.0/0", "::/0", "198.51.100.0/24", "2001:db8:1::/48"} {
		ribs["LAN"].Set(&Route{Prefix: pfx(p), Proto: "static", Distance: distStatic, Ifindex: 3})
	}
	l := newVRFLeaker(func(n string) *MainRIB { return ribs[n] })
	l.configure(nil, c)
	var got []string
	for _, r := range ribs["WAN"].Selected() {
		got = append(got, r.Prefix.String())
	}
	if strings.Join(got, " ") != "198.51.100.0/24 2001:db8:1::/48" {
		t.Errorf("leaked %q", got)
	}
}

// The default follows the session at the kernel's event, not at the next look a second
// later: traffic sent as soon as the session is up must find a route.
func TestPPPoEDefaultFollowsKernelEvents(t *testing.T) {
	m := newMainRIB(newFakeFIB())
	r := &Router{mrib: m}
	var up atomic.Bool
	d := &pppDefaultRoute{device: "dial0", rib: func() *MainRIB { return m },
		session: func() pppSession {
			if up.Load() {
				return pppSession{index: 7, v4: true}
			}
			return pppSession{}
		},
		elsewhere: func(bool) bool { return false },
		claim:     func(*Route, uint32) bool { return true },
		wakes:     &r.pppWake}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan kernelEvent)
	go r.followKernel(ctx, events, nil)
	stop := d.follow(ctx)
	// just after a tick, so that the next one is far away
	time.Sleep(1050 * time.Millisecond)
	for _, want := range []bool{true, false} {
		start := time.Now()
		up.Store(want)
		events <- kernelEvent{kind: kevAddr, ifindex: 7}
		waitFor(t, 5*time.Second, "the default to follow the session", func() bool { return m.Installed(pppDefaults[0]) == want })
		t.Logf("installed=%v after %v", want, time.Since(start))
		if time.Since(start) > 700*time.Millisecond {
			t.Errorf("installed=%v only after %v", want, time.Since(start))
		}
	}
	stop()
	if len(r.pppWake.cs) != 0 {
		t.Error("the stopped follower is still registered")
	}
}

// After a live upgrade the session and its route are those of the previous process.
func TestPPPoEDefaultLeftByThisRouter(t *testing.T) {
	const table = 1002
	msg := func(r Route, tb uint32, proto byte) []byte {
		d := routeMsg(rtmNewRoute, &r, tb)
		if proto != 0 {
			d[5] = proto
		}
		if r.Prefix.Addr().Is6() {
			d = rtattr(d, rtaPriority, nlU32(1024))
		}
		return d
	}
	for _, p := range pppDefaults {
		gw := ip("192.0.2.1")
		if p.Addr().Is6() {
			gw = ip("fe80::1")
		}
		mine := Route{Prefix: p, Proto: protoPPPoE, Ifindex: 5}
		with := func(f func(r *Route)) Route { r := mine; f(&r); return r }
		ours := msg(mine, table, 0)
		elsewhere := msg(with(func(r *Route) { r.NextHop = gw }), rtTableMain, 0)
		for _, c := range []struct {
			what string
			dump [][]byte
			want bool
		}{
			{"ours", [][]byte{ours}, true},
			{"ours, next to other tables", [][]byte{elsewhere, ours}, true},
			{"nothing", nil, false},
			{"another table only", [][]byte{elsewhere}, false},
			{"pppd or ip route add", [][]byte{msg(mine, table, 3)}, false},
			{"a router advertisement", [][]byte{msg(with(func(r *Route) { r.NextHop = gw }), table, 9)}, false},
			{"a static gateway", [][]byte{msg(with(func(r *Route) { r.NextHop = gw }), table, 0)}, false},
			{"another device", [][]byte{msg(with(func(r *Route) { r.Ifindex = 6 }), table, 0)}, false},
			{"a discard route", [][]byte{msg(with(func(r *Route) { r.Type = "blackhole" }), table, 0)}, false},
			{"ours and another one", [][]byte{ours, msg(with(func(r *Route) { r.Ifindex = 6 }), table, 0)}, false},
			{"another metric", [][]byte{ours, rtattr(msg(with(func(r *Route) { r.NextHop = gw }), table, 16), rtaPriority, nlU32(200))}, true},
		} {
			if got := pppDefaultLeft(c.dump, &mine, table); got != c.want {
				t.Errorf("%s, %s: taken over %v, want %v", p, c.what, got, c.want)
			}
		}
		// BGP's default of before a restart gives way, as it does when BGP has learned it again
		g := newGRRestart(&Config{BGP: &BGPConfig{}}, true, []grKey{{table, p}}, nil)
		grNote.Store(g)
		b := [][]byte{msg(with(func(r *Route) { r.Proto, r.NextHop = "bgp", gw }), table, 0)}
		if !pppDefaultLeft(b, &mine, table) {
			t.Errorf("%s: a stale BGP default is taken for a foreign one", p)
		}
		g.stop(false)
		if pppDefaultLeft(b, &mine, table) {
			t.Errorf("%s: a BGP default nobody knows is taken over", p)
		}
	}
}
