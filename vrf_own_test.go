package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The router's address on a port of VRF INSIDE, reached from the table of WAN: the
// packet must go to INSIDE's device, not out of the port, where the router would ask
// for its own address with ARP.
func TestOwnRoutes(t *testing.T) {
	ports := map[int]string{5: "INSIDE", 6: "INSIDE", 7: "WAN"}
	device := func(v string) int { return map[string]int{"INSIDE": 50, "WAN": 70}[v] }
	own := func(vrf, a string) ownAddr { return ownAddr{netip.MustParseAddr(a), vrf} }
	pfx := netip.MustParsePrefix
	for _, tc := range []struct {
		name   string
		routes []Route
		addrs  []ownAddr
		want   []string
	}{
		{"static out of the port", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 5}},
			[]ownAddr{own("INSIDE", "192.0.2.1"), own("WAN", "203.0.113.2")}, []string{"192.0.2.1/32"}},
		{"leaked", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "leak", LeakFrom: "INSIDE", Distance: 200, Ifindex: 5}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, []string{"192.0.2.1/32"}},
		{"IPv6", []Route{{Prefix: pfx("2001:db8:1::/64"), Proto: "leak", LeakFrom: "INSIDE", Ifindex: 5}},
			[]ownAddr{own("INSIDE", "2001:db8:1::1")}, []string{"2001:db8:1::1/128"}},
		{"leaked loopback: the host route itself is replaced", []Route{{Prefix: pfx("192.0.2.1/32"), Proto: "leak", LeakFrom: "INSIDE", Distance: 200, Ifindex: 6}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, []string{"192.0.2.1/32"}},
		{"virtual address on another device of the VRF", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 5}},
			[]ownAddr{own("INSIDE", "192.0.2.1"), own("INSIDE", "192.0.2.254")}, []string{"192.0.2.1/32", "192.0.2.254/32"}},
		{"no route", nil, []ownAddr{own("INSIDE", "192.0.2.1")}, nil},
		{"only the default route, out of WAN", []Route{{Prefix: pfx("0.0.0.0/0"), Proto: "static", Ifindex: 7}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, nil},
		{"through the VRF device already", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 50}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, nil},
		{"a more specific route elsewhere", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 5}, {Prefix: pfx("192.0.2.1/32"), Proto: "static", Ifindex: 7}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, nil},
		{"discarded", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Type: "blackhole"}},
			[]ownAddr{own("INSIDE", "192.0.2.1")}, nil},
		{"the table has the address itself", []Route{{Prefix: pfx("192.0.2.0/24"), Proto: "static", Ifindex: 5}},
			[]ownAddr{own("INSIDE", "192.0.2.1"), own("WAN", "192.0.2.1")}, nil},
	} {
		fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
		m := newMainRIB(fib)
		for _, r := range tc.routes {
			m.Set(&r)
		}
		// again with its own routes in the table: they must not hide what they stand on
		for i := range 2 {
			got := ownRoutes("WAN", m, tc.addrs, ports, device)
			if len(got) != len(tc.want) {
				t.Errorf("%s, round %d: %v, want %v", tc.name, i, got, tc.want)
			}
			m.Replace(ownProto, got)
			for _, p := range tc.want {
				if r, ok := fib.routes[pfx(p)]; !ok || r.Ifindex != 50 {
					t.Errorf("%s, round %d: %s in the kernel: %+v %v", tc.name, i, p, r, ok)
				}
			}
		}
		// they go with the route they stand on
		for _, r := range tc.routes {
			m.Delete(r.Proto, r.Prefix)
		}
		if got := ownRoutes("WAN", m, tc.addrs, ports, device); len(got) != 0 {
			t.Errorf("%s, route gone: %v", tc.name, got)
		}
	}
}

func TestOwnRoutesAreNotLeaked(t *testing.T) {
	if leakable(Route{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Proto: ownProto, Ifindex: 50}) {
		t.Error("leaked on")
	}
}

// A route out of an interface has no next hop: the detail and the gateway line showed
// "invalid IP" for a leaked connected subnet.
func TestCLIRouteOutOfInterface(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]RIBEntry{
			{Route: Route{Prefix: pfx("0.0.0.0/0"), Proto: "static", Distance: 1}, Selected: true, FIB: true, Iface: "pppoe0"},
			{Route: Route{Prefix: pfx("192.0.2.0/24"), Proto: "leak", Distance: 200, LeakFrom: "INSIDE"}, Selected: true, FIB: true, Iface: "eth2"},
			{Route: Route{Prefix: pfx("192.0.2.1/32"), Proto: ownProto}, Selected: true, FIB: true, Iface: "INSIDE"},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	for cmd, want := range map[string][]string{
		"show ip route": {"Gateway of last resort is 0.0.0.0 to network 0.0.0.0/0", "V>* 192.0.2.0/24 [200/0] via directly connected, eth2 (vrf INSIDE)",
			"L>* 192.0.2.1/32", "L - this router's own address in another VRF"},
		"show ip route 192.0.2.10": {"directly connected, eth2 (vrf INSIDE)"},
	} {
		got := cliRun(t, c, out, cmd)
		wantLines(t, got, want...)
		if strings.Contains(got, "invalid IP") {
			t.Errorf("%s:\n%s", cmd, got)
		}
	}
}

// With a firewall only answers may take the routes, and no route is there without its
// guard: not while it changes, and not when nftables refuses it.
func TestOwnRoutesGuard(t *testing.T) {
	ribs := map[string]*MainRIB{"": newMainRIB(nil), "INSIDE": newMainRIB(nil), "WAN": newMainRIB(nil)}
	ribOf := func(v string) *MainRIB { return ribs[v] }
	has := func(v, p string) bool { _, ok := ribs[v].byProto[ownProto][pfx(p)]; return ok }
	var script string
	var fail error
	loads := 0
	s := &ownSync{guard: true, vrfs: []string{"INSIDE", "WAN"}}
	s.load = func(n string) error {
		loads++
		for _, v := range []string{"", "INSIDE", "WAN"} {
			for p := range ribs[v].byProto[ownProto] {
				if a := p.Addr().String(); !strings.Contains(n, a) || !strings.Contains(script, a) {
					t.Errorf("%s in %q while the guard changes to\n%s", a, v, n)
				}
			}
		}
		if fail == nil {
			script = n
		}
		return fail
	}
	rt := func(p string) map[netip.Prefix]*Route {
		return map[netip.Prefix]*Route{pfx(p): {Prefix: pfx(p), Ifindex: 50}}
	}

	s.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.1/32"), "": rt("2001:db8:1::1/128")}, ribOf)
	for _, w := range []string{
		`iifname "WAN" ip daddr 192.0.2.1 goto answers`,
		`iifname != { "INSIDE", "WAN" } ip6 daddr 2001:db8:1::1 goto answers`,
		"ct state established ct direction reply accept",
		"counter drop",
		"hook forward priority filter - 1; policy accept",
	} {
		if !strings.Contains(script, w) {
			t.Errorf("no %q in\n%s", w, script)
		}
	}
	if !has("WAN", "192.0.2.1/32") || !has("", "2001:db8:1::1/128") {
		t.Error("routes missing")
	}
	s.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.1/32"), "": rt("2001:db8:1::1/128")}, ribOf)
	if loads != 1 {
		t.Errorf("%d loads for one ruleset", loads)
	}
	s.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.9/32")}, ribOf)
	if !has("WAN", "192.0.2.9/32") || has("WAN", "192.0.2.1/32") || has("", "2001:db8:1::1/128") {
		t.Error("the change was not applied")
	}
	fail = errors.New("no nft")
	s.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.7/32")}, ribOf)
	if has("WAN", "192.0.2.7/32") || has("WAN", "192.0.2.9/32") {
		t.Error("a route without its guard")
	}
	fail = nil
	s.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.7/32")}, ribOf)
	if !has("WAN", "192.0.2.7/32") {
		t.Error("not tried again")
	}

	open := &ownSync{vrfs: s.vrfs, load: func(string) error { t.Error("a guard without a firewall"); return nil }}
	open.apply(map[string]map[netip.Prefix]*Route{"WAN": rt("192.0.2.1/32")}, ribOf)
	if !has("WAN", "192.0.2.1/32") {
		t.Error("no route without a firewall")
	}
}

func TestOwnSpec(t *testing.T) {
	if vrfOwnSpec(&Config{Firewall: &FirewallConfig{}}) != nil {
		t.Error("on without a VRF")
	}
	c, _, _ := natCheckRig(t, "ip nat inside source list 1 interface wan0 overload\n")
	if s := vrfOwnSpec(c).(ownSpec); !s.Firewall || len(s.VRFs) != 2 {
		t.Errorf("%+v", s)
	}
}

// Another VRF or a firewall that comes or goes changes the unit in place: a restart
// would take every VRF's routes away for a moment, and be logged as a disruption.
func TestOwnUnitChangesInPlace(t *testing.T) {
	r := &Router{}
	u := r.vrfOwnUnit([]string{"vrf WAN"})
	if u.update == nil || !u.resync || u.restart != nil {
		t.Error("a change restarts the unit")
	}

	ribs := map[string]*MainRIB{"": newMainRIB(nil), "INSIDE": newMainRIB(nil), "WAN": newMainRIB(nil)}
	ribOf := func(v string) *MainRIB { return ribs[v] }
	var got []string
	s := &ownSync{load: func(n string) error { got = append(got, n); return nil }}
	want := map[string]map[netip.Prefix]*Route{"WAN": {pfx("192.0.2.1/32"): {Prefix: pfx("192.0.2.1/32"), Ifindex: 50}}}
	s.configure(ownSpec{VRFs: []string{"INSIDE", "WAN"}})
	s.apply(want, ribOf)
	if len(got) != 0 {
		t.Errorf("no firewall: %q", got)
	}
	s.configure(ownSpec{VRFs: []string{"INSIDE", "WAN", "NEW"}, Firewall: true})
	s.apply(want, ribOf)
	if len(got) != 1 || !strings.Contains(got[0], "192.0.2.1 goto answers") {
		t.Errorf("firewall added: %q", got)
	}
	s.configure(ownSpec{VRFs: []string{"INSIDE", "WAN"}})
	if len(got) != 2 || got[1] != ownClear {
		t.Errorf("firewall removed: %q", got)
	}
	s.configure(ownSpec{VRFs: []string{"INSIDE", "WAN"}, Firewall: true})
	s.apply(want, ribOf)
	if len(got) != 3 || !strings.Contains(got[2], "192.0.2.1 goto answers") {
		t.Errorf("firewall again: %q", got)
	}
	s.stop(ribOf)
	if len(ribs["WAN"].byProto[ownProto]) != 0 || len(got) != 4 || got[3] != ownClear {
		t.Errorf("stopped: %v %q", ribs["WAN"].byProto[ownProto], got)
	}
}
