package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const natCheckConf = `router-id 192.0.2.1
vrf definition INSIDE
vrf definition WAN
interface eth1.50
 encapsulation dot1q 50
 vrf forwarding INSIDE
 ip address 192.0.2.1 255.255.255.0
 ip nat inside
interface wan0
 vrf forwarding WAN
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
access-list 1 permit 192.0.2.0 0.0.0.255
`

// natCheckRig has the RIBs of natCheckConf: INSIDE's default route leaves by wan0
// (ifindex 7), as "nexthop-vrf WAN" installs it, and WAN has its own default.
func natCheckRig(t *testing.T, more string) (*Config, map[string]*MainRIB, func() []string) {
	t.Helper()
	c, err := parseIOS(natCheckConf + more)
	if err != nil {
		t.Fatal(err)
	}
	ribs := map[string]*MainRIB{"": newMainRIB(nil), "INSIDE": newMainRIB(nil), "WAN": newMainRIB(nil)}
	set := func(vrf, p, proto, nh string, idx int) {
		r := &Route{Prefix: netip.MustParsePrefix(p), Proto: proto, Ifindex: idx}
		if nh != "" {
			r.NextHop = netip.MustParseAddr(nh)
		}
		ribs[vrf].Set(r)
	}
	set("INSIDE", "192.0.2.0/24", "connected", "", 5)
	set("INSIDE", "0.0.0.0/0", "static", "203.0.113.1", 7)
	set("WAN", "203.0.113.0/24", "connected", "", 7)
	set("WAN", "0.0.0.0/0", "static", "203.0.113.1", 0)
	index := func(n string) int { return map[string]int{"eth1.50": 5, "wan0": 7}[n] }
	return c, ribs, func() []string { return natProblems(c, func(v string) *MainRIB { return ribs[v] }, index) }
}

func TestNATCheckNoWayBack(t *testing.T) {
	const plain = "ip nat inside source list 1 interface wan0 overload\n"
	_, ribs, problems := natCheckRig(t, plain)
	got := problems()
	if len(got) != 1 {
		t.Fatalf("problems %q", got)
	}
	for _, w := range []string{"192.0.2.0/24", "eth1.50", "vrf INSIDE", "wan0 in vrf WAN", "nexthop-vrf INSIDE"} {
		if !strings.Contains(got[0], w) {
			t.Errorf("%q lacks %q", got[0], w)
		}
	}
	// any route back silences it: the subnet, a wider one, or some hosts only
	for _, p := range []string{"192.0.2.0/24", "192.0.0.0/16", "192.0.2.10/32"} {
		pfx := netip.MustParsePrefix(p)
		ribs["WAN"].Set(&Route{Prefix: pfx, Proto: "static", Ifindex: 5})
		if got := problems(); len(got) != 0 {
			t.Errorf("with a route to %s: %q", p, got)
		}
		ribs["WAN"].Delete("static", pfx)
	}
	// the route to the router's own address leads to no host
	ribs["WAN"].Set(&Route{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Proto: ownProto, Ifindex: 50})
	if got := problems(); len(got) != 1 {
		t.Errorf("with the router's own address: %q", got)
	}
	ribs["WAN"].Delete(ownProto, netip.MustParsePrefix("192.0.2.1/32"))
	// a discard route is no way back
	ribs["WAN"].Set(&Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Proto: "static", Type: "blackhole"})
	if got := problems(); len(got) != 1 {
		t.Errorf("with a discard route: %q", got)
	}
	ribs["WAN"].Delete("static", netip.MustParsePrefix("192.0.2.0/24"))
	// a default route that leaves by something else than an uplink may be a way back
	ribs["WAN"].Set(&Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Proto: "static", Ifindex: 9})
	if got := problems(); len(got) != 0 {
		t.Errorf("default route elsewhere: %q", got)
	}
	// hosts that do not leave by the uplink are not judged
	_, ribs, problems = natCheckRig(t, plain)
	ribs["INSIDE"].Delete("static", netip.MustParsePrefix("0.0.0.0/0"))
	if got := problems(); len(got) != 0 {
		t.Errorf("no way out: %q", got)
	}
}

func TestNATCheckStatements(t *testing.T) {
	for _, tc := range []struct{ name, conf, want string }{
		{"vrf of the inside hosts", "ip nat inside source list 1 interface wan0 vrf INSIDE overload\n", ""},
		{"vrf of the uplink", "ip nat inside source list 1 interface wan0 vrf WAN overload\n", "translates nothing"},
		{"another subnet's list", "access-list 2 permit 10.0.0.0 0.255.255.255\nip nat inside source list 2 interface wan0 overload\n", ""},
		{"denied first", "access-list 2 deny 192.0.2.0 0.0.0.255\naccess-list 2 permit any\nip nat inside source list 2 interface wan0 overload\n", ""},
		{"extended list", "ip access-list extended X\n permit ip 192.0.2.0 0.0.0.255 any\nip nat inside source list X interface wan0 overload\n", "cannot reach"},
		{"extended list, one destination exempt", "ip access-list extended X\n deny ip any 10.0.0.0 0.255.255.255\n permit ip any any\nip nat inside source list X interface wan0 overload\n", "cannot reach"},
		{"pool", "ip nat pool P 203.0.113.9 203.0.113.9 prefix-length 24\nip nat inside source list 1 pool P overload\n", "cannot reach"},
		{"not an outside interface", "ip nat inside source list 1 interface wan9 overload\n", ""},
	} {
		_, _, problems := natCheckRig(t, tc.conf)
		got := problems()
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestNATCheckSpec(t *testing.T) {
	c, _, _ := natCheckRig(t, "ip nat inside source list 1 interface wan0 overload\n")
	if natCheckSpec(c) == nil {
		t.Error("off although the VRFs differ")
	}
	for i := range c.Interfaces {
		c.Interfaces[i].VRF = ""
	}
	if s := natCheckSpec(c); s != nil {
		t.Errorf("on with one routing table: %v", s)
	}
	if natCheckSpec(&Config{}) != nil {
		t.Error("on without a firewall")
	}
}

func TestNATWarner(t *testing.T) {
	var w natWarner
	for i, step := range []struct{ now, log []string }{
		{[]string{"a"}, nil}, // may be passing
		{[]string{"a", "b"}, []string{"a"}},
		{[]string{"a", "b"}, []string{"b"}},
		{[]string{"a"}, nil},
		{nil, nil},
		{[]string{"a"}, nil},
		{[]string{"a"}, []string{"a"}}, // came back
	} {
		if got := w.next(step.now); !slices.Equal(got, step.log) {
			t.Errorf("step %d: %q, want %q", i, got, step.log)
		}
	}
}

// The VRF device is in its own VRF: a return route through it was refused as "not in
// vrf", and the answers of NAT between two VRFs left by the default route.
func TestStaticRouteThroughVRFDevice(t *testing.T) {
	g := newStaticRig(t)
	g.links["INSIDE"] = [3]any{12, true, ""}
	g.links["OTHER"] = [3]any{13, true, ""}
	g.s.set([]StaticRoute{
		{Prefix: "10.1.0.0/24", Interface: "INSIDE", NextHopVRF: "INSIDE"},
		{Prefix: "10.2.0.0/24", Interface: "OTHER", NextHopVRF: "INSIDE"},
	})
	if r, ok := g.sel("10.1.0.0/24"); !ok || r.Ifindex != 12 {
		t.Errorf("through the VRF device: %+v %v", r, ok)
	}
	if r, ok := g.sel("10.2.0.0/24"); ok {
		t.Errorf("through another VRF's device: %+v", r)
	}
}
