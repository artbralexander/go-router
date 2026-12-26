package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const pbrIOS = `router-id 1.1.1.1
vrf definition red
!
ip sla 1
 icmp-echo 192.0.2.1
track 1 ip sla 1 reachability
track 2 interface eth2 line-protocol
ip access-list extended WEB
 deny tcp host 10.1.0.9 any eq 80
 permit tcp 10.1.0.0 0.0.0.255 any eq 80
 permit udp any any eq 53
access-list 10 permit 10.1.1.0 0.0.0.255
ipv6 access-list WEB6
 permit tcp 2001:db8:1::/64 any eq 443
interface eth1
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
 ip policy route-map PBR
 ipv6 policy route-map PBR
interface eth2
 ip address 192.0.2.2/24
 ipv6 address 2001:db8:2::2/64
interface eth3
 vrf forwarding red
 ip address 10.3.0.1/24
 ip policy route-map PBR
interface eth4
 ip address 198.51.100.2/24
route-map PBR permit 10
 match ip address WEB 10
 match length 0 1500
 set ip next-hop verify-availability 192.0.2.1 10 track 1
 set ip next-hop verify-availability 198.51.100.1 20 track 2
route-map PBR permit 20
 match ipv6 address WEB6
 set ipv6 next-hop 2001:db8:2::1
route-map PBR deny 30
 match ip address 10
route-map PBR permit 40
 set ip default next-hop 198.51.100.1
route-map PBR permit 50
 set vrf red
route-map LOCAL permit 10
 set interface eth4
route-map T6 permit 10
 set table 100
ip policy rule-priority 400
ip local policy route-map LOCAL
ipv6 local policy route-map T6
`

func TestPBRIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(pbrIOS)
	if err != nil {
		t.Fatal(err)
	}
	p := c.PBR
	if p == nil || p.Local != "LOCAL" || p.Local6 != "T6" || p.RulePriority != 400 || len(p.Interfaces) != 2 {
		t.Fatalf("pbr %+v", p)
	}
	if i := p.Interfaces[0]; i.Name != "eth1" || i.RouteMap != "PBR" || i.RouteMap6 != "PBR" {
		t.Errorf("eth1 %+v", i)
	}
	e := c.Policy.RouteMaps["PBR"]
	if m := e[0].Match; !slices.Equal(m.IPAddress, []string{"WEB", "10"}) || m.LengthMin != 0 || m.LengthMax != 1500 {
		t.Errorf("match %+v", m)
	}
	if h := e[0].Set.NextHopVerify; len(h) != 2 || h[1] != (PBRVerifyHop{Seq: 20, Addr: "198.51.100.1", Track: 2}) {
		t.Errorf("verify %+v", h)
	}
	if e[1].Set.NextHop6 != "2001:db8:2::1" || e[3].Set.DefaultNextHop != "198.51.100.1" || e[4].Set.VRF != "red" {
		t.Errorf("sets %+v", e)
	}
	out := renderIOS(c)
	for _, l := range []string{" ip policy route-map PBR", " ipv6 policy route-map PBR", "ip local policy route-map LOCAL",
		"ipv6 local policy route-map T6", "ip policy rule-priority 400", " match ip address WEB 10", " match length 0 1500",
		" set ip next-hop verify-availability 192.0.2.1 10 track 1", " set ipv6 next-hop global 2001:db8:2::1",
		" set ip default next-hop 198.51.100.1", " set vrf red", " set interface eth4", " set table 100"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("render lacks %q:\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if renderIOS(c2) != out {
		t.Errorf("round trip differs:\n%s\n---\n%s", out, renderIOS(c2))
	}
	if !reflect.DeepEqual(c2.PBR, c.PBR) {
		t.Errorf("model differs: %+v %+v", c2.PBR, c.PBR)
	}
}

func TestPBRValidation(t *testing.T) {
	base := "router-id 1.1.1.1\nip sla 1\n icmp-echo 192.0.2.1\ntrack 1 ip sla 1 reachability\n" +
		"ip access-list extended A\n permit ip any any\ninterface eth1\n ip address 10.1.0.1/24\n"
	for in, want := range map[string]string{
		"interface eth1\n ip policy route-map NONE\n":                                                                                                           "not defined",
		"route-map M permit 10\n match ip address B\ninterface eth1\n ip policy route-map M\n":                                                                  "access list B is not defined",
		"route-map M permit 10\n match ipv6 address B\ninterface eth1\n ip policy route-map M\n":                                                                "IPv6 access list B is not defined",
		"route-map M permit 10\n set local-preference 200\ninterface eth1\n ip policy route-map M\n":                                                            "not supported in policy routing",
		"route-map M permit 10\n match community C\ninterface eth1\n ip policy route-map M\n":                                                                   "not supported in policy routing",
		"route-map M permit 10\n set ip next-hop peer-address\ninterface eth1\n ip policy route-map M\n":                                                        "not supported in policy routing",
		"route-map M permit 10\n set ip next-hop 192.0.2.1\n set vrf X\ninterface eth1\n ip policy route-map M\n":                                               "vrf X is not defined",
		"vrf definition red\nroute-map M permit 10\n set ip next-hop 192.0.2.1\n set vrf red\ninterface eth1\n ip policy route-map M\n":                         "cannot be combined",
		"route-map M permit 10\n set ip next-hop verify-availability 192.0.2.1 1 track 9\ninterface eth1\n ip policy route-map M\n":                             "track 9 is not configured",
		"route-map M permit 10\n set ip next-hop 192.0.2.1\n set ip next-hop verify-availability 192.0.2.3 1 track 1\ninterface eth1\n ip policy route-map M\n": "cannot be combined",
		"route-map M permit 10\n set table 255\ninterface eth1\n ip policy route-map M\n":                                                                       "reserved",
		"route-map M permit 10\n set table 1000001\ninterface eth1\n ip policy route-map M\n":                                                                   "reserved",
		"vrf definition red\ninterface eth2\n vrf forwarding red\n ip policy route-map M\nroute-map M permit 10\n set table 7\nip policy rule-priority 999\n":   "below 1000",
		// a route-map with policy routing clauses cannot filter BGP routes
		"route-map M permit 10\n match ip address A\nrouter bgp 65000\n neighbor 192.0.2.9 remote-as 65001\n address-family ipv4 unicast\n  neighbor 192.0.2.9 route-map M in\n": "only supported for packets",
	} {
		_, err := parseIOS(base + in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
	for _, bad := range []string{"route-map M permit 10\n match length 100 50\n", "route-map M permit 10\n set table 0\n"} {
		if _, err := parseIOS(base + bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// the same route-map may filter routes and route packets as long as it only
	// uses clauses both understand
	ok := base + "route-map M permit 10\n set ip next-hop 10.1.0.2\ninterface eth1\n ip policy route-map M\n" +
		"router bgp 65000\n neighbor 192.0.2.9 remote-as 65001\n address-family ipv4 unicast\n  neighbor 192.0.2.9 route-map M in\n"
	if _, err := parseIOS(ok); err != nil {
		t.Error(err)
	}
}

func TestPBRCompile(t *testing.T) {
	c, err := parseIOS(pbrIOS)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := compilePBR(c)
	if err != nil {
		t.Fatal(err)
	}
	s := prog.Script
	t.Log(s)
	for _, want := range []string{
		"table inet bgprouter_pbr {}\ndelete table inet bgprouter_pbr\ntable inet bgprouter_pbr {\n",
		`iifname "eth1" meta nfproto ipv4 jump p0`,
		`iifname "eth1" meta nfproto ipv6 jump p1`,
		`iifname "eth3" meta nfproto ipv4 jump p2`,
		"type route hook output priority mangle",
		"meta nfproto ipv4 jump p3",
		"meta nfproto ipv6 jump p4",
		"fib daddr . iif type { local, broadcast, multicast } return",
		"meta length 0-1500 jump p0_10_0",
		"meta length 0-1500 jump p0_10_1",
		// the deny entry of the access list ends the match, the permit marks
		"ip saddr 10.1.0.9 tcp dport 80 return",
		`ip saddr 10.1.0.0/24 tcp dport 80 counter meta mark set meta mark and 0xff00ffff or 0x10000 accept comment "p0 10"`,
		// a deny entry routes normally
		`chain p0_30_0 {`,
		`ip saddr 10.1.1.0/24 counter accept comment "p0 30"`,
		`counter meta mark set meta mark and 0xff00ffff or 0x20000 accept comment "p0 40"`,
		`ip6 saddr 2001:db8:1::/64 tcp dport 443 counter meta mark set`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// chains are defined before they are jumped to
	if strings.Index(s, "chain p0_10_0 {") > strings.Index(s, "chain p0 {") {
		t.Error("access list chain after its policy chain")
	}
	if strings.Contains(s, "icmpv6 type 135") {
		t.Error("the implicit neighbor discovery entries must not be policy routed")
	}
	// IPv4-only entries are not in the IPv6 policy and the other way round
	if strings.Contains(s, `"p1 10"`) || strings.Contains(s, `"p0 20"`) {
		t.Error("entry of the other family compiled")
	}
	marks := map[uint32]bool{}
	for _, a := range prog.marked() {
		if marks[a.Mark] {
			t.Errorf("mark %d twice", a.Mark)
		}
		marks[a.Mark] = true
	}
	// eth3 is in vrf red: its policy has its own marks and looks up red's table
	var red []pbrAction
	for _, a := range prog.Actions {
		if a.VRF == "red" {
			red = append(red, a)
		}
	}
	if len(red) == 0 || red[0].Main == pbrTableMain {
		t.Errorf("vrf red actions %+v", red)
	}
	// nothing bound: the table goes
	c.PBR = nil
	if p, _ := compilePBR(c); p != nil {
		t.Error("program without bindings")
	}
	c.PBR = &PBRConfig{}
	if p, _ := compilePBR(c); p == nil || p.Script != pbrEmptyScript {
		t.Errorf("empty program %+v", p)
	}
}

func TestPBRResolve(t *testing.T) {
	up := map[int]bool{1: false, 2: true}
	links := map[string]bool{"eth4": true}
	env := pbrEnv{
		connected: func(vrf string, a netip.Addr) (string, bool) {
			switch {
			case vrf == "" && netip.MustParsePrefix("192.0.2.0/24").Contains(a):
				return "eth2", true
			case vrf == "" && netip.MustParsePrefix("198.51.100.0/24").Contains(a):
				return "eth4", true
			}
			return "", false
		},
		trackUp: func(id int) bool { return up[id] },
		linkUp:  func(n string) bool { return links[n] },
	}
	nh := pbrAction{Permit: true, Kind: "next-hop", Mark: 1, Main: 254, Hops: []pbrHop{
		{netip.MustParseAddr("192.0.2.1"), 1}, {netip.MustParseAddr("198.51.100.1"), 2}}}
	r := nh.resolve(env, 500)
	if r.State != "active" || r.Via != "198.51.100.1" || r.Dev != "eth4" ||
		!reflect.DeepEqual(r.Rules, []pbrRule{{Prio: 500, Mark: 1, Table: pbrTableBase + 1}}) {
		t.Errorf("track 1 down: %+v", r)
	}
	up[1] = true
	if r = nh.resolve(env, 500); r.Via != "192.0.2.1" || r.Route.Dev != "eth2" {
		t.Errorf("track 1 up: %+v", r)
	}
	up[1], up[2] = false, false
	if r = nh.resolve(env, 500); len(r.Rules) != 0 || r.Route != nil || !strings.Contains(r.State, "track 2 down") {
		t.Errorf("all down: %+v", r)
	}
	// a next hop that is not directly connected is not used (IOS)
	far := pbrAction{Permit: true, Kind: "next-hop", Mark: 2, Hops: []pbrHop{{Addr: netip.MustParseAddr("203.0.113.1")}}}
	if r = far.resolve(env, 500); r.Route != nil || !strings.Contains(r.State, "not directly connected") {
		t.Errorf("far: %+v", r)
	}
	// default next hop: the traffic's table without its default route, then the policy table
	def := pbrAction{Permit: true, Kind: "default-next-hop", Mark: 3, Main: 1001, Hops: []pbrHop{{Addr: netip.MustParseAddr("192.0.2.1")}}}
	r = def.resolve(env, 500)
	if want := []pbrRule{{Prio: 504, Mark: 3, Table: 1001, Suppress: true}, {Prio: 505, Mark: 3, Table: pbrTableBase + 3}}; !reflect.DeepEqual(r.Rules, want) {
		t.Errorf("default next hop rules %+v", r.Rules)
	}
	ifc := pbrAction{Permit: true, Kind: "interface", Interface: "eth4", Mark: 4, V6: true}
	if r = ifc.resolve(env, 500); r.Route == nil || r.Route.Dev != "eth4" || r.Route.Via.IsValid() || !r.Route.V6 {
		t.Errorf("interface %+v", r)
	}
	links["eth4"] = false
	if r = ifc.resolve(env, 500); r.Route != nil || len(r.Rules) != 0 {
		t.Errorf("interface down %+v", r)
	}
	vrf := pbrAction{Permit: true, Kind: "vrf", Table: 1001, Mark: 5}
	if r = vrf.resolve(env, 500); len(r.Rules) != 1 || r.Rules[0].Table != 1001 || r.Route != nil {
		t.Errorf("vrf %+v", r)
	}
	if r = (pbrAction{Permit: false}).resolve(env, 500); len(r.Rules) != 0 {
		t.Errorf("deny %+v", r)
	}
}

type fakePBR struct {
	script  string
	rules   []pbrRule
	routes  map[pbrTableKey]pbrRoute
	cleared []pbrTableKey
	fail    error
	noFib   bool
}

func (f *fakePBR) Load(s string) error {
	if f.noFib && strings.Contains(s, "fib ") {
		return errors.New("Error: Could not process rule: No such file or directory\n fib daddr")
	}
	f.script = s
	return nil
}
func (f *fakePBR) Rules() ([]pbrRule, error) { return slices.Clone(f.rules), nil }
func (f *fakePBR) AddRule(r pbrRule) error   { f.rules = append(f.rules, r); return f.fail }
func (f *fakePBR) DelRule(r pbrRule) error {
	i := slices.Index(f.rules, r)
	if i < 0 {
		return errors.New("no such rule")
	}
	f.rules = slices.Delete(f.rules, i, i+1)
	return nil
}
func (f *fakePBR) SetRoute(r pbrRoute) error {
	if f.fail != nil {
		return f.fail
	}
	f.routes[pbrTableKey{r.V6, r.Table}] = r
	return nil
}
func (f *fakePBR) ClearTable(v6 bool, t uint32) error {
	delete(f.routes, pbrTableKey{v6, t})
	f.cleared = append(f.cleared, pbrTableKey{v6, t})
	return nil
}
func (f *fakePBR) Counters() (map[string][2]uint64, error) {
	return map[string][2]uint64{"p0 10": {7, 700}}, nil
}

func TestPBRManager(t *testing.T) {
	c, err := parseIOS(pbrIOS)
	if err != nil {
		t.Fatal(err)
	}
	prog, _ := compilePBR(c)
	up := map[int]bool{1: true}
	connected := true
	env := pbrEnv{
		connected: func(vrf string, a netip.Addr) (string, bool) { return "eth2", connected && vrf == "" },
		trackUp:   func(id int) bool { return up[id] },
		linkUp:    func(string) bool { return true },
	}
	// a rule left from an earlier run, and a rule that is not ours
	stale := pbrRule{Prio: 777, Mark: 99, Table: pbrTableBase + 99}
	be := &fakePBR{routes: map[pbrTableKey]pbrRoute{{false, pbrTableBase + 99}: {}}, rules: []pbrRule{stale}}
	m := newPBRManager(be, env)
	if err := m.configure(nil, prog); err != nil {
		t.Fatal(err)
	}
	if be.script != prog.Script {
		t.Error("script not loaded")
	}
	if slices.Contains(be.rules, stale) || slices.ContainsFunc(be.cleared, func(k pbrTableKey) bool { return k.Table == pbrTableBase+99 }) == false {
		t.Errorf("stale rule and table stay: %+v %+v", be.rules, be.cleared)
	}
	n := len(be.rules)
	if n == 0 || len(be.routes) == 0 {
		t.Fatalf("nothing installed: %+v %+v", be.rules, be.routes)
	}
	// nothing changes: no kernel calls
	before := fmt.Sprint(be.rules)
	m.sync()
	if fmt.Sprint(be.rules) != before {
		t.Error("sync without change rewrote rules")
	}
	// a link went and came back between two looks, and took the routes with it
	clear(be.routes)
	m.sync()
	if len(be.routes) != 0 {
		t.Error("routes written again although nothing was lost")
	}
	m.lost.Store(true)
	be.fail = errors.New("no such device")
	m.sync()
	be.fail = nil
	clear(be.routes)
	m.sync()
	if len(be.routes) == 0 || m.lost.Load() {
		t.Errorf("lost routes not written again: %+v", be.routes)
	}
	// next hops go away: their rules and routes go, the vrf and table actions stay
	connected = false
	m.sync()
	for _, r := range be.rules {
		if _, ok := be.routes[pbrTableKey{r.V6, r.Table}]; r.Table > pbrTableBase && r.Table <= pbrTableBase+pbrMaxActions && !ok {
			t.Errorf("rule into an empty policy table: %+v", r)
		}
	}
	st := m.status()
	if len(st.Bindings) != 5 || len(st.Clauses) == 0 {
		t.Fatalf("status %+v", st)
	}
	var seen bool
	for _, cl := range st.Clauses {
		if cl.RouteMap == "PBR" && cl.Seq == 10 && cl.VRF == "" && cl.Family == "ipv4" {
			seen = true
			if cl.Packets != 7 || !strings.Contains(cl.State, "routed normally") {
				t.Errorf("clause %+v", cl)
			}
		}
	}
	if !seen {
		t.Error("clause PBR 10 missing")
	}
	m.stop()
	if be.script != pbrEmptyScript || len(be.rules) != 0 || len(be.routes) != 0 {
		t.Errorf("stop left %q %+v %+v", be.script, be.rules, be.routes)
	}
}

func TestPBRKernelParsers(t *testing.T) {
	rules, err := parsePBRRules(`[{"priority":0,"src":"all","table":"local"},`+
		`{"priority":500,"src":"all","fwmark":"0x10000","fwmask":"0xff0000","table":"1000001"},`+
		`{"priority":504,"src":"all","fwmark":"0x30000","fwmask":"0xff0000","table":"main","suppress_prefixlen":0},`+
		`{"priority":600,"src":"all","fwmark":"0x1","table":"7"}]`, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []pbrRule{{V6: true, Prio: 500, Mark: 1, Table: pbrTableBase + 1}, {V6: true, Prio: 504, Mark: 3, Table: 254, Suppress: true}}
	if !reflect.DeepEqual(rules, want) {
		t.Errorf("rules %+v", rules)
	}
	if _, err := parsePBRRules("not json", false); err == nil {
		t.Error("bad input accepted")
	}
	got := parsePBRCounters(`table inet bgprouter_pbr {
	chain p0_10_0 {
		ip saddr 10.1.0.0/24 tcp dport 80 counter packets 3 bytes 180 meta mark set meta mark & 0xff00ffff | 0x00010000 accept comment "p0 10"
		udp dport 53 counter packets 2 bytes 100 meta mark set meta mark & 0xff00ffff | 0x00010000 accept comment "p0 10"
		counter packets x bytes 1 accept comment "p0 20"
	}
}`)
	if got["p0 10"] != [2]uint64{5, 280} || len(got) != 1 {
		t.Errorf("counters %v", got)
	}
	if args := strings.Join(pbrRuleArgs(pbrRule{Prio: 504, Mark: 3, Table: 254, Suppress: true}), " "); args != "priority 504 fwmark 0x30000/0xff0000 lookup 254 suppress_prefixlength 0" {
		t.Errorf("args %q", args)
	}
}

func TestPBRVPPPortMode(t *testing.T) {
	c := &Config{VPP: &VPPConfig{Ports: []VPPPort{{Name: "eth1"}}}, PBR: &PBRConfig{Interfaces: []PBRInterface{{Name: "eth1", RouteMap: "X"}}}}
	if m := vppPortModes(c); !strings.Contains(m["eth1"], "policy routing") {
		t.Errorf("modes %v", m)
	}
}

func TestPBRConfigureTerminal(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nip access-list extended A\n permit ip any any\ninterface eth1\n ip address 10.1.0.1/24\n")
	e.session(t, "route-map P permit 10", "match ip address A", "set ip next-hop 10.1.0.2", "exit",
		"interface eth1", "ip policy route-map P", "exit", "ip local policy route-map P", "end")
	c := e.r.config()
	if c.PBR == nil || len(c.PBR.Interfaces) != 1 || c.PBR.Interfaces[0].RouteMap != "P" || c.PBR.Local != "P" {
		t.Fatalf("pbr %+v", c.PBR)
	}
	got := e.session(t, "interface eth1", "no ip policy route-map P", "exit", "no ip local policy route-map P",
		"route-map P permit 10", "match ip address A B", "end")
	c = e.r.config()
	if c.PBR != nil && (len(c.PBR.Interfaces) != 0 || c.PBR.Local != "") {
		t.Errorf("no forms: %+v\n%s", c.PBR, got)
	}
	if m := c.Policy.RouteMaps["P"][0].Match.IPAddress; !slices.Equal(m, []string{"A", "B"}) {
		t.Errorf("match line must replace: %v", m)
	}
}

func TestRouteMapMatchInterface(t *testing.T) {
	in := "router-id 1.1.1.1\nroute-map NAT permit 10\n match interface eth1 eth2\n match ip address A\n" +
		"ip access-list extended A\n permit ip any any\n"
	c, err := parseIOS(in)
	if err != nil {
		t.Fatal(err)
	}
	if m := c.Policy.RouteMaps["NAT"][0].Match; !slices.Equal(m.Interface, []string{"eth1", "eth2"}) {
		t.Fatalf("match %+v", m)
	}
	out := renderIOS(c)
	if !strings.Contains(out, " match interface eth1 eth2\n") {
		t.Errorf("render:\n%s", out)
	}
	if c2, err := parseIOS(out); err != nil || renderIOS(c2) != out {
		t.Errorf("round trip: %v", err)
	}
	// policy routing does not use the output interface, BGP has none
	if _, err := parseIOS(in + "interface eth1\n ip policy route-map NAT\n"); err == nil || !strings.Contains(err.Error(), "not supported in policy routing") {
		t.Errorf("pbr: %v", err)
	}
	bgp := in + "router bgp 65000\n neighbor 192.0.2.9 remote-as 65001\n address-family ipv4 unicast\n  neighbor 192.0.2.9 route-map NAT out\n"
	if _, err := parseIOS(bgp); err == nil || !strings.Contains(err.Error(), "not routes") {
		t.Errorf("bgp: %v", err)
	}
}

func TestBGPRouteMapReferencesChecked(t *testing.T) {
	base := "router-id 1.1.1.1\nip access-list extended A\n permit ip any any\nroute-map P permit 10\n match ip address A\n" +
		"router bgp 65000\n neighbor 192.0.2.9 remote-as 65001\n"
	if _, err := parseIOS(base + " address-family ipv4 unicast\n  neighbor 192.0.2.9 default-originate route-map P\n"); err == nil || !strings.Contains(err.Error(), "not routes") {
		t.Errorf("default-originate: %v", err)
	}
	// aggregate route-maps exist in the JSON model only
	c, err := parseIOS(base)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"NONE": "not defined", "P": "not routes"} {
		c.BGP.Aggregates = []AggregateConfig{{Prefix: "10.0.0.0/8", RouteMap: name}}
		js, _ := json.Marshal(c)
		if _, err := parseConfig(js); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("aggregate route-map %s: %v", name, err)
		}
	}
}

func TestPBRWithoutFib(t *testing.T) {
	c, err := parseIOS(pbrIOS)
	if err != nil {
		t.Fatal(err)
	}
	prog, _ := compilePBR(c)
	for _, want := range []string{"meta pkttype { broadcast, multicast } return", "ip daddr { 10.1.0.1, 10.3.0.1, 192.0.2.2, 198.51.100.2 } return",
		"ip6 daddr { 2001:db8:1::1, 2001:db8:2::2 } return"} {
		if !strings.Contains(prog.ScriptNoFib, want) {
			t.Errorf("no-fib script lacks %q:\n%s", want, prog.ScriptNoFib)
		}
	}
	if strings.Contains(prog.ScriptNoFib, "fib ") {
		t.Error("no-fib script uses fib")
	}
	be := &fakePBR{routes: map[pbrTableKey]pbrRoute{}, noFib: true}
	m := newPBRManager(be, pbrEnv{})
	if err := m.configure(nil, prog); err != nil {
		t.Fatal(err)
	}
	if be.script != prog.ScriptNoFib || !strings.Contains(m.status().Note, "fib") {
		t.Errorf("fallback not loaded: %q", m.status().Note)
	}
	if err := m.configure(nil, prog); err != nil {
		t.Fatal(err)
	}
}

func TestShowPolicyRouting(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/pbr", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(PBRStatus{
			Bindings: []PBRBindingStatus{{Interface: "eth1", Family: "ipv4", RouteMap: "PBR"}, {Family: "ipv4", RouteMap: "LOC"}},
			Clauses: []PBRClauseStatus{
				{RouteMap: "PBR", Seq: 10, Action: "permit", Family: "ipv4", Set: "ip next-hop 192.0.2.1", State: "active", NextHop: "192.0.2.1", Iface: "eth2", Table: 1000001, Mark: 1, Packets: 5, Bytes: 420},
				{RouteMap: "PBR", Seq: 10, Action: "permit", Family: "ipv4", VRF: "red", State: "192.0.2.1 not directly connected: routed normally", Packets: 2, Bytes: 100},
			},
			Note: "the kernel has no nft fib expression",
		})
	})
	mux.HandleFunc("/api/config/raw", func(w http.ResponseWriter, _ *http.Request) {
		c, _ := parseIOS("router-id 1.1.1.1\nroute-map PBR permit 10\n set ip next-hop 192.0.2.1\n")
		json.NewEncoder(w).Encode(c)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	got := cliRun(t, c, out, "show ip policy")
	wantLines(t, got, "eth1                     PBR", "local                    LOC", "route-map PBR, permit, sequence 10",
		"State: active (via 192.0.2.1, eth2, table 1000001)", "Policy routing matches: 5 packets, 420 bytes",
		"route-map PBR, permit, sequence 10, traffic in vrf red", "Note: the kernel has no nft fib")
	if strings.Contains(cliRun(t, c, out, "show ipv6 policy"), "route-map PBR") {
		t.Error("IPv4 entries in show ipv6 policy")
	}
	wantLines(t, cliRun(t, c, out, "show route-map PBR"), "Policy routing matches: 7 packets, 520 bytes")
}

// A next hop counts as connected only while its link is up with carrier: Linux keeps
// the connected route of a link without carrier, IOS does not.
func TestPBRLinkUsable(t *testing.T) {
	for _, c := range []struct {
		f    net.Flags
		want bool
	}{
		{net.FlagUp | net.FlagRunning | net.FlagBroadcast, true},
		{net.FlagUp | net.FlagBroadcast, false}, // no carrier
		{net.FlagRunning, false},                // administratively down
		{0, false},
	} {
		if got := pbrLinkUsable(c.f); got != c.want {
			t.Errorf("%v: %v, want %v", c.f, got, c.want)
		}
	}
}
