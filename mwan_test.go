package main

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const mwanBase = `router-id 192.0.2.1
interface eth1
 ip address dhcp
 ip nat outside
!
interface eth2
 ip address 198.51.100.2 255.255.255.0
 ip nat outside
!
interface eth3
 ip address dhcp
 ip nat outside
!
interface eth4
 ip address 10.1.0.1 255.255.255.0
 ip nat inside
!
ip sla 1
 icmp-echo 1.1.1.1 source-interface eth1
  frequency 5
ip sla schedule 1 life forever start-time now
track 1 ip sla 1 reachability
track 2 interface eth2 line-protocol
!
`

const mwanUplinks = `wan load-balance hash source-address
wan load-balance distance 5
wan uplink ISP1
 description Fibre
 interface eth1
 ip next-hop dhcp
 track 1
 weight 3
!
wan uplink ISP2
 interface eth2
 ip next-hop 198.51.100.1
 ipv6 next-hop fe80::1
 track 2
 metric 2
 flush-connections
!
wan uplink LTE
 interface eth3
 ip next-hop dhcp
 ipv6 next-hop autoconfig
 shutdown
!
`

func TestMWANIOS(t *testing.T) {
	c, err := parseIOS(mwanBase + mwanUplinks)
	if err != nil {
		t.Fatal(err)
	}
	m := c.MultiWAN
	if m == nil || len(m.Uplinks) != 3 || m.Hash != "source" || m.Distance != 5 {
		t.Fatalf("%+v", m)
	}
	want := WANUplink{Name: "ISP2", Interface: "eth2", NextHop: "198.51.100.1", NextHop6: "fe80::1", Track: 2, Metric: 2, Flush: true}
	if !reflect.DeepEqual(m.Uplinks[1], want) {
		t.Fatalf("%+v", m.Uplinks[1])
	}
	if c.WAN == nil || c.WAN.Interface != "eth1" || len(c.WANExtra) != 1 || c.WANExtra[0].Interface != "eth3" || c.WANExtra[0].Mode != "dhcp" {
		t.Fatalf("WAN clients %+v %+v", c.WAN, c.WANExtra)
	}
	text := renderIOS(c)
	got, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	wantLines(t, text, "wan uplink ISP1", " ip next-hop dhcp", " weight 3", " ipv6 next-hop autoconfig", " flush-connections",
		"wan load-balance hash source-address", "wan load-balance distance 5")
	// the first WAN client is the lowest interface whatever order they come in
	swapped := strings.Replace(strings.Replace(mwanBase, "interface eth1\n ip address dhcp", "interface eth1\n ip address 192.0.2.9 255.255.255.0", 1),
		"interface eth3\n ip address dhcp", "interface eth0\n ip address dhcp\n!\ninterface eth3\n ip address dhcp", 1)
	c2, err := parseIOS(swapped + strings.Replace(mwanUplinks, "interface eth1\n ip next-hop dhcp", "interface eth0\n ip next-hop dhcp", 1))
	if err != nil {
		t.Fatal(err)
	}
	if c2.WAN.Interface != "eth0" || c2.WANExtra[0].Interface != "eth3" {
		t.Fatalf("order %s %s", c2.WAN.Interface, c2.WANExtra[0].Interface)
	}
}

func TestMWANValidation(t *testing.T) {
	bad := map[string]string{
		"second dhcp without uplink": mwanBase,
		"unknown track":              "wan uplink A\n interface eth2\n ip next-hop 198.51.100.1\n track 9\n",
		"no interface":               "wan uplink A\n ip next-hop 198.51.100.1\n",
		"no next hop":                "wan uplink A\n interface eth2\n",
		"bad next hop":               "wan uplink A\n interface eth2\n ip next-hop 224.0.0.1\n",
		"ipv6 next hop is ipv4":      "wan uplink A\n interface eth2\n ipv6 next-hop 198.51.100.1\n",
		"dhcp without client":        "wan uplink A\n interface eth2\n ip next-hop dhcp\n",
		"interface twice":            "wan uplink A\n interface eth2\n ip next-hop 198.51.100.1\nwan uplink B\n interface eth2\n ip next-hop 198.51.100.1\n",
		"bad name":                   "wan uplink A/B\n interface eth2\n ip next-hop 198.51.100.1\n",
	}
	for name, extra := range bad {
		base := strings.Replace(mwanBase, "interface eth3\n ip address dhcp", "interface eth3\n ip address 203.0.113.2 255.255.255.0", 1)
		if name == "second dhcp without uplink" {
			base = ""
		}
		if _, err := parseIOS(base + extra); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// eight uplinks are too many
	var b strings.Builder
	b.WriteString("router-id 192.0.2.1\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&b, "wan uplink U%d\n interface ppp%d\n ip next-hop interface\n", i, i)
	}
	if _, err := parseIOS(b.String()); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("8 uplinks: %v", err)
	}
	// a further DHCP client may request a prefix too (mwan_pd.go)
	pd := mwanBase + "interface eth3\n ipv6 dhcp client pd\n" + mwanUplinks
	if _, err := parseIOS(pd); err != nil {
		t.Errorf("further WAN client with prefix delegation: %v", err)
	}
	// the kernel dataplane only
	c, err := parseIOS(mwanBase + mwanUplinks)
	if err != nil {
		t.Fatal(err)
	}
	c.VPP = &VPPConfig{}
	if err := validateMWAN(c); err == nil || !strings.Contains(err.Error(), "kernel dataplane") {
		t.Errorf("VPP: %v", err)
	}
}

func mwanTestUps() []mwanUp {
	return []mwanUp{
		{WANUplink: WANUplink{Name: "A", Interface: "eth1", Weight: 3}, N: 1, Healthy: true, GW4: ip("192.0.2.1"), Addr4: ip("192.0.2.2"), Ifindex: 3},
		{WANUplink: WANUplink{Name: "B", Interface: "eth2", NextHop6: "fe80::1"}, N: 2, Healthy: true, GW4: ip("198.51.100.1"), GW6: ip("fe80::1"), Ifindex: 4},
		{WANUplink: WANUplink{Name: "C", Interface: "ppp0", Metric: 2}, N: 3, Healthy: true, Dev4: true, Ifindex: 9},
	}
}

func TestMWANPlan(t *testing.T) {
	ups := mwanTestUps()
	if a := mwanActive(ups, false); len(a) != 2 || a[0].Name != "A" || a[1].Name != "B" {
		t.Fatalf("active %v", a)
	}
	if a := mwanActive(ups, true); len(a) != 1 || a[0].Name != "B" {
		t.Fatalf("active6 %v", a)
	}
	s := mwanScript(ups, "", []string{"eth9"})
	wantLines(t, s, "table inet bgprouter_mwan {",
		"ct mark and 0x7000000 vmap { 0x1000000 : goto restore1, 0x2000000 : goto restore2, 0x3000000 : goto restore3 }",
		`iifname "eth1" ct state new goto inbound1`,
		`meta nfproto ipv4 ct state new iifname != { "eth1", "eth2", "ppp0", "eth9" } numgen random mod 4 vmap { 0-2 : goto conn1, 3 : goto conn2 }`,
		`meta nfproto ipv6 ct state new iifname != { "eth1", "eth2", "ppp0", "eth9" } numgen random mod 1 vmap { 0 : goto conn2 }`,
		"ct mark set ct mark and 0xf8ffffff or 0x1000000", "meta mark set meta mark and 0xf8ffffff or 0x2000000",
		"type route hook output priority mangle + 5; policy accept;")
	if strings.Contains(s, "goto conn3") {
		t.Fatal("standby uplink balanced")
	}
	if !strings.Contains(mwanScript(ups, "source", nil), "jhash ip saddr mod 4") || !strings.Contains(mwanScript(ups, "source", nil), "jhash ip6 saddr mod 1") {
		t.Fatal("source hash")
	}
	// the standby takes over when the others fail
	ups[0].Healthy, ups[1].Healthy = false, false
	if a := mwanActive(ups, false); len(a) != 1 || a[0].Name != "C" {
		t.Fatalf("failover %v", a)
	}
	r := mwanDefault(ups, false, 1)
	if r == nil || r.NextHop.IsValid() || r.Ifindex != 9 || len(r.Alt) != 0 || r.Proto != "wan" {
		t.Fatalf("p2p default %+v", r)
	}
	ups = mwanTestUps()
	r = mwanDefault(ups, false, 7)
	if r == nil || r.NextHop != ip("192.0.2.1") || r.Weight != 3 || len(r.Alt) != 1 || r.Alt[0].Addr != ip("198.51.100.1") || r.Alt[0].Weight != 1 || r.Distance != 7 {
		t.Fatalf("ecmp default %+v", r)
	}
	if r6 := mwanDefault(ups, true, 1); r6 == nil || r6.NextHop != ip("fe80::1") || r6.Ifindex != 4 {
		t.Fatalf("ipv6 default %+v", r6)
	}
	rules := mwanRules(ups, 254)
	want := []string{
		"priority 601 from 192.0.2.2 lookup 254 suppress_prefixlength 0",
		"priority 611 from 192.0.2.2 lookup 1000301",
		"priority 621 fwmark 0x1000000/0x7000000 lookup 254 suppress_prefixlength 0",
		"priority 632 fwmark 0x2000000/0x7000000 lookup 1000302",
		"priority 642 oif eth2 lookup 1000302",
		"priority 643 oif ppp0 lookup 1000303",
	}
	var got []string
	for _, r := range rules {
		got = append(got, strings.Join(r.args(), " "))
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing rule %q in %q", w, got)
		}
	}
	n6 := 0
	for _, r := range rules {
		if r.V6 {
			n6++
		}
	}
	if n6 != 3 { // only B has IPv6
		t.Errorf("%d IPv6 rules", n6)
	}
}

func TestMWANParsers(t *testing.T) {
	// as iproute2 6.x prints it ("ip -j rule show")
	js := `[{"priority":0,"src":"all","table":"local"},
{"priority":601,"src":"192.0.2.2","table":"main","suppress_prefixlen":0},
{"priority":621,"src":"all","fwmark":"0x1000000","fwmask":"0x7000000","table":"1000301"},
{"priority":641,"src":"all","oif":"eth1","table":"1000301"},
{"priority":32766,"src":"all","table":"main"}]`
	rs, err := parseMWANRules(js, false)
	if err != nil || len(rs) != 3 {
		t.Fatalf("%v %+v", err, rs)
	}
	if rs[0] != (mwanRule{Prio: 601, From: netip.MustParsePrefix("192.0.2.2/32"), Table: 254, Suppress: true}) ||
		rs[1] != (mwanRule{Prio: 621, Mark: 0x1000000, Table: 1000301}) || rs[2] != (mwanRule{Prio: 641, Oif: "eth1", Table: 1000301}) {
		t.Fatalf("%+v", rs)
	}
	for _, bad := range []string{"", "{", `[{"priority":"x"}]`, `[{"priority":605,"src":"not-an-address"}]`} {
		if rs, err := parseMWANRules(bad, false); err == nil && len(rs) != 0 {
			t.Errorf("%q: %+v", bad, rs)
		}
	}
	if gw := parseRAGateway(`[{"dst":"default","gateway":"fe80::1","dev":"eth1","protocol":"ra"},{"dst":"default","gateway":"fe80::9","protocol":"static"}]`); gw != ip("fe80::1") {
		t.Fatal(gw)
	}
	if gw := parseRAGateway(`garbage`); gw.IsValid() {
		t.Fatal(gw)
	}
	c := parseMWANCounters("table inet bgprouter_mwan {\n\tchain conn1 {\n\t\tct mark set ct mark and 0xf8ffffff or 0x01000000\n\t\tcounter packets 12 bytes 900\n\t}\n\tchain conn2 {\n\t\tcounter packets 3 bytes 1\n\t}\n}")
	if c[1] != 12 || c[2] != 3 {
		t.Fatal(c)
	}
	f := CTFilter{Zone: -1, Mark: 0x2000000, MarkMask: mwanMarkMask}
	if !f.Match(&CTEntry{Mark: 0x2000123}) || f.Match(&CTEntry{Mark: 0x1000000}) || f.Match(&CTEntry{}) {
		t.Fatal("conntrack mark filter")
	}
}

// fakeMWAN is a kernel that records what multi-WAN does.
type fakeMWAN struct {
	mu      sync.Mutex
	script  string
	rules   []mwanRule
	routes  map[mwanRouteKey]mwanRouteVal
	links   map[string]bool // up
	flushed []uint32
	deleted bool
}

func (f *fakeMWAN) Load(s string) error { f.mu.Lock(); defer f.mu.Unlock(); f.script = s; return nil }
func (f *fakeMWAN) DeleteTable() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script, f.deleted = "", true
	return nil
}
func (f *fakeMWAN) Rules() ([]mwanRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.rules), nil
}
func (f *fakeMWAN) AddRule(r mwanRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, r)
	return nil
}
func (f *fakeMWAN) DelRule(r mwanRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = slices.DeleteFunc(f.rules, func(x mwanRule) bool { return x == r })
	return nil
}
func (f *fakeMWAN) SetRoute(v6 bool, table uint32, gw netip.Addr, dev string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[mwanRouteKey{v6, table}] = mwanRouteVal{gw, dev}
	return nil
}
func (f *fakeMWAN) FlushTable(v6 bool, table uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, mwanRouteKey{v6, table})
	return nil
}
func (f *fakeMWAN) Link(dev string) (int, bool, netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	up, ok := f.links[dev]
	if !ok {
		return 0, false, netip.Addr{}
	}
	return len(dev), up, netip.Addr{}
}
func (f *fakeMWAN) RAGateway(string) netip.Addr { return ip("fe80::99") }
func (f *fakeMWAN) FlushConns(mark uint32, _ netip.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed = append(f.flushed, mark)
	return 5, nil
}

func TestMWANManager(t *testing.T) {
	c, err := parseIOS(mwanBase + mwanUplinks)
	if err != nil {
		t.Fatal(err)
	}
	be := &fakeMWAN{routes: map[mwanRouteKey]mwanRouteVal{}, links: map[string]bool{"eth1": true, "eth2": true, "eth3": true}}
	m := newMWANManager(be)
	m.tick = time.Hour // the test evaluates by itself, and reads the state without the lock
	tracks := map[int]bool{1: true, 2: true}
	var tmu sync.Mutex
	m.trackUp = func(id int) bool { tmu.Lock(); defer tmu.Unlock(); return tracks[id] }
	gw := ip("192.0.2.1")
	m.dhcpGW = func(iface string) netip.Addr {
		if iface == "eth1" {
			return gw
		}
		return netip.Addr{}
	}
	rib := newMainRIB(nil)
	m.rib = func(string) *MainRIB { return rib }
	if err := m.configure(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	defer m.stop()
	st := m.status()
	states := map[string]string{}
	for _, u := range st.Uplinks {
		states[u.Name] = u.State
	}
	// ISP1 (metric 1) carries IPv4, ISP2 (metric 2) only IPv6 (the one with an IPv6 gateway), LTE is shut down
	if states["ISP1"] != "active" || states["ISP2"] != "active" || states["LTE"] != "shutdown" ||
		st.Uplinks[0].Share4 != 100 || st.Uplinks[1].Share4 != 0 || st.Uplinks[1].Share6 != 100 {
		t.Fatalf("%v %+v", states, st.Uplinks)
	}
	if be.routes[mwanRouteKey{false, 1000301}] != (mwanRouteVal{gw, "eth1"}) || be.routes[mwanRouteKey{false, 1000302}] != (mwanRouteVal{ip("198.51.100.1"), "eth2"}) {
		t.Fatalf("tables %+v", be.routes)
	}
	if !strings.Contains(be.script, "jhash ip saddr mod 3 vmap { 0-2 : goto conn1 }") {
		t.Fatalf("script %s", be.script)
	}
	sel := func(p string) *Route {
		for _, r := range rib.Selected() {
			if r.Prefix.String() == p && r.Proto == "wan" {
				return &r
			}
		}
		return nil
	}
	_ = sel
	if m.def[0] == nil || m.def[0].NextHop != gw || m.def[0].Distance != 5 {
		t.Fatalf("default %+v", m.def[0])
	}
	// ISP1's probe fails: ISP2 takes over, and its own connections are not flushed (no flush-connections)
	tmu.Lock()
	tracks[1] = false
	tmu.Unlock()
	m.evaluate()
	st = m.status()
	if st.Uplinks[0].State != "down" || st.Uplinks[0].Reason != "track 1 down" || st.Uplinks[1].State != "active" {
		t.Fatalf("%+v", st.Uplinks)
	}
	if len(be.flushed) != 0 {
		t.Fatal("flushed without flush-connections")
	}
	if m.def[0] == nil || m.def[0].NextHop != ip("198.51.100.1") {
		t.Fatalf("default after failover %+v", m.def[0])
	}
	// the DHCP lease changes the gateway: the table follows
	gw = ip("192.0.2.254")
	m.evaluate()
	if be.routes[mwanRouteKey{false, 1000301}].gw != gw {
		t.Fatal("table did not follow the DHCP gateway")
	}
	// ISP2's link fails: flush-connections deletes its connections; nothing is left active
	be.mu.Lock()
	be.links["eth2"] = false
	delete(be.routes, mwanRouteKey{false, 1000302}) // the kernel drops routes through a link that goes down
	be.mu.Unlock()
	m.evaluate()
	if !reflect.DeepEqual(be.flushed, []uint32{0x2000000}) {
		t.Fatalf("flushed %x", be.flushed)
	}
	if m.def[0] != nil || strings.Contains(be.script, "numgen") || strings.Contains(be.script, "jhash") {
		t.Fatalf("balancing with no healthy uplink: %+v\n%s", m.def[0], be.script)
	}
	if st := m.status(); st.Uplinks[1].Reason != "link down" || st.Uplinks[1].Flushed != 5 || st.Uplinks[1].Changes != 1 {
		t.Fatalf("%+v", st.Uplinks[1])
	}
	// recovery
	tmu.Lock()
	tracks[1] = true
	tmu.Unlock()
	be.mu.Lock()
	be.links["eth2"] = true
	be.mu.Unlock()
	m.evaluate()
	if st := m.status(); st.Uplinks[0].State != "active" || st.Uplinks[1].Share4 != 0 {
		t.Fatalf("%+v", st.Uplinks)
	}
	if be.routes[mwanRouteKey{false, 1000302}] != (mwanRouteVal{ip("198.51.100.1"), "eth2"}) {
		t.Fatalf("ISP2's table not written again after its link returned: %+v", be.routes)
	}
	// so does a report that an interface or address changed
	be.mu.Lock()
	all := maps.Clone(be.routes)
	clear(be.routes)
	be.mu.Unlock()
	m.lost.Store(true)
	m.evaluate()
	if len(all) == 0 || !maps.Equal(be.routes, all) {
		t.Fatalf("lost routes not written again: %+v", be.routes)
	}
	// the periodic rewrite restores a route the kernel dropped without a link change
	be.mu.Lock()
	delete(be.routes, mwanRouteKey{false, 1000301})
	be.mu.Unlock()
	for i := 0; i < mwanRewrite; i++ {
		m.evaluate()
	}
	if !be.routes[mwanRouteKey{false, 1000301}].gw.IsValid() {
		t.Fatal("ISP1's table not rewritten")
	}
	// an update: equal metrics balance by weight
	c.MultiWAN.Uplinks[1].Metric = 0
	if err := m.configure(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(be.script, "mod 4 vmap { 0-2 : goto conn1, 3 : goto conn2 }") || len(m.def[0].Alt) != 1 {
		t.Fatalf("weighted: %s", be.script)
	}
	if s := m.status(); s.Uplinks[0].Share4 != 75 || s.Uplinks[1].Share4 != 25 {
		t.Fatalf("shares %+v", s.Uplinks)
	}
	m.stop()
	if !be.deleted || len(be.rules) != 0 || len(be.routes) != 0 || m.def[0] != nil {
		t.Fatalf("left behind: rules %v routes %v", be.rules, be.routes)
	}
	for _, r := range rib.Selected() {
		if r.Proto == "wan" {
			t.Fatalf("route left in the RIB: %+v", r)
		}
	}
}

func TestMWANWANClient(t *testing.T) {
	w := newWAN(&WANConfig{Interface: "eth1", Mode: "dhcp"}, newMainRIB(nil))
	l := &dhcpcLease{IP: netip.MustParsePrefix("192.0.2.2/24"), Router: ip("192.0.2.1")}
	if rs := w.dhcpRouteSet(l); len(rs) != 1 {
		t.Fatal(rs)
	}
	w.noDefault.Store(true)
	if rs := w.dhcpRouteSet(l); len(rs) != 0 {
		t.Fatalf("default route installed for a multi-WAN uplink: %+v", rs)
	}
	if w.gateway().IsValid() {
		t.Fatal("gateway without a lease")
	}
	w.lease = l
	if w.gateway() != ip("192.0.2.1") {
		t.Fatal(w.gateway())
	}
	l.Routes = []classlessRoute{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: ip("192.0.2.9")}}
	if w.gateway() != ip("192.0.2.9") {
		t.Fatal("classless default route")
	}
	l.Routes = []classlessRoute{{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Gateway: ip("192.0.2.9")}}
	if w.gateway().IsValid() {
		t.Fatal("option 121 without a default route still gave a gateway")
	}
}

func TestCLIShowWANUplinks(t *testing.T) {
	st := MWANStatus{Configured: true, Hash: "per-connection", Uplinks: []MWANUplinkStatus{
		{Name: "ISP1", Interface: "eth1", State: "active", Gateway: "192.0.2.1", Track: 1, TrackUp: true, Weight: 3, Metric: 1, Share4: 75,
			Mark: "0x1000000/0x7000000", Table: 1000301, LastChange: time.Now().Add(-time.Minute)},
		{Name: "ISP2", Interface: "eth2", State: "down", Reason: "track 2 down", Gateway: "198.51.100.1", Gateway6: "fe80::1", Track: 2,
			Weight: 1, Metric: 1, Flush: true, Flushed: 4, Mark: "0x2000000/0x7000000", Table: 1000302,
			Prefix6: "2001:db8:2::/56", Deprecated: true},
	}}
	c, out := newStatusCLI(t, map[string]any{"/api/multi-wan": st, "/api/wan": WANStatus{Interface: "eth1", Mode: "dhcp", State: "bound"},
		"/api/wan/uplinks": []WANStatus{}})
	wantLines(t, cliRun(t, c, out, "show wan uplinks"), "New connections: per-connection", "ISP1", "active", "192.0.2.1", "1 Up", "75%",
		"ISP2", "down", "track 2 down", "fe80::1")
	wantLines(t, cliRun(t, c, out, "show wan uplinks detail"), "Uplink ISP1, interface eth1, active", "DHCP client bound",
		"Weight 3, metric 1, share of new connections IPv4 75%", "Mark 0x1000000/0x7000000, table 1000301", "flush connections on failure: yes",
		"4 connections flushed", "Delegated prefix 2001:db8:2::/56, deprecated on the LANs")
	c, out = newStatusCLI(t, map[string]any{"/api/multi-wan": MWANStatus{}})
	if got := cliRun(t, c, out, "show wan uplinks"); !strings.Contains(got, "not configured") {
		t.Fatal(got)
	}
}

// A link that comes back gets its uplink's table routes as soon as the link monitor
// reports it, not at the next poll: the kernel dropped them with the link, and the
// uplink's probe, bound to the link, would leave on-link in between, fail, and take
// the uplink down again (lab/mwan: the IPv6 default lost ISP2 after a flap).
func TestMWANLinkChangeEvaluatesAtOnce(t *testing.T) {
	c, err := parseIOS(mwanBase + mwanUplinks)
	if err != nil {
		t.Fatal(err)
	}
	be := &fakeMWAN{routes: map[mwanRouteKey]mwanRouteVal{}, links: map[string]bool{"eth1": true, "eth2": false, "eth3": true}}
	m := newMWANManager(be)
	m.tick = time.Hour // only a link change can cause an evaluation
	var linkCB func(string, bool)
	m.watch = func(f func(string, bool)) func() {
		linkCB = f
		return func() { linkCB = nil }
	}
	rib := newMainRIB(nil)
	m.rib = func(string) *MainRIB { return rib }
	if err := m.configure(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	key := mwanRouteKey{false, 1000302}
	if _, ok := be.routes[key]; ok || linkCB == nil {
		t.Fatalf("routes %+v, watching %v", be.routes, linkCB != nil)
	}
	be.mu.Lock()
	be.links["eth2"] = true
	be.mu.Unlock()
	linkCB("eth2", true)
	deadline := time.Now().Add(10 * time.Second)
	for {
		be.mu.Lock()
		v := be.routes[key]
		be.mu.Unlock()
		if v == (mwanRouteVal{ip("198.51.100.1"), "eth2"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ISP2's table not written after its link came back: %+v", v)
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.stop()
	if linkCB != nil {
		t.Fatal("stop left the link watch in place")
	}
}

func TestLinkWatchers(t *testing.T) {
	s := newIfStats(time.Now)
	type ev struct {
		name string
		up   bool
	}
	var got []ev
	cancel := watchLinks(func(n string, up bool) {
		if n == "watchtest0" {
			got = append(got, ev{n, up})
		}
	})
	s.observe("watchtest0", 7, true, true)   // first sight: nothing changed
	s.observe("watchtest0", 7, true, false)  // carrier lost
	s.observe("watchtest0", 7, false, false) // shut down as well: still down
	s.observe("watchtest0", 7, true, true)   // back
	cancel()
	s.observe("watchtest0", 7, true, false)
	if want := []ev{{"watchtest0", false}, {"watchtest0", true}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A default out of an interface without a gateway (PPPoE) reaches the kernel too.
func TestMWANInterfaceDefaultIsInstalled(t *testing.T) {
	fib := newKernelFIB()
	m := newMainRIB(fib)
	m.Set(mwanDefault([]mwanUp{{WANUplink: WANUplink{Name: "A", Interface: "ppp0"}, N: 1, Healthy: true, Dev4: true, Ifindex: 9}}, false, 1))
	if r, ok := fib.routes[pfx("0.0.0.0/0")]; !ok || r.Ifindex != 9 {
		t.Errorf("kernel route %+v (%v)", r, ok)
	}
}
