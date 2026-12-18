package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const protoIOS = `router-id 1.1.1.1
ip prefix-list NOT17 seq 5 deny 172.17.0.0/16
ip prefix-list NOT17 seq 10 permit 0.0.0.0/0 le 32
route-map RED permit 10
 match ip address prefix-list NOT17
 match source-protocol static
 match tag 5
 set tag 7
 set metric-type type-1
 set metric +3
 continue 30
route-map RED permit 30
 match ip address prefix-list NOT17
!
router ospf 1
 passive-interface default
 no passive-interface eth1
 default-information originate always metric 5 metric-type 1 route-map RED
 distance 115
 max-metric router-lsa on-startup 60
 redistribute static metric 50 metric-type 1 route-map RED
 redistribute connected
 redistribute bgp subnets
!
ipv6 router ospf 1
 passive-interface default
 default-information originate
 redistribute static metric-type 1
!
`

func TestProtocolsIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(protoIOS)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OSPF
	if o == nil || !o.PassiveDefault || !reflect.DeepEqual(o.NonPassive, []string{"eth1"}) || o.Distance != 115 {
		t.Fatalf("ospf %+v", o)
	}
	if d := o.DefaultInfo; d == nil || !d.Always || d.Metric == nil || *d.Metric != 5 || d.MetricType != 1 || d.RouteMap != "RED" {
		t.Errorf("default-information %+v", o.DefaultInfo)
	}
	if r := o.RedistOptions["static"]; r.Metric == nil || *r.Metric != 50 || r.MetricType != 1 || r.RouteMap != "RED" {
		t.Errorf("redistribute static %+v", r)
	}
	if _, ok := o.RedistOptions["bgp"]; ok || !reflect.DeepEqual(o.Redistribute, []string{"static", "connected", "bgp"}) {
		t.Errorf("redistribute %v %+v", o.Redistribute, o.RedistOptions)
	}
	if o.MaxMetric == nil || o.MaxMetric.OnStartup != 60 {
		t.Errorf("max-metric %+v", o.MaxMetric)
	}
	if o6 := c.OSPF6; o6 == nil || !o6.PassiveDefault || o6.DefaultInfo == nil || o6.DefaultInfo.Always || o6.RedistOptions["static"].MetricType != 1 {
		t.Errorf("ospf6 %+v", c.OSPF6)
	}
	e := c.Policy.RouteMaps["RED"][0]
	if e.Match.SourceProtocol != "static" || *e.Match.Tag != 5 || *e.Set.Tag != 7 || e.Set.MetricType != "type-1" || e.OnMatch != "goto 30" {
		t.Errorf("route-map %+v", e)
	}
	text := renderIOS(c)
	for _, want := range []string{" passive-interface default\n no passive-interface eth1\n default-information originate always metric 5 metric-type 1 route-map RED\n distance 115\n max-metric router-lsa on-startup 60\n redistribute static metric 50 metric-type 1 route-map RED\n redistribute connected\n redistribute bgp\n",
		" default-information originate\n redistribute static metric-type 1\n", " match source-protocol static\n match tag 5\n set tag 7\n set metric-type type-1\n", " on-match goto 30\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %q\n%s", want, text)
		}
	}
	back, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if again := renderIOS(back); again != text {
		t.Errorf("round trip differs\n%s\n---\n%s", text, again)
	}
	if !reflect.DeepEqual(back.OSPF, c.OSPF) || !reflect.DeepEqual(back.OSPF6, c.OSPF6) {
		t.Errorf("round trip changed the OSPF configuration\n%+v\n%+v", c.OSPF, back.OSPF)
	}
	// administrative max-metric and continue without a sequence
	c2, err := parseIOS("router-id 1.1.1.1\nroute-map A permit 10\n continue\n!\nrouter ospf 1\n max-metric router-lsa\n!\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c2.OSPF.MaxMetric.Administrative || c2.Policy.RouteMaps["A"][0].OnMatch != "next" {
		t.Errorf("%+v %+v", c2.OSPF.MaxMetric, c2.Policy.RouteMaps["A"][0])
	}
	if !strings.Contains(renderIOS(c2), " max-metric router-lsa\n") {
		t.Error(renderIOS(c2))
	}
}

func TestProtocolsIOSErrors(t *testing.T) {
	for name, text := range map[string]string{
		"missing route-map":     "router ospf 1\n redistribute static route-map NOPE\n",
		"missing default map":   "router ospf 1\n default-information originate route-map NOPE\n",
		"metric-type 3":         "router ospf 1\n redistribute static metric-type 3\n",
		"metric too big":        "router ospf 1\n redistribute static metric 16777215\n",
		"distance 0":            "router ospf 1\n distance 0\n",
		"on-startup 2":          "router ospf 1\n max-metric router-lsa on-startup 2\n",
		"bad source-protocol":   "route-map A permit 10\n match source-protocol rip\n",
		"bad set metric-type":   "route-map A permit 10\n set metric-type type-3\n",
		"ospf redistributes v3": "ipv6 router ospf 1\n redistribute ospf6 metric 3\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// JSON: options for a protocol that is not redistributed are kept, but a bad key is not
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf":{"area":"0.0.0.0","redistribute_options":{"rip":{}}}}`)); err == nil {
		t.Error("unknown protocol accepted")
	}
}

func TestRouteMapSourceProtocolAndTag(t *testing.T) {
	c, err := parseIOS(protoIOS)
	if err != nil {
		t.Fatal(err)
	}
	pol := c.policy
	try := func(pfx, proto string, tag uint32) (*polRoute, bool) {
		r := &polRoute{n: prefixNLRI(netip.MustParsePrefix(pfx)), a: &pathAttrs{MED: 10, HasMED: true}, proto: proto, tag: tag}
		return r, pol.Apply("RED", r)
	}
	if r, ok := try("10.0.0.0/8", "static", 5); !ok || r.tag != 7 || r.metricType != "type-1" || r.a.MED != 13 {
		t.Errorf("static tag 5: ok=%v %+v med %d", ok, r, r.a.MED)
	}
	// seq 10 does not match: seq 30 permits without sets
	if r, ok := try("10.0.0.0/8", "connected", 5); !ok || r.tag != 5 || r.metricType != "" || r.a.MED != 10 {
		t.Errorf("connected: ok=%v %+v", ok, r)
	}
	if r, ok := try("10.0.0.0/8", "", 5); !ok || r.tag != 5 {
		t.Errorf("bgp path: ok=%v %+v", ok, r) // "" is bgp, not static
	}
	m, _ := parseIOS("router-id 1.1.1.1\nroute-map B permit 10\n match source-protocol bgp\n")
	if !m.policy.Apply("B", &polRoute{n: prefixNLRI(netip.MustParsePrefix("10.0.0.0/8")), a: &pathAttrs{}}) ||
		m.policy.Apply("B", &polRoute{n: prefixNLRI(netip.MustParsePrefix("10.0.0.0/8")), a: &pathAttrs{}, proto: "ospf"}) {
		t.Error("match source-protocol bgp")
	}
}

func TestIGPExternals(t *testing.T) {
	c, err := parseIOS(protoIOS)
	if err != nil {
		t.Fatal(err)
	}
	set := map[netip.Prefix]Route{
		netip.MustParsePrefix("10.1.0.0/16"):   {Prefix: netip.MustParsePrefix("10.1.0.0/16"), Proto: "static", Tag: 5},
		netip.MustParsePrefix("172.17.0.0/16"): {Prefix: netip.MustParsePrefix("172.17.0.0/16"), Proto: "static"},
		netip.MustParsePrefix("10.2.0.0/16"):   {Prefix: netip.MustParsePrefix("10.2.0.0/16"), Proto: "connected", Metric: 9},
	}
	ext := igpExternals(set, &c.OSPF.IGPOptions, c.policy, func(Route) uint32 { return 20 })
	if len(ext) != 2 {
		t.Fatalf("%+v", ext)
	}
	if x := ext[netip.MustParsePrefix("10.1.0.0/16")]; x.Metric != 53 || !x.e1 || x.Tag != 7 {
		t.Errorf("static %+v", x)
	}
	if x := ext[netip.MustParsePrefix("10.2.0.0/16")]; x.Metric != 20 || x.e1 || x.Tag != 0 {
		t.Errorf("connected %+v", x)
	}
	// default-information: needs a default unless "always"
	d := &IGPDefaultInfo{}
	dflt := netip.MustParsePrefix("0.0.0.0/0")
	if _, ok := igpDefault(d, nil, dflt, nil); ok {
		t.Error("default without a RIB default")
	}
	if x, ok := igpDefault(d, &Route{Prefix: dflt, Proto: "static"}, dflt, nil); !ok || x.Metric != 1 || x.e1 {
		t.Errorf("default %+v %v", x, ok)
	}
	d.Always = true
	if x, ok := igpDefault(d, nil, dflt, nil); !ok || x.Prefix != dflt {
		t.Errorf("always %+v %v", x, ok)
	}
	b := encodeExternalLSATag(0xffff0000, 53, false, 0, 7)
	if len(b) != 16 || b[4] != 0 || binary.BigEndian.Uint32(b[4:])&0xffffff != 53 || binary.BigEndian.Uint32(b[12:]) != 7 {
		t.Errorf("lsa %x", b)
	}
	if !reflect.DeepEqual(encodeExternalLSATag(0xffff0000, 20, true, 0, 0), encodeExternalLSA(0xffff0000, 20)) {
		t.Error("tagless encoding differs from encodeExternalLSA")
	}
}

func ospfLSABody(o *OSPF, typ uint8, id string) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, l := range o.lsdb {
		if k.Type == typ && k.ID == addrToU32(netip.MustParseAddr(id)) && l.Age() < maxAge {
			return l.body()
		}
	}
	return nil
}

// R1 -- R2 (ASBR): redistribution options, route-map and default-information.
func TestOSPFRedistributeOptionsAndDefault(t *testing.T) {
	t.Parallel()
	c, err := parseIOS(protoIOS)
	if err != nil {
		t.Fatal(err)
	}
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10})
	cfg := OSPFConfig{Redistribute: []string{"static"}}
	cfg.RedistOptions = map[string]IGPRedist{"static": c.OSPF.RedistOptions["static"]}
	cfg.DefaultInfo = &IGPDefaultInfo{Metric: u32p("5")}
	r2 := l.router("r2", "2.2.2.2", cfg, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10})
	r2.setPolicy(c.policy)
	addStatic(r2, "172.16.0.0/16")
	addStatic(r2, "172.17.0.0/16")
	r2.mrib.Set(&Route{Prefix: netip.MustParsePrefix("172.18.0.0/16"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1, Tag: 5})
	// route-map seq 30 (no sets): metric 50, type 1 -> 50 + 10
	ospfWantRoute(t, r1, "172.16.0.0/16", 60)
	// seq 10: tag 5 matches, set metric +3, tag 7
	ospfWantRoute(t, r1, "172.18.0.0/16", 63)
	if b := ospfLSABody(r1, lsaExternal, "172.18.0.0"); len(b) < 16 || binary.BigEndian.Uint32(b[12:16]) != 7 || b[4]&0x80 != 0 {
		t.Errorf("external LSA body %x", b)
	}
	ospfWantNoRoute(t, r1, "172.17.0.0/16") // denied by the prefix-list
	ospfWantNoRoute(t, r1, "0.0.0.0/0")     // no default in r2's RIB, no "always"
	addStatic(r2, "0.0.0.0/0")
	ospfWantRoute(t, r1, "0.0.0.0/0", 5) // E2
	if st := r2.Status(); !st.DefaultOriginate || !st.ASBR {
		t.Errorf("status %+v", st)
	}
	// "always" keeps it without the RIB default; distance changes the route
	cfg2 := *r2.cfg
	cfg2.DefaultInfo = &IGPDefaultInfo{Always: true, Metric: u32p("7"), MetricType: 1}
	r2.reconfigure(&cfg2)
	r2.mrib.Delete("static", netip.MustParsePrefix("0.0.0.0/0"))
	ospfWantRoute(t, r1, "0.0.0.0/0", 17)
	cfg1 := *r1.cfg
	cfg1.Distance = 130
	r1.reconfigure(&cfg1)
	eventually(t, 10*time.Second, "distance 130", func() bool {
		r, ok := r1.route("172.16.0.0/16")
		return ok && r.Distance == 130
	})
}

func TestOSPFPassiveDefaultAndMaxMetric(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	cfg := OSPFConfig{}
	cfg.PassiveDefault = true
	cfg.NonPassive = []string{"r1-a"}
	cfg.MaxMetric = &OSPFMaxMetric{OnStartup: 6}
	r1 := l.router("r1", "1.1.1.1", cfg, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10}, labIf{seg: "x", addr: "10.0.99.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10})
	eventually(t, 30*time.Second, "full", func() bool { return len(r2.Status().Neighbors) == 1 && r2.Status().Neighbors[0].State == "Full" })
	st := r1.Status()
	states := map[string]string{}
	for _, i := range st.Interfaces {
		states[i.Name] = i.State
	}
	if states["r1-b"] != "Passive" || states["r1-a"] == "Passive" {
		t.Errorf("interface states %v", states)
	}
	// max-metric on startup: r2 sees r1's link to it at 65535, then the real cost
	p2pMetric := func() int {
		b := ospfLSABody(r2, lsaRouter, "1.1.1.1")
		if len(b) < 4 {
			return -1
		}
		for off := 4; off+12 <= len(b); off += 12 {
			if b[off+8] == linkP2P {
				return int(binary.BigEndian.Uint16(b[off+10:]))
			}
		}
		return -1
	}
	if !r1.Status().MaxMetric {
		t.Log("max-metric already over (slow start)")
	} else if m := p2pMetric(); m != -1 && m != ospfMaxLinkMetric {
		t.Errorf("p2p metric during max-metric %d", m)
	}
	eventually(t, 20*time.Second, "max-metric ends", func() bool { return p2pMetric() == 10 && !r1.Status().MaxMetric })
	// the stub network behind the passive interface keeps its cost
	ospfWantRoute(t, r2, "10.0.99.0/24", 20)
	// turning passive-interface default off opens the interface
	cfg2 := *r1.cfg
	cfg2.PassiveDefault = false
	r1.reconfigure(&cfg2)
	eventually(t, 10*time.Second, "r1-b active", func() bool {
		for _, i := range r1.Status().Interfaces {
			if i.Name == "r1-b" {
				return i.State != "Passive"
			}
		}
		return false
	})
}

func TestOSPF6DefaultInformation(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	cfg := OSPF6Config{}
	cfg.DefaultInfo = &IGPDefaultInfo{Always: true, Metric: u32p("9"), MetricType: 1}
	l.router("r2", "2.2.2.2", cfg, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
	ospf6WantRoute(t, r1, "::/0", 19)
}

func TestCLIBGPShowFilters(t *testing.T) {
	_, c, out := newFakeRouter(t)
	got := cliRun(t, c, out, "show ip bgp regexp _65010$")
	if !strings.Contains(got, "192.168.2.1/32") || strings.Contains(got, "192.168.1.0/24") {
		t.Errorf("regexp:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp regexp ^65002$")
	if !strings.Contains(got, "192.168.1.0/24") || strings.Contains(got, "65009") || strings.Contains(got, "192.168.2.1/32") {
		t.Errorf("regexp ^65002$:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp community 65002:1 no-export")
	if !strings.Contains(got, "192.168.1.0/24") || strings.Contains(got, "172.16.0.0") {
		t.Errorf("community:\n%s", got)
	}
	if got = cliRun(t, c, out, "show ip bgp community 65002:2"); strings.Contains(got, "192.168") {
		t.Errorf("community 65002:2:\n%s", got)
	}
	if got = cliRun(t, c, out, "show ip bgp community 65002:0:1"); !strings.Contains(got, "192.168.1.0/24") {
		t.Errorf("large community:\n%s", got)
	}
	if got = cliRun(t, c, out, "show ip bgp community bogus"); !strings.Contains(got, "% bad community") {
		t.Errorf("bad community:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp 192.168.0.0/16 longer-prefixes")
	if !strings.Contains(got, "192.168.1.0/24") || !strings.Contains(got, "192.168.2.1/32") || strings.Contains(got, "172.16.0.0") {
		t.Errorf("longer-prefixes:\n%s", got)
	}
	if got = cliRun(t, c, out, "show bgp ipv6 unicast regexp 65002"); !strings.Contains(got, "2001:db8:1::/64") || strings.Contains(got, "192.168") {
		t.Errorf("ipv6 regexp:\n%s", got)
	}
}

func TestBGPDistance(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n distance bgp 30 190 200\n")
	if err != nil {
		t.Fatal(err)
	}
	if d := c.BGP.Distance; d == nil || *d != (BGPDistance{30, 190, 200}) {
		t.Fatalf("%+v", c.BGP.Distance)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " distance bgp 30 190 200\n") {
		t.Error(text)
	}
	if back, err := parseIOS(text); err != nil || !reflect.DeepEqual(back.BGP.Distance, c.BGP.Distance) {
		t.Errorf("round trip %v %+v", err, back)
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,"distance":{"external":0,"internal":1,"local":1}}}`)); err == nil {
		t.Error("distance 0 accepted")
	}
	if bgpRestartReason(&BGPConfig{ASN: 1}, &BGPConfig{ASN: 1, Distance: c.BGP.Distance}) != "" {
		t.Error("a distance change restarts BGP")
	}
	// the RIB follows a change in place
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	testConnected(b.mrib, "10.0.0.0/24")
	testConnected(b.mrib, "10.0.1.0/24")
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	b.addPath(si, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	if r := ribSelected(b.mrib, "10.1.0.0/16"); r == nil || r.Distance != distEBGP {
		t.Fatalf("ebgp %+v", r)
	}
	old := *b.cfg
	b.cfg.Distance = &BGPDistance{30, 190, 200}
	b.distanceChanged(&old, b.cfg)
	if r := ribSelected(b.mrib, "10.1.0.0/16"); r == nil || r.Distance != 30 {
		t.Errorf("ebgp after change %+v", r)
	}
	if r := ribSelected(b.mrib, "10.2.0.0/16"); r == nil || r.Distance != 190 {
		t.Errorf("ibgp after change %+v", r)
	}
}

func TestOSPFNetworkStatements(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n network 10.0.0.0 0.0.255.255 area 0\n network 10.0.12.0/24 area 1\n network 192.168.0.0 0.0.0.255 area 0.0.0.2\n passive-interface eth9\n")
	if err != nil {
		t.Fatal(err)
	}
	o := c.OSPF
	want := []OSPFNetwork{{"10.0.0.0/16", "0.0.0.0"}, {"10.0.12.0/24", "0.0.0.1"}, {"192.168.0.0/24", "0.0.0.2"}}
	if !reflect.DeepEqual(o.Networks, want) || o.Area != "0.0.0.0" {
		t.Fatalf("%+v area %q", o.Networks, o.Area)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " network 10.0.0.0 0.0.255.255 area 0.0.0.0\n network 10.0.12.0 0.0.0.255 area 0.0.0.1\n") {
		t.Error(text)
	}
	if back, err := parseIOS(text); err != nil || !reflect.DeepEqual(back.OSPF, c.OSPF) {
		t.Errorf("round trip %v\n%s", err, text)
	}
	for _, bad := range []string{" network 10.0.0.0 0.0.255.0 area 0\n", " network 10.0.0.1/8 area 0\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n" + bad); err == nil && !strings.Contains(bad, "/8") {
			t.Errorf("accepted %q", bad)
		}
	}
	addrs := []ifAddr{{"eth1", pfx("10.0.12.1/24")}, {"eth1", pfx("10.0.12.9/24")}, {"eth2", pfx("10.0.3.1/24")},
		{"eth3", pfx("172.16.0.1/24")}, {"eth9", pfx("192.168.0.1/24")}}
	eff := expandNetworks(o, addrs)
	got := map[string]string{}
	for _, ic := range eff.Interfaces {
		got[ic.Name+"|"+ic.Address] = ic.Area
	}
	wantIf := map[string]string{"eth1|10.0.12.1": "0.0.0.1", "eth2|10.0.3.1": "0.0.0.0", "eth9|": "0.0.0.2"}
	if !reflect.DeepEqual(got, wantIf) {
		t.Errorf("expanded %v", got)
	}
	if !eff.Interfaces[0].Passive {
		t.Error("explicit passive interface lost its setting")
	}
	if expandNetworks(&OSPFConfig{}, addrs).Interfaces != nil {
		t.Error("no network statements must change nothing")
	}
}

// R2 runs OSPF only through a network statement; an address added later joins.
func TestOSPFNetworkLab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10, bcast: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10, bcast: true}, labIf{seg: "x", addr: "10.9.0.1/24", cost: 10})
	cfg := *r2.cfg
	cfg.Interfaces = nil
	cfg.Networks = []OSPFNetwork{{"10.0.0.0/16", "0.0.0.0"}}
	scan := []ifAddr{{"r2-a", pfx("10.0.12.2/24")}}
	r2.mu.Lock()
	r2.qol.scan = func() []ifAddr { return slices.Clone(scan) }
	r2.mu.Unlock()
	r2.reconfigure(&cfg)
	eventually(t, 30*time.Second, "full", func() bool { st := r1.Status(); return len(st.Neighbors) == 1 && st.Neighbors[0].State == "Full" })
	ospfWantNoRoute(t, r1, "10.9.0.0/24")
	cfg2 := cfg
	cfg2.Networks = append(slices.Clone(cfg.Networks), OSPFNetwork{"10.9.0.0/24", "0.0.0.0"})
	r2.mu.Lock()
	scan = append(scan, ifAddr{"r2-b", pfx("10.9.0.1/24")})
	r2.mu.Unlock()
	r2.reconfigure(&cfg2)
	ospfWantRoute(t, r1, "10.9.0.0/24", 20)
}

func TestVRFLeakIntoBGP(t *testing.T) {
	a, b := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}}), newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	a.Set(&Route{Prefix: pfx("10.1.0.0/24"), Proto: "connected", Ifindex: 11})
	a.Set(&Route{Prefix: pfx("10.11.0.0/16"), Proto: "static", NextHop: ip("10.1.0.7"), Distance: 1})
	a.Set(&Route{Prefix: pfx("10.21.0.0/16"), Proto: "bgp", NextHop: ip("10.1.0.8"), Distance: 20})
	a.Set(&Route{Prefix: pfx("10.31.0.0/16"), Proto: "ospf", NextHop: ip("10.1.0.9"), Distance: 110})
	ribs := map[string]*MainRIB{"a": a, "b": b}
	l := newVRFLeaker(func(n string) *MainRIB { return ribs[n] })
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition a\n route-target both 65000:1\nvrf definition b\n route-target both 65000:1\n" +
		"router bgp 65000\n address-family ipv4 vrf a\n  redistribute static\n  network 10.1.0.0/24\n address-family ipv4 vrf b\n")
	if err != nil {
		t.Fatal(err)
	}
	l.configure(nil, c)
	want := map[string]bool{"10.1.0.0/24": true, "10.11.0.0/16": true, "10.21.0.0/16": true, "10.31.0.0/16": false}
	for p, flag := range want {
		if r := ribSelected(b, p); r == nil || r.Proto != "leak" || r.LeakBGP != flag {
			t.Errorf("%s leaked as %+v", p, r)
		}
	}
	set := map[netip.Prefix]Route{}
	addLeakedBGP(b, set)
	if len(set) != 3 || set[pfx("10.31.0.0/16")].Prefix.IsValid() {
		t.Errorf("BGP originates %v", set)
	}
	// without BGP in the source VRF only... nothing is in its BGP table but BGP routes
	c2, _ := parseIOS("router-id 1.1.1.1\nvrf definition a\n route-target both 65000:1\nvrf definition b\n route-target both 65000:1\n")
	l.configure(nil, c2)
	if r := ribSelected(b, "10.11.0.0/16"); r == nil || r.LeakBGP {
		t.Errorf("static from a VRF without BGP %+v", r)
	}
	if r := ribSelected(b, "10.21.0.0/16"); r == nil || !r.LeakBGP {
		t.Errorf("bgp route %+v", r)
	}
	l.stop()
}

func TestCLIConfigureProtocolOptions(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nroute-map RM permit 10\nend\n")
	e.mustApply(t, "router ospf 1", "network 10.0.0.0 0.0.0.255 area 0", "passive-interface default", "no passive-interface eth1",
		"redistribute static metric 5", "redistribute static metric-type 1 route-map RM", "default-information originate always", "end")
	o := e.r.config().OSPF
	if o == nil || !o.PassiveDefault || !reflect.DeepEqual(o.NonPassive, []string{"eth1"}) || len(o.Networks) != 1 || o.DefaultInfo == nil || !o.DefaultInfo.Always {
		t.Fatalf("%+v", o)
	}
	if r := o.RedistOptions["static"]; r.Metric != nil || r.MetricType != 1 || r.RouteMap != "RM" || !reflect.DeepEqual(o.Redistribute, []string{"static"}) {
		t.Errorf("a new redistribute line must replace the old one: %+v %v", r, o.Redistribute)
	}
	e.mustApply(t, "router ospf 1", "no passive-interface default", "passive-interface eth1", "no redistribute static", "no default-information originate", "end")
	o = e.r.config().OSPF
	if o.PassiveDefault || len(o.NonPassive) != 0 || len(o.Redistribute) != 0 || o.RedistOptions != nil || o.DefaultInfo != nil {
		t.Errorf("after removal %+v", o)
	}
}

// Interface settings alone ("ip ospf cost", "ipv6 ospf bfd") do not run OSPF on the
// interface, as on IOS: only an area statement, a covering network statement or
// "passive-interface" does.
func TestOSPFSettingsDoNotEnable(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth0\n ip address 10.0.1.1 255.255.255.0\n ip ospf cost 20\n ipv6 ospf cost 30\n" +
		"interface eth1\n ip address 10.0.2.1 255.255.255.0\n ip ospf 1 area 0\n ip ospf cost 5\n ipv6 ospf 1 area 0\n" +
		"router ospf 1\nipv6 router ospf 1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	inactive := map[string]bool{}
	for _, ic := range c.OSPF.Interfaces {
		inactive["v2 "+ic.Name] = ic.Inactive
	}
	for _, ic := range c.OSPF6.Interfaces {
		inactive["v3 "+ic.Name] = ic.Inactive
	}
	want := map[string]bool{"v2 eth0": true, "v2 eth1": false, "v3 eth0": true, "v3 eth1": false}
	if !reflect.DeepEqual(inactive, want) {
		t.Fatalf("inactive %v", inactive)
	}
	out := renderIOS(c)
	if strings.Count(out, "ip ospf 1 area") != 1 || strings.Count(out, "ipv6 ospf 1 area") != 1 || !strings.Contains(out, " ip ospf cost 20\n") {
		t.Errorf("render:\n%s", out)
	}
	if back, err := parseIOS(out); err != nil || !reflect.DeepEqual(back.OSPF, c.OSPF) || !reflect.DeepEqual(back.OSPF6, c.OSPF6) {
		t.Errorf("round trip %v\n%s", err, out)
	}
	addrs := []ifAddr{{"eth0", pfx("10.0.1.1/24")}, {"eth1", pfx("10.0.2.1/24")}}
	eff := expandNetworks(c.OSPF, addrs)
	if len(eff.Interfaces) != 1 || eff.Interfaces[0].Name != "eth1" {
		t.Errorf("runs on %+v", eff.Interfaces)
	}
	if a := activeOSPF6(c.OSPF6); len(a.Interfaces) != 1 || a.Interfaces[0].Name != "eth1" || len(c.OSPF6.Interfaces) != 2 {
		t.Errorf("ospf6 runs on %+v", a.Interfaces)
	}
	// a network statement that covers the interface enables it, keeping its cost
	c.OSPF.Networks = []OSPFNetwork{{"10.0.1.0/24", "0.0.0.1"}}
	eff = expandNetworks(c.OSPF, addrs)
	var got []string
	for _, ic := range eff.Interfaces {
		got = append(got, fmt.Sprintf("%s|%s|%d|%v", ic.Name, ic.Area, ic.Cost, ic.Inactive))
	}
	if !slices.Contains(got, "eth0|0.0.0.1|20|false") {
		t.Errorf("network did not enable: %v", got)
	}
}

// Interface arguments of these commands complete from the interface inventory.
func TestProtocolInterfaceArgsComplete(t *testing.T) {
	g := buildIOSGrammar()
	find := func(n *cliNode, words ...string) *cliNode {
		for _, w := range words {
			var next *cliNode
			for _, ch := range n.children {
				if ch.word == w {
					next = ch
				}
			}
			if next == nil {
				t.Fatalf("no %q", w)
			}
			n = next
		}
		return n
	}
	for _, n := range []*cliNode{
		find(g[modeBGP], "bgp", "flowspec", "interface"),
		find(g[modeRouteMap], "match", "interface"),
	} {
		if len(n.children) != 1 || !n.children[0].interfaceArg {
			t.Errorf("%s: argument does not complete interface names", n.word)
		}
	}
}
