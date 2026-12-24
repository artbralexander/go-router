package main

// The options of ospf6_opts.go, ospf6_ifopts.go and ospf_redistopts.go.

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const ospf6OptsLists = `!
ip prefix-list V4 seq 5 permit 10.0.0.0/8 le 32
ipv6 prefix-list V6 seq 5 permit 2001:db8::/32 le 128
ipv6 prefix-list OTHER seq 5 permit 2001:db8:a::/48 le 128
!
key chain KC
 key 1
  key-string chainkey1
  cryptographic-algorithm hmac-sha-256
!
`

const ospf6OptsRouter = `default-metric 77
distribute-list prefix-list V6 in
distribute-list prefix-list OTHER in eth0
distribute-list prefix-list V6 out
distribute-list prefix-list OTHER out static
log-adjacency-changes
summary-prefix 2001:db8:a::/48 tag 5
summary-prefix 2001:db8:b::/48 not-advertise
summary-prefix 2001:db8:c::/48
discard-route internal 200
no discard-route external
prefix-suppression
redistribute static
area 0.0.0.1 nssa no-summary no-redistribution no-default-information default-information-originate metric 9 metric-type 2
area 0.0.0.1 nssa translate type7 always
area 0.0.0.1 nssa translate type7 suppress-fa
area 0.0.0.1 nssa range 2001:db8:d::/48 cost 4
area 0.0.0.1 filter-list prefix V6 in
area 0.0.0.1 filter-list prefix OTHER out
`

func indentLines(s, by string) string {
	return by + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n"+by) + "\n"
}

// wantOwnLines checks that the text shown again has every line that was typed, and that
// reading it gives the same configuration.
func wantOwnLines(t *testing.T, text string) *Config {
	t.Helper()
	c := mustParse(t, text)
	out := renderIOS(c)
	have := strings.Split(out, "\n")
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" && !slices.Contains(have, l) {
			t.Errorf("line not shown again: %q", l)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
	if again := mustParse(t, out); marshal(again) != marshal(c) {
		t.Errorf("the text shown reads as another configuration:\n%s", out)
	}
	return c
}

func TestOSPF6OptionsRoundTrip(t *testing.T) {
	ifc := `interface eth0
 ipv6 address 2001:db8:1::1/64
 ipv6 ospf 1 area 0.0.0.0
 ipv6 ospf network point-to-multipoint non-broadcast
 ipv6 ospf retransmit-interval 7
 ipv6 ospf transmit-delay 3
 ipv6 ospf database-filter all out
 ipv6 ospf prefix-suppression disable
 ipv6 ospf neighbor fe80::2 priority 3 poll-interval 60 cost 12
 ipv6 ospf neighbor fe80::3
 ipv6 ospf authentication key-chain KC
!
`
	c := wantOwnLines(t, "router-id 192.0.2.1\n!\n"+ifc+"ipv6 router ospf 1\n"+indentLines(ospf6OptsRouter, " ")+ospf6OptsLists)
	o := c.OSPF6
	if o == nil || *o.DefaultMetric != 77 || len(o.Summaries) != 3 || !o.Discard.NoExternal || o.LogAdjacency != ospfLogBrief || o.Distribute.In["eth0"] != "OTHER" {
		t.Fatalf("model: %s", marshal(o))
	}
	if n := o.Interfaces[0].Neighbors; len(n) != 2 || n[0].Cost != 12 || n[0].PollInterval != 60 {
		t.Errorf("neighbors %+v", n)
	}
}

func TestOSPFv3OptionsRoundTripAndResolve(t *testing.T) {
	v4 := strings.NewReplacer("prefix-list V6", "prefix-list V4", "prefix V6", "prefix V4", "prefix-list OTHER", "prefix-list V4", "prefix OTHER", "prefix V4",
		"2001:db8:a::/48", "10.10.0.0 255.255.0.0", "2001:db8:b::/48", "10.11.0.0 255.255.0.0", "2001:db8:c::/48", "10.12.0.0 255.255.0.0",
		"2001:db8:d::/48", "10.13.0.0 255.255.0.0").Replace(ospf6OptsRouter)
	text := `router-id 192.0.2.1
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ospfv3 retransmit-interval 7
 ospfv3 network non-broadcast
 ospfv3 neighbor fe80::2 priority 3
 ospfv3 1 transmit-delay 3
 ospfv3 1 prefix-suppression disable
 ospfv3 1 ipv4 area 0.0.0.1
 ospfv3 1 ipv4 network point-to-multipoint
 ospfv3 1 ipv4 retransmit-interval 9
 ospfv3 1 ipv4 neighbor fe80::2 cost 5
 ospfv3 1 ipv4 neighbor fe80::3
 ospfv3 1 ipv6 area 0.0.0.1
 ospfv3 1 ipv6 authentication null
!
router ospfv3 1
 log-adjacency-changes detail
 prefix-suppression
 area 0.0.0.1 nssa no-redistribution
 area 0.0.0.1 authentication key-chain KC
 address-family ipv4 unicast
` + indentLines(v4, "  ") + ` exit-address-family
 address-family ipv6 unicast
` + indentLines(ospf6OptsRouter, "  ") + ` exit-address-family
` + ospf6OptsLists
	c := wantOwnLines(t, text)
	a, b := c.ospf6In("", true), c.ospf6In("", false)
	i := a.Interfaces[0]
	if i.Network != ospfNetP2MP || i.RetransmitInterval != 9 || i.TransmitDelay != 3 || i.PrefixSuppression == nil || *i.PrefixSuppression ||
		len(i.Neighbors) != 2 || i.Neighbors[0].Cost != 5 || i.Auth == nil || i.Auth.KeyChain != "KC" {
		t.Errorf("ipv4 interface: %s", marshal(i))
	}
	if j := b.Interfaces[0]; j.Network != ospfNetNBMA || j.RetransmitInterval != 7 || j.Auth != nil || len(j.Neighbors) != 1 {
		t.Errorf("ipv6 interface: %s", marshal(j))
	}
	if len(a.Summaries) != 3 || a.Summaries[0].Prefix != "10.10.0.0/16" || a.LogAdjacency != ospfLogBrief || !a.PrefixSuppression || a.Areas[0].NSSA.Ranges[0].Prefix != "10.13.0.0/16" {
		t.Errorf("ipv4 instance: %s", marshal(a))
	}
}

// What cannot work is refused with a reason.
func TestOSPF6OptionsRefused(t *testing.T) {
	for line, want := range map[string]string{
		"distribute-list prefix-list V4 in":    `ipv6 prefix-list "V4" is not defined`,
		"distribute-list prefix-list NONE in":  `prefix-list "NONE" is not defined`,
		"area 1 filter-list prefix NONE in":    `prefix-list "NONE" is not defined`,
		"summary-prefix 10.0.0.0 255.0.0.0":    "takes a prefix as prefix/length",
		"area 1 nssa range 10.0.0.0 255.0.0.0": "takes a prefix as prefix/length",
		"summary-prefix ::/0":                  "is not an ipv6 prefix",
	} {
		_, err := parseIOS("router-id 192.0.2.1\nipv6 router ospf 1\n " + line + "\n" + ospf6OptsLists)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", line, err, want)
		}
	}
	_, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n ipv6 ospf 1 area 0\n ipv6 ospf neighbor 2001:db8::1\n")
	if err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Errorf("global neighbor address: %v", err)
	}
}

func TestOSPFRedistOptionsV2(t *testing.T) {
	c := wantOwnLines(t, `router-id 192.0.2.1
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
!
router ospf 1
 default-metric 33
 distribute-list prefix V4 in
 distribute-list prefix V4 out static
 no log-adjacency-changes
 redistribute static
 network 10.0.0.0 0.0.0.255 area 0.0.0.0
`+ospf6OptsLists)
	if o := c.OSPF; *o.DefaultMetric != 33 || o.Distribute.Out["static"] != "V4" || o.LogAdjacency != ospfLogOff {
		t.Errorf("%s", marshal(o.IGPOptions))
	}
}

func testPrefixPolicy(t *testing.T, lists map[string][]string) *routePolicy {
	t.Helper()
	pc := &PolicyConfig{PrefixLists: map[string][]PrefixListEntry{}, PrefixLists6: map[string][]PrefixListEntry{}}
	for n, ps := range lists {
		for k, p := range ps {
			l, le := pc.PrefixLists6, 128
			if !strings.Contains(p, ":") {
				l, le = pc.PrefixLists, 32
			}
			l[n] = append(l[n], PrefixListEntry{Seq: 5 * (k + 1), Action: "permit", Prefix: p, LE: le})
		}
	}
	p, err := compilePolicy(pc, 65000)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOSPFDistributeLists(t *testing.T) {
	pol := testPrefixPolicy(t, map[string][]string{"A": {"10.0.0.0/8"}, "B": {"10.1.0.0/16"}})
	five := uint32(5)
	o := &IGPOptions{DefaultMetric: &five, Distribute: &OSPFDistribute{Out: map[string]string{"": "A", "static": "B"}, In: map[string]string{"": "A", "eth1": "B"}}}
	set := map[netip.Prefix]Route{}
	for p, proto := range map[string]string{"10.1.1.0/24": "static", "10.2.0.0/24": "static", "10.3.0.0/24": "connected", "192.0.2.0/24": "connected"} {
		set[pfx(p)] = Route{Prefix: pfx(p), Proto: proto, Metric: 99}
	}
	ext := igpExternals(set, o, pol, func(r Route) uint32 { return r.Metric })
	if len(ext) != 2 || ext[pfx("10.1.1.0/24")].Metric != 5 || ext[pfx("10.3.0.0/24")].Metric != 5 {
		t.Errorf("externals %v", ext)
	}
	hop := func(i int) PathNH { return PathNH{Addr: ip(fmt.Sprintf("192.0.2.%d", i)), Ifindex: i} }
	routes := map[netip.Prefix]*Route{}
	add := func(p, typ string, h ...PathNH) {
		routes[pfx(p)] = &Route{Prefix: pfx(p), Type: typ, NextHop: h[0].Addr, Ifindex: h[0].Ifindex, Alt: h[1:]}
	}
	add("10.1.0.0/24", "", hop(1), hop(2))
	add("10.2.0.0/24", "", hop(1), hop(2)) // eth1 may not carry it
	add("10.4.0.0/24", "", hop(1))
	add("198.51.100.0/24", "", hop(2))
	add("203.0.113.0/24", "blackhole", PathNH{})
	o.distributeIn(routes, pol, func(i int) string { return fmt.Sprint("eth", i) })
	if len(routes) != 3 || len(routes[pfx("10.1.0.0/24")].Alt) != 1 || routes[pfx("203.0.113.0/24")] == nil {
		t.Errorf("routes %v", routes)
	}
	if r := routes[pfx("10.2.0.0/24")]; r == nil || r.Ifindex != 2 || len(r.Alt) != 0 {
		t.Errorf("10.2.0.0/24: %+v", r)
	}
}

func TestOSPFAdjacencyLogLevel(t *testing.T) {
	for v, want := range map[string][2]slog.Level{"": {slog.LevelInfo, slog.LevelInfo}, ospfLogDetail: {slog.LevelInfo, slog.LevelInfo},
		ospfLogBrief: {slog.LevelDebug, slog.LevelInfo}, ospfLogOff: {slog.LevelDebug, slog.LevelDebug}} {
		o := &IGPOptions{LogAdjacency: v}
		if got := [2]slog.Level{o.adjLog(nbrInit, nbrTwoWay), o.adjLog(nbrLoading, nbrFull)}; got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func reconf6(o *OSPF6, f func(c *OSPF6Config)) {
	o.mu.Lock()
	c := *o.cfg
	c.Areas = slices.Clone(c.Areas)
	c.Interfaces = slices.Clone(c.Interfaces)
	o.mu.Unlock()
	f(&c)
	o.reconfigure(&c)
}

func noRoute6(t *testing.T, o *OSPF6, p string) {
	t.Helper()
	eventually(t, 30*time.Second, "no route "+p, func() bool { _, ok := o.route(p); return !ok })
}

// Summaries, filters and NSSA options, each changed on the running routers without losing
// an adjacency.
func TestOSPF6AreaOptionsLive(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := nssaNet(t, nssa1, nssa1)
	pol := testPrefixPolicy(t, map[string][]string{"NOT1": {"2001:db8:12::/48", "2001:db8:aa::/48"}, "ONLY23": {"2001:db8:23::/48"}})
	for _, o := range []*OSPF6{r1, r2, r3} {
		o.setPolicy(pol)
	}
	eventually(t, 30*time.Second, "adjacencies", func() bool { return ospf6Full(r3) == 1 && ospf6Full(r1) == 1 && ospf6Full(r2) == 2 })
	for _, p := range []string{"2001:db8:aa:1::/64", "2001:db8:aa:2::/64"} {
		addExternal(r1, p)
		ospf6WantRoute(t, r3, p, 0)
	}
	r2.mu.Lock()
	nbr := r2.ifaces[0].nbrs[0x01010101]
	r2.mu.Unlock()

	// the border router summarizes what it translates: metric 55 of type 2, plus one
	reconf6(r2, func(c *OSPF6Config) {
		c.Areas[0].NSSA = &OSPFNSSAConf{Ranges: []OSPFRange{{Prefix: "2001:db8:aa::/48"}}}
	})
	ospf6WantRoute(t, r3, "2001:db8:aa::/48", 56)
	noRoute6(t, r3, "2001:db8:aa:1::/64")
	if r := ospf6WantRoute(t, r2, "2001:db8:aa::/48", 0); r.Type != "blackhole" || r.Distance != 254 {
		t.Errorf("discard route %+v", r)
	}
	if s := r2.Status().Summaries; len(s) != 1 || s[0].Translated != 2 || s[0].Metric != 56 {
		t.Errorf("summaries %+v", s)
	}
	// without translation the backbone has nothing
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].NSSA = &OSPFNSSAConf{Translate: "never"} })
	noRoute6(t, r3, "2001:db8:aa::/48")
	noRoute6(t, r2, "2001:db8:aa::/48")
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].NSSA = nil })
	ospf6WantRoute(t, r3, "2001:db8:aa:1::/64", 55)

	// summary-prefix at the origin covers the type 7 LSAs too
	reconf6(r1, func(c *OSPF6Config) { c.Summaries = []OSPFSummaryAddr{{Prefix: "2001:db8:aa::/48", Tag: 9}} })
	if r := ospf6WantRoute(t, r3, "2001:db8:aa::/48", 55); r.Tag != 9 {
		t.Errorf("tag %d", r.Tag)
	}
	noRoute6(t, r3, "2001:db8:aa:2::/64")
	reconf6(r1, func(c *OSPF6Config) { c.Summaries = nil })
	ospf6WantRoute(t, r3, "2001:db8:aa:2::/64", 55)

	// filter lists on the border router, both directions
	ospf6WantRoute(t, r3, "2001:db8:1::1/128", 0)
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].FilterOut, c.Areas[0].FilterIn = "NOT1", "ONLY23" })
	noRoute6(t, r3, "2001:db8:1::1/128")
	noRoute6(t, r1, "2001:db8:3::3/128")
	ospf6WantRoute(t, r3, "2001:db8:12::/64", 0)
	ospf6WantRoute(t, r1, "2001:db8:23::/64", 0)

	// the default route into the NSSA
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].NSSA = &OSPFNSSAConf{DefaultMetric: 40, DefaultMetricType: 2} })
	ospf6WantRoute(t, r1, "::/0", 40)
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].NSSA = &OSPFNSSAConf{NoDefault: true} })
	noRoute6(t, r1, "::/0")

	// (the externals need the route to their forwarding address again)
	reconf6(r2, func(c *OSPF6Config) { c.Areas[0].FilterOut = "" })
	ospf6WantRoute(t, r3, "2001:db8:aa:1::/64", 55)
	// distribute-list in keeps a route out of the table of one router only
	reconf6(r3, func(c *OSPF6Config) { c.Distribute = &OSPFDistribute{In: map[string]string{"": "NOT1"}} })
	noRoute6(t, r3, "2001:db8:23::/64")
	ospf6WantRoute(t, r3, "2001:db8:aa:1::/64", 55)

	r2.mu.Lock()
	defer r2.mu.Unlock()
	if n := r2.ifaces[0].nbrs[0x01010101]; n != nbr || n.state != nbrFull {
		t.Error("an adjacency was lost on the way")
	}
}

// Prefix suppression hides the links and keeps the loopbacks, on a broadcast network too.
func TestOSPF6PrefixSuppression(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	hide := func(c OSPF6Config) OSPF6Config { c.PrefixSuppression = true; return c }
	r1 := l.router("r1", "1.1.1.1", hide(OSPF6Config{}), labIf6{seg: "lan", addr: "2001:db8:12::1/64", ll: "fe80::1", bcast: true})
	r2 := l.router("r2", "2.2.2.2", hide(OSPF6Config{}), labIf6{seg: "lan", addr: "2001:db8:12::2/64", ll: "fe80::2", bcast: true},
		labIf6{seg: "p", addr: "2001:db8:23::2/64", ll: "fe80::22"}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "p", addr: "2001:db8:23::3/64", ll: "fe80::23"})
	ospf6WantRoute(t, r3, "2001:db8:2::2/128", 10)
	eventually(t, 30*time.Second, "all adjacent", func() bool { return ospf6Full(r1) == 1 && ospf6Full(r2) == 2 })
	noRoute6(t, r3, "2001:db8:12::/64")
	on := false
	reconf6(r1, func(c *OSPF6Config) { c.Interfaces[0].PrefixSuppression = &on })
	reconf6(r2, func(c *OSPF6Config) { c.Interfaces[0].PrefixSuppression = &on })
	ospf6WantRoute(t, r3, "2001:db8:12::/64", 20)
	if st := r2.Status(); st.Interfaces[0].Suppressed || !st.Interfaces[1].Suppressed {
		t.Errorf("status %+v", st.Interfaces)
	}
}

// A hub and two spokes that only know the hub: the spokes learn each other's routes
// through it, and what one spoke floods reaches the other over the interface it came in.
func TestOSPF6PointToMultipoint(t *testing.T) {
	t.Parallel()
	for _, nb := range []bool{true, false} {
		t.Run(fmt.Sprint("non-broadcast=", nb), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			mk := func(n int, nbrs ...OSPF6NbrConf) *OSPF6 {
				s := fmt.Sprint(n)
				net := ospfNetP2MP
				if nb {
					net = ospfNetP2MPNB
				}
				return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{},
					labIf6{seg: "s", addr: "2001:db8:100::" + s + "/64", ll: "fe80::" + s, cost: 10, net: net, opts: OSPF6IfaceOpts{Neighbors: nbrs}},
					labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
			}
			hub := mk(1, OSPF6NbrConf{Address: "fe80::2", Cost: 30}, OSPF6NbrConf{Address: "fe80::3"})
			r2 := mk(2, OSPF6NbrConf{Address: "fe80::1"})
			r3 := mk(3, OSPF6NbrConf{Address: "fe80::1"})
			if !nb {
				eventually(t, 40*time.Second, "full mesh", func() bool { return ospf6Full(hub) == 2 && ospf6Full(r2) == 2 && ospf6Full(r3) == 2 })
				if r := ospf6WantRoute(t, r2, "2001:db8:3::1/128", 10); r.NextHop != ip("fe80::3") {
					t.Errorf("next hop %v", r.NextHop)
				}
				if r := ospf6WantRoute(t, hub, "2001:db8:2::1/128", 20); r.NextHop != ip("fe80::3") { // the neighbor's own cost is 30
					t.Errorf("next hop %v", r.NextHop)
				}
				return
			}
			eventually(t, 40*time.Second, "adjacencies", func() bool { return ospf6Full(hub) == 2 && ospf6Full(r2) == 1 && ospf6Full(r3) == 1 })
			if r := ospf6WantRoute(t, r2, "2001:db8:3::1/128", 20); r.NextHop != ip("fe80::1") {
				t.Errorf("spoke to spoke next hop %v", r.NextHop)
			}
			ospf6WantRoute(t, r3, "2001:db8:2::1/128", 40)
			ospf6WantRoute(t, r3, "2001:db8:100::2/128", 40) // its address, not the link's prefix
			if _, ok := r3.route("2001:db8:100::/64"); ok {
				t.Error("the prefix of a point-to-multipoint link was announced")
			}
			l.setAddr6("r2-b", netip.MustParsePrefix("2001:db8:22::1/128"))
			ospf6WantRoute(t, r3, "2001:db8:22::1/128", 40)
		})
	}
}

// The next hop of a route over a LAN is the neighbor's address, known from its hellos. The
// database can be complete before the first of them: SPF runs again when it comes.
func TestOSPF6NextHopHeardLate(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	mk := func(s string) *OSPF6 {
		return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{}, labIf6{seg: "s", ll: "fe80::" + s, cost: 10, bcast: true},
			labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
	}
	r1, _ := mk("1"), mk("2")
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 10)
	time.Sleep(time.Second)
	r1.mu.Lock()
	for _, n := range r1.ifaces[0].nbrs {
		n.addr = netip.Addr{}
	}
	r1.spf()
	r1.mu.Unlock()
	if _, ok := r1.route("2001:db8:2::1/128"); ok {
		t.Fatal("a route without the neighbor's address")
	}
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 10)
}

// NBMA: the routers find each other by unicast and elect a designated router.
func TestOSPF6NonBroadcast(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	one, zero := 1, 0
	poll := func(as ...string) (o OSPF6IfaceOpts) {
		for _, a := range as {
			o.Neighbors = append(o.Neighbors, OSPF6NbrConf{Address: a, Priority: 1, PollInterval: 1})
		}
		return o
	}
	mk := func(n int, prio *int, o OSPF6IfaceOpts) *OSPF6 {
		s := fmt.Sprint(n)
		return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{},
			labIf6{seg: "s", addr: "2001:db8:100::" + s + "/64", ll: "fe80::" + s, cost: 10, net: ospfNetNBMA, prio: prio, opts: o},
			labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
	}
	r1, r2, r3 := mk(1, &one, poll("fe80::2", "fe80::3")), mk(2, &one, poll("fe80::1", "fe80::3")), mk(3, &zero, poll("fe80::1", "fe80::2"))
	t.Cleanup(func() {
		for _, o := range []*OSPF6{r1, r2, r3} {
			if st := o.Status(); t.Failed() {
				o.mu.Lock()
				t.Logf("%s: interface %+v\n  neighbors %+v", st.RouterID, st.Interfaces[0], st.Neighbors)
				for k, l := range o.lsdb {
					t.Logf("  LSA %+v seq %x age %d", k, l.Seq, l.Age())
				}
				for _, n := range o.ifaces[0].nbrs {
					t.Logf("  %s: state %d dr %x bdr %x master %v requests %d retransmissions %d", u32ToAddr(n.rid), n.state, n.dr, n.bdr, n.master, len(n.lsReq), len(n.rxmt))
				}
				o.mu.Unlock()
			}
		}
	})
	for _, x := range []struct {
		o *OSPF6
		p string
	}{{r1, "2001:db8:3::1/128"}, {r2, "2001:db8:1::1/128"}, {r3, "2001:db8:2::1/128"}} {
		ospf6WantRoute(t, x.o, x.p, 10)
	}
	if s := r3.Status().Interfaces[0]; s.State != "DROther" || s.Type != ospfNetNBMA {
		t.Errorf("r3: %+v", s)
	}
}

// Two routers with priority 0 on a non-broadcast link never send each other hellos, and still
// reach each other directly: the next hop is in the other one's link LSA.
func TestOSPF6NonBroadcastSpokes(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	mk := func(n, prio int, nbrs ...OSPF6NbrConf) *OSPF6 {
		s := fmt.Sprint(n)
		return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{},
			labIf6{seg: "s", addr: "2001:db8:100::" + s + "/64", ll: "fe80::" + s, cost: 10, net: ospfNetNBMA, prio: &prio, opts: OSPF6IfaceOpts{Neighbors: nbrs}},
			labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
	}
	mk(1, 1, OSPF6NbrConf{Address: "fe80::2", PollInterval: 1}, OSPF6NbrConf{Address: "fe80::3", PollInterval: 1})
	r2, r3 := mk(2, 0), mk(3, 0)
	if r := ospf6WantRoute(t, r2, "2001:db8:3::1/128", 10); r.NextHop != ip("fe80::3") {
		t.Errorf("next hop %v", r.NextHop)
	}
	if r := ospf6WantRoute(t, r3, "2001:db8:2::1/128", 10); r.NextHop != ip("fe80::2") {
		t.Errorf("next hop %v", r.NextHop)
	}
	if n := len(r2.Status().Neighbors); n != 1 {
		t.Errorf("a spoke has %d neighbors", n)
	}
}

// A neighbor that was silent while SPF ran, and is back with the same LSAs, brings its routes
// back: nothing else would run SPF again.
func TestOSPF6NeighborBackRunsSPF(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	mk := func(n int) *OSPF6 {
		s := fmt.Sprint(n)
		return l.router("r"+s, s+"."+s+"."+s+"."+s, OSPF6Config{},
			labIf6{seg: "s", addr: "2001:db8:100::" + s + "/64", ll: "fe80::" + s, cost: 10},
			labIf6{addr: "2001:db8:" + s + "::1/128", loop: true})
	}
	r1, _, _ := mk(1), mk(2), mk(3)
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 10)
	ospf6WantRoute(t, r1, "2001:db8:3::1/128", 10)
	r1.mu.Lock()
	for _, i := range r1.ifaces {
		for _, n := range i.nbrs {
			n.addr = netip.Addr{} // as if not heard yet
		}
	}
	for k := range r1.lsdb {
		if k.Type == lsa6Link {
			delete(r1.lsdb, k)
		}
	}
	r1.spf()
	n := len(r1.routes)
	r1.spfDirty = false
	r1.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d routes without neighbors", n)
	}
	ospf6WantRoute(t, r1, "2001:db8:2::1/128", 10)
	ospf6WantRoute(t, r1, "2001:db8:3::1/128", 10)
}

// ospf6 clear, and what show has of border routers, contents and silent neighbors.
func TestOSPF6ClearNeighborAndShow(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := nssaNet(t, nssa1, nssa1)
	eventually(t, 30*time.Second, "adjacencies", func() bool { return ospf6Full(r3) == 1 && ospf6Full(r1) == 1 && ospf6Full(r2) == 2 })
	addExternal(r3, "2001:db8:ee::/48")
	eventually(t, 30*time.Second, "border routers", func() bool {
		b1, b2 := r1.Status().BorderRouters, r2.Status().BorderRouters
		return len(b1) == 1 && b1[0].RouterID == "2.2.2.2" && b1[0].ABR && slices.ContainsFunc(b2, func(b OSPFBorderRouter) bool { return b.RouterID == "3.3.3.3" && b.ASBR })
	})
	st := r3.Status()
	r3.addLSAText(&st)
	seen := map[string]bool{}
	for _, l := range st.LSDB {
		if len(l.Text) < 2 {
			t.Errorf("%s has no contents", l.Type)
		}
		seen[l.Type] = true
	}
	if !seen["AS-External"] || !seen["Router"] || !seen["Link"] {
		t.Errorf("types %v", seen)
	}
	if n := r2.ClearNeighbors("9.9.9.9", ""); n != 0 {
		t.Errorf("cleared %d unknown neighbors", n)
	}
	if n := r2.ClearNeighbors("1.1.1.1", ""); n != 1 {
		t.Errorf("cleared %d", n)
	}
	if ospf6Full(r2) != 1 {
		t.Error("the other neighbor went too")
	}
	eventually(t, 30*time.Second, "back", func() bool { return ospf6Full(r2) == 2 })
}

// database-filter all out: the neighbor gets no LSA from us, we get its.
func TestOSPF6DatabaseFilter(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", opts: OSPF6IfaceOpts{DatabaseFilter: true}})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2"})
	eventually(t, 30*time.Second, "full", func() bool { return ospf6Full(r1) == 1 && ospf6Full(r2) == 1 })
	time.Sleep(2 * time.Second)
	r1.mu.Lock()
	got := r1.lsdb[lsa6Key{lsa6Router, 0, 0x02020202, 0}] != nil
	r1.mu.Unlock()
	r2.mu.Lock()
	leaked := r2.lsdb[lsa6Key{lsa6Router, 0, 0x01010101, 0}] != nil
	r2.mu.Unlock()
	if !got || leaked {
		t.Errorf("r1 has r2's LSA: %v; r2 has r1's: %v", got, leaked)
	}
}

// Translation options for every family of a process were read and then dropped: they did not
// make the area an NSSA. And a distribute-list for one interface or protocol is a line of its own.
func TestOSPFOptionLinesStay(t *testing.T) {
	for _, l := range []string{
		"router ospfv3 1\n area 0.0.0.1 nssa translate type7 always\n",
		"router ospf 1\n area 0.0.0.1 nssa translate type7 suppress-fa\n",
		"ipv6 router ospf 1\n area 0.0.0.1 nssa translate type7 never\n",
	} {
		out := renderIOS(mustParse(t, "router-id 192.0.2.1\n"+l))
		_, want, _ := strings.Cut(strings.TrimSpace(l), "\n")
		if !strings.Contains(out, want+"\n") || !strings.Contains(out, " area 0.0.0.1 nssa\n") {
			t.Errorf("%q is shown as\n%s", l, out)
		}
	}
}
