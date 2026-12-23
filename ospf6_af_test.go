package main

// OSPFv3 address families (RFC 5838) in the engine: ospf6_af.go.

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func ospf6v4() *OSPF6 {
	o, err := newOSPF6(&OSPF6Config{v4: true, v3: true, Area: "0.0.0.0"}, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		panic(err)
	}
	o.log = discardLogger()
	return o
}

// parseOSPF6v4 runs everything that reads an IPv4 instance's LSAs (TestParsersRejectRandomInput).
func parseOSPF6v4(b []byte) {
	o := ospf6v4()
	o.decodeExt(b)
	_, ps := decodeLink6LSA(b)
	o.familyPfxs(ps)
	_, _, _, ps = decodeIntraPfx6LSA(b)
	o.familyPfxs(ps)
	for _, t := range []uint16{lsa6Router, lsa6Network, lsa6InterPfx, lsa6InterRtr, lsa6External, lsa6NSSA, lsa6Link, lsa6IntraPfx, 0x1234} {
		o.lsaBody(&lsa6{lsa6Key: lsa6Key{Type: t}, raw: append(make([]byte, 20), b...)})
	}
}

// The bytes RFC 5838 describes, worked out by hand.
func TestOSPF6AFWireFormat(t *testing.T) {
	o := ospf6v4()
	hx := func(b []byte) string { return hex.EncodeToString(b) }
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n got %s\nwant %s", what, got, want)
		}
	}
	// options: AF (0x100), R (0x10), E (0x02); no V6 (0x01) in an IPv4 instance
	if got := o.options(); got != 0x000112 {
		t.Errorf("IPv4 options %06x", got)
	}
	v6 := &OSPF6{cfg: &OSPF6Config{}}
	if got := v6.options(); got != 0x000113 {
		t.Errorf("IPv6 options %06x", got)
	}
	// an IPv6 instance on one of the other families' instance IDs stays plain RFC 5340
	v6.cfg = &OSPF6Config{Interfaces: []OSPF6IfaceConf{{Name: "a", InstanceID: 64}}}
	if got := v6.options(); got != 0x000013 {
		t.Errorf("IPv6 options with instance 64: %06x", got)
	}
	// header: version 3, hello, length, router ID, area, checksum, instance 64, 0
	pkt := buildOSPF6(1, 0x01010101, 0, 64, encodeHello6(&ospf6Hello{IfaceID: 5, Priority: 1, Options: o.options(), HelloInt: 10, DeadInt: 40}))
	check("hello", hx(pkt), "03010024"+"01010101"+"00000000"+"0000"+"4000"+"00000005"+"01000112"+"000a"+"0028"+"00000000"+"00000000")
	// link LSA: 192.0.2.1 in the first 4 of the 16 address bytes; prefix 192.0.2.0/24 in one word
	check("link LSA", hx(encodeLink6LSA(1, o.options(), ip("192.0.2.1"), []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")})),
		"01000112"+"c0000201"+"000000000000000000000000"+"00000001"+"18000000"+"c0000200")
	check("link LSA without IPv4", hx(encodeLink6LSA(1, o.options(), netip.IPv4Unspecified(), nil)), "01000112"+"00000000000000000000000000000000"+"00000000")
	check("intra-area prefix LSA", hx(encodeIntraPfx6LSA(lsa6Router, 0, 0x01010101, []pfx6{{Prefix: netip.MustParsePrefix("10.1.0.0/16"), Metric: 7}, {Prefix: netip.MustParsePrefix("0.0.0.0/0")}})),
		"0002"+"2001"+"00000000"+"01010101"+"10000007"+"0a010000"+"00000000")
	check("inter-area prefix LSA", hx(encodeInterPfx6LSA(20, netip.MustParsePrefix("10.1.2.128/25"))), "00000014"+"19000000"+"0a010280")
	// AS external: E (type 2) and F bits, metric 20, 198.51.100.0/24, forwarding address in 16 bytes
	ext := encodeExternal6LSA(netip.MustParsePrefix("198.51.100.0/24"), 20, true, ip("192.0.2.9"))
	check("AS external LSA", hx(ext), "06000014"+"18000000"+"c6336400"+"c0000209"+"000000000000000000000000")
	if e, ok := o.decodeExt(ext); !ok || e.Prefix != netip.MustParsePrefix("198.51.100.0/24") || e.Fwd != ip("192.0.2.9") || !e.E2 || e.Metric != 20 {
		t.Errorf("decoded %+v %v", e, ok)
	}
	// more than 32 bits is no IPv4 prefix
	long, _ := hex.DecodeString("06000014" + "28000000" + "c6336400" + "01000000" + "c0000209000000000000000000000000")
	if e, ok := o.decodeExt(long); ok {
		t.Errorf("a /40 in an IPv4 instance was read as %+v", e)
	}
	if ps := o.familyPfxs([]pfx6{{Prefix: netip.MustParsePrefix("2001:db8::/32")}, {Prefix: netip.MustParsePrefix("2001:db8::/48")}}); len(ps) != 1 || ps[0].Prefix != netip.MustParsePrefix("32.1.13.184/32") {
		t.Errorf("prefixes %v", ps)
	}
}

func TestOSPF6AFMTU(t *testing.T) {
	i := &ospf6Iface{ifc: &ifaceInfo{MTU: 1500, MTU6: 1500}}
	if i.ddFlags() != 0 || i.packetMTU() != 1500 {
		t.Error("equal MTUs")
	}
	i.ifc.MTU6 = 1400
	if i.ddFlags() != ddM6 || i.packetMTU() != 1400 {
		t.Errorf("flags %x packet MTU %d", i.ddFlags(), i.packetMTU())
	}
	for _, c := range []struct {
		theirs int
		flags  uint8
		bad    bool
	}{
		{1500, ddM6, false}, // both have another IPv6 MTU
		{1500, 0, true},     // theirs is 1500 for IPv6 too: too large for ours
		{9000, ddM6, true},
		{1400, 0, false},
	} {
		if got := i.mtuMismatch(c.theirs, c.flags); got != c.bad {
			t.Errorf("neighbor's MTU %d flags %x: mismatch %v", c.theirs, c.flags, got)
		}
	}
	i.cfg.MTUIgnore = true
	if i.mtuMismatch(9000, 0) || i.ddFlags() != 0 {
		t.Error("mtu-ignore")
	}
}

func TestOSPF6AFInstanceIDs(t *testing.T) {
	for id, want := range map[int]string{0: "IPv6 unicast", 31: "IPv6 unicast", 32: "IPv6 multicast", 64: "IPv4 unicast", 95: "IPv4 unicast", 96: "IPv4 multicast", 128: "unassigned", 192: "private use"} {
		if got := ospf6InstanceAF(id); got != want {
			t.Errorf("%d: %s", id, got)
		}
	}
}

// Two address families on the same interfaces: a broadcast LAN and a point-to-point link,
// each family with its own adjacencies and next hops of its own kind.
func TestOSPF6AFBothFamilies(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	v4 := OSPF6Config{v4: true}
	mk := func(n string, cfg OSPF6Config, lan, p2p, lo string) *OSPF6 {
		ifs := []labIf6{{seg: "lan", addr: lan, ll: "fe80::" + n, cost: 5, bcast: true}, {addr: lo, loop: true}}
		if p2p != "" {
			ifs = append(ifs, labIf6{seg: "p2p", addr: p2p, ll: "fe80::a" + n, cost: 7})
		}
		return l.router("r"+n+familyWord(cfg.v4), n+"."+n+"."+n+"."+n, cfg, ifs...)
	}
	a4, b4 := mk("1", v4, "10.0.100.1/24", "", "10.255.0.1/32"), mk("2", v4, "10.0.100.2/24", "10.0.23.2/24", "10.255.0.2/32")
	a6, b6 := mk("1", OSPF6Config{}, "2001:db8:100::1/64", "", "2001:db8:1::1/128"), mk("2", OSPF6Config{}, "2001:db8:100::2/64", "2001:db8:23::2/64", "2001:db8:2::1/128")
	c4 := l.router("r3ipv4", "3.3.3.3", v4, labIf6{seg: "p2p", addr: "10.0.23.3/24", ll: "fe80::a3", cost: 7}, labIf6{addr: "10.255.0.3/32", loop: true})
	eventually(t, 30*time.Second, "full", func() bool {
		return ospf6Full(a4) == 1 && ospf6Full(b4) == 2 && ospf6Full(c4) == 1 && ospf6Full(a6) == 1 && ospf6Full(b6) == 1
	})
	if r := ospf6WantRoute(t, a4, "10.255.0.3/32", 12); r.NextHop != ip("10.0.100.2") || r.Onlink {
		t.Errorf("next hop %+v", r)
	}
	ospf6WantRoute(t, a4, "10.0.23.0/24", 12)
	if r := ospf6WantRoute(t, c4, "10.0.100.0/24", 12); r.NextHop != ip("10.0.23.2") {
		t.Errorf("next hop %v", r.NextHop)
	}
	if r := ospf6WantRoute(t, a6, "2001:db8:2::1/128", 5); r.NextHop != ip("fe80::2") {
		t.Errorf("IPv6 next hop %v", r.NextHop)
	}
	for _, o := range []*OSPF6{a4, a6} {
		for _, r := range o.Status().Routes {
			if r.Prefix.Addr().Is4() != o.v4 {
				t.Errorf("%s instance has %s", o.familyName(), r.Prefix)
			}
		}
	}
	st := a4.Status()
	if st.Family != "ipv4" || st.Instance != 64 || st.Neighbors[0].NextHop != "10.0.100.2" || st.Interfaces[0].Instance != 64 {
		t.Errorf("status %+v", st)
	}
	// one family's neighbors do not notice that the other is cleared
	a6.mu.Lock()
	var was *ospf6Nbr
	for _, i := range a6.ifaces {
		for _, n := range i.nbrs {
			was = n
		}
	}
	a6.mu.Unlock()
	a4.ClearProcess()
	if ospf6Full(a4) != 0 {
		t.Error("clear left a neighbor")
	}
	ospf6WantRoute(t, a4, "10.255.0.3/32", 12)
	ospf6WantRoute(t, c4, "10.255.0.1/32", 12)
	a6.mu.Lock()
	defer a6.mu.Unlock()
	if len(a6.ifaces[0].nbrs) != 1 || a6.ifaces[0].nbrs[0x02020202] != was || was.state != nbrFull {
		t.Error("the IPv6 adjacency was disturbed")
	}
}

// Neighbors in different subnets, on an unnumbered link, and without IPv4 on the link.
func TestOSPF6AFNextHops(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	v4 := OSPF6Config{v4: true}
	r1 := l.router("r1", "1.1.1.1", v4,
		labIf6{seg: "sub", addr: "10.1.0.1/24", ll: "fe80::1", cost: 10},
		labIf6{seg: "unnum", addr: "10.255.0.1/32", ll: "fe80::11", cost: 10},
		labIf6{seg: "none", ll: "fe80::21", cost: 10},
		labIf6{addr: "10.255.0.1/32", loop: true})
	l.router("r2", "2.2.2.2", v4, labIf6{seg: "sub", addr: "10.2.0.2/24", ll: "fe80::2", cost: 10}, labIf6{addr: "10.255.0.2/32", loop: true})
	r3 := l.router("r3", "3.3.3.3", v4, labIf6{seg: "unnum", addr: "10.255.0.3/32", ll: "fe80::3", cost: 10}, labIf6{addr: "10.255.0.3/32", loop: true})
	l.router("r4", "4.4.4.4", v4, labIf6{seg: "none", ll: "fe80::4", cost: 10}, labIf6{addr: "10.255.0.4/32", loop: true})
	for _, x := range []struct {
		pfx, nh string
		onlink  bool
	}{{"10.255.0.2/32", "10.2.0.2", true}, {"10.255.0.3/32", "10.255.0.3", true}, {"10.255.0.4/32", "fe80::4", false}} {
		r := ospf6WantRoute(t, r1, x.pfx, 10)
		if r.NextHop != ip(x.nh) || r.Onlink != x.onlink {
			t.Errorf("%s: next hop %v onlink %v, want %s %v", x.pfx, r.NextHop, r.Onlink, x.nh, x.onlink)
		}
	}
	ospf6WantRoute(t, r3, "10.255.0.1/32", 10)
	// the neighbor gets an IPv4 address: the next hop follows
	l.setAddr6("r4-a", netip.MustParsePrefix("10.4.0.4/24"))
	eventually(t, 30*time.Second, "IPv4 next hop", func() bool {
		r, ok := r1.route("10.255.0.4/32")
		return ok && r.NextHop == ip("10.4.0.4") && r.Onlink
	})
}

// Areas, an NSSA with externals and the default route, in IPv4.
func TestOSPF6AFAreasAndExternals(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	nssa := []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa", DefaultOriginate: true}}
	abr := l.router("abr", "1.1.1.1", OSPF6Config{v4: true, Areas: []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa", Ranges: []OSPFRange{{Prefix: "10.20.0.0/16"}}}}},
		labIf6{seg: "a0", addr: "10.0.1.1/24", ll: "fe80::1", cost: 10}, labIf6{seg: "a1", addr: "10.0.2.1/24", ll: "fe80::11", cost: 10, area: "0.0.0.1"})
	core := l.router("core", "2.2.2.2", OSPF6Config{v4: true, Redistribute: []string{"static"}, IGPOptions: IGPOptions{DefaultInfo: &IGPDefaultInfo{Always: true}}},
		labIf6{seg: "a0", addr: "10.0.1.2/24", ll: "fe80::2", cost: 10}, labIf6{addr: "10.255.0.2/32", loop: true})
	leaf := l.router("leaf", "3.3.3.3", OSPF6Config{v4: true, Areas: nssa, Redistribute: []string{"static"}},
		labIf6{seg: "a1", addr: "10.0.2.3/24", ll: "fe80::3", cost: 10, area: "0.0.0.1"}, labIf6{addr: "10.20.3.3/32", loop: true, area: "0.0.0.1"})
	for o, p := range map[*OSPF6]string{core: "198.51.100.0/24", leaf: "203.0.113.0/24"} {
		o.mrib.Set(&Route{Prefix: netip.MustParsePrefix(p), Proto: "static", Distance: 1, Ifindex: 99})
		o.mrib.Set(&Route{Prefix: netip.MustParsePrefix("2001:db8:99::/48"), Proto: "static", Distance: 1, Ifindex: 99})
	}
	ospf6WantRoute(t, core, "10.20.0.0/16", 20)     // the range
	ospf6WantRoute(t, core, "203.0.113.0/24", 0)    // translated type 7
	ospf6WantRoute(t, abr, "198.51.100.0/24", 0)    // type 5
	ospf6WantRoute(t, abr, "0.0.0.0/0", 0)          // default-information originate
	ospf6WantRoute(t, leaf, "0.0.0.0/0", 0)         // into the NSSA
	ospf6WantRoute(t, leaf, "10.255.0.2/32", 20)    // inter-area
	if _, ok := leaf.route("198.51.100.0/24"); ok { // type 5 does not enter an NSSA
		t.Error("external in the NSSA")
	}
	var b bytes.Buffer
	c := &cliCtx{out: &b}
	c.ospfv3Database(OSPFv3Instance{OSPF6Status: abr.Status()})
	wantLines(t, b.String(), "OSPFv3 1 address-family ipv4 (router-id 1.1.1.1)", "Router Link States (area 0.0.0.0)", "ADV Router  Age", "Fragment ID  Link count  Bits", "198.51.100.0/24", "203.0.113.0/24")
}

// A neighbor that does not set the AF-bit gets no adjacency in an IPv4 instance, although
// the instance ID is the same: it is an IPv6 instance that uses 64 (RFC 5838 section 2.4).
func TestOSPF6AFPlainNeighbor(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	plain := l.router("plain", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::1", cost: 10, inst: 64}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	af := l.router("af", "2.2.2.2", OSPF6Config{v4: true}, labIf6{seg: "s", addr: "10.0.0.2/24", ll: "fe80::2", cost: 10})
	peer := l.router("peer", "3.3.3.3", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::3", cost: 10, inst: 64, bcast: false})
	ospf6WantRoute(t, peer, "2001:db8:1::1/128", 10) // the two IPv6 ones do talk
	time.Sleep(1500 * time.Millisecond)              // more than a hello interval
	if n := len(af.Status().Neighbors); n != 0 {
		t.Errorf("the IPv4 instance has %d neighbors", n)
	}
	for _, n := range plain.Status().Neighbors {
		if n.RouterID == "2.2.2.2" && n.State == "Full" {
			t.Error("adjacency between families")
		}
	}
}

func TestOSPF6AFInRIB(t *testing.T) {
	f := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(f)
	testConnected(m, "10.0.0.0/24")
	p := netip.MustParsePrefix("10.9.0.0/16")
	v6 := netip.MustParsePrefix("2001:db8:9::/48")
	rt := func(p netip.Prefix, proto, nh string) *Route {
		return &Route{Prefix: p, Proto: proto, Distance: 110, Metric: 5, NextHop: ip(nh), Ifindex: 900}
	}
	m.ReplaceFamily("ospf6", true, map[netip.Prefix]*Route{p: rt(p, "ospf6", "10.0.0.6")})
	m.ReplaceFamily("ospf6", false, map[netip.Prefix]*Route{v6: rt(v6, "ospf6", "fe80::6")})
	best := func(p netip.Prefix) string {
		r, _ := m.Lookup(p.Addr())
		return r.Proto
	}
	if best(p) != "ospf6" || best(v6) != "ospf6" {
		t.Fatalf("%q %q", best(p), best(v6))
	}
	// OSPFv2 wins at the same distance whatever the order and the metric, and leaves it behind
	o2 := rt(p, "ospf", "10.0.0.2")
	o2.Metric = 500
	m.Set(o2)
	if best(p) != "ospf" {
		t.Error("OSPFv3 beats OSPFv2")
	}
	m.Delete("ospf", p)
	if best(p) != "ospf6" {
		t.Error("OSPFv3 did not take over")
	}
	low := rt(p, "ospf6", "10.0.0.6")
	low.Distance = 109
	m.Set(o2)
	m.ReplaceFamily("ospf6", true, map[netip.Prefix]*Route{p: low})
	if best(p) != "ospf6" {
		t.Error("a lower distance did not win")
	}
	m.FlushFamily("ospf6", true)
	if best(p) != "ospf" || best(v6) != "ospf6" {
		t.Errorf("after the IPv4 family went: %q %q", best(p), best(v6))
	}
}
