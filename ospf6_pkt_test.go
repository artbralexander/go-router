package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestOSPF6HeaderHello(t *testing.T) {
	h := &ospf6Hello{IfaceID: 7, Priority: 3, Options: 0x13, HelloInt: 10, DeadInt: 40, DR: 5, BDR: 6, Neighbors: []uint32{1, 2}}
	pkt := buildOSPF6(ospfHello, 0x01010101, 0x2, 4, encodeHello6(h))
	hd, body, err := parseOSPF6(pkt)
	if err != nil || hd.Type != ospfHello || hd.RouterID != 0x01010101 || hd.Area != 2 || hd.Instance != 4 {
		t.Fatalf("header %+v %v", hd, err)
	}
	got, err := decodeHello6(body)
	if err != nil || !reflect.DeepEqual(got, h) {
		t.Fatalf("hello %+v %v", got, err)
	}
	if _, _, err := parseOSPF6(pkt[:10]); err == nil {
		t.Error("short packet accepted")
	}
	if _, err := decodeHello6(body[:10]); err == nil {
		t.Error("short hello accepted")
	}
}

func TestOSPF6LSACodecs(t *testing.T) {
	links := []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 3, NbrIfaceID: 4, NbrRouterID: 9}, {Type: link6Transit, Metric: 1, IfaceID: 5, NbrIfaceID: 6, NbrRouterID: 7}}
	f, o, got := decodeRouter6LSA(encodeRouter6LSA(3, 0x13, links))
	if f != 3 || o != 0x13 || !reflect.DeepEqual(got, links) {
		t.Errorf("router lsa %v %x %v", f, o, got)
	}
	if rs := decodeNetwork6LSA(encodeNetwork6LSA(0x13, []uint32{1, 2, 3})); !reflect.DeepEqual(rs, []uint32{1, 2, 3}) {
		t.Errorf("network lsa %v", rs)
	}
	ll := netip.MustParseAddr("fe80::1")
	pfx := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001:db8:1:2::/64"), netip.MustParsePrefix("::1/128")}
	gl, gp := decodeLink6LSA(encodeLink6LSA(1, 0x13, ll, pfx))
	if gl != ll || len(gp) != 3 || gp[1].Prefix != pfx[1] || gp[2].Prefix != pfx[2] {
		t.Errorf("link lsa %v %v", gl, gp)
	}
	ps := []pfx6{{Prefix: pfx[0], Metric: 5}, {Prefix: pfx[1], Opts: ospf6PfxLA}}
	rt, id, adv, gps := decodeIntraPfx6LSA(encodeIntraPfx6LSA(lsa6Router, 0, 9, ps))
	if rt != lsa6Router || id != 0 || adv != 9 || len(gps) != 2 || gps[0].Metric != 5 || gps[1].Opts != ospf6PfxLA {
		t.Errorf("intra prefix %v %v %v %v", rt, id, adv, gps)
	}
	m, p, ok := decodeInterPfx6LSA(encodeInterPfx6LSA(42, pfx[1]))
	if !ok || m != 42 || p != pfx[1] {
		t.Errorf("inter prefix %v %v", m, p)
	}
	m, r, ok := decodeInterRtr6LSA(encodeInterRtr6LSA(0x13, 17, 99))
	if !ok || m != 17 || r != 99 {
		t.Errorf("inter router %v %v", m, r)
	}
	for _, e2 := range []bool{true, false} {
		for _, fwd := range []netip.Addr{{}, netip.MustParseAddr("2001:db8::9")} {
			p, m, ge2, gf, ok := decodeExternal6LSA(encodeExternal6LSA(pfx[0], 123, e2, fwd))
			if !ok || p != pfx[0] || m != 123 || ge2 != e2 || gf != fwd {
				t.Errorf("external e2=%v fwd=%v: %v %v %v %v %v", e2, fwd, p, m, ge2, gf, ok)
			}
		}
	}
}

func TestOSPF6LSAChecksumAndCompare(t *testing.T) {
	k := lsa6Key{Type: lsa6Router, Adv: 1, Scope: 0}
	a := buildLSA6(k, initialSeq, encodeRouter6LSA(0, 0x13, nil))
	b := buildLSA6(k, initialSeq+1, encodeRouter6LSA(0, 0x13, nil))
	if !a.checksumOK() || !b.checksumOK() {
		t.Fatal("checksum")
	}
	if lsa6Compare(b, a) <= 0 || lsa6Compare(a, b) >= 0 || lsa6Compare(a, a) != 0 {
		t.Error("sequence comparison")
	}
	pa, n, err := parseLSA6(a.wire(1))
	if err != nil || n != len(a.raw) || pa.Seq != a.Seq || !pa.checksumOK() {
		t.Errorf("parse %v", err)
	}
	if _, _, err := parseLSA6(a.raw[:22]); err == nil {
		t.Error("truncated LSA accepted")
	}
	if lsa6Scope(lsa6External) != lsa6ScopeAS || lsa6Scope(lsa6Link) != lsa6ScopeLink || lsa6Scope(lsa6Router) != lsa6ScopeArea {
		t.Error("scope bits")
	}
}

func TestOSPF6ConfigValidation(t *testing.T) {
	c := &Config{OSPF6: &OSPF6Config{Interfaces: []OSPF6IfaceConf{{Name: "eth0"}}}}
	if err := c.validateOSPF6(); err != nil {
		t.Fatal(err)
	}
	if c.OSPF6.Area != "0.0.0.0" || c.OSPF6.HelloInterval != 10 || c.OSPF6.DeadInterval != 40 {
		t.Errorf("defaults %+v", c.OSPF6)
	}
	for _, bad := range []*OSPF6Config{
		{Area: "x"}, {InstanceID: 300}, {Interfaces: []OSPF6IfaceConf{{Name: ""}}},
		{Interfaces: []OSPF6IfaceConf{{Name: "a"}, {Name: "a"}}},
		{Interfaces: []OSPF6IfaceConf{{Name: "a", Area: "bogus"}}},
	} {
		if err := (&Config{OSPF6: bad}).validateOSPF6(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestOSPF6IOSRoundTrip(t *testing.T) {
	txt := `router-id 1.1.1.1
interface eth0
 ipv6 address 2001:db8:0::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf cost 20
 ipv6 ospf priority 0
interface eth1
 ipv6 address 2001:db8:1::1/64
 ipv6 ospf 1 area 0.0.0.1
 ipv6 ospf network point-to-point
 ipv6 ospf hello-interval 5
 ipv6 ospf dead-interval 25
interface lo
 ipv6 address 2001:db8::99/128
 ipv6 ospf 1 area 0
ipv6 router ospf 1
 passive-interface lo
 redistribute static
 redistribute bgp
 area 0.0.0.1 range 2001:db8:9::/48 cost 7
 area 1 range 2001:db8:8::/48 not-advertise
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OSPF6
	if o == nil || o.Area != "0.0.0.0" || len(o.Interfaces) != 3 {
		t.Fatalf("ospf6 %+v", o)
	}
	if o.Interfaces[0].Cost != 20 || *o.Interfaces[0].Priority != 0 || o.Interfaces[1].Area != "0.0.0.1" ||
		o.Interfaces[1].Network != "point-to-point" || o.Interfaces[1].HelloInterval != 5 || o.Interfaces[1].DeadInterval != 25 || !o.Interfaces[2].Passive {
		t.Errorf("interfaces %+v", o.Interfaces)
	}
	if len(o.Areas) != 1 || len(o.Areas[0].Ranges) != 2 || o.Areas[0].Ranges[0].Cost != 7 || !o.Areas[0].Ranges[1].NotAdvertise {
		t.Errorf("areas %+v", o.Areas)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	for _, bad := range []string{"area 1 range 10.0.0.0/8", "passive-interface"} {
		if _, err := parseIOS("router-id 1.1.1.1\nipv6 router ospf 1\n " + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCLIShowOSPF6(t *testing.T) {
	st := OSPF6Status{RouterID: "2.2.2.2", Area: "0.0.0.0", ABR: true,
		Areas:      []OSPFAreaStatus{{ID: "0.0.0.0", Type: "normal", Interfaces: 1}},
		Interfaces: []OSPF6IfaceStatus{{OSPFIfaceStatus: OSPFIfaceStatus{Name: "eth1", Address: "fe80::1", Area: "0.0.0.0", State: "DR", Type: "broadcast", Cost: 10, DR: "2.2.2.2", Nbrs: 1}}},
		Neighbors:  []OSPF6NeighborStatus{{OSPFNeighborStatus: OSPFNeighborStatus{RouterID: "3.3.3.3", Address: "fe80::3", Interface: "eth1", Priority: 1, State: "Full", Role: "DROther", DeadIn: "35s"}}},
		LSDB: []OSPF6LSAStatus{
			{Type: "Router", Code: lsa6Router, ID: "0", Adv: "2.2.2.2", Scope: "area 0.0.0.0", Seq: "80000001", Checksum: "aaaa"},
			{Type: "AS-External", Code: lsa6External, ID: "1", Adv: "3.3.3.3", Seq: "80000001", Checksum: "bbbb"}}}
	c, out := newStatusCLI(t, map[string]any{"/api/ospf6": st})
	wantLines(t, cliRun(t, c, out, "show ipv6 ospf"), "It is an area border router", "1 neighbors, 2 LSAs")
	wantLines(t, cliRun(t, c, out, "show ipv6 ospf neighbor"), "3.3.3.3", "FULL/DROther", "fe80::3")
	wantLines(t, cliRun(t, c, out, "show ipv6 ospf interface"), "Link-local address fe80::1", "State DR, Designated Router 2.2.2.2")
	wantLines(t, cliRun(t, c, out, "show ipv6 ospf database"), "Router Link States (area 0.0.0.0)", "AS-External Link States")
}
