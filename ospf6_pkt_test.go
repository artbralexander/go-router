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
