package main

import (
	"strings"
	"testing"
	"time"
)

var nssa1 = []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa"}}

// nssaNet: r1 (NSSA area 1, ASBR) - r2 (ABR) - r3 (backbone, ASBR).
func nssaNet(t *testing.T, a1, a2 []OSPF6AreaConf) (r1, r2, r3 *OSPF6) {
	l := newOSPF6Lab(t)
	r1 = l.router("r1", "1.1.1.1", OSPF6Config{Area: "0.0.0.1", Areas: a1, Redistribute: []string{"static"}},
		labIf6{seg: "s12", addr: "2001:db8:12::1/64", ll: "fe80::11", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 = l.router("r2", "2.2.2.2", OSPF6Config{Areas: a2},
		labIf6{seg: "s12", addr: "2001:db8:12::2/64", ll: "fe80::21", area: "0.0.0.1", cost: 10},
		labIf6{seg: "s23", addr: "2001:db8:23::1/64", ll: "fe80::22", cost: 20})
	r3 = l.router("r3", "3.3.3.3", OSPF6Config{Redistribute: []string{"static"}},
		labIf6{seg: "s23", addr: "2001:db8:23::2/64", ll: "fe80::31", cost: 20}, labIf6{addr: "2001:db8:3::3/128", loop: true})
	return
}

func TestOSPF6NSSATranslation(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := nssaNet(t, nssa1, nssa1)
	eventually(t, 30*time.Second, "adjacencies", func() bool { return ospf6Full(r3) == 1 && ospf6Full(r1) == 1 })
	addExternal(r1, "2001:db8:aa::/48") // an ASBR inside the NSSA
	addExternal(r3, "2001:db8:ee::/48") // an ASBR in the backbone

	// the NSSA gets a type 7 default from its ABR (cost 1 + link 10), no type 5 at all
	d := ospf6WantRoute(t, r1, "::/0", 11)
	if d.NextHop != ip("fe80::21") {
		t.Errorf("default next hop %v", d.NextHop)
	}
	ospf6WantRoute(t, r1, "2001:db8:3::3/128", 30) // inter-area routes still arrive
	// r1's route: type 7 in the NSSA, translated to type 5 by the ABR for the backbone
	ospf6WantRoute(t, r2, "2001:db8:aa::/48", 0)
	ospf6WantRoute(t, r3, "2001:db8:aa::/48", 0)
	ospf6WantRoute(t, r2, "2001:db8:ee::/48", 0)
	time.Sleep(2 * time.Second)
	if _, ok := r1.route("2001:db8:ee::/48"); ok {
		t.Error("the NSSA learned a backbone AS-external route")
	}
	if hasLSAType(r1, lsa6External) {
		t.Error("AS-external LSA flooded into the NSSA")
	}
	if !hasLSAType(r1, lsa6NSSA) || !hasLSAType(r3, lsa6External) {
		t.Error("expected type 7 inside the NSSA and type 5 in the backbone")
	}
	if hasLSAType(r3, lsa6NSSA) {
		t.Error("type 7 LSA leaked out of the NSSA")
	}
	// the backbone sees the translated route as coming from the ABR (the translator)
	r3.mu.Lock()
	found := false
	for k, l := range r3.lsdb {
		if k.Type == lsa6External && k.Adv == addrToU32(ip("2.2.2.2")) && l.Age() != ospf6MaxLSAAge {
			found = true
		}
	}
	r3.mu.Unlock()
	if !found {
		t.Error("no type 5 LSA from the translator 2.2.2.2")
	}
	// withdrawing the source withdraws the translation
	r1.mrib.Delete("static", pfx("2001:db8:aa::/48"))
	eventually(t, 20*time.Second, "withdrawn from the backbone", func() bool {
		_, ok := r3.route("2001:db8:aa::/48")
		return !ok
	})
}

func TestOSPF6NSSATotallyStubbyAndWithdraw(t *testing.T) {
	t.Parallel()
	ns := []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa", NoSummary: true}}
	r1, _, r3 := nssaNet(t, ns, ns)
	eventually(t, 30*time.Second, "adjacencies", func() bool { return ospf6Full(r3) == 1 && ospf6Full(r1) == 1 })
	ospf6WantRoute(t, r1, "::/0", 11) // a summary default instead of a type 7 one
	time.Sleep(2 * time.Second)
	if _, ok := r1.route("2001:db8:3::3/128"); ok {
		t.Error("totally stubby NSSA learned an inter-area route")
	}
}

func TestOSPF6NSSAMismatchNoAdjacency(t *testing.T) {
	t.Parallel()
	for name, a2 := range map[string][]OSPF6AreaConf{"plain": nil, "stub": stub1} {
		t.Run(name, func(t *testing.T) {
			r1, _, _ := nssaNet(t, nssa1, a2)
			time.Sleep(3 * time.Second)
			if ospf6Full(r1) != 0 {
				t.Error("adjacency formed across an area-type mismatch")
			}
		})
	}
}

func TestOSPF6NSSAOptionsFloodingAndTranslator(t *testing.T) {
	o := &OSPF6{}
	nssa := &ospf6Iface{ar: &ospf6Area{nssa: true}, area: 1}
	if o.ifOptions(nssa)&ospf6OptE != 0 || o.ifOptions(nssa)&ospf6OptN == 0 {
		t.Error("NSSA: E-bit clear, N-bit set")
	}
	if o.ifOptions(&ospf6Iface{ar: &ospf6Area{}})&ospf6OptN != 0 {
		t.Error("N-bit only in NSSAs")
	}
	if nssa.floodsInto(lsa6Key{Type: lsa6External, Scope: 0}) || !nssa.floodsInto(lsa6Key{Type: lsa6NSSA, Scope: 1}) {
		t.Error("type 5 stays out of an NSSA, type 7 floods in it")
	}
	b := encodeNSSA6LSA(pfx("2001:db8::/32"), 5, true, ip("2001:db8::1"), true)
	if !nssa6Propagate(b) || nssa6Propagate(encodeNSSA6LSA(pfx("2001:db8::/32"), 5, true, ip("::"), false)) {
		t.Error("P-bit codec")
	}
	p, m, e2, fwd, ok := decodeExternal6LSA(b)
	if !ok || p != pfx("2001:db8::/32") || m != 5 || !e2 || fwd != ip("2001:db8::1") {
		t.Errorf("type 7 body decodes as an AS-external one: %v %v %v %v", p, m, e2, fwd)
	}
}

func TestOSPF6NSSAConfig(t *testing.T) {
	mk := func(a OSPF6AreaConf) error {
		c := &Config{OSPF6: &OSPF6Config{Area: "0.0.0.1", Areas: []OSPF6AreaConf{a}}}
		return c.validateOSPF6()
	}
	if err := mk(OSPF6AreaConf{ID: "0.0.0.1", Type: "nssa", NoSummary: true, DefaultOriginate: true}); err != nil {
		t.Fatal(err)
	}
	if mk(OSPF6AreaConf{ID: "0.0.0.0", Type: "nssa"}) == nil || mk(OSPF6AreaConf{ID: "0.0.0.1", DefaultOriginate: true}) == nil {
		t.Error("backbone NSSA and default-information-originate on a plain area must be refused")
	}
	text := "router-id 1.1.1.1\ninterface eth0\n ipv6 address 2001:db8:1::1/64\n ipv6 ospf 1 area 0.0.0.1\nipv6 router ospf 1\n area 0.0.0.1 nssa no-summary default-information-originate\n area 0.0.0.2 nssa\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	a := c.OSPF6.Areas
	if len(a) != 2 || a[0].Type != "nssa" || !a[0].NoSummary || !a[0].DefaultOriginate || a[1].Type != "nssa" || a[1].NoSummary {
		t.Fatalf("%+v", a)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
}

// An NSSA typed over with "stub" loses the NSSA's option, which a stub area cannot have.
func TestOSPF6StubAfterNSSA(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nipv6 router ospf 1\n area 0.0.0.7 nssa no-summary default-information-originate\n area 0.0.0.7 stub\n")
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	if strings.Contains(out, "default-information-originate") || !strings.Contains(out, "area 0.0.0.7 stub") {
		t.Errorf("got:\n%s", out)
	}
	if _, err := parseIOS(out); err != nil {
		t.Error(err)
	}
}
