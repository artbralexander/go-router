package main

import (
	"net/netip"
	"testing"
	"time"
)

var stub1 = []OSPF6AreaConf{{ID: "0.0.0.1", Type: "stub"}}

// stubNet: r1 (stub area 1) - r2 (ABR) - r3 (backbone, ASBR with an external route).
func stubNet(t *testing.T, a1, a2 []OSPF6AreaConf) (r1, r2, r3 *OSPF6) {
	l := newOSPF6Lab(t)
	r1 = l.router("r1", "1.1.1.1", OSPF6Config{Area: "0.0.0.1", Areas: a1},
		labIf6{seg: "s12", addr: "2001:db8:12::1/64", ll: "fe80::11", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 = l.router("r2", "2.2.2.2", OSPF6Config{Areas: a2},
		labIf6{seg: "s12", addr: "2001:db8:12::2/64", ll: "fe80::21", area: "0.0.0.1", cost: 10},
		labIf6{seg: "s23", addr: "2001:db8:23::1/64", ll: "fe80::22", cost: 20})
	r3 = l.router("r3", "3.3.3.3", OSPF6Config{Redistribute: []string{"static"}},
		labIf6{seg: "s23", addr: "2001:db8:23::2/64", ll: "fe80::31", cost: 20}, labIf6{addr: "2001:db8:3::3/128", loop: true})
	return
}

func addExternal(o *OSPF6, p string) {
	o.mrib.Set(&Route{Prefix: netip.MustParsePrefix(p), NextHop: ip("fe80::99"), Proto: "static", Distance: 1, Metric: 55})
}

func hasLSAType(o *OSPF6, typ uint16) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, l := range o.lsdb {
		if k.Type == typ && l.Age() != ospf6MaxLSAAge {
			return true
		}
	}
	return false
}

func TestOSPF6StubAreaDefaultAndNoExternals(t *testing.T) {
	r1, r2, r3 := stubNet(t, stub1, stub1)
	eventually(t, 30*time.Second, "adjacencies", func() bool { return ospf6Full(r3) == 1 && ospf6Full(r1) == 1 })
	addExternal(r3, "2001:db8:ee::/48")
	d := ospf6WantRoute(t, r1, "::/0", 11) // default cost 1 + link cost 10
	if d.NextHop != ip("fe80::21") {
		t.Errorf("default next hop %v", d.NextHop)
	}
	// inter-area routes still reach a plain stub area
	ospf6WantRoute(t, r1, "2001:db8:3::3/128", 30)
	// the backbone sees the external route, the stub area must not
	ospf6WantRoute(t, r2, "2001:db8:ee::/48", 0)
	time.Sleep(2 * time.Second)
	if _, ok := r1.route("2001:db8:ee::/48"); ok {
		t.Error("stub area learned an AS-external route")
	}
	if hasLSAType(r1, lsa6External) {
		t.Error("AS-external LSA flooded into the stub area")
	}
	// the backbone router has no default from the ABR
	if _, ok := r3.route("::/0"); ok {
		t.Error("default route leaked into the backbone")
	}
}

func TestOSPF6TotallyStubby(t *testing.T) {
	stubNS := []OSPF6AreaConf{{ID: "0.0.0.1", Type: "stub", NoSummary: true}}
	r1, _, r3 := stubNet(t, stubNS, stubNS)
	ospf6WantRoute(t, r1, "::/0", 11)
	ospf6WantRoute(t, r3, "2001:db8:1::1/128", 30) // the other direction is unaffected
	time.Sleep(2 * time.Second)
	if _, ok := r1.route("2001:db8:3::3/128"); ok {
		t.Error("totally stubby area learned an inter-area route")
	}
	if _, ok := r1.route("2001:db8:23::/64"); ok {
		t.Error("totally stubby area learned an inter-area link prefix")
	}
}

func TestOSPF6StubDefaultCost(t *testing.T) {
	ar := []OSPF6AreaConf{{ID: "0.0.0.1", Type: "stub", NoSummary: true, DefaultCost: 40}}
	r1, _, _ := stubNet(t, ar, ar)
	ospf6WantRoute(t, r1, "::/0", 50)
}

func TestOSPF6StubMismatchNoAdjacency(t *testing.T) {
	// r1 believes the area is a stub, r2 does not: the E-bits differ
	r1, r2, _ := stubNet(t, stub1, nil)
	time.Sleep(3 * time.Second)
	if ospf6Full(r1) != 0 {
		t.Error("adjacency formed across an area-type mismatch")
	}
	r2.mu.Lock()
	n := 0
	for _, i := range r2.ifaces {
		n += len(i.nbrs)
	}
	r2.mu.Unlock()
	if n > 1 { // only the backbone neighbor r3 may exist
		t.Errorf("r2 has %d neighbors", n)
	}
	if _, ok := r1.route("::/0"); ok {
		t.Error("default route without an adjacency")
	}
}

func TestOSPF6StubOptionsAndFlooding(t *testing.T) {
	o := &OSPF6{}
	stub := &ospf6Iface{ar: &ospf6Area{stub: true}}
	norm := &ospf6Iface{ar: &ospf6Area{}}
	if o.ifOptions(stub)&ospf6OptE != 0 || o.ifOptions(norm)&ospf6OptE == 0 {
		t.Error("E-bit: cleared in stub areas, set otherwise")
	}
	if o.ifOptions(stub)&ospf6OptV6 == 0 || o.ifOptions(nil)&ospf6OptE == 0 {
		t.Error("V6 stays set; no interface means normal options")
	}
	ext := lsa6Key{Type: lsa6External, Scope: 0}
	if stub.floodsInto(ext) {
		t.Error("external LSAs must not flood into a stub area")
	}
	stub.area, norm.area = 1, 1
	pfx := lsa6Key{Type: lsa6InterPfx, Scope: 1}
	if !stub.floodsInto(pfx) {
		t.Error("inter-area prefix LSAs do flood into a stub area")
	}
}

func TestOSPF6StubConfigValidation(t *testing.T) {
	mk := func(a OSPF6AreaConf) error {
		c := &Config{OSPF6: &OSPF6Config{Area: "0.0.0.1", Areas: []OSPF6AreaConf{a}}}
		return c.validateOSPF6()
	}
	if err := mk(OSPF6AreaConf{ID: "0.0.0.1", Type: "stub", NoSummary: true, DefaultCost: 5}); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]OSPF6AreaConf{
		"nssa":                  {ID: "0.0.0.1", Type: "nssa"},
		"backbone stub":         {ID: "0.0.0.0", Type: "stub"},
		"no-summary on normal":  {ID: "0.0.0.1", NoSummary: true},
		"default-cost on plain": {ID: "0.0.0.1", DefaultCost: 3},
		"cost too large":        {ID: "0.0.0.1", Type: "stub", DefaultCost: 1 << 25},
	} {
		if mk(a) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOSPF6StubIOSRoundTrip(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth0\n ipv6 address 2001:db8:1::1/64\n ipv6 ospf 1 area 0.0.0.1\nipv6 router ospf 1\n area 0.0.0.1 stub no-summary\n area 0.0.0.1 default-cost 7\n area 0.0.0.2 stub\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	var a1, a2 *OSPF6AreaConf
	for i := range c.OSPF6.Areas {
		switch c.OSPF6.Areas[i].ID {
		case "0.0.0.1":
			a1 = &c.OSPF6.Areas[i]
		case "0.0.0.2":
			a2 = &c.OSPF6.Areas[i]
		}
	}
	if a1 == nil || a1.Type != "stub" || !a1.NoSummary || a1.DefaultCost != 7 || a2 == nil || a2.Type != "stub" || a2.NoSummary {
		t.Fatalf("%+v", c.OSPF6.Areas)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) {
		t.Fatalf("round trip: %v\n%s\n--\n%s", err, renderIOS(c), renderIOS(back))
	}
}
