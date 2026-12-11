package main

import (
	"net/netip"
	"testing"
)

// ospfRig builds an OSPF instance for router 1.1.1.1 with point-to-point
// interfaces toward the given neighbors (ifindex 7, 8, ...).
func ospfRig(t *testing.T, nbrs ...uint32) (*OSPF, func(k lsaKey, body []byte)) {
	t.Helper()
	o, err := newOSPF(&OSPFConfig{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40}, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	o.log = discardLogger()
	for n, rid := range nbrs {
		self := u32ToAddr(0x0a010001 + uint32(n)<<16)
		peer := u32ToAddr(0x0a010002 + uint32(n)<<16)
		ifc := &ospfIface{ifc: &ifaceInfo{Name: "eth" + string(rune('0'+n)), Index: 7 + n, Addr: self,
			Prefix: netip.PrefixFrom(u32ToAddr(0x0a010000+uint32(n)<<16), 24), Bits: 24}, p2p: true, cost: 10, nbrs: map[netip.Addr]*ospfNbr{}}
		ifc.nbrs[peer] = &ospfNbr{ifc: ifc, rid: rid, addr: peer, state: nbrFull}
		o.attach(ifc, 0)
	}
	return o, func(k lsaKey, body []byte) { o.lsdb[k] = buildLSA(k, optE, initialSeq, body) }
}

func TestOSPFSPFEqualCostMultipath(t *testing.T) {
	r1, r2, r3, r4 := uint32(0x01010101), uint32(0x02020202), uint32(0x03030303), uint32(0x04040404)
	o, add := ospfRig(t, r2, r3)
	add(lsaKey{lsaRouter, r1, r1, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r2, Data: 0x0a010001, Type: linkP2P, Metric: 10},
		{ID: r3, Data: 0x0a020001, Type: linkP2P, Metric: 10}}))
	add(lsaKey{lsaRouter, r2, r2, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r1, Data: 0x0a010002, Type: linkP2P, Metric: 10},
		{ID: r4, Data: 0x0a030001, Type: linkP2P, Metric: 10}}))
	add(lsaKey{lsaRouter, r3, r3, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r1, Data: 0x0a020002, Type: linkP2P, Metric: 10},
		{ID: r4, Data: 0x0a040001, Type: linkP2P, Metric: 10}}))
	add(lsaKey{lsaRouter, r4, r4, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r2, Data: 0x0a030002, Type: linkP2P, Metric: 10},
		{ID: r3, Data: 0x0a040002, Type: linkP2P, Metric: 10},
		{ID: 0xc0a80400, Data: 0xffffff00, Type: linkStub, Metric: 1}}))
	o.spf()
	r := o.routes[pfx("192.168.4.0/24")]
	if r == nil || r.Metric != 21 {
		t.Fatalf("route: %+v", r)
	}
	ps := r.paths()
	if len(ps) != 2 {
		t.Fatalf("want 2 equal-cost paths, got %+v", ps)
	}
	got := map[netip.Addr]int{ps[0].Addr: ps[0].Ifindex, ps[1].Addr: ps[1].Ifindex}
	if got[ip("10.1.0.2")] != 7 || got[ip("10.2.0.2")] != 8 {
		t.Errorf("next hops: %v", got)
	}
	// make one branch costlier: single path again
	add(lsaKey{lsaRouter, r3, r3, 0}, encodeRouterLSA(0, []routerLink{
		{ID: r1, Data: 0x0a020002, Type: linkP2P, Metric: 10},
		{ID: r4, Data: 0x0a040001, Type: linkP2P, Metric: 50}}))
	o.spf()
	if r := o.routes[pfx("192.168.4.0/24")]; r == nil || len(r.paths()) != 1 || r.NextHop != ip("10.1.0.2") {
		t.Errorf("after cost change: %+v", r)
	}
}

func TestOSPFAuthentication(t *testing.T) {
	pkt := func() []byte { return buildOSPF(ospfHello, 0x01010101, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8}) }
	last := map[uint32]uint32{}
	// no authentication
	if p, err := openOSPF(pkt(), nil, last); err != nil {
		t.Fatal(err)
	} else if _, _, err := parseOSPF(p); err != nil {
		t.Fatal(err)
	}
	// simple password
	simple := &OSPFAuth{Type: "simple", Key: "secret"}
	p, err := openOSPF(sealOSPF(pkt(), simple, 0), simple, last)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseOSPF(p); err != nil {
		t.Fatalf("simple: %v", err)
	}
	if _, err := openOSPF(sealOSPF(pkt(), simple, 0), &OSPFAuth{Type: "simple", Key: "wrong"}, last); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := openOSPF(pkt(), simple, last); err == nil {
		t.Error("unauthenticated packet accepted on an authenticated interface")
	}
	if _, err := openOSPF(sealOSPF(pkt(), simple, 0), nil, last); err == nil {
		t.Error("authenticated packet accepted on an unauthenticated interface")
	}
	// md5
	md5a := &OSPFAuth{Type: "md5", Key: "k3y", KeyID: 7}
	sealed := sealOSPF(pkt(), md5a, 100)
	if len(sealed) != len(pkt())+16 {
		t.Fatalf("digest not appended: %d", len(sealed))
	}
	p, err = openOSPF(append([]byte(nil), sealed...), md5a, last)
	if err != nil {
		t.Fatal(err)
	}
	if h, body, err := parseOSPF(p); err != nil || h.Type != ospfHello || len(body) != 8 {
		t.Fatalf("md5 parse: %v %v", h, err)
	}
	bad := append([]byte(nil), sealed...)
	bad[26] ^= 1
	if _, err := openOSPF(bad, md5a, last); err == nil {
		t.Error("tampered packet accepted")
	}
	if _, err := openOSPF(append([]byte(nil), sealed...), &OSPFAuth{Type: "md5", Key: "k3y", KeyID: 8}, last); err == nil {
		t.Error("wrong key id accepted")
	}
	if _, err := openOSPF(append([]byte(nil), sealOSPF(pkt(), md5a, 50)...), md5a, last); err == nil {
		t.Error("replayed (lower) sequence accepted")
	}
	if _, err := openOSPF(append([]byte(nil), sealOSPF(pkt(), &OSPFAuth{Type: "md5", Key: "other", KeyID: 7}, 200)...), md5a, last); err == nil {
		t.Error("wrong md5 key accepted")
	}
}

func TestOSPFIfaceOptionsIOS(t *testing.T) {
	txt := `router-id 1.1.1.1
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0.0.0.0
 ip ospf hello-interval 5
 ip ospf dead-interval 20
 ip ospf authentication message-digest
 ip ospf message-digest-key 3 md5 s3cret
interface eth1
 ip address 10.0.1.1 255.255.255.0
 ip ospf 1 area 0.0.0.0
 ip ospf authentication
 ip ospf authentication-key pw
router ospf 1
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	e0, e1 := c.OSPF.Interfaces[0], c.OSPF.Interfaces[1]
	if e0.HelloInterval != 5 || e0.DeadInterval != 20 || e0.Auth == nil || e0.Auth.Type != "md5" || e0.Auth.KeyID != 3 || e0.Auth.Key != "s3cret" {
		t.Fatalf("eth0: %+v %+v", e0, e0.Auth)
	}
	if e1.Auth == nil || e1.Auth.Type != "simple" || e1.Auth.Key != "pw" {
		t.Fatalf("eth1: %+v", e1.Auth)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// validation
	bad := &OSPFAuth{Type: "simple", Key: "waytoolongkey"}
	if bad.validate("x") == nil {
		t.Error("9+ char simple password accepted")
	}
}

func TestOSPFPerInterfaceTimers(t *testing.T) {
	o, _ := ospfRig(t, 0x02020202)
	o.cfg.HelloInterval, o.cfg.DeadInterval = 10, 40
	i := o.ifaces[0]
	if o.helloFor(i).Seconds() != 10 || o.deadFor(i).Seconds() != 40 {
		t.Error("process defaults")
	}
	i.cfg.HelloInterval = 3
	if o.helloFor(i).Seconds() != 3 || o.deadFor(i).Seconds() != 12 {
		t.Errorf("hello only: dead %v", o.deadFor(i))
	}
	i.cfg.DeadInterval = 9
	if o.deadFor(i).Seconds() != 9 {
		t.Error("explicit dead interval")
	}
}

func TestOSPFAreasIOSRoundTrip(t *testing.T) {
	txt := `router-id 1.1.1.1
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0
interface eth1
 ip address 10.0.1.1 255.255.255.0
 ip ospf 1 area 0.0.0.1
interface eth2
 ip address 10.0.2.1 255.255.255.0
 ip ospf 1 area 2
router ospf 1
 area 0.0.0.1 stub no-summary
 area 2 nssa default-information-originate
 area 2 default-cost 5
 area 0.0.0.1 range 10.9.0.0/16 cost 7
 area 0.0.0.1 range 10.8.0.0/16 not-advertise
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OSPF
	if o.Area != "0.0.0.0" || o.Interfaces[0].Area != "" || o.Interfaces[1].Area != "0.0.0.1" || o.Interfaces[2].Area != "0.0.0.2" {
		t.Fatalf("interface areas: %q %+v", o.Area, o.Interfaces)
	}
	if len(o.Areas) != 2 {
		t.Fatalf("areas: %+v", o.Areas)
	}
	a1, a2 := o.Areas[0], o.Areas[1]
	if a1.ID != "0.0.0.1" || a1.Type != "stub" || !a1.NoSummary || len(a1.Ranges) != 2 || a1.Ranges[0].Cost != 7 || !a1.Ranges[1].NotAdvertise {
		t.Errorf("area 1: %+v", a1)
	}
	if a2.ID != "0.0.0.2" || a2.Type != "nssa" || !a2.DefaultOriginate || a2.DefaultCost != 5 {
		t.Errorf("area 2: %+v", a2)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	for _, bad := range []string{"area 0 stub", "area 1 no-summary"} {
		if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n " + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
