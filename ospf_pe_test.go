package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// testVPN stands for the BGP/MPLS backbone between PEs: every OSPF route a PE's RIB has
// selected becomes a VPN route in the others, with the communities as bytes on the wire
// would carry them. The lowest metric wins where several PEs have a prefix.
type testVPN struct {
	mu   sync.Mutex
	ribs []*MainRIB
	cut  bool
	have []map[netip.Prefix]*Route
	// frozen says that the first PE is being replaced: its routes stay with the others, and
	// it gets none itself (igp_live_test.go).
	frozen func() (stay, deaf bool)
	last   map[netip.Prefix]Route
}

func newTestVPN(t *testing.T, ribs ...*MainRIB) *testVPN {
	v := &testVPN{ribs: ribs, have: make([]map[netip.Prefix]*Route, len(ribs))}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			v.step()
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	return v
}

func (v *testVPN) setCut(c bool) { v.mu.Lock(); v.cut = c; v.mu.Unlock() }

func (v *testVPN) step() {
	v.mu.Lock()
	defer v.mu.Unlock()
	cut, stay, deaf := v.cut, false, false
	if v.frozen != nil {
		stay, deaf = v.frozen()
	}
	out := make([]map[netip.Prefix]Route, len(v.ribs))
	for i, m := range v.ribs {
		out[i] = m.RedistSet("bgp", []string{"ospf", "ospf6", "connected", "static"})
	}
	if stay {
		out[0] = v.last
	}
	v.last = out[0]
	for i, m := range v.ribs {
		if i == 0 && deaf {
			continue
		}
		want := map[netip.Prefix]*Route{}
		for j := range v.ribs {
			if j == i || cut {
				continue
			}
			for p, r := range out[j] {
				if _, own := out[i][p]; own {
					continue // the local path is preferred
				}
				a := &pathAttrs{ospf: r.ospfOrigin()}
				withOSPFInfo(a)
				q := &Route{Prefix: p, Proto: "bgp", Distance: distIBGP, Metric: r.Metric, Encap: "mpls", Labels: []uint32{uint32(1000 + j)},
					NextHop: ip(fmt.Sprintf("192.0.2.%d", j+1)), ospf: ospfInfoFrom(a.ExtCommunities)}
				if have := want[p]; have == nil || q.Metric < have.Metric {
					want[p] = q
				}
			}
		}
		for p := range v.have[i] {
			if want[p] == nil {
				m.Delete("bgp", p)
			}
		}
		for p, r := range want {
			if old := v.have[i][p]; old == nil || !old.same(r) {
				m.Set(r)
			}
		}
		v.have[i] = want
	}
}

func peMode(c *OSPFPEConf, asn uint32) func(*OSPF) {
	return func(o *OSPF) { o.vrf, o.pe.asn, o.cfg.PE = "red", asn, c; o.pe.configure("red", c) }
}

// lsaFor finds the LSA of a prefix that router adv originated in o's database.
func (o *OSPF) lsaFor(typ uint8, p string, adv string) *ospfLSA {
	o.mu.Lock()
	defer o.mu.Unlock()
	want := pfx(p)
	for k, l := range o.lsdb {
		if k.Type == typ && k.ID&addrToU32(maskOf(want.Bits())) == addrToU32(want.Addr()) && binary.BigEndian.Uint32(l.body()) == addrToU32(maskOf(want.Bits())) &&
			k.Adv == addrToU32(ip(adv)) && l.Age() < maxAge {
			return l
		}
	}
	return nil
}

func TestOSPFDomainIDs(t *testing.T) {
	for s, want := range map[string]uint64{
		"null":                         0,
		"10.1.2.3":                     0x0005_0a01_0203_0200, // as IOS encodes an address
		"type 0005 value 0A0102030200": 0x0005_0a01_0203_0200,
		"type 0105 value 0000000000FF": 0x0105_0000_0000_00ff,
		"type 0205 value 000100020003": 0x0205_0001_0002_0003,
		"type 8005 value 0A0102030200": 0x8005_0a01_0203_0200,
	} {
		if d, err := parseOSPFDomain(s); err != nil || d != want {
			t.Errorf("%s: %016x, %v; want %016x", s, d, err, want)
		}
	}
	for _, s := range []string{"", "10.1", "type 0002 value 0A0102030200", "type 0005 value 0A", "type 0005 value 0A010203020Z", "2001:db8::1"} {
		if d, err := parseOSPFDomain(s); err == nil {
			t.Errorf("%q accepted as %x", s, d)
		}
	}
	// RFC 4577 4.1.1 and 4.2.8.1
	for _, c := range []struct {
		a, b uint64
		same bool
	}{
		{0, 0, true}, {0x0105 << 48, 0, true}, {0x0005_0a01_0203_0200, 0x8005_0a01_0203_0200, true},
		{0x0005_0a01_0203_0200, 0x0105_0a01_0203_0200, false}, {0x0005_0a01_0203_0200, 0, false},
	} {
		if sameOSPFDomain(c.a, c.b) != c.same || sameOSPFDomain(c.b, c.a) != c.same {
			t.Errorf("same(%016x, %016x) is not %v", c.a, c.b, c.same)
		}
	}
}

// The communities of RFC 4577 4.2.6, byte by byte.
func TestOSPFRouteCommunities(t *testing.T) {
	bytesOf := func(cs []uint64) string {
		var s []string
		for _, c := range cs {
			s = append(s, fmt.Sprintf("%x", binary.BigEndian.AppendUint64(nil, c)))
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		r    ospfRouteInfo
		want string
	}{
		// domain 0005 10.1.2.3:0200; area 0.0.0.1, type 2, no options; router ID 192.0.2.7
		{ospfRouteInfo{Type: 2, Area: 1, RouterID: 0xc0000207, Domain: 0x0005_0a01_0203_0200}, "00050a0102030200 0306000000010200 0107c00002070000"},
		{ospfRouteInfo{Type: 3, Area: 0x0a000001, RouterID: 0xc0000207}, "03060a0000010300 0107c00002070000"},
		{ospfRouteInfo{Type: 5, E2: true, RouterID: 0xc0000207}, "0306000000000501 0107c00002070000"},
		{ospfRouteInfo{Type: 7, RouterID: 0xc0000207}, "0306000000000700 0107c00002070000"},
	} {
		cs := c.r.communities()
		if got := bytesOf(cs); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.r, got, c.want)
		}
		rt, _ := parseRouteTarget("65000:1")
		if got := ospfInfoFrom(append([]uint64{rt}, cs...)); !sameOSPFInfo(got, &c.r) {
			t.Errorf("read back %+v, want %+v", got, c.r)
		}
	}
	// the types used before the assignment
	if got := ospfInfoFrom([]uint64{0x8005_0a01_0203_0200, 0x8000_0000_0001_0300, 0x8001_c000_0207_0000}); got == nil ||
		*got != (ospfRouteInfo{Type: 3, Area: 1, RouterID: 0xc0000207, Domain: 0x8005_0a01_0203_0200}) {
		t.Errorf("old types: %+v", got)
	}
	for _, cs := range [][]uint64{nil, {0x0005_0a01_0203_0200}, {0x0306_0000_0000_0900}, {0x0306_0000_0000_0000}} {
		if got := ospfInfoFrom(cs); got != nil {
			t.Errorf("%x: %+v, want not an OSPF route", cs, got)
		}
	}
	if s := extCommsString([]uint64{0x0005_0a01_0203_0200, 0x0306_0000_0001_0200, 0x0107_c000_0207_0000}); s !=
		"OSPF DOMAIN ID:0x0005:0x0A0102030200 OSPF RT:0.0.0.1:2:0 OSPF ROUTER ID:192.0.2.7:0" {
		t.Errorf("shown as %q", s)
	}
}

func TestOSPFVPNRouteTag(t *testing.T) {
	for _, c := range []struct{ conf, asn, want uint32 }{{0, 65000, 0xd000fde8}, {0, 1, 0xd0000001}, {0, 4200000000, 0}, {77, 65000, 77}, {77, 4200000000, 77}} {
		p := ospfPE{confTag: c.conf, asn: c.asn}
		if p.tag() != c.want {
			t.Errorf("tag %d, AS %d: %x, want %x", c.conf, c.asn, p.tag(), c.want)
		}
	}
}

// ce1 (area 0) - pe1 =VPN= pe2 - ce2: the routes of one site at the other, with both PEs
// in one OSPF domain, and in different ones.
func peLab(t *testing.T, c1, c2 *OSPFPEConf, areas []OSPFAreaConf, area string) (l *ospfLab, ce1, pe1, pe2, ce2 *OSPF) {
	l = newOSPFLab(t)
	ce1 = l.router("ce1", "10.0.0.1", OSPFConfig{Redistribute: []string{"static"}},
		labIf{seg: "s1", addr: "10.1.0.1/24", cost: 10}, labIf{addr: "10.11.0.1/32", loop: true})
	addStatic(ce1, "10.12.0.0/16")
	l.prep = peMode(c1, 65000)
	pe1 = l.router("pe1", "192.0.2.1", OSPFConfig{Redistribute: []string{"bgp"}}, labIf{seg: "s1", addr: "10.1.0.2/24", cost: 10})
	l.prep = peMode(c2, 65000)
	pe2 = l.router("pe2", "192.0.2.2", OSPFConfig{Redistribute: []string{"bgp"}, Area: area, Areas: areas}, labIf{seg: "s2", addr: "10.2.0.2/24", cost: 10})
	l.prep = nil
	ce2 = l.router("ce2", "10.0.0.2", OSPFConfig{Area: area, Areas: areas}, labIf{seg: "s2", addr: "10.2.0.1/24", cost: 10}, labIf{addr: "10.22.0.1/32", loop: true})
	return
}

func TestOSPFPESameDomain(t *testing.T) {
	t.Parallel()
	id := &OSPFPEConf{DomainID: "10.255.0.1"}
	_, _, pe1, pe2, ce2 := peLab(t, id, id, nil, "0.0.0.1")
	newTestVPN(t, pe1.mrib, pe2.mrib)
	// ce1's loopback costs pe1 10, which the MED carries; ce2 adds 10 for its link
	ospfWantRoute(t, ce2, "10.11.0.1/32", 20)
	l := ce2.lsaFor(lsaSummary, "10.11.0.1/32", "192.0.2.2")
	if l == nil || l.Options&optDN == 0 {
		t.Fatalf("type 3 LSA with the DN bit from pe2: %+v", l)
	}
	if ce2.lsaFor(lsaExternal, "10.11.0.1/32", "192.0.2.2") != nil {
		t.Error("an external for the same route")
	}
	// ce1's external stays one, with its metric, tagged and marked
	ospfWantRoute(t, ce2, "10.12.0.0/16", 20)
	x := ce2.lsaFor(lsaExternal, "10.12.0.0/16", "192.0.2.2")
	if x == nil || x.Options&optDN == 0 {
		t.Fatalf("type 5 LSA with the DN bit from pe2: %+v", x)
	}
	if e, _ := decodeExternalLSA(x.body()); e.Tag != 0xd000fde8 || !e.E2 || e.Metric != 20 || e.FwdAddr != 0 {
		t.Errorf("external %+v", e)
	}
	pe2.mu.Lock()
	fl, _ := decodeRouterLSA(pe2.findLSA(1, lsaRouter, pe2.rid).body())
	pe2.mu.Unlock()
	if fl&0x01 == 0 {
		t.Error("pe2's router LSA has no B bit: it is an ABR toward the VPN backbone also with area 1 only")
	}
	// live: another domain makes them externals, in place
	c := *pe2.cfg
	c.PE = &OSPFPEConf{DomainID: "10.255.0.9"}
	pe2.reconfigure(&c)
	eventually(t, 20*time.Second, "an external after the domain changed", func() bool {
		return ce2.lsaFor(lsaExternal, "10.11.0.1/32", "192.0.2.2") != nil && ce2.lsaFor(lsaSummary, "10.11.0.1/32", "192.0.2.2") == nil
	})
	// a secondary ID joins the domains again
	c.PE = &OSPFPEConf{DomainID: "10.255.0.9", Secondary: []string{"10.255.0.1"}}
	pe2.reconfigure(&c)
	eventually(t, 20*time.Second, "inter-area again by the secondary domain ID", func() bool {
		return ce2.lsaFor(lsaExternal, "10.11.0.1/32", "192.0.2.2") == nil && ce2.lsaFor(lsaSummary, "10.11.0.1/32", "192.0.2.2") != nil
	})
	if st := pe2.Status(); st.PE == nil || !st.ABR || st.PE.Inter == 0 || st.PE.Tag != 0xd000fde8 || len(st.PE.Secondary) != 1 {
		t.Errorf("status %+v", st.PE)
	}
}

// Without PE settings, or with capability vrf-lite, an instance does what it always did.
func TestOSPFPEOffByDefault(t *testing.T) {
	t.Parallel()
	for _, c := range []*OSPFPEConf{nil, {VRFLite: true}, {VRFLite: true, DomainID: "10.255.0.1", DomainTag: 7}} {
		_, _, pe1, pe2, ce2 := peLab(t, &OSPFPEConf{DomainID: "10.255.0.1"}, c, nil, "0.0.0.1")
		newTestVPN(t, pe1.mrib, pe2.mrib)
		ospfWantRoute(t, ce2, "10.11.0.1/32", externalMetric)
		x := ce2.lsaFor(lsaExternal, "10.11.0.1/32", "192.0.2.2")
		if x == nil || x.Options&optDN != 0 {
			t.Fatalf("%+v: external without the DN bit wanted, got %+v", c, x)
		}
		if e, _ := decodeExternalLSA(x.body()); e.Tag != 0 {
			t.Errorf("tag %x", e.Tag)
		}
		st := pe2.Status()
		if st.PE != nil || st.ABR {
			t.Errorf("PE state %+v, abr %v", st.PE, st.ABR)
		}
	}
}

// A site with two PEs: what one advertises from the VPN is not used by the other, so it
// never goes back into the VPN; a router that is no PE uses it.
func TestOSPFPEIgnoresDownBit(t *testing.T) {
	t.Parallel()
	id := &OSPFPEConf{DomainID: "10.255.0.1"}
	l := newOSPFLab(t)
	l.prep = peMode(id, 65000)
	pe3 := l.router("pe3", "192.0.2.3", OSPFConfig{}, labIf{seg: "s3", addr: "10.3.0.2/24", cost: 10})
	l.prep = peMode(&OSPFPEConf{VRFLite: true}, 65000)
	lite := l.router("lite", "192.0.2.4", OSPFConfig{}, labIf{seg: "s4", addr: "10.4.0.2/24", cost: 10})
	l.prep = nil
	l.router("ce3", "10.0.0.3", OSPFConfig{}, labIf{seg: "s3", addr: "10.3.0.1/24", cost: 10}, labIf{seg: "s4", addr: "10.4.0.1/24", cost: 10},
		labIf{seg: "s5", addr: "10.5.0.1/24", cost: 10})
	l.router("agg", "10.0.0.4", OSPFConfig{}, labIf{seg: "s5", addr: "10.5.0.2/24", cost: 10}, labIf{seg: "s6", addr: "10.6.0.1/24", cost: 10})
	// pe4 is the site's other PE, two routers away
	l.router("mid", "10.0.0.5", OSPFConfig{}, labIf{seg: "s6", addr: "10.6.0.2/24", cost: 10}, labIf{seg: "s2b", addr: "10.7.0.1/24", cost: 10})
	l.prep = peMode(id, 65000)
	pe4 := l.router("pe4", "192.0.2.5", OSPFConfig{Redistribute: []string{"static"}}, labIf{seg: "s2b", addr: "10.7.0.2/24", cost: 10})
	addStatic(pe4, "10.44.0.0/16")
	// a VPN route in pe4, as if imported
	pe4.mrib.Set(&Route{Prefix: pfx("10.45.0.0/16"), Proto: "bgp", Distance: distIBGP, Encap: "mpls", Labels: []uint32{9}, NextHop: ip("192.0.2.9"), Metric: 5,
		ospf: &ospfRouteInfo{Type: 3, Domain: 0x0005_0aff_0001_0200}})
	cc := *pe4.cfg
	cc.Redistribute = []string{"static", "bgp"}
	pe4.reconfigure(&cc)
	ospfWantRoute(t, lite, "10.45.0.0/16", 0) // vrf-lite uses it
	ospfWantRoute(t, lite, "10.44.0.0/16", 0)
	ospfWantRoute(t, pe3, "10.44.0.0/16", 0) // a static route of pe4 is not from the VPN
	if _, ok := pe3.route("10.45.0.0/16"); ok {
		t.Error("pe3 uses a type 3 LSA with the DN bit")
	}
}

// The checks of the receiving side one by one.
func TestOSPFPELooped(t *testing.T) {
	p := ospfPE{on: true, asn: 65000}
	if !p.looped(true, 0) || !p.looped(false, 0xd000fde8) || p.looped(false, 0) || p.looped(false, 7) {
		t.Error("PE checks")
	}
	p.on = false
	if p.looped(true, 0xd000fde8) {
		t.Error("not a PE, but checks")
	}
	p = ospfPE{on: true, asn: 4200000000}
	if p.looped(false, 0) {
		t.Error("tag 0 matched where there is no tag")
	}
}

func TestOSPFPENSSA(t *testing.T) {
	t.Parallel()
	id := &OSPFPEConf{DomainID: "null", DomainTag: 77}
	_, _, pe1, pe2, ce2 := peLab(t, id, id, []OSPFAreaConf{{ID: "0.0.0.1", Type: "nssa"}}, "0.0.0.1")
	newTestVPN(t, pe1.mrib, pe2.mrib)
	ospfWantRoute(t, ce2, "10.12.0.0/16", 20)
	x := ce2.lsaFor(lsaNSSA, "10.12.0.0/16", "192.0.2.2")
	if x == nil || x.Options&optDN == 0 || x.Options&optNP == 0 {
		t.Fatalf("type 7 LSA with DN and P: %+v", x)
	}
	if e, _ := decodeExternalLSA(x.body()); e.Tag != 77 || e.FwdAddr == 0 {
		t.Errorf("type 7 %+v", e)
	}
	ospfWantRoute(t, ce2, "10.11.0.1/32", 20) // inter-area
	if ce2.lsaFor(lsaNSSA, "0.0.0.0/0", "192.0.2.2") != nil {
		t.Error("a default route: pe2 has no other area, only the VPN")
	}
}

func TestOSPF6PE(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	mode := func(c *OSPFPEConf) func(*OSPF6) {
		return func(o *OSPF6) { o.vrf = "red"; o.pe.configure("red", c) }
	}
	ce1 := l.router("ce1", "10.0.0.1", OSPF6Config{Redistribute: []string{"static"}},
		labIf6{seg: "s1", addr: "2001:db8:1::1/64", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:11::1/128", loop: true})
	testConnected(ce1.mrib, "2001:db8:1::/64")
	ce1.mrib.Set(&Route{Prefix: pfx("2001:db8:12::/48"), NextHop: ip("2001:db8:1::9"), Proto: "static", Distance: 1, Metric: 3})
	l.prep = mode(&OSPFPEConf{DomainID: "10.255.0.1"})
	pe1 := l.router("pe1", "192.0.2.1", OSPF6Config{Redistribute: []string{"bgp"}}, labIf6{seg: "s1", ll: "fe80::a1", cost: 10})
	pe2 := l.router("pe2", "192.0.2.2", OSPF6Config{Redistribute: []string{"bgp"}, Area: "0.0.0.1"}, labIf6{seg: "s2", ll: "fe80::a2", cost: 10})
	pe3 := l.router("pe3", "192.0.2.3", OSPF6Config{Area: "0.0.0.1"}, labIf6{seg: "s3", ll: "fe80::a3", cost: 10})
	l.prep = nil
	ce2 := l.router("ce2", "10.0.0.2", OSPF6Config{Area: "0.0.0.1"}, labIf6{seg: "s2", ll: "fe80::2", cost: 10}, labIf6{seg: "s3", ll: "fe80::3", cost: 10},
		labIf6{addr: "2001:db8:22::1/128", loop: true})
	newTestVPN(t, pe1.mrib, pe2.mrib)
	has := func(o *OSPF6, typ uint16, p string) bool {
		o.mu.Lock()
		defer o.mu.Unlock()
		for k, x := range o.lsdb {
			if k.Type != typ || k.Adv != pe2.rid || x.Age() == ospf6MaxLSAAge {
				continue
			}
			var got netip.Prefix
			if typ == lsa6InterPfx {
				_, got, _ = decodeInterPfx6LSA(x.body())
			} else if e, ok := decodeExt6(x.body()); ok {
				got = e.Prefix
			}
			if got == pfx(p) {
				if !pfx6DN(x.body()) {
					t.Errorf("%s from pe2 without the DN bit", p)
				}
				return true
			}
		}
		return false
	}
	ospf6WantRoute(t, ce2, "2001:db8:11::1/128", 20)
	if !has(ce2, lsa6InterPfx, "2001:db8:11::1/128") {
		t.Error("no inter-area-prefix LSA for ce1's loopback")
	}
	ospf6WantRoute(t, ce2, "2001:db8:12::/48", 3)
	if !has(ce2, lsa6External, "2001:db8:12::/48") {
		t.Error("no AS-external LSA for ce1's external")
	}
	ospf6WantRoute(t, pe3, "2001:db8:22::1/128", 10)
	time.Sleep(500 * time.Millisecond)
	for _, p := range []string{"2001:db8:11::1/128", "2001:db8:12::/48"} {
		if _, ok := pe3.route(p); ok {
			t.Errorf("pe3 uses %s, which pe2 took from the VPN", p)
		}
	}
	if st := pe2.Status(); st.PE == nil || !st.ABR || st.PE.Inter == 0 || st.PE.Tag != 0 {
		t.Errorf("status %+v", st.PE)
	}
}

// The communities are on the VPN and type 5 routes, not on what the VRF's BGP tells a CE.
func TestOSPFPECommunitiesOnVPNRoutesOnly(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, VNI: 5000}, &PolicyConfig{})
	p := pfx("10.11.0.0/24")
	info := &ospfRouteInfo{Type: 1, Area: 1, RouterID: 0xc0000201, Domain: 0x0005_0a01_0203_0200}
	r.v.bgp.mu.Lock()
	r.v.bgp.originateRedist(Route{Prefix: p, Proto: "ospf", Metric: 30, ospf: info})
	r.v.bgp.originateRedist(Route{Prefix: pfx("10.12.0.0/24"), Proto: "leak", Metric: 30, ospf: info})
	r.v.bgp.mu.Unlock()
	r.m.drain()
	t5, _ := r.v.type5(p)
	for _, n := range []nlri{{Fam: famVPNv4, RD: r.v.p.rd, Prefix: p}, t5} {
		d := r.global.dests[n]
		if d == nil || d.best == nil || !sameOSPFInfo(ospfInfoFrom(d.best.Attrs.ExtCommunities), info) || !hasRT(d.best.Attrs, "65000:100") || d.best.Attrs.MED != 30 {
			t.Fatalf("%s: %+v", n, d)
		}
	}
	if d := r.global.dests[nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: pfx("10.12.0.0/24")}]; d == nil || ospfInfoFrom(d.best.Attrs.ExtCommunities) != nil {
		t.Errorf("a leaked route claims to be OSPF's: %+v", d)
	}
	if cs := r.v.bgp.dests[prefixNLRI(p)].best.Attrs.ExtCommunities; slices.ContainsFunc(cs, isOSPFCommunity) {
		t.Errorf("OSPF communities on the CE side: %x", cs)
	}
	// the other end: into the RIB route
	rd2, _ := parseRD("65000:2")
	a := peAttrs("65000:100")
	a.MED, a.HasMED = 30, true
	a.ExtCommunities = append(a.ExtCommunities, info.communities()...)
	r.global.addPath(r.pe, nlri{Fam: famVPNv4, RD: rd2, Prefix: pfx("10.9.0.0/24")}, a, mplsLabelField(2001, true))
	r.m.drain()
	got, _ := r.v.mrib.selectedExact(pfx("10.9.0.0/24"))
	if !got.fromVPN() || !sameOSPFInfo(got.ospf, info) || got.Metric != 30 {
		t.Errorf("imported route %+v, %+v", got, got.ospf)
	}
}

const ospfPEIOS = `router-id 192.0.2.1
!
vrf definition red
 rd 65000:1
 route-target both 65000:1
!
interface eth1
 vrf forwarding red
 ip address 10.1.0.2 255.255.255.0
 ip ospf 2 area 0.0.0.1
 ipv6 ospf 2 area 0.0.0.1
!
router ospf 2 vrf red
 domain-id 10.255.0.1
 domain-id type 0105 value 0000000000FF secondary
 domain-id 10.255.0.2 secondary
 domain-tag 77
 redistribute bgp
!
ipv6 router ospf 2 vrf red
 domain-id type 0005 value 0AFF00010200
 capability vrf-lite
!
router bgp 65000
 address-family ipv4 vrf red
  redistribute ospf
`

func TestOSPFPEConfig(t *testing.T) {
	c, err := parseIOS(ospfPEIOS)
	if err != nil {
		t.Fatal(err)
	}
	pe := c.vrfConf("red").OSPF.PE
	if pe == nil || pe.DomainID != "10.255.0.1" || !slices.Equal(pe.Secondary, []string{"type 0105 value 0000000000FF", "10.255.0.2"}) || pe.DomainTag != 77 || !pe.active() {
		t.Fatalf("%+v", pe)
	}
	if c.vrfConf("red").OSPF6.PE.active() {
		t.Error("vrf-lite does not switch it off")
	}
	text := renderIOS(c)
	for _, l := range []string{" domain-id 10.255.0.1\n", " domain-id type 0105 value 0000000000FF secondary\n", " domain-id 10.255.0.2 secondary\n", " domain-tag 77\n",
		" domain-id type 0005 value 0AFF00010200\n", " capability vrf-lite\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("%q is not in\n%s", l, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil || renderIOS(c2) != text {
		t.Errorf("round trip: %v\n%s", err, renderIOS(c2))
	}
	if ospfTagAS(c, c.vrfConf("red").OSPF) != 0 { // the configured tag needs no AS
		t.Error("AS number asked for")
	}
	c.vrfConf("red").OSPF.PE.DomainTag = 0
	if ospfTagAS(c, c.vrfConf("red").OSPF) != 65000 {
		t.Error("no AS number for the default tag")
	}
}
