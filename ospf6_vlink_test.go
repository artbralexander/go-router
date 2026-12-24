package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// r1 (areas 0 and 1) - t (area 1 only) - r2 (areas 1 and 2, no backbone of its own) - r4
func TestOSPF6VirtualLink(t *testing.T) {
	t.Parallel()
	l, w := newOSPF6Lab(t), &shamNet{}
	l.prep = func(o *OSPF6) { o.sham.open = w.open }
	auth := &OSPF6Auth{KeyID: 1, Algorithm: "hmac-sha-256", Key: "virtual"}
	vl := func(peer string, hello int) []OSPF6AreaConf {
		return []OSPF6AreaConf{{ID: "0.0.0.1", VirtualLinks: []OSPF6VLinkConf{{Peer: peer, HelloInterval: hello, Auth: auth}}}}
	}
	r0 := l.router("r0", "10.0.0.10", OSPF6Config{}, labIf6{seg: "a0", ll: "fe80::10", cost: 10}, labIf6{addr: "2001:db8:10::1/128", loop: true})
	r1 := l.router("r1", "10.0.0.1", OSPF6Config{Areas: vl("10.0.0.2", 0)}, labIf6{seg: "a0", ll: "fe80::1", cost: 10},
		labIf6{seg: "a1", addr: "2001:db8:1::1/64", ll: "fe80::1", cost: 10, area: "0.0.0.1"})
	mid := l.router("mid", "10.0.0.3", OSPF6Config{Area: "0.0.0.1"}, labIf6{seg: "a1", addr: "2001:db8:1::3/64", ll: "fe80::3", cost: 10, area: "0.0.0.1"},
		labIf6{seg: "a1b", addr: "2001:db8:2::3/64", ll: "fe80::33", cost: 10, area: "0.0.0.1"})
	r2 := l.router("r2", "10.0.0.2", OSPF6Config{Areas: vl("10.0.0.1", 0)}, labIf6{seg: "a1b", addr: "2001:db8:2::2/64", ll: "fe80::2", cost: 10, area: "0.0.0.1"},
		labIf6{seg: "a2", ll: "fe80::22", cost: 10, area: "0.0.0.2"})
	r4 := l.router("r4", "10.0.0.4", OSPF6Config{Redistribute: []string{"static"}}, labIf6{seg: "a2", ll: "fe80::4", cost: 10, area: "0.0.0.2"},
		labIf6{addr: "2001:db8:4::1/128", loop: true, area: "0.0.0.2"})
	addExternal(r4, "2001:db8:ee::/48")

	if r := ospf6WantRoute(t, r2, "2001:db8:10::1/128", 30); r.NextHop != ip("fe80::33") {
		t.Errorf("next hop %s, want the transit router", r.NextHop)
	}
	ospf6WantRoute(t, r4, "2001:db8:10::1/128", 40)
	ospf6WantRoute(t, r0, "2001:db8:4::1/128", 40)
	ospf6WantRoute(t, mid, "2001:db8:4::1/128", 20)
	ospf6WantRoute(t, r0, "2001:db8:ee::/48", 0)
	eventually(t, 20*time.Second, "V-bit", func() bool {
		r1.mu.Lock()
		defer r1.mu.Unlock()
		x := r1.lsdb[lsa6Key{lsa6Router, 0, r2.rid, 1}]
		if x == nil {
			return false
		}
		flags, _, _ := decodeRouter6LSA(x.body())
		return flags&4 != 0
	})
	r1.mu.Lock()
	for _, n := range r1.vl.up[vlKey{1, r2.rid}].nbrs {
		for k := range n.rxmt {
			if k.Type == lsa6External {
				t.Error("an AS-external LSA goes over the virtual link")
			}
		}
	}
	r1.mu.Unlock()
	st := r2.Status()
	if len(st.VirtualLinks) != 1 || st.VirtualLinks[0].Neighbor != "Full" || st.VirtualLinks[0].PeerAddr != "2001:db8:1::1" || st.VirtualLinks[0].Cost != 20 {
		t.Errorf("status %+v", st.VirtualLinks)
	}
	var b strings.Builder
	printOSPFVLinks(&b, st.VirtualLinks)
	for _, want := range []string{"Virtual Link to router 10.0.0.1 is up", "Transit area 0.0.0.1, via interface r2-a, address 2001:db8:1::1, Cost 20", "Adjacency State FULL", "Authentication trailer with hmac-sha-256"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
	// other timers on one side end the adjacency, the same on both bring it back; taking
	// the link away takes the backbone from r2
	reconf6(r2, func(c *OSPF6Config) { c.Areas = vl("10.0.0.1", 3) })
	noRoute6(t, r0, "2001:db8:4::1/128")
	reconf6(r1, func(c *OSPF6Config) { c.Areas = vl("10.0.0.2", 3) })
	ospf6WantRoute(t, r0, "2001:db8:4::1/128", 40)
	reconf6(r2, func(c *OSPF6Config) { c.Areas = nil })
	noRoute6(t, r4, "2001:db8:10::1/128")
	eventually(t, 20*time.Second, "reason", func() bool {
		v := r1.Status().VirtualLinks
		return len(v) == 1 && !v[0].Up && strings.Contains(v[0].Why, "announces no address")
	})
}

func TestOSPF6VirtualLinkConfig(t *testing.T) {
	lines := `area 0.0.0.1 virtual-link 192.0.2.9
area 0.0.0.1 virtual-link 192.0.2.9 hello-interval 5
area 0.0.0.1 virtual-link 192.0.2.9 dead-interval 20
area 0.0.0.1 virtual-link 192.0.2.9 retransmit-interval 7
area 0.0.0.1 virtual-link 192.0.2.9 transmit-delay 2
area 0.0.0.1 virtual-link 192.0.2.9 authentication key-chain KC
area 0.0.0.1 virtual-link 192.0.2.10
area 0.0.0.1 virtual-link 192.0.2.10 authentication key-id 3 hash-algo hmac-sha-1 key vkey
`
	base := "router-id 192.0.2.1\n!\n"
	c := wantOwnLines(t, base+"ipv6 router ospf 1\n"+indentLines(lines, " ")+ospf6OptsLists)
	if v := c.OSPF6.Areas[0].VirtualLinks; len(v) != 2 || v[0].HelloInterval != 5 || v[0].Auth.KeyChain != "KC" || v[1].Auth.Key != "vkey" {
		t.Errorf("%+v", v)
	}
	wantOwnLines(t, base+"router ospfv3 1\n address-family ipv6 unicast\n"+indentLines(lines, "  ")+ospf6OptsLists)
	one := mustParse(t, base+"ipv6 router ospf 1\n area 1 virtual-link 192.0.2.9 hello-interval 5 dead-interval 20 authentication key-id 3 hash-algo hmac-sha-1 key vkey\n")
	if v := one.OSPF6.Areas[0].VirtualLinks[0]; v.HelloInterval != 5 || v.DeadInterval != 20 || v.Auth.KeyID != 3 {
		t.Errorf("one line: %+v", v)
	}
	for text, want := range map[string]string{
		"router ospfv3 1\n address-family ipv4 unicast\n  area 1 virtual-link 192.0.2.9\n": "ipv4 address family has no virtual links",
		"ipv6 router ospf 1\n area 0 virtual-link 192.0.2.9\n":                             "other than the backbone",
		"ipv6 router ospf 1\n area 1 stub\n area 1 virtual-link 192.0.2.9\n":               "normal transit area",
	} {
		if _, err := parseIOS(base + text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

// The PE settings and sham links in the VRF address families of "router ospfv3".
func TestOSPFv3FamilyPEConfig(t *testing.T) {
	pe := `domain-id 10.255.0.1
domain-id type 0105 value 0A0000000001 secondary
redistribute bgp
area 0.0.0.0 sham-link 2001:db8:ffff::1 2001:db8:ffff::2
area 0.0.0.0 sham-link 2001:db8:ffff::1 2001:db8:ffff::2 cost 5
area 0.0.0.0 sham-link 2001:db8:ffff::1 2001:db8:ffff::2 authentication key-id 3 hash-algo hmac-sha-1 key skey
`
	text := `router-id 192.0.2.1
!
vrf definition red
 rd 65000:1
!
vrf definition blue
 rd 65000:2
!
router bgp 65000
 bgp router-id 192.0.2.1
!
router ospfv3 1
 address-family ipv4 unicast vrf red
` + indentLines(pe, "  ") + ` address-family ipv6 unicast vrf red
` + indentLines(pe, "  ") + ` address-family ipv6 unicast vrf blue
  capability vrf-lite
  domain-id null
`
	c := mustParse(t, text)
	if again := mustParse(t, renderIOS(c)); marshal(again) != marshal(c) {
		t.Fatalf("round trip:\n%s", renderIOS(c))
	}
	for _, v4 := range []bool{true, false} {
		o := c.ospf6In("red", v4)
		if o == nil || !o.PE.active() || len(o.PE.Secondary) != 1 || len(o.Areas) != 1 || len(o.Areas[0].ShamLinks) != 1 || o.Areas[0].ShamLinks[0].Cost != 5 {
			t.Errorf("v4 %v: %s", v4, marshal(o))
		}
	}
	if o := c.ospf6In("blue", false); o.PE.active() || !o.PE.VRFLite {
		t.Errorf("blue: %s", marshal(o))
	}
	n := 0
	c.eachSham(func(vrf string, _ OSPFShamConf) { n++ })
	if n != 2 {
		t.Errorf("%d sham links, want one per family", n)
	}
	for _, bad := range []string{" domain-id null\n", " area 0 sham-link 2001:db8::1 2001:db8::2\n", " address-family ipv4 unicast vrf red\n  domain-tag 5\n"} {
		if _, err := parseIOS("router ospfv3 1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A sham link for IPv4 routes: IPv6 addresses for its ends, IPv4 routes over the VPN.
func TestOSPFv3IPv4ShamLink(t *testing.T) {
	t.Parallel()
	l, n := newOSPF6Lab(t), &shamNet{}
	a, b := "2001:db8:ffff::1", "2001:db8:ffff::2"
	pe := func(src, dst string) func(*OSPF6) {
		return func(o *OSPF6) {
			c := *o.cfg
			c.Areas = []OSPF6AreaConf{{ID: "0.0.0.0", ShamLinks: []OSPFShamConf{{Source: src, Destination: dst, Cost: 5}}}}
			o.cfg, o.vrf, o.sham.open = &c, "red", n.open
			o.applyPE()
			testConnected(o.mrib, src+"/128")
		}
	}
	v4 := func(red ...string) OSPF6Config { return OSPF6Config{v4: true, v3: true, Redistribute: red} }
	i := func(seg string, k int, cost int) labIf6 {
		return labIf6{seg: seg, addr: fmt.Sprintf("10.%d.0.%d/24", len(seg)*10+int(seg[1]), k), ll: fmt.Sprintf("fe80::%d", k), cost: cost, inst: ospf6InstIPv4}
	}
	ce1 := l.router("ce1", "10.0.0.1", v4(), i("s1", 1, 10), i("bd", 11, 100), labIf6{addr: "10.11.0.1/32", loop: true, inst: ospf6InstIPv4})
	l.router("ce2", "10.0.0.2", v4(), i("s2", 1, 10), i("bd", 12, 100), labIf6{addr: "10.22.0.1/32", loop: true, inst: ospf6InstIPv4})
	l.prep = pe(a, b)
	pe1 := l.router("pe1", "192.0.2.1", v4("bgp"), i("s1", 2, 10))
	l.prep = pe(b, a)
	pe2 := l.router("pe2", "192.0.2.2", v4("bgp"), i("s2", 2, 10))
	l.prep = nil
	for _, o := range []*OSPF6{pe1, pe2} {
		o.mu.Lock()
		for _, x := range o.cfg.Interfaces {
			ii, _ := o.resolve(x.Name)
			testConnected(o.mrib, ii.Addr6[0].Masked().String())
		}
		o.mu.Unlock()
	}
	vpn := newTestVPN(t, pe1.mrib, pe2.mrib)
	want := func(m uint32, nh string) {
		t.Helper()
		if r := ospf6WantRoute(t, ce1, "10.22.0.1/32", m); !strings.HasSuffix(r.NextHop.String(), nh) {
			t.Errorf("next hop %s", r.NextHop)
		}
	}
	want(25, ".2")
	eventually(t, 10*time.Second, "pe1 forwards by the VPN route", func() bool {
		r, _ := pe1.mrib.selectedExact(pfx("10.22.0.1/32"))
		return r.fromVPN()
	})
	if st := pe1.Status(); len(st.ShamLinks) != 1 || st.ShamLinks[0].State != "Full" {
		t.Errorf("status %+v", st.ShamLinks)
	}
	vpn.setCut(true)
	want(100, ".12")
	vpn.setCut(false)
	want(25, ".2")
}

// BIRD announces a loopback for its virtual links and sends from the address of the
// interface: the router ID tells who the far end is.
func TestOSPF6VirtualLinkOtherSource(t *testing.T) {
	t.Parallel()
	l, w := newOSPF6Lab(t), &shamNet{from: map[netip.Addr]netip.Addr{ip("2001:db8:22::1"): ip("2001:db8:1::2")}}
	l.prep = func(o *OSPF6) { o.sham.open = w.open }
	vl := func(peer string) OSPF6Config {
		return OSPF6Config{Areas: []OSPF6AreaConf{{ID: "0.0.0.1", VirtualLinks: []OSPF6VLinkConf{{Peer: peer}}}}}
	}
	r1 := l.router("r1", "10.0.0.1", vl("10.0.0.2"), labIf6{addr: "2001:db8:11::1/128", loop: true}, labIf6{seg: "a1", addr: "2001:db8:1::1/64", ll: "fe80::1", cost: 10, area: "0.0.0.1"})
	r2 := l.router("r2", "10.0.0.2", vl("10.0.0.1"), labIf6{seg: "a1", addr: "2001:db8:1::2/64", ll: "fe80::2", cost: 10, area: "0.0.0.1"},
		labIf6{addr: "2001:db8:22::1/128", loop: true, area: "0.0.0.1"}, labIf6{addr: "2001:db8:33::1/128", loop: true, area: "0.0.0.3"})
	ospf6WantRoute(t, r1, "2001:db8:33::1/128", 10)
	ospf6WantRoute(t, r2, "2001:db8:11::1/128", 10)
	// a packet of another router is not the far end's
	r1.mu.Lock()
	defer r1.mu.Unlock()
	i := r1.vl.up[vlKey{1, r2.rid}]
	r1.receive(ospf6Rx{ifc: i, src: ip("2001:db8:1::2"), dst: i.virt.src, data: buildOSPF6(ospfHello, 99, 0, i.inst, encodeHello6(r1.helloPkt(i)))})
	if len(i.nbrs) != 1 {
		t.Errorf("%d neighbors on a virtual link", len(i.nbrs))
	}
}
