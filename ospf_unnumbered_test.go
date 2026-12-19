package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// unnumberedLab: r1 has two unnumbered links, both borrowing its loopback address,
// one to r2 and one to r3; r2 and r3 borrow theirs too. The segments drop unicast,
// as an unnumbered link where the kernel cannot reach the neighbor's address yet.
//
//	r2 (10.255.0.2) --s12-- r1 (10.255.0.1) --s13-- r3 (10.255.0.3)
func unnumberedLab(t *testing.T) (r1, r2, r3 *OSPF) {
	l := newOSPFLab(t)
	for _, s := range []string{"s12", "s13"} {
		l.segs[s] = &ospfSeg{mcastOnly: true}
	}
	r1 = l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{addr: "10.255.0.1/32", loop: true},
		labIf{seg: "s12", addr: "10.255.0.1/32", cost: 10},
		labIf{seg: "s13", addr: "10.255.0.1/32", cost: 10, bcast: true}) // configured broadcast: still point-to-point
	r2 = l.router("r2", "2.2.2.2", OSPFConfig{},
		labIf{addr: "10.255.0.2/32", loop: true},
		labIf{seg: "s12", addr: "10.255.0.2/32", cost: 10})
	r3 = l.router("r3", "3.3.3.3", OSPFConfig{},
		labIf{addr: "10.255.0.3/32", loop: true},
		labIf{seg: "s13", addr: "10.255.0.3/32", cost: 10},
		labIf{addr: "10.3.0.1/24", loop: true}) // a subnet behind r3
	return r1, r2, r3
}

func TestOSPFUnnumbered(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := unnumberedLab(t)

	// r1 reaches each neighbor out of the right link, though both links have the
	// same address, and installs the routes on-link: the neighbor's address is on
	// no subnet of the link
	for _, c := range []struct {
		pfx, nh string
		ifindex int
	}{{"10.255.0.2/32", "10.255.0.2", 11}, {"10.255.0.3/32", "10.255.0.3", 12}, {"10.3.0.0/24", "10.255.0.3", 12}} {
		r := ospfWantRoute(t, r1, c.pfx, 0)
		if r.NextHop != netip.MustParseAddr(c.nh) || r.Ifindex != c.ifindex || !r.Onlink {
			t.Errorf("r1 %s: via %s ifindex %d onlink %v, want via %s ifindex %d onlink", c.pfx, r.NextHop, r.Ifindex, r.Onlink, c.nh, c.ifindex)
		}
	}
	// two hops away, through r1
	r := ospfWantRoute(t, r2, "10.255.0.3/32", 20)
	if r.NextHop != netip.MustParseAddr("10.255.0.1") || !r.Onlink {
		t.Errorf("r2 10.255.0.3/32: via %s onlink %v, want via 10.255.0.1 onlink", r.NextHop, r.Onlink)
	}
	ospfWantRoute(t, r3, "10.255.0.2/32", 20)

	// r1's router LSA: point-to-point links named by ifindex (RFC 2328 12.4.1.1), and no
	// stub network for the unnumbered links, only the loopback's host route
	r1.mu.Lock()
	l := r1.findLSA(0, lsaRouter, addrToU32(netip.MustParseAddr("1.1.1.1")))
	var links []routerLink
	if l != nil {
		_, links = decodeRouterLSA(l.body())
	}
	r1.mu.Unlock()
	var p2p []uint32
	stubs := 0
	for _, lk := range links {
		switch lk.Type {
		case linkP2P:
			p2p = append(p2p, lk.Data)
		case linkStub:
			stubs++
			if lk.ID != addrToU32(netip.MustParseAddr("10.255.0.1")) || lk.Data != 0xffffffff {
				t.Errorf("r1 stub link %s/%s, want only the loopback 10.255.0.1/32", u32ToAddr(lk.ID), u32ToAddr(lk.Data))
			}
		}
	}
	slices.Sort(p2p)
	if !slices.Equal(p2p, []uint32{11, 12}) || stubs != 1 {
		t.Errorf("r1 router LSA: p2p link data %v and %d stubs, want [11 12] (ifindexes) and 1", p2p, stubs)
	}

	// status: both links unnumbered and point-to-point, with the borrowed address
	n := 0
	for _, i := range r1.Status().Interfaces {
		if i.Name == "r1-a" {
			if i.Unnumbered {
				t.Errorf("the loopback is not unnumbered: %+v", i)
			}
			continue
		}
		n++
		if !i.Unnumbered || i.Type != "point-to-point" || i.Address != "10.255.0.1/32" || i.IfIndex == 0 {
			t.Errorf("r1 %s: %+v, want unnumbered point-to-point 10.255.0.1/32", i.Name, i)
		}
	}
	if n != 2 {
		t.Errorf("r1 has %d unnumbered interfaces in its status, want 2", n)
	}
}

// A link going away takes only its own routes: the other unnumbered link with
// the same address keeps its neighbor.
func TestOSPFUnnumberedLinkDown(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	for _, s := range []string{"s12", "s13"} {
		l.segs[s] = &ospfSeg{mcastOnly: true}
	}
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{seg: "s12", addr: "10.255.0.1/32", cost: 10},
		labIf{seg: "s13", addr: "10.255.0.1/32", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.255.0.2/32", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s13", addr: "10.255.0.3/32", cost: 10}, labIf{addr: "10.3.3.3/32", loop: true})
	ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	ospfWantRoute(t, r1, "10.3.3.3/32", 10)
	l.setDown("r1-a", true)
	eventually(t, 15*time.Second, "r2's route withdrawn", func() bool {
		_, have := r1.route("10.2.2.2/32")
		return !have
	})
	if r, ok := r1.route("10.3.3.3/32"); !ok || r.Ifindex != 11 || !r.Onlink {
		t.Fatalf("r3's route after r1-a went down: %+v %v, want via ifindex 11 on-link", r, ok)
	}
}

// A numbered point-to-point link is unchanged: its address names it in the router
// LSA, its subnet is a stub network, and routes through it are not on-link.
func TestOSPFNumberedP2PNotOnlink(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/30", cost: 10})
	l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/30", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	r := ospfWantRoute(t, r1, "10.2.2.2/32", 10)
	if r.Onlink || r.NextHop != netip.MustParseAddr("10.0.12.2") {
		t.Errorf("numbered link: %+v, want via 10.0.12.2, not on-link", r)
	}
	for _, i := range r1.Status().Interfaces {
		if i.Unnumbered || i.Address != "10.0.12.1/30" {
			t.Errorf("numbered link status %+v, want 10.0.12.1/30 and not unnumbered", i)
		}
	}
}

// OSPFv3 runs over link-local addresses: links with no global address, and links
// whose link-local address is the same on every interface (fe80::1 configured by
// hand on both of r2's links), still form adjacencies, and routes leave through
// the right interface with the neighbor's link-local address as next hop.
//
//	r1 --s12-- r2 --s23 (broadcast, DR election)-- r3
func TestOSPF6LinkLocalOnly(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{},
		labIf6{seg: "s12", ll: "fe80::1", cost: 10},
		labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s12", ll: "fe80::2", cost: 10},
		labIf6{seg: "s23", ll: "fe80::2", cost: 10, bcast: true})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{},
		labIf6{seg: "s23", ll: "fe80::3", cost: 10, bcast: true},
		labIf6{addr: "2001:db8:3::3/128", loop: true})
	r := ospf6WantRoute(t, r1, "2001:db8:3::3/128", 0)
	if r.NextHop != netip.MustParseAddr("fe80::2") || r.Ifindex != 10 {
		t.Errorf("r1 2001:db8:3::3/128: via %s ifindex %d, want via fe80::2 ifindex 10", r.NextHop, r.Ifindex)
	}
	r = ospf6WantRoute(t, r2, "2001:db8:1::1/128", 10)
	if r.NextHop != netip.MustParseAddr("fe80::1") || r.Ifindex != 10 {
		t.Errorf("r2 2001:db8:1::1/128: via %s ifindex %d, want via fe80::1 ifindex 10", r.NextHop, r.Ifindex)
	}
	r = ospf6WantRoute(t, r2, "2001:db8:3::3/128", 10)
	if r.NextHop != netip.MustParseAddr("fe80::3") || r.Ifindex != 11 {
		t.Errorf("r2 2001:db8:3::3/128: via %s ifindex %d, want via fe80::3 ifindex 11", r.NextHop, r.Ifindex)
	}
	r = ospf6WantRoute(t, r3, "2001:db8:1::1/128", 20)
	if r.NextHop != netip.MustParseAddr("fe80::2") {
		t.Errorf("r3 2001:db8:1::1/128: via %s, want via fe80::2", r.NextHop)
	}
	if n := ospf6Full(r2); n != 2 {
		t.Errorf("r2 has %d full neighbors, want 2", n)
	}
}

// The configuration an unnumbered OSPF link is written with: "ip unnumbered" plus
// "ip ospf ... area", and OSPFv3 on the same interface with only its link-local
// address. It must load and render back unchanged.
func TestOSPFUnnumberedConfig(t *testing.T) {
	const text = `hostname r1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0.0.0.0
 ipv6 address 2001:db8::1/128
 ipv6 ospf 1 area 0.0.0.0
interface eth1
 ip unnumbered Loopback0
 ip ospf 1 area 0.0.0.0
 ip ospf network point-to-point
 ipv6 ospf 1 area 0.0.0.0
 ipv6 ospf network point-to-point
router ospf 1
 router-id 10.255.0.1
ipv6 router ospf 1
 router-id 10.255.0.1
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	var v2, v3 bool
	for _, i := range c.OSPF.Interfaces {
		v2 = v2 || i.Name == "eth1" && i.Network == "point-to-point"
	}
	if c.OSPF6 != nil {
		for _, i := range c.OSPF6.Interfaces {
			v3 = v3 || i.Name == "eth1" && i.Network == "point-to-point"
		}
	}
	if !v2 || !v3 {
		t.Fatalf("eth1 in OSPF %v, in OSPFv3 %v; want both", v2, v3)
	}
	again, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(again) != renderIOS(c) {
		t.Errorf("render changed:\n%s\n---\n%s", renderIOS(c), renderIOS(again))
	}
}

// On VPP an unnumbered port is left to the kernel (VPP does not borrow addresses), and
// an OSPF route through it, installed on-link, goes to the kernel through the door:
// the kernel forwards it with the neighbor entry it resolved on the link.
func TestOSPFUnnumberedVPP(t *testing.T) {
	c, err := parseIOS("router-id 10.255.0.1\ndataplane vpp\n port eth1 dpdk 0000:00:04.0\n port eth2 dpdk 0000:00:05.0\n!\n" +
		"interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n ip ospf 1 area 0\n!\n" +
		"interface eth1\n ip address 10.1.0.1/24\n!\n" +
		"interface eth2\n ip unnumbered Loopback0\n ip ospf 1 area 0\n!\nrouter ospf 1\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	if m := vppPortModes(c); m["eth2"] != "ip unnumbered" || m["eth1"] != "" {
		t.Fatalf("port modes %v, want eth2 in the kernel for ip unnumbered", m)
	}

	d, f, _ := vppRig(t)
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}}, "eth2": {Kernel: "ip unnumbered"}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	var kernel []*Route
	tee := &vppTeeFIB{inner: captureFIB{&kernel}, dp: d}
	r := rt("10.20.0.0/16", "10.255.0.2", 6) // eth2: the neighbor's borrowed address
	r.Proto, r.Onlink = "ospf", true
	if err := tee.Replace(r); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if v := f.route(0, "10.20.0.0/16"); v == nil || v.Paths[0].SwIfIndex != 11 || v.Paths[0].NextHop != vppKernelNH4 {
		t.Errorf("VPP route %+v, want it through the door to the kernel", v)
	}
	if len(kernel) != 1 || !kernel[0].Onlink || kernel[0].Ifindex != 6 || kernel[0].NextHop != netip.MustParseAddr("10.255.0.2") {
		t.Errorf("kernel routes %+v, want 10.20.0.0/16 via 10.255.0.2 ifindex 6 on-link", kernel)
	}
}

// captureFIB keeps the routes written to it.
type captureFIB struct{ got *[]*Route }

func (c captureFIB) Replace(r *Route) error { cp := *r; *c.got = append(*c.got, &cp); return nil }
func (c captureFIB) Delete(*Route) error    { return nil }
