package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// R1 and R2 are border routers joined by a fast link in area 0 and, in area 1, only through
// R3 over slow links. Without a second adjacency on the fast link, traffic between them for
// networks of area 1 takes the slow way: intra-area paths always win.
func multiAreaNet(t *testing.T, bcast bool, multi1, multi2 []OSPFMultiArea) (l *ospfLab, r1, r2, r3 *OSPF) {
	l = newOSPFLab(t)
	conf := func(m []OSPFMultiArea) func(o *OSPF) {
		return func(o *OSPF) {
			o.cfg.Interfaces = slices.Clone(o.cfg.Interfaces)
			o.cfg.Interfaces[0].MultiAreas = m
			o.qol.user = o.cfg
		}
	}
	l.prep = conf(multi1)
	r1 = l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10, bcast: bcast},
		labIf{seg: "s13", addr: "10.0.13.1/24", area: "0.0.0.1", cost: 100},
		labIf{addr: "10.1.1.1/32", loop: true, area: "0.0.0.1"})
	l.prep = conf(multi2)
	r2 = l.router("r2", "2.2.2.2", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10, bcast: bcast},
		labIf{seg: "s23", addr: "10.0.23.2/24", area: "0.0.0.1", cost: 100},
		labIf{addr: "10.2.2.2/32", loop: true, area: "0.0.0.1"})
	l.prep = nil
	r3 = l.router("r3", "3.3.3.3", OSPFConfig{Area: "0.0.0.1"},
		labIf{seg: "s13", addr: "10.0.13.3/24", cost: 100},
		labIf{seg: "s23", addr: "10.0.23.3/24", cost: 100})
	return
}

func TestOSPFMultiArea(t *testing.T) {
	t.Parallel()
	t.Run("without", func(t *testing.T) {
		t.Parallel()
		_, r1, _, _ := multiAreaNet(t, false, nil, nil)
		if rt := ospfWantRoute(t, r1, "10.2.2.2/32", 200); rt.NextHop != ip("10.0.13.3") {
			t.Errorf("next hop %v", rt.NextHop)
		}
	})
	for name, bcast := range map[string]bool{"point-to-point": false, "broadcast": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := []OSPFMultiArea{{Area: "0.0.0.1", Cost: 15}}
			l, r1, r2, r3 := multiAreaNet(t, bcast, m, m)
			for _, x := range []struct {
				o       *OSPF
				p, from string
			}{{r1, "10.2.2.2/32", "10.0.12.2"}, {r2, "10.1.1.1/32", "10.0.12.1"}} {
				if rt := ospfWantRoute(t, x.o, x.p, 15); rt.NextHop != ip(x.from) {
					t.Errorf("%s: next hop %v", x.p, rt.NextHop)
				}
			}
			// R3 sees the link too, and the link has no stub network in area 1
			ospfWantRoute(t, r3, "10.2.2.2/32", 100)
			r1.mu.Lock()
			_, links := decodeRouterLSA(r1.findLSA(1, lsaRouter, r1.rid).body())
			r1.mu.Unlock()
			found := false
			for _, k := range links {
				found = found || k == routerLink{ID: addrToU32(ip("2.2.2.2")), Data: addrToU32(ip("10.0.12.2")), Type: linkP2P, Metric: 15}
				if k.Type == linkStub && k.ID == addrToU32(ip("10.0.12.0")) {
					t.Error("the network of the link is in area 1")
				}
			}
			if !found {
				t.Errorf("no link with the neighbor's address: %+v", links)
			}
			st := r1.Status()
			if !slices.ContainsFunc(st.Interfaces, func(i OSPFIfaceStatus) bool {
				return i.Type == "multi-area" && i.Area == "0.0.0.1" && i.Cost == 15 && i.Nbrs == 1
			}) {
				t.Errorf("status %+v", st.Interfaces)
			}

			// the adjacency goes and returns with the configuration; the one of the interface stays
			since := func() (at time.Time) {
				r1.mu.Lock()
				defer r1.mu.Unlock()
				for _, i := range r1.ifaces {
					if i.ifc.Name == "r1-a" && i.parent == nil {
						for _, n := range i.nbrs {
							if n.state == nbrFull {
								at = n.since
							}
						}
					}
				}
				return at
			}
			// on a broadcast network it waits for the election of the designated router
			eventually(t, 20*time.Second, "the interface's own adjacency", func() bool { return !since().IsZero() })
			was := since()
			set := func(m []OSPFMultiArea) {
				r1.mu.Lock()
				c := *r1.cfg
				c.Interfaces = slices.Clone(c.Interfaces)
				c.Interfaces[0].MultiAreas = m
				r1.mu.Unlock()
				r1.reconfigure(&c)
			}
			set(nil)
			ospfWantRoute(t, r1, "10.2.2.2/32", 200)
			set(m)
			ospfWantRoute(t, r1, "10.2.2.2/32", 15)
			set([]OSPFMultiArea{{Area: "0.0.0.1"}})
			ospfWantRoute(t, r1, "10.2.2.2/32", 10)
			if now := since(); !now.Equal(was) {
				t.Errorf("the interface's own adjacency was reset: %v, then %v", was, now)
			}

			// and with the link
			l.setDown("r1-a", true)
			ospfWantRoute(t, r1, "10.2.2.2/32", 200)
			l.setDown("r1-a", false)
			ospfWantRoute(t, r1, "10.2.2.2/32", 10)
		})
	}
}

// The other end may run an ordinary point-to-point interface in the area (RFC 5185 3.1).
func TestOSPFMultiAreaOrdinaryNeighbor(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.prep = func(o *OSPF) {
		o.cfg.Interfaces[0].MultiAreas = []OSPFMultiArea{{Area: "0.0.0.1"}}
		o.qol.user = o.cfg
	}
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	l.prep = nil
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{Area: "0.0.0.1"}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	if rt := ospfWantRoute(t, r1, "10.2.2.2/32", 10); rt.NextHop != ip("10.0.12.2") {
		t.Errorf("next hop %v", rt.NextHop)
	}
	if rt := ospfWantRoute(t, r2, "10.1.1.1/32", 10); rt.NextHop != ip("10.0.12.1") {
		t.Errorf("next hop %v", rt.NextHop)
	}
}

// A third router on a broadcast network does not get into the adjacency.
func TestOSPFMultiAreaTwoRoutersOnly(t *testing.T) {
	i := &ospfIface{area: 0, ifc: &ifaceInfo{Prefix: pfx("10.0.0.0/24")}, nbrs: map[netip.Addr]*ospfNbr{}}
	x := &ospfIface{area: 1, parent: i, p2p: true, nbrs: map[netip.Addr]*ospfNbr{ip("10.0.0.2"): {}}}
	i.multis = []*ospfIface{x}
	if i.multiFor(1, ip("10.0.0.2")) != x {
		t.Error("the neighbor is refused")
	}
	if i.multiFor(1, ip("10.0.0.3")) != nil || i.multiFor(1, ip("10.9.0.2")) != nil || i.multiFor(2, ip("10.0.0.2")) != nil {
		t.Error("another sender or area is accepted")
	}
	if x.multiDst(allSPFRouters) != ip("10.0.0.2") {
		t.Error("packets are not unicast")
	}
}

func TestOSPFMultiAreaConfig(t *testing.T) {
	text := "router-id 1.1.1.1\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n ip ospf 1 area 0\n ip ospf multi-area 1\n ip ospf multi-area 0.0.0.2 cost 50\nrouter ospf 1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if m := c.OSPF.Interfaces[0].MultiAreas; !slices.Equal(m, []OSPFMultiArea{{"0.0.0.1", 0}, {"0.0.0.2", 50}}) {
		t.Fatalf("%+v", m)
	}
	out := renderIOS(c)
	if !strings.Contains(out, " ip ospf multi-area 0.0.0.2 cost 50\n") {
		t.Fatal(out)
	}
	back, err := parseIOS(out)
	if err != nil || renderIOS(back) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	for _, m := range [][]OSPFMultiArea{{{"x", 0}}, {{"0.0.0.1", 70000}}, {{"0.0.0.1", 0}, {"0.0.0.1", 5}}} {
		if (&OSPF2IfaceOpts{MultiAreas: m}).validate("x") == nil {
			t.Errorf("%+v accepted", m)
		}
	}
}

// A virtual link in a VRF is taken by the configuration as elsewhere.
func TestOSPFVirtualLinkInVRF(t *testing.T) {
	text := "router-id 1.1.1.1\nvrf definition red\nrouter ospf 2 vrf red\n area 0.0.0.1 virtual-link 3.3.3.3\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out || !strings.Contains(out, " area 0.0.0.1 virtual-link 3.3.3.3") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A virtual link whose path in the transit area runs over a multi-area adjacency: R1 reaches
// R3, a border router behind R2, only by the link R1-R2. Its packets come in on an interface
// of the backbone, or on one of the transit area that has the backbone as its further area.
func TestOSPFVirtualLinkOverMultiArea(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		area, multi string
		bcast       bool
	}{
		"backbone link": {"0.0.0.0", "0.0.0.1", false}, "backbone LAN": {"0.0.0.0", "0.0.0.1", true},
		"transit link": {"0.0.0.1", "0.0.0.0", false}, "transit LAN": {"0.0.0.1", "0.0.0.0", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			vl := func(rid string) OSPFConfig {
				return OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.1", VirtualLinks: []string{rid}}}}
			}
			multi := func(o *OSPF) {
				o.cfg.Interfaces = slices.Clone(o.cfg.Interfaces)
				o.cfg.Interfaces[0].MultiAreas = []OSPFMultiArea{{Area: x.multi}}
				o.qol.user = o.cfg
			}
			l.prep = multi
			// R1's address on s14 comes first in its LSA: that is where R3 sends to, but R1 sends from s12
			r1 := l.router("r1", "1.1.1.1", vl("3.3.3.3"), labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10, area: x.area, bcast: x.bcast},
				labIf{seg: "s14", addr: "10.0.14.1/24", area: "0.0.0.1", cost: 10})
			l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10, area: x.area, bcast: x.bcast},
				labIf{seg: "s23", addr: "10.0.23.2/24", area: "0.0.0.1", cost: 10})
			l.prep = nil
			r3 := l.router("r3", "3.3.3.3", vl("1.1.1.1"), labIf{seg: "s23", addr: "10.0.23.3/24", area: "0.0.0.1", cost: 10},
				labIf{addr: "10.3.3.3/32", loop: true}) // in the backbone, which only the virtual link joins to the rest
			l.router("r4", "4.4.4.4", OSPFConfig{Area: "0.0.0.1"}, labIf{seg: "s14", addr: "10.0.14.4/24", cost: 10})
			l.setFar("s12", "10.0.23.3", "s23", "10.0.23.3")
			for _, a := range []string{"10.0.14.1", "10.0.12.1"} {
				l.setFar("s23", a, "s12", "10.0.12.1")
			}
			full := func(o *OSPF) bool {
				o.mu.Lock()
				defer o.mu.Unlock()
				for _, vi := range o.vlinks {
					return vi.hasFull() && len(vi.nbrs) == 1
				}
				return false
			}
			eventually(t, 60*time.Second, "the virtual link, Full at both ends", func() bool { return full(r1) && full(r3) })
			if rt := ospfWantRoute(t, r1, "10.3.3.3/32", 20); rt.NextHop != ip("10.0.12.2") {
				t.Errorf("next hop %v", rt.NextHop)
			}
			r1.mu.Lock()
			defer r1.mu.Unlock()
			for _, i := range r1.ifaces {
				if i.virt == nil && len(i.nbrs) != 1 {
					t.Errorf("%s in area %d has %d neighbors", i.ifc.Name, i.area, len(i.nbrs))
				}
			}
		})
	}
}

// The end of a multi-area adjacency says nothing about the interface's own neighbor, which
// has the same next hop: with microloop avoidance it was marked as failed for good.
func TestOSPFMultiAreaEndIsNoFailure(t *testing.T) {
	m := newMainRIB(nil)
	o := &OSPF{log: discardLogger(), cfg: &OSPFConfig{}, mrib: m}
	o.cfg.FastReroute = &FRRConfig{Microloop: true}
	i := &ospfIface{p2p: true, ifc: &ifaceInfo{Name: "eth0", Index: 7}, nbrs: map[netip.Addr]*ospfNbr{}}
	x := &ospfIface{p2p: true, parent: i, area: 1, ifc: i.ifc, nbrs: map[netip.Addr]*ospfNbr{}}
	k := PathKey{ip("10.0.0.2"), 7}
	for _, c := range []struct {
		i    *ospfIface
		want bool
	}{{x, false}, {i, true}} {
		o.hold.listed = map[PathKey]bool{k: true}
		o.setNbrState(&ospfNbr{ifc: c.i, addr: k.Addr, rid: 2, state: nbrFull}, nbrDown)
		if got := m.failures().has(k.Addr, k.Ifindex); got != c.want {
			t.Errorf("multi-area %v: failed %v", c.i.parent != nil, got)
		}
	}
}

// Link state names each end of a link by its own address, whichever end has a multi-area
// adjacency: there the link data is the other one's.
func TestOSPFMultiAreaLinkAddresses(t *testing.T) {
	a1, a2 := addrToU32(ip("10.0.12.1")), addrToU32(ip("10.0.12.2"))
	p2p := func(id, data uint32) routerLink { return routerLink{ID: id, Data: data, Type: linkP2P, Metric: 10} }
	net := routerLink{ID: addrToU32(ip("10.0.12.0")), Data: 0xffffff00, Type: linkStub, Metric: 10}
	other := []routerLink{p2p(3, addrToU32(ip("10.0.13.1"))), {ID: addrToU32(ip("10.0.13.0")), Data: 0xffffff00, Type: linkStub, Metric: 10}}
	for _, x := range []struct {
		name   string
		r1, r2 []routerLink
		want   string // R1's link to R2
	}{
		{"ordinary", []routerLink{p2p(2, a1), net}, []routerLink{p2p(1, a2), net}, "[i10.0.12.1][n10.0.12.2]"},
		{"R1 multi-area", []routerLink{p2p(2, a2)}, []routerLink{p2p(1, a2), net}, "[n10.0.12.2]"},
		{"R2 multi-area", []routerLink{p2p(2, a1), net}, []routerLink{p2p(1, a1)}, "[i10.0.12.1]"},
		{"both", append([]routerLink{p2p(2, a2)}, other...), []routerLink{p2p(1, a1)}, "[i10.0.12.1][n10.0.12.2]"},
		{"prefix suppression", []routerLink{p2p(2, a1)}, []routerLink{p2p(1, a2)}, "[i10.0.12.1][n10.0.12.2]"},
	} {
		o := lsOSPFTestDB(1, buildLSA(lsaKey{lsaRouter, 1, 1, 0}, optE, initialSeq, encodeRouterLSA(0, x.r1)),
			buildLSA(lsaKey{lsaRouter, 2, 2, 0}, optE, initialSeq, encodeRouterLSA(0, x.r2)))
		found := false
		for k := range lsTexts(o.linkState(), lsOrigin{lsProtoOSPF, 0, 65000}) {
			found = found || strings.Contains(k, "[r0.0.0.1]][R[c65000][a0.0.0.0][r0.0.0.2]][L"+x.want+"]")
		}
		if !found {
			t.Errorf("%s: no link %s in %v", x.name, x.want, lsTexts(o.linkState(), lsOrigin{lsProtoOSPF, 0, 65000}))
		}
	}
}
