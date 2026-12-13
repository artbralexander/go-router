package main

import (
	"testing"
	"time"
)

// R1 (area 0) -- R2 (ABR 0/1) ==area 1== R3 (ABR 1/2, no backbone link) -- R4 (area 2).
// R2 and R3 join R3 to the backbone with a virtual link through area 1.
func vlinkNet(t *testing.T, vl bool) (l *ospfLab, r1, r2, r3, r4 *OSPF) {
	l = newOSPFLab(t)
	var a2, a3 []OSPFAreaConf
	if vl {
		a2 = []OSPFAreaConf{{ID: "0.0.0.1", VirtualLinks: []string{"3.3.3.3"}}}
		a3 = []OSPFAreaConf{{ID: "0.0.0.1", VirtualLinks: []string{"2.2.2.2"}}}
	}
	r1 = l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 = l.router("r2", "2.2.2.2", OSPFConfig{Areas: a2},
		labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10},
		labIf{seg: "s23", addr: "10.0.23.2/24", area: "0.0.0.1", cost: 20})
	r3 = l.router("r3", "3.3.3.3", OSPFConfig{Area: "0.0.0.1", Areas: a3},
		labIf{seg: "s23", addr: "10.0.23.3/24", cost: 20},
		labIf{seg: "s34", addr: "10.0.34.3/24", area: "0.0.0.2", cost: 30})
	r4 = l.router("r4", "4.4.4.4", OSPFConfig{Area: "0.0.0.2"},
		labIf{seg: "s34", addr: "10.0.34.4/24", cost: 30}, labIf{addr: "10.4.4.4/32", loop: true})
	return
}

func TestOSPFVirtualLink(t *testing.T) {
	t.Parallel()
	_, r1, r2, r3, r4 := vlinkNet(t, true)
	// the virtual link comes up: R3 is attached to the backbone through R2
	eventually(t, 30*time.Second, "virtual link adjacency", func() bool {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		vi := r3.vlinks[vlKey{transit: 1, peer: addrToU32(ip("2.2.2.2"))}]
		return vi != nil && vi.hasFull()
	})
	// the backbone reaches area 2 across the link: 10 (r1-r2) + 20 (VL cost = r2-r3) + 30 + 0
	rt := ospfWantRoute(t, r1, "10.4.4.4/32", 60)
	if rt.NextHop != ip("10.0.12.2") {
		t.Errorf("next hop %v", rt.NextHop)
	}
	// area 2 reaches the backbone, and its traffic leaves through the transit area
	rt = ospfWantRoute(t, r4, "10.1.1.1/32", 60)
	if rt.NextHop != ip("10.0.34.3") {
		t.Errorf("r4 next hop %v", rt.NextHop)
	}
	rt = ospfWantRoute(t, r3, "10.1.1.1/32", 30)
	if rt.NextHop != ip("10.0.23.2") {
		t.Errorf("a route through the virtual link must leave through the transit area, got %v", rt.NextHop)
	}
	// both ends are area border routers and flag the link in their transit-area LSAs
	for _, o := range []*OSPF{r2, r3} {
		o.mu.Lock()
		l := o.findLSA(1, lsaRouter, o.rid)
		var flags uint8
		if l != nil {
			flags, _ = decodeRouterLSA(l.body())
		}
		o.mu.Unlock()
		if flags&0x05 != 0x05 {
			t.Errorf("router LSA flags %#x: want B and V", flags)
		}
	}
}

func TestOSPFWithoutVirtualLinkAreaIsCutOff(t *testing.T) {
	t.Parallel()
	_, r1, _, r3, _ := vlinkNet(t, false)
	eventually(t, 30*time.Second, "r3 neighbors", func() bool { return len(r3.Status().Neighbors) == 2 })
	ospfWantRoute(t, r3, "10.4.4.4/32", 0)
	ospfWantNoRoute(t, r1, "10.4.4.4/32")
}

func TestOSPFVirtualLinkDownWhenTransitBreaks(t *testing.T) {
	t.Parallel()
	l, r1, _, r3, _ := vlinkNet(t, true)
	ospfWantRoute(t, r1, "10.4.4.4/32", 60)
	// the transit interface of r3 goes away: the far end becomes unreachable
	l.setDown("r3-a", true)
	eventually(t, 30*time.Second, "virtual link removed", func() bool {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		return len(r3.vlinks) == 0
	})
	eventually(t, 30*time.Second, "backbone loses area 2", func() bool {
		_, ok := r1.route("10.4.4.4/32")
		return !ok
	})
}

func TestOSPFVirtualLinkConfig(t *testing.T) {
	text := "router-id 1.1.1.1\nrouter ospf 1\n area 0.0.0.1 virtual-link 3.3.3.3\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if a := c.OSPF.Areas; len(a) != 1 || len(a[0].VirtualLinks) != 1 || a[0].VirtualLinks[0] != "3.3.3.3" {
		t.Fatalf("%+v", c.OSPF.Areas)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	for name, a := range map[string]OSPFAreaConf{
		"backbone transit": {ID: "0.0.0.0", VirtualLinks: []string{"3.3.3.3"}},
		"stub transit":     {ID: "0.0.0.1", Type: "stub", VirtualLinks: []string{"3.3.3.3"}},
		"bad id":           {ID: "0.0.0.1", VirtualLinks: []string{"nope"}},
		"duplicate":        {ID: "0.0.0.1", VirtualLinks: []string{"3.3.3.3", "3.3.3.3"}},
	} {
		oc := &OSPFConfig{Areas: []OSPFAreaConf{a}}
		if oc.validateAreas() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
