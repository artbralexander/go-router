package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOSPFP2MPIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf network point-to-multipoint
interface eth2
 ip address 10.0.1.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf network point-to-multipoint non-broadcast
interface eth3
 ip address 10.0.2.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf network non-broadcast
router ospf 1
 neighbor 10.0.2.2 priority 5 poll-interval 60
 neighbor 10.0.2.3
 neighbor 10.0.1.2 poll-interval 30
end
`)
	if e != nil {
		t.Fatal(e)
	}
	nets := map[string]string{}
	for _, i := range c.OSPF.Interfaces {
		nets[i.Name] = i.Network
	}
	if nets["eth1"] != ospfNetP2MP || nets["eth2"] != ospfNetP2MPNB || nets["eth3"] != ospfNetNBMA {
		t.Fatalf("%v", nets)
	}
	want := []OSPFNeighborConf{{Address: "10.0.2.2", Priority: 5, PollInterval: 60}, {Address: "10.0.2.3"}, {Address: "10.0.1.2", PollInterval: 30}}
	if !reflect.DeepEqual(c.OSPF.Neighbors, want) {
		t.Fatalf("%+v", c.OSPF.Neighbors)
	}
	text := renderIOS(c)
	for _, l := range []string{" ip ospf network point-to-multipoint\n", " ip ospf network point-to-multipoint non-broadcast\n",
		" ip ospf network non-broadcast\n", " neighbor 10.0.2.2 priority 5 poll-interval 60\n", " neighbor 10.0.2.3\n"} {
		if !strings.Contains(text, l) {
			t.Fatalf("missing %q in\n%s", l, text)
		}
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
	// a second line for the same neighbor replaces the first
	d, e := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n neighbor 10.0.2.2 priority 5\n neighbor 10.0.2.2 poll-interval 9\nend\n")
	if e != nil || len(d.OSPF.Neighbors) != 1 || d.OSPF.Neighbors[0] != (OSPFNeighborConf{Address: "10.0.2.2", PollInterval: 9}) {
		t.Fatalf("%+v %v", d.OSPF, e)
	}
}

func TestOSPFP2MPValidation(t *testing.T) {
	for _, bad := range []string{
		`{"router_id":"1.1.1.1","ospf":{"interfaces":[{"name":"eth1","network":"bogus"}]}}`,
		`{"router_id":"1.1.1.1","ospf":{"neighbors":[{"address":"2001:db8::1"}]}}`,
		`{"router_id":"1.1.1.1","ospf":{"neighbors":[{"address":"224.0.0.5"}]}}`,
		`{"router_id":"1.1.1.1","ospf":{"neighbors":[{"address":"10.0.0.2"},{"address":"10.0.0.2"}]}}`,
		`{"router_id":"1.1.1.1","ospf":{"neighbors":[{"address":"10.0.0.2","priority":256}]}}`,
		`{"router_id":"1.1.1.1","ospf":{"neighbors":[{"address":"10.0.0.2","poll_interval":-1}]}}`,
	} {
		if _, err := parseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n neighbor 10.0.0.2 priority 300\nend\n"); err == nil {
		t.Error("priority 300 accepted")
	}
}

// Three routers on one point-to-multipoint segment: no DR, host routes to each neighbor,
// loopbacks reachable directly through the neighbor that owns them.
func TestOSPFP2MPLab(t *testing.T) {
	t.Parallel()
	for _, nb := range []bool{false, true} {
		name, net := "multicast", ospfNetP2MP
		if nb {
			name, net = "non-broadcast", ospfNetP2MPNB
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			l.segs["hub"] = &ospfSeg{nbma: nb}
			cfg := func(peers ...string) OSPFConfig {
				c := OSPFConfig{}
				if nb {
					for _, p := range peers {
						c.Neighbors = append(c.Neighbors, OSPFNeighborConf{Address: p, PollInterval: 1})
					}
				}
				return c
			}
			r1 := l.router("r1", "1.1.1.1", cfg("10.0.0.2", "10.0.0.3"), labIf{seg: "hub", addr: "10.0.0.1/24", cost: 10, net: net}, labIf{addr: "10.1.1.1/32", loop: true})
			r2 := l.router("r2", "2.2.2.2", cfg("10.0.0.1"), labIf{seg: "hub", addr: "10.0.0.2/24", cost: 10, net: net}, labIf{addr: "10.2.2.2/32", loop: true})
			r3 := l.router("r3", "3.3.3.3", cfg("10.0.0.1"), labIf{seg: "hub", addr: "10.0.0.3/24", cost: 10, net: net}, labIf{addr: "10.3.3.3/32", loop: true})
			// hub and spoke when non-broadcast: r2 and r3 only know r1, so they reach each other through it
			r := ospfWantRoute(t, r1, "10.2.2.2/32", 10)
			if r.NextHop != ip("10.0.0.2") {
				t.Errorf("r1 -> r2 loopback via %v", r.NextHop)
			}
			ospfWantRoute(t, r1, "10.3.3.3/32", 10)
			ospfWantRoute(t, r1, "10.0.0.2/32", 10) // the neighbor's host route
			if nb {
				r = ospfWantRoute(t, r2, "10.3.3.3/32", 20)
				if r.NextHop != ip("10.0.0.1") {
					t.Errorf("r2 -> r3 via %v, want the hub", r.NextHop)
				}
				ospfWantRoute(t, r2, "10.0.0.3/32", 20)
			} else {
				r = ospfWantRoute(t, r2, "10.3.3.3/32", 10)
				if r.NextHop != ip("10.0.0.3") {
					t.Errorf("r2 -> r3 via %v", r.NextHop)
				}
			}
			ospfWantRoute(t, r3, "10.1.1.1/32", 10)
			st := r1.Status()
			if st.Interfaces[0].Type != net || st.Interfaces[0].State != "Point-To-Point" || st.Interfaces[0].DR != "" {
				t.Errorf("%+v", st.Interfaces[0])
			}
			for _, n := range st.Neighbors {
				if n.Role != "-" || n.State != "Full" {
					t.Errorf("%+v", n)
				}
			}
			// the router LSA: a point-to-point link per neighbor, our /32, no subnet stub
			r1.mu.Lock()
			_, links := decodeRouterLSA(r1.lsdb[lsaKey{lsaRouter, r1.rid, r1.rid, 0}].body())
			r1.mu.Unlock()
			p2p, host := 0, false
			for _, lk := range links {
				switch {
				case lk.Type == linkP2P:
					p2p++
				case lk.Type == linkStub && lk.ID == addrToU32(ip("10.0.0.1")) && lk.Data == 0xffffffff && lk.Metric == 0:
					host = true
				case lk.Type == linkStub && lk.Data != 0xffffffff:
					t.Errorf("subnet stub on p2mp: %+v", lk)
				}
			}
			if p2p != 2 || !host {
				t.Errorf("links %+v", links)
			}
		})
	}
}

// Three routers on an NBMA segment that drops multicast: they find each other through the
// configured neighbors, elect a DR and exchange routes.
func TestOSPFNBMALab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.segs["nbma"] = &ospfSeg{nbma: true}
	nb := func(prio int, peers ...string) OSPFConfig {
		c := OSPFConfig{}
		for _, p := range peers {
			c.Neighbors = append(c.Neighbors, OSPFNeighborConf{Address: p, Priority: prio, PollInterval: 1})
		}
		return c
	}
	r1 := l.router("r1", "1.1.1.1", nb(1, "10.0.0.2", "10.0.0.3"), labIf{seg: "nbma", addr: "10.0.0.1/24", cost: 10, net: ospfNetNBMA}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", nb(1, "10.0.0.1", "10.0.0.3"), labIf{seg: "nbma", addr: "10.0.0.2/24", cost: 10, net: ospfNetNBMA}, labIf{addr: "10.2.2.2/32", loop: true})
	// r3 is not eligible and configures no neighbors: it answers the eligible routers' polls
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "nbma", addr: "10.0.0.3/24", cost: 10, net: ospfNetNBMA, prio: new(int)}, labIf{addr: "10.3.3.3/32", loop: true})

	r := ospfWantRoute(t, r3, "10.2.2.2/32", 10)
	if r.NextHop != ip("10.0.0.2") {
		t.Errorf("r3 -> r2 via %v", r.NextHop)
	}
	ospfWantRoute(t, r1, "10.3.3.3/32", 10)
	ospfWantRoute(t, r2, "10.1.1.1/32", 10)
	eventually(t, 10*time.Second, "dr election", func() bool {
		st := r1.Status()
		return st.Interfaces[0].Type == ospfNetNBMA && st.Interfaces[0].DR == "10.0.0.2" && st.Interfaces[0].BDR == "10.0.0.1"
	})
	if st := r3.Status(); st.Interfaces[0].State != "DROther" {
		t.Errorf("r3 state %s", st.Interfaces[0].State)
	}
	// a configured neighbor that never answers shows as Down
	r1.mu.Lock()
	r1.cfg.Neighbors = append(r1.cfg.Neighbors, OSPFNeighborConf{Address: "10.0.0.9"})
	r1.mu.Unlock()
	found := false
	for _, n := range r1.Status().Neighbors {
		if n.Address == "10.0.0.9" && n.State == "Down" {
			found = true
		}
	}
	if !found {
		t.Error("silent configured neighbor not listed")
	}
}

func TestOSPFNBMAHelloTargets(t *testing.T) {
	i := &ospfIface{nbma: true, prio: 1, state: "DROther", dr: ip("10.0.0.5"), bdr: ip("10.0.0.6")}
	if i.helloTo(ip("10.0.0.7"), 0) || !i.helloTo(ip("10.0.0.7"), 1) {
		t.Error("DROther: hellos to eligible neighbors only")
	}
	i.state = "DR"
	if !i.helloTo(ip("10.0.0.7"), 0) {
		t.Error("DR: hellos to every neighbor")
	}
	i.prio, i.state = 0, "DROther"
	if i.helloTo(ip("10.0.0.7"), 1) || !i.helloTo(ip("10.0.0.5"), 0) || !i.helloTo(ip("10.0.0.6"), 0) {
		t.Error("ineligible: hellos to DR and BDR only")
	}
	i.p2mp = true
	if !i.helloTo(ip("10.0.0.7"), 0) {
		t.Error("p2mp: hellos to every neighbor")
	}
}
