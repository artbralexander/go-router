package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// shamNet carries the packets of sham links between the PEs of a test, while the VPN works.
type shamNet struct {
	mu    sync.Mutex
	conns map[netip.Addr]*shamPkt
	drop  bool // packets are lost, but the routes stay
	opens int
	from  map[netip.Addr]netip.Addr // packets of this address arrive from another
}

type shamPkt struct {
	net  *shamNet
	addr netip.Addr
	*memPkt
}

func (n *shamNet) open(vrf string, k shamKey, _ func() int, _ func(int) bool) (pktConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conns == nil {
		n.conns = map[netip.Addr]*shamPkt{}
	}
	c := &shamPkt{n, k.src, &memPkt{addr: k.src, ch: make(chan memMsg, 256), done: make(chan struct{})}}
	n.conns[k.src] = c
	n.opens++
	return c, nil
}

func (c *shamPkt) Send(dst netip.Addr, pkt []byte) error {
	c.net.mu.Lock()
	o, src := c.net.conns[dst], c.addr
	if a, ok := c.net.from[src]; ok {
		src = a
	}
	if c.net.drop {
		o = nil
	}
	c.net.mu.Unlock()
	if o != nil {
		select {
		case o.ch <- memMsg{data: slices.Clone(pkt), src: src, dst: dst}:
		default:
		}
	}
	return nil
}

func (n *shamNet) setDrop(d bool) { n.mu.Lock(); n.drop = d; n.mu.Unlock() }

const shamA, shamB = "203.0.113.1", "203.0.113.2"

// shamPE makes an instance a PE with a sham link in its area.
func shamPE(n *shamNet, src, dst string, c OSPFShamConf) func(*OSPF) {
	return func(o *OSPF) {
		c.Source, c.Destination = src, dst
		cc := *o.cfg
		cc.Areas = append(slices.Clone(cc.Areas), OSPFAreaConf{ID: cc.Area, ShamLinks: []OSPFShamConf{c}})
		cc.PE = &OSPFPEConf{DomainID: "10.255.0.1"}
		o.cfg, o.vrf, o.pe.asn, o.sham.open = &cc, "red", 65000, n.open
		o.applyAreas(o.cfg)
		o.applyPE()
		testConnected(o.mrib, src+"/32")
	}
}

type shamSites struct {
	ce1, pe1, pe2, ce2 *OSPF
	vpn                *testVPN
	net                *shamNet
}

// newShamSites: ce1 - pe1 =VPN= pe2 - ce2, a backdoor of cost 100 between the CEs, and a
// sham link between the PEs, all in one area.
func newShamSites(t *testing.T, area string, c OSPFShamConf) *shamSites {
	l, s := newOSPFLab(t), &shamSites{net: &shamNet{}}
	conf := func(r ...string) OSPFConfig { return OSPFConfig{Area: area, Redistribute: r} }
	s.ce1 = l.router("ce1", "10.0.0.1", conf(), labIf{seg: "s1", addr: "10.1.0.1/24", cost: 10}, labIf{seg: "bd", addr: "10.9.0.1/24", cost: 100},
		labIf{addr: "10.11.0.1/32", loop: true})
	s.ce2 = l.router("ce2", "10.0.0.2", conf("static"), labIf{seg: "s2", addr: "10.2.0.1/24", cost: 10}, labIf{seg: "bd", addr: "10.9.0.2/24", cost: 100},
		labIf{addr: "10.22.0.1/32", loop: true})
	addStatic(s.ce2, "10.12.0.0/16")
	l.prep = shamPE(s.net, shamA, shamB, c)
	s.pe1 = l.router("pe1", "192.0.2.1", conf("bgp"), labIf{seg: "s1", addr: "10.1.0.2/24", cost: 10})
	l.prep = shamPE(s.net, shamB, shamA, c)
	s.pe2 = l.router("pe2", "192.0.2.2", conf("bgp"), labIf{seg: "s2", addr: "10.2.0.2/24", cost: 10})
	l.prep = nil
	testConnected(s.pe1.mrib, "10.1.0.0/24")
	testConnected(s.pe2.mrib, "10.2.0.0/24")
	s.vpn = newTestVPN(t, s.pe1.mrib, s.pe2.mrib)
	return s
}

// path follows the RIBs from a router to a prefix and returns the names passed.
func (s *shamSites) path(from *OSPF, p string) string {
	names := map[*OSPF]string{s.ce1: "ce1", s.pe1: "pe1", s.pe2: "pe2", s.ce2: "ce2"}
	owner := map[string]*OSPF{"10.1.0.1": s.ce1, "10.9.0.1": s.ce1, "10.2.0.1": s.ce2, "10.9.0.2": s.ce2, "10.1.0.2": s.pe1, "10.2.0.2": s.pe2, "192.0.2.1": s.pe1, "192.0.2.2": s.pe2}
	out := names[from]
	for o := from; ; {
		r, ok := o.mrib.selectedExact(pfx(p))
		if !ok {
			if o == s.ce1 && strings.HasPrefix(p, "10.11.") || o == s.ce2 && strings.HasPrefix(p, "10.22.") {
				return out
			}
			return out + " ?"
		}
		if r.Proto == "static" || r.Proto == "connected" {
			return out
		}
		o = owner[r.NextHop.String()]
		out += " " + names[o]
		if strings.Count(out, " ") > 6 {
			return out + " LOOP"
		}
	}
}

func (s *shamSites) wantPath(t *testing.T, from *OSPF, p, want string) {
	t.Helper()
	got := ""
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if got = s.path(from, p); got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("path to %s: %s, want %s\npe1 %+v", p, got, want, s.pe1.Status().ShamLinks)
}

func TestOSPFShamLink(t *testing.T) {
	t.Parallel()
	for _, area := range []string{"0.0.0.0", "0.0.0.1"} {
		t.Run(area, func(t *testing.T) {
			t.Parallel()
			s := newShamSites(t, area, OSPFShamConf{Cost: 5})
			// over the VPN: 10 to pe1, 5 for the sham link, 10 to ce2
			ospfWantRoute(t, s.ce1, "10.22.0.1/32", 25)
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 pe1 pe2 ce2")
			s.wantPath(t, s.ce2, "10.11.0.1/32", "ce2 pe2 pe1 ce1")
			s.wantPath(t, s.ce1, "10.12.0.0/16", "ce1 pe1 pe2 ce2") // an external of the other site
			s.wantPath(t, s.pe1, "10.2.0.0/24", "pe1 pe2")          // the other PE's subnet to its CE
			// intra-area at the CE: no summary, no external for it from a PE
			time.Sleep(500 * time.Millisecond)
			for _, adv := range []string{"192.0.2.1", "192.0.2.2"} {
				for _, p := range []string{"10.22.0.1/32", "10.11.0.1/32", "10.12.0.0/16", "10.1.0.0/24", "10.2.0.0/24", shamA + "/32", shamB + "/32"} {
					for _, typ := range []uint8{lsaSummary, lsaExternal} {
						if s.ce1.lsaFor(typ, p, adv) != nil {
							t.Errorf("%s advertises %s in a type %d LSA", adv, p, typ)
						}
					}
				}
			}
			for _, a := range []string{shamA, shamB} {
				if _, ok := s.ce1.route(a + "/32"); ok {
					t.Errorf("OSPF advertises the endpoint %s", a)
				}
			}
			// what comes over the sham link does not go back into the VPN
			if r, _ := s.pe1.mrib.selectedExact(pfx("10.22.0.1/32")); r.Proto != "bgp" {
				t.Errorf("pe1 forwards by %+v", r)
			}
			if set := s.pe1.mrib.RedistSet("bgp", []string{"ospf"}); set[pfx("10.22.0.1/32")].Prefix.IsValid() || !set[pfx("10.11.0.1/32")].Prefix.IsValid() {
				t.Errorf("pe1 gives BGP %v", set)
			} else if a := set[pfx("10.1.0.0/24")]; a.Proto != "ospf" || a.ospf == nil {
				t.Errorf("the subnet to the CE: %+v", a)
			}
			// the router LSA: an unnumbered point-to-point link (RFC 4577 4.2.7.3)
			s.pe1.mu.Lock()
			_, links := decodeRouterLSA(s.pe1.findLSA(addrToU32(ip(area)), lsaRouter, s.pe1.rid).body())
			s.pe1.mu.Unlock()
			if !slices.Contains(links, routerLink{ID: s.pe2.rid, Data: shamIndexBase, Type: linkP2P, Metric: 5}) {
				t.Errorf("links of pe1: %+v", links)
			}
			st := s.pe1.Status()
			if len(st.ShamLinks) != 1 || !st.ShamLinks[0].Up || st.ShamLinks[0].State != "Full" || st.ShamRoutes.Prefixes == 0 || len(st.ShamRoutes.NoVPN) > 0 {
				t.Errorf("status %+v %+v", st.ShamLinks, st.ShamRoutes)
			}

			// the VPN fails: the backdoor carries everything, and the link says why it is down
			s.vpn.setCut(true)
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 ce2")
			s.wantPath(t, s.pe1, "10.22.0.1/32", "pe1 ce1 ce2")
			s.wantPath(t, s.ce2, "10.11.0.1/32", "ce2 ce1")
			s.wantPath(t, s.pe1, "10.12.0.0/16", "pe1 ce1 ce2")
			if l := s.pe1.Status().ShamLinks[0]; l.Up || l.Reason != "no route to 203.0.113.2/32" {
				t.Errorf("sham link %+v", l)
			}
			s.vpn.setCut(false)
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 pe1 pe2 ce2")
			s.wantPath(t, s.ce2, "10.11.0.1/32", "ce2 pe2 pe1 ce1")

			// packets are lost while the routes stay: the dead interval ends the adjacency
			s.net.setDrop(true)
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 ce2")
			s.net.setDrop(false)
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 pe1 pe2 ce2")

			// a worse cost, live: the adjacency stays and the backdoor wins
			opens := s.net.opens
			for _, pe := range []*OSPF{s.pe1, s.pe2} {
				shamReconfigure(pe, func(c *OSPFShamConf) { c.Cost, c.TTLHops, c.BFD = 500, 3, true })
			}
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 ce2")
			s.wantPath(t, s.pe1, "10.22.0.1/32", "pe1 ce1 ce2")
			if s.net.opens != opens || s.pe1.Status().ShamLinks[0].State != "Full" {
				t.Error("changing the cost, ttl-security and BFD restarted the sham link")
			}
			// removed: inter-area routes from the VPN, so the backdoor stays
			shamReconfigure(s.pe1, nil)
			shamReconfigure(s.pe2, nil)
			eventually(t, 20*time.Second, "no sham link", func() bool { return len(s.pe1.Status().ShamLinks) == 0 && len(s.pe1.Status().Neighbors) == 1 })
			s.wantPath(t, s.ce1, "10.22.0.1/32", "ce1 ce2")
		})
	}
}

// shamReconfigure changes the sham link of a running PE; nil removes it.
func shamReconfigure(o *OSPF, f func(*OSPFShamConf)) {
	c := *o.cfg
	c.Areas = slices.Clone(c.Areas)
	a := &c.Areas[len(c.Areas)-1]
	a.ShamLinks = slices.Clone(a.ShamLinks)
	if f == nil {
		a.ShamLinks = nil
	} else {
		f(&a.ShamLinks[0])
	}
	o.reconfigure(&c)
}

// The link must not come up when its far end is reached over the backdoor, nor without its
// own address, nor in an instance that is no PE.
func TestOSPFShamLinkReasons(t *testing.T) {
	t.Parallel()
	m := newMainRIB(nil)
	src, dst := ip(shamA), ip(shamB)
	want := func(sub string) {
		t.Helper()
		if got := m.shamDown(src, dst); !strings.Contains(got, sub) || sub == "" && got != "" {
			t.Errorf("%q, want %q", got, sub)
		}
	}
	want("not the address of an interface in the VRF")
	testConnected(m, "203.0.113.0/24") // the address is on a subnet, not a host address
	want("not the address of an interface in the VRF")
	testConnected(m, shamA+"/32")
	want("no route to 203.0.113.2/32")
	m.Set(&Route{Prefix: pfx(shamB + "/32"), Proto: "ospf", Distance: distOSPF, NextHop: ip("203.0.113.9")})
	m.Set(&Route{Prefix: pfx(shamB + "/32"), Proto: "bgp", Distance: distIBGP, NextHop: ip("192.0.2.2"), Encap: "mpls", Labels: []uint32{7}})
	want("the route to 203.0.113.2 is from ospf, not from the VPN")
	m.Delete("ospf", pfx(shamB+"/32"))
	want("")
	m.Set(&Route{Prefix: pfx(shamB + "/32"), Proto: "bgp", Distance: distEBGP, NextHop: ip("203.0.113.9")})
	want("is from bgp, not from the VPN") // a CE's BGP
	p := ospfPE{}
	if p.blocked("") == "" || !strings.Contains(p.blocked("red"), "vrf-lite") {
		t.Error("blocked")
	}
}

func TestOSPF6ShamLink(t *testing.T) {
	t.Parallel()
	l, n := newOSPF6Lab(t), &shamNet{}
	a, b := "2001:db8:ffff::1", "2001:db8:ffff::2"
	auth := &OSPF6Auth{KeyID: 1, Algorithm: "hmac-sha-256", Key: "sham"}
	pe := func(src, dst string) func(*OSPF6) {
		return func(o *OSPF6) {
			c := *o.cfg
			c.Areas = []OSPF6AreaConf{{ID: "0.0.0.0", ShamLinks: []OSPFShamConf{{Source: src, Destination: dst, Cost: 5, Auth6: auth}}}}
			o.cfg, o.vrf, o.sham.open = &c, "red", n.open
			o.applyPE()
			testConnected(o.mrib, src+"/128")
		}
	}
	ce1 := l.router("ce1", "10.0.0.1", OSPF6Config{}, labIf6{seg: "s1", ll: "fe80::1", cost: 10}, labIf6{seg: "bd", ll: "fe80::91", cost: 100},
		labIf6{addr: "2001:db8:11::1/128", loop: true})
	l.router("ce2", "10.0.0.2", OSPF6Config{}, labIf6{seg: "s2", ll: "fe80::2", cost: 10}, labIf6{seg: "bd", ll: "fe80::92", cost: 100},
		labIf6{addr: "2001:db8:22::1/128", loop: true})
	l.prep = pe(a, b)
	pe1 := l.router("pe1", "192.0.2.1", OSPF6Config{Redistribute: []string{"bgp"}}, labIf6{seg: "s1", addr: "2001:db8:1::2/64", ll: "fe80::a1", cost: 10})
	l.prep = pe(b, a)
	pe2 := l.router("pe2", "192.0.2.2", OSPF6Config{Redistribute: []string{"bgp"}}, labIf6{seg: "s2", addr: "2001:db8:2::2/64", ll: "fe80::a2", cost: 10})
	l.prep = nil
	testConnected(pe1.mrib, "2001:db8:1::/64")
	testConnected(pe2.mrib, "2001:db8:2::/64")
	vpn := newTestVPN(t, pe1.mrib, pe2.mrib)
	over := func(nh string, m uint32) {
		t.Helper()
		if r := ospf6WantRoute(t, ce1, "2001:db8:22::1/128", m); r.NextHop != ip(nh) {
			t.Errorf("next hop %s, want %s", r.NextHop, nh)
		}
	}
	over("fe80::a1", 25)
	eventually(t, 10*time.Second, "pe1 forwards by the VPN route", func() bool { // BGP takes over once OSPF's route is gone
		r, _ := pe1.mrib.selectedExact(pfx("2001:db8:22::1/128"))
		return r.fromVPN()
	})
	eventually(t, 10*time.Second, "pe2's subnet in the VPN", func() bool {
		r, _ := pe1.mrib.selectedExact(pfx("2001:db8:2::/64"))
		return r.fromVPN()
	})
	time.Sleep(500 * time.Millisecond)
	ce1.mu.Lock()
	for k, x := range ce1.lsdb {
		if (k.Type == lsa6InterPfx || k.Type == lsa6External) && x.Age() < ospf6MaxLSAAge {
			t.Errorf("a PE advertises %+v", k)
		}
	}
	ce1.mu.Unlock()
	pe1.mu.Lock()
	for k := range pe1.lsdb {
		if k.Type == lsa6Link && k.Scope >= shamIndexBase {
			t.Error("a link LSA on the sham link")
		}
	}
	pe1.mu.Unlock()
	if st := pe1.Status(); len(st.ShamLinks) != 1 || st.ShamLinks[0].State != "Full" || !strings.Contains(st.ShamLinks[0].Auth, "sha-256") {
		t.Errorf("status %+v", st.ShamLinks)
	}
	vpn.setCut(true)
	over("fe80::92", 100)
	vpn.setCut(false)
	over("fe80::a1", 25)
}

func shamConfText(extra string) string {
	return strings.NewReplacer(" domain-id 10.255.0.1\n", " domain-id 10.255.0.1\n"+extra).Replace(ospfPEIOS)
}

func TestShamLinkConfig(t *testing.T) {
	v2 := []string{" area 0.0.0.1 sham-link 203.0.113.1 203.0.113.2", " cost 40", " ttl-security hops 3", " bfd", " hello-interval 3", " dead-interval 12", " retransmit-interval 4",
		" transmit-delay 2", " authentication message-digest", " message-digest-key 1 md5 one", " message-digest-key 2 md5 two"}
	text := shamConfText(v2[0] + " cost 40 ttl-security hops 3\n" + v2[0] + " bfd hello-interval 3 dead-interval 12 retransmit-interval 4 transmit-delay 2 authentication message-digest\n" +
		v2[0] + v2[9] + "\n" + v2[0] + v2[10] + "\n area 1 sham-link 203.0.113.1 203.0.113.3\n")
	v6 := " area 0.0.0.1 sham-link 2001:db8:ffff::1 2001:db8:ffff::2"
	text = strings.Replace(text, " capability vrf-lite\n", v6+" cost 7 hello-interval 3 dead-interval 9\n"+v6+" authentication key-id 5 hash-algo hmac-sha-256 key six\n", 1)
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	l := c.vrfConf("red").OSPF.Areas[0].ShamLinks
	if len(l) != 2 || l[0].Cost != 40 || l[0].TTLHops != 3 || !l[0].BFD || l[0].HelloInterval != 3 || l[0].Auth.Type != "md5" || l[0].minTTL() != 252 || l[1].Destination != "203.0.113.3" {
		t.Fatalf("%+v", l)
	}
	if x := c.vrfConf("red").OSPF6.Areas[0].ShamLinks[0]; x.Cost != 7 || x.Auth6 == nil || x.Auth6.Key != "six" || x.Auth6.KeyID != 5 {
		t.Fatalf("%+v", x)
	}
	if !needBFD(c) {
		t.Error("no BFD engine for the sham link")
	}
	out := renderIOS(c)
	for i, s := range v2 {
		if i > 0 {
			s = v2[0] + s
		}
		if !strings.Contains(out, s+"\n") {
			t.Errorf("%q is not in\n%s", s, out)
		}
	}
	for _, s := range []string{v6, v6 + " cost 7", v6 + " authentication key-id 5 hash-algo hmac-sha-256 key six"} {
		if !strings.Contains(out, s+"\n") {
			t.Errorf("%q is not in\n%s", s, out)
		}
	}
	if c2, err := parseIOS(out); err != nil || renderIOS(c2) != out {
		t.Errorf("round trip: %v\n%s", err, renderIOS(c2))
	}
	if r := redactIOS(out); strings.Contains(r, "md5 one") || strings.Contains(r, "md5 two") || strings.Contains(r, "key six") {
		t.Errorf("secrets shown:\n%s", r)
	}
	// a sham link alone makes the instance a PE; vrf-lite switches it off
	o := &OSPFConfig{Areas: []OSPFAreaConf{{ID: "0.0.0.0", ShamLinks: []OSPFShamConf{{Source: shamA, Destination: shamB}}}}}
	if !o.peActive() {
		t.Error("not a PE")
	}
	if o.PE = (&OSPFPEConf{VRFLite: true}); o.peActive() {
		t.Error("a PE in spite of vrf-lite")
	}
	for _, bad := range []string{
		" area 1 sham-link 203.0.113.1 203.0.113.1\n",
		" area 1 sham-link 203.0.113.1 224.0.0.5\n",
		" area 1 sham-link 203.0.113.1 2001:db8::1\n",
		" area 1 sham-link 203.0.113.1 203.0.113.2\n area 2 sham-link 203.0.113.1 203.0.113.2\n",
		" area 1 sham-link 203.0.113.1 203.0.113.2 hello-interval 9 dead-interval 3\n",
	} {
		if _, err := parseIOS(shamConfText(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Changing a link keeps the others and their names; what only affects costs, timers and
// keys does not restart it.
func TestShamLinksConfigure(t *testing.T) {
	var s shamLinks
	var reset []string
	conf := func(cs ...OSPFShamConf) {
		reset = nil
		s.configure(map[uint32][]OSPFShamConf{1: cs}, func(l *shamLink) { reset = append(reset, l.name) })
	}
	a, b := OSPFShamConf{Source: shamA, Destination: shamB}, OSPFShamConf{Source: shamA, Destination: "203.0.113.3"}
	conf(a, b)
	if len(s.links) != 2 || s.links[0].name != "OSPF_SL0" || s.links[1].index != shamIndexBase+1 || s.links[0].why == "" {
		t.Fatalf("%+v", s.links)
	}
	b.Cost, b.HelloInterval, b.TTLHops, b.BFD = 9, 3, 2, true
	conf(b, a)
	if len(reset) != 0 || s.links[1].conf.Cost != 9 || s.links[1].minTTL() != 253 {
		t.Errorf("restarted %v, %+v", reset, s.links[1].conf)
	}
	b.Auth6 = &OSPF6Auth{} // the socket differs
	conf(b)
	if fmt.Sprint(reset) != "[OSPF_SL1 OSPF_SL0]" || len(s.links) != 1 || s.links[0].name != "OSPF_SL1" {
		t.Errorf("restarted %v, links %+v", reset, s.links)
	}
}

// OSPFv3's IPv4 and IPv6 instances are both "ospf6" in a table: the networks of one must
// not displace the other's.
func TestAttachedPerFamily(t *testing.T) {
	m := newMainRIB(nil)
	v4, v6 := pfx("10.1.0.0/24"), pfx("2001:db8:1::/64")
	testConnected(m, v4.String(), v6.String())
	has := func(want ...netip.Prefix) {
		t.Helper()
		m.mu.Lock()
		defer m.mu.Unlock()
		out := map[netip.Prefix]Route{}
		m.addAttached(out, []string{"ospf6"})
		if len(out) != len(want) {
			t.Fatalf("%v, want %v", out, want)
		}
		for _, p := range want {
			if out[p].Proto != "ospf6" {
				t.Fatalf("%v, want %v", out, want)
			}
		}
	}
	set := func(is4 bool, p netip.Prefix) {
		m.SetAttachedFamily("ospf6", is4, map[netip.Prefix]*Route{p: {Prefix: p, Proto: "ospf6"}})
	}
	set(true, v4)
	set(false, v6)
	has(v4, v6)
	m.FlushFamily("ospf6", true)
	has(v6)
	set(true, v4)
	m.SetAttachedFamily("ospf6", false, nil)
	has(v4)
	m.Flush("ospf6")
	has()
}
