package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Extended LSAs and segment routing in OSPFv3 (ospf6_ext.go, sr_ospf6.go).

// TestExtendedLSA6RoundTrip: an extended LSA read back is the LSA it was made of, with and
// without sub-TLVs, in both address families.
func TestExtendedLSA6RoundTrip(t *testing.T) {
	p6, p4 := pfx("2001:db8:1::/48"), pfx("198.51.100.0/24")
	subs := e6Subs{link: func(router6Link) []byte { return ospf6AdjSID(srAdjSID{Label: 15001}) },
		pfx: func(netip.Prefix) (uint8, []byte) { return 0, ospf6PrefixSID(srPrefixSID{Index: 7}) }}
	for _, v4 := range []bool{false, true} {
		p, host, fwd := p6, pfx("2001:db8::1/128"), ip("2001:db8::9")
		if v4 {
			p, host, fwd = p4, pfx("192.0.2.1/32"), ip("192.0.2.9")
		}
		for name, x := range map[string]struct {
			t uint16
			b []byte
		}{
			"router":        {lsa6Router, encodeRouter6LSA(3, 0x33, []router6Link{{1, 10, 5, 6, 7}, {2, 20, 8, 9, 10}})},
			"no links":      {lsa6Router, encodeRouter6LSA(0, 0x13, nil)},
			"network":       {lsa6Network, encodeNetwork6LSA(0x33, []uint32{1, 2, 3})},
			"inter-area":    {lsa6InterPfx, markDN6(encodeInterPfx6LSA(70000, p), true)},
			"inter-router":  {lsa6InterRtr, encodeInterRtr6LSA(0x33, 12, 99)},
			"external":      {lsa6External, encodeExternal6LSA(p, 20, true, netip.Addr{})},
			"external, all": {lsa6External, tagExternal6(encodeExternal6LSA(p, 20, true, fwd), 777)},
			"nssa":          {lsa6NSSA, tagExternal6(encodeNSSA6LSA(p, 5, false, fwd, true), 1)},
			"link":          {lsa6Link, encodeLink6LSA(1, 0x33, fwd, []netip.Prefix{p, host})},
			"intra":         {lsa6IntraPfx, encodeIntraPfx6LSA(lsa6Router, 0, 1, []pfx6{{Prefix: p, Metric: 10}, {Prefix: host, Opts: ospf6PfxLA}})},
			"intra of net":  {lsa6IntraPfx, encodeIntraPfx6LSA(lsa6Network, 4, 1, []pfx6{{Prefix: p}})},
			"default":       {lsa6External, encodeExternal6LSA(netip.PrefixFrom(p.Addr(), 0).Masked(), 1, false, netip.Addr{})},
		} {
			for _, s := range []e6Subs{{}, subs} {
				b, ok := extendLSA6(x.t, x.b, v4, false, s)
				if !ok {
					t.Fatalf("%s: not extended", name)
				}
				k := lsa6Key{Type: x.t, ID: 3, Adv: 4, Scope: 5}
				e := k
				e.Type = lsa6ExtType(k.Type)
				if !lsa6Extended(e.Type) || lsa6BaseType(e.Type) != k.Type {
					t.Fatalf("type %#x", e.Type)
				}
				l := contractLSA6(buildLSA6(e, 9, b), v4)
				if l == nil || l.lsa6Key != k || !bytes.Equal(l.body(), x.b) || l.Seq != 9 {
					t.Errorf("%s (IPv4 %v): got %+v\nwant body %x", name, v4, l, x.b)
				}
			}
			if _, ok := extendLSA6(x.t, x.b, v4, true, e6Subs{}); ok {
				t.Errorf("%s: a sparse LSA without anything new", name)
			}
		}
	}
	// the types of RFC 8362 section 4
	for k, v := range map[uint16]uint16{lsa6Router: lsa6ERouter, lsa6Network: lsa6ENetwork, lsa6InterPfx: lsa6EInterPfx, lsa6InterRtr: lsa6EInterRtr,
		lsa6External: lsa6EExternal, lsa6NSSA: lsa6ENSSA, lsa6Link: lsa6ELink, lsa6IntraPfx: lsa6EIntraPfx} {
		if lsa6ExtType(k) != v {
			t.Errorf("%#x becomes %#x", k, lsa6ExtType(k))
		}
	}
	for _, x := range []uint16{lsa6RI, lsa6Router, lsa6Grace, 0xa00a, 0xa026, 0xa02a} {
		if lsa6Extended(x) {
			t.Errorf("%#x is no extended LSA", x)
		}
	}
}

// TestOSPF6SIDBytes: the sub-TLVs byte by byte, from the figures of RFC 8666.
func TestOSPF6SIDBytes(t *testing.T) {
	for _, x := range []struct {
		got  []byte
		want []byte
	}{
		{ospf6PrefixSID(srPrefixSID{Index: 5, NoPHP: true, ExplNull: true}), []byte{0, 4, 0, 8, 0x50, 0, 0, 0, 0, 0, 0, 5}},
		{ospf6PrefixSID(srPrefixSID{Index: 5, Algo: 128, Mapped: true}), []byte{0, 4, 0, 8, 0x20, 128, 0, 0, 0, 0, 0, 5}},
		{ospf6AdjSID(srAdjSID{Label: 0x12345, Weight: 9}), []byte{0, 5, 0, 7, 0x60, 9, 0, 0, 1, 0x23, 0x45, 0}},
		{ospf6AdjSID(srAdjSID{Label: 16, LAN: true, NbrRID: 0xc0000201}), []byte{0, 6, 0, 11, 0x60, 0, 0, 0, 192, 0, 2, 1, 0, 0, 16, 0}},
		{ospf6Range(srMapping{Prefix: pfx("192.0.2.0/24"), Index: 3, Range: 4}), []byte{0, 9, 0, 24, 24, 0, 0, 4, 0, 0, 0, 0, 192, 0, 2, 0, 0, 4, 0, 8, 0x20, 0, 0, 0, 0, 0, 0, 3}},
		{ospf6Range(srMapping{Prefix: pfx("2001:db8::/32"), Index: 3, Range: 4}), []byte{0, 9, 0, 24, 32, 1, 0, 4, 0, 0, 0, 0, 0x20, 1, 0xd, 0xb8, 0, 4, 0, 8, 0x20, 0, 0, 0, 0, 0, 0, 3}},
	} {
		if !bytes.Equal(x.got, x.want) {
			t.Errorf("got  %x\nwant %x", x.got, x.want)
		}
	}
	if s, ok := decodeOSPF6PrefixSID([]byte{0x50, 130, 0, 0, 0, 0, 1, 0}); !ok || s != (srPrefixSID{Index: 256, NoPHP: true, ExplNull: true, Algo: 130}) {
		t.Errorf("prefix SID %+v %v", s, ok)
	}
	for _, m := range []srMapping{{Prefix: pfx("192.0.2.0/24"), Index: 3, Range: 4}, {Prefix: pfx("2001:db8:1::/48"), Index: 9, Range: 1}} {
		if got, ok := decodeOSPF6Range(parsedTLV(ospf6Range(m))); !ok || got != m {
			t.Errorf("range %+v %v", got, ok)
		}
	}
	for _, a := range []srAdjSID{{Label: 15000, Weight: 3}, {Label: 77, LAN: true, NbrRID: 5}} {
		b := ospf6AdjSID(a)
		if got, ok := decodeOSPF6AdjSID(uint16(b[1]), parsedTLV(b)); !ok || !reflect.DeepEqual(got, a) {
			t.Errorf("adjacency SID %+v %v", got, ok)
		}
	}
	// V without L, and too short
	for _, v := range [][]byte{{0x08, 0, 0, 0, 0, 0, 1}, {0, 0, 0, 0, 0, 1}, {}} {
		if _, ok := decodeOSPF6PrefixSID(v); ok {
			t.Errorf("%x accepted", v)
		}
	}
}

func ext6Seeds() (out [][]byte) {
	s := e6Subs{link: func(router6Link) []byte {
		return append(ospf6AdjSID(srAdjSID{Label: 15001}), ospf6ASLA(flexAttr{Group: flexGroup{1, 2}, SRLG: []uint32{7}, TE: 5, HasTE: true, Delay: 9, HasDelay: true})...)
	},
		rtr: func(uint32) []byte { return ospf6ASBRMetric(128, 9) },
		pfx: func(netip.Prefix) (uint8, []byte) {
			return ospf6PfxN, slices.Concat(ospf6PrefixSID(srPrefixSID{Index: 7}), ospf6PrefixSID(srPrefixSID{Index: 8, Algo: 128}), ospf6PrefixMetric(ospfFAPM{Algo: 128, Metric: 3}))
		}}
	add := func(t uint16, b []byte, more ...byte) {
		b, _ = extendLSA6(t, b, false, false, s)
		out = append(out, append(b, more...))
	}
	p := pfx("2001:db8:1::/64")
	add(lsa6Router, encodeRouter6LSA(1, 0x13, []router6Link{{Type: 2, Metric: 10}}))
	add(lsa6InterPfx, encodeInterPfx6LSA(1, p))
	add(lsa6InterRtr, encodeInterRtr6LSA(0x13, 1, 5))
	add(lsa6External, tagExternal6(encodeExternal6LSA(p, 1, true, ip("2001:db8::1")), 5))
	add(lsa6IntraPfx, encodeIntraPfx6LSA(lsa6Router, 0, 1, []pfx6{{Prefix: p}}), ospf6Range(srMapping{Prefix: p, Range: 9})...)
	return out
}

func parseExtended6(b []byte) {
	for _, t := range []uint16{lsa6ERouter, lsa6ENetwork, lsa6EInterPfx, lsa6EInterRtr, lsa6EExternal, lsa6ENSSA, lsa6ELink, lsa6EIntraPfx} {
		for _, v4 := range []bool{false, true} {
			o := &OSPF6{cfg: &OSPF6Config{v4: v4}, v4: v4, rid: 1, log: discardLogger()}
			o.cfg.ExtendedOnly = true
			k := lsa6Key{Type: t, Adv: 2}
			ri, as := lsa6Key{Type: lsa6RI, Adv: 2}, lsa6Key{Type: lsa6RIAS, Adv: 2}
			o.lsdb = map[lsa6Key]*lsa6{k: buildLSA6(k, 1, b), ri: buildLSA6(ri, 1, b), as: buildLSA6(as, 1, b)}
			o.view()
			for _, ls := range o.srReadLSDB().links {
				for _, l := range ls {
					subs, _ := flexChoose(l.ASLA)
					ospf6AttrTypes.decode(subs)
				}
			}
			o.flexReadBase()
			for _, l := range o.lsdb {
				o.lsaText(l)
			}
			extendLSA6(lsa6BaseType(t), b, v4, false, e6Subs{})
		}
	}
}

func TestExtendedLSA6RandomInput(t *testing.T) {
	good, _ := extendLSA6(lsa6External, tagExternal6(encodeExternal6LSA(pfx("2001:db8::/32"), 1, true, ip("2001:db8::1")), 5), false, false,
		e6Subs{pfx: func(netip.Prefix) (uint8, []byte) { return 0, ospf6PrefixSID(srPrefixSID{Index: 7}) }})
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 3000; n++ {
		b := slices.Clone(good[:r.Intn(len(good)+1)])
		for i := r.Intn(4); i > 0 && len(b) > 0; i-- {
			b[r.Intn(len(b))] = byte(r.Int())
		}
		parseExtended6(b)
	}
}

// ---------------------------------------------------------------- networks

func (l *ospf6Lab) srRouter(name, rid string, cfg OSPF6Config, c *SRMPLSConfig, ifs ...labIf6) (*srTestNode, *OSPF6) {
	cfg.SR = &SRIGPConfig{MPLS: true, AdvertiseMap: len(c.Mapping) > 0}
	x := &srTestNode{name: name}
	l.prep = func(o *OSPF6) {
		x.sr, x.lfib, _ = testSR(o.mrib)
		x.sr.configure(compileSR(c), nil, nil)
		o.sr = x.sr
		o.srAttach()
	}
	o := l.router(name, rid, cfg, ifs...)
	l.prep = nil
	l.wg.Add(1)
	go func() { defer l.wg.Done(); _ = x.sr.Run(l.ctx) }()
	x.routes = func(p netip.Prefix) (Route, bool) {
		r, ok := o.route(p.String())
		if !ok {
			return Route{}, false
		}
		return *r, true
	}
	for _, i := range ifs {
		if i.addr != "" {
			x.addrs = append(x.addrs, netip.MustParsePrefix(i.addr))
		}
		if i.ll != "" {
			x.addrs = append(x.addrs, netip.MustParsePrefix(i.ll+"/128"))
		}
	}
	return x, o
}

// ownLSAs lists the types of the LSAs a router has in the network, without the age-outs.
func (o *OSPF6) ownLSAs(match func(k lsa6Key) bool) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for k, l := range o.lsdb {
		if k.Adv == o.rid && l.Age() < ospf6MaxLSAAge && match(k) {
			n++
		}
	}
	return n
}

// TestSROSPF6Network: the network of TestSROSPFNetwork with OSPFv3, in both address
// families, with extended LSAs beside the others and instead of them.
func TestSROSPF6Network(t *testing.T) {
	t.Parallel()
	for _, v4 := range []bool{false, true} {
		for _, only := range []bool{false, true} {
			t.Run(fmt.Sprintf("ipv4=%v,only=%v", v4, only), func(t *testing.T) {
				t.Parallel()
				l := newOSPF6Lab(t)
				cfg := OSPF6Config{v4: v4}
				cfg.ExtendedOnly = only
				host := func(n int) string {
					if v4 {
						return fmt.Sprintf("192.0.2.%d/32", n)
					}
					return fmt.Sprintf("2001:db8::%d/128", n)
				}
				lo := func(n int, area string) labIf6 { return labIf6{addr: host(n), area: area, loop: true} }
				link := func(seg string, net, n int, area string) labIf6 {
					i := labIf6{seg: seg, ll: fmt.Sprintf("fe80::%d:%d", net, n), area: area, cost: 10, bcast: seg == "lan"}
					if v4 {
						i.addr = fmt.Sprintf("10.0.%d.%d/24", net, n)
					}
					return i
				}
				mk := func(name string, n int, ifs ...labIf6) (*srTestNode, *OSPF6) {
					return l.srRouter(name, fmt.Sprintf("192.0.2.%d", n), cfg, srLoopMap(map[string]uint32{host(n): uint32(n)}), ifs...)
				}
				a, oa := mk("a", 1, lo(1, "0.0.0.1"), link("ab", 1, 1, "0.0.0.1"))
				b, _ := mk("b", 2, lo(2, ""), link("ab", 1, 2, "0.0.0.1"), link("lan", 2, 2, ""))
				c, _ := mk("c", 3, lo(3, ""), link("lan", 2, 3, ""))
				d, _ := mk("d", 4, lo(4, "0.0.0.2"), link("lan", 2, 4, ""), link("de", 3, 4, "0.0.0.2"))
				e, oe := mk("e", 5, lo(5, "0.0.0.2"), link("de", 3, 5, "0.0.0.2"))
				f, _ := mk("f", 6, lo(6, ""), link("lan", 2, 6, ""))
				net := srTestNet{a, b, c, d, e, f}
				name := oa.name()
				net.mustForward(t, host(1), host(2), host(3), host(4), host(5), host(6))
				eventually(t, 20*time.Second, "adjacency SIDs on the LAN, also between routers that stay in 2-Way", func() bool {
					for _, x := range []*srTestNode{c, f} {
						if len(x.sr.view(name).Adjs) != 3 {
							return false
						}
					}
					return true
				})
				eventually(t, 20*time.Second, "the others' adjacency SIDs in the topology", func() bool {
					n := c.sr.view(name).Nodes["192.0.2.2"] // b's link to the LAN, and to a in the other area not
					return n != nil && slices.ContainsFunc(n.Links, func(l srLink) bool { return len(l.Labels) == 3 })
				})
				if n := c.sr.view(name).nodeSIDs("192.0.2.2"); !slices.ContainsFunc(n, func(s srSIDStatus) bool { return s.Prefix == pfx(host(2)) }) {
					t.Errorf("b's node SID: %+v", n)
				}
				legacy := func(k lsa6Key) bool { return lsa6Legacy(k.Type) }
				extended := func(k lsa6Key) bool { return lsa6Extended(k.Type) || k.Type == lsa6RI }
				if n := oa.ownLSAs(legacy); (n == 0) != only {
					t.Errorf("a has %d LSAs of RFC 5340", n)
				}
				// taken out of the configuration, e's SID goes everywhere and its LSAs with it
				oe.mu.Lock()
				cf := *oe.cfg
				oe.mu.Unlock()
				cf.SR, cf.ExtendedOnly = nil, only
				oe.reconfigure(&cf)
				eventually(t, 20*time.Second, "e's SID gone at a", func() bool {
					_, ok := a.lfib.get(16005)
					return !ok
				})
				eventually(t, 10*time.Second, "e's LSAs for segment routing flushed", func() bool {
					if only {
						return oe.ownLSAs(func(k lsa6Key) bool { return k.Type == lsa6RI }) == 0
					}
					return oe.ownLSAs(extended) == 0
				})
				if _, ok := oa.route(host(5)); !ok {
					t.Error("a lost the route to e with the SID")
				}
			})
		}
	}
}

// TestSROSPF6External: the SID of a redistributed connected prefix, through an NSSA whose
// border router translates it.
func TestSROSPF6External(t *testing.T) {
	t.Parallel()
	for _, only := range []bool{false, true} {
		t.Run(fmt.Sprintf("only=%v", only), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			plain := OSPF6Config{}
			plain.ExtendedOnly = only
			nssa := plain
			nssa.Areas = []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa"}}
			asbr := nssa
			asbr.Redistribute = []string{"connected"}
			ext := "2001:db8:99::1/128"
			a, oa := l.srRouter("a", "192.0.2.1", asbr, srLoopMap(map[string]uint32{ext: 9}), labIf6{addr: "2001:db8::1/128", area: "0.0.0.1", loop: true}, labIf6{seg: "ab", ll: "fe80::1:1", area: "0.0.0.1"})
			testConnected(oa.mrib, ext)
			a.addrs = append(a.addrs, pfx(ext))
			b, _ := l.srRouter("b", "192.0.2.2", nssa, &SRMPLSConfig{}, labIf6{seg: "ab", ll: "fe80::1:2", area: "0.0.0.1"}, labIf6{seg: "bc", ll: "fe80::2:2"})
			c, _ := l.srRouter("c", "192.0.2.3", plain, &SRMPLSConfig{}, labIf6{seg: "bc", ll: "fe80::2:3"}, labIf6{seg: "cd", ll: "fe80::3:3"})
			d, _ := l.srRouter("d", "192.0.2.4", plain, &SRMPLSConfig{}, labIf6{seg: "cd", ll: "fe80::3:4"})
			srTestNet{a, b, c, d}.mustForward(t, ext)
		})
	}
}

// TestSROSPF6Mapping: a mapping server gives a router without a SID of its own one.
func TestSROSPF6Mapping(t *testing.T) {
	t.Parallel()
	for _, only := range []bool{false, true} {
		t.Run(fmt.Sprintf("only=%v", only), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			cfg := OSPF6Config{}
			cfg.ExtendedOnly = only
			server := &SRMPLSConfig{Mapping: []SRMap{{Prefix: "2001:db8::/128", Index: 100, Range: 16}}}
			a, _ := l.srRouter("a", "192.0.2.1", cfg, server, labIf6{addr: "2001:db8::1/128", loop: true}, labIf6{seg: "ab", ll: "fe80::1:1"})
			b, _ := l.srRouter("b", "192.0.2.2", cfg, &SRMPLSConfig{}, labIf6{seg: "ab", ll: "fe80::1:2"}, labIf6{seg: "bc", ll: "fe80::2:2"})
			c, _ := l.srRouter("c", "192.0.2.3", cfg, &SRMPLSConfig{}, labIf6{addr: "2001:db8::3/128", loop: true}, labIf6{seg: "bc", ll: "fe80::2:3"})
			srTestNet{a, b, c}.mustForward(t, "2001:db8::1/128", "2001:db8::3/128")
			if v, ok := a.sr.label(pfx("2001:db8::3/128"), srNH(PathNH{Addr: ip("fe80::1:2"), Ifindex: 11})); !ok || v != 16103 {
				t.Errorf("a sends to c with label %d %v, want 16103", v, ok)
			}
		})
	}
}

// TestOSPF6ExtendedOnlyLive: "extended-lsa only" typed on two running routers one after
// the other replaces every LSA, and the routes come back.
func TestOSPF6ExtendedOnlyLive(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::1", bcast: true}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::2", bcast: true}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	ospf6WantRoute(t, r1, "2001:db8:2::2/128", 0)
	set := func(o *OSPF6, on bool) {
		o.mu.Lock()
		cf := *o.cfg
		o.mu.Unlock()
		cf.ExtendedOnly = on
		o.reconfigure(&cf)
	}
	legacy := func(k lsa6Key) bool { return lsa6Legacy(k.Type) }
	extended := func(k lsa6Key) bool { return lsa6Extended(k.Type) }
	for _, on := range []bool{true, false} {
		gone, here := legacy, extended
		if !on {
			gone, here = extended, legacy
		}
		set(r1, on)
		eventually(t, 20*time.Second, "no route while the two differ", func() bool { _, ok := r1.route("2001:db8:2::2/128"); return !ok })
		set(r2, on)
		for _, r := range []*OSPF6{r1, r2} {
			eventually(t, 20*time.Second, "only the wanted kind of LSA", func() bool { return r.ownLSAs(gone) == 0 && r.ownLSAs(here) >= 3 })
		}
		ospf6WantRoute(t, r1, "2001:db8:2::2/128", 0)
		ospf6WantRoute(t, r2, "2001:db8:1::1/128", 0)
		if ospf6Full(r1) != 1 {
			t.Error("the adjacency went down")
		}
	}
}

const srOSPF6Text = `router-id 192.0.2.1
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv6
   2001:db8::1/128 index 1 range 1
  exit-address-family
!
interface eth1
 ipv6 ospf 1 area 0
 ipv6 ospf prefix-attributes n-flag-clear
!
interface eth2
 ospfv3 2 ipv4 area 0
 ospfv3 2 ipv4 prefix-attributes n-flag-clear
!
ipv6 router ospf 1
 extended-lsa only
 segment-routing mpls
 segment-routing prefix-sid-map advertise-local
 segment-routing prefix-sid-map receive disable
!
router ospfv3 2
 segment-routing mpls
 !
 address-family ipv4 unicast
  extended-lsa only
 exit-address-family
`

func TestSROSPF6ConfigRoundTrip(t *testing.T) {
	c, err := parseIOS(srOSPF6Text)
	if err != nil {
		t.Fatal(err)
	}
	if o := c.OSPF6; !o.SR.on() || !o.SR.AdvertiseMap || !o.SR.IgnoreMap || !o.ExtendedOnly || !o.Interfaces[0].NoNodeSID {
		t.Errorf("ospf6: %+v", o)
	}
	o := c.ospf6In("", true)
	if o == nil || !o.SR.on() || !o.ExtendedOnly || !o.Interfaces[0].NoNodeSID {
		t.Errorf("ospfv3 ipv4: %+v", o)
	}
	if !c.srWanted() || len(c.srOSPF6()) != 2 {
		t.Error("segment routing does not run")
	}
	out := string(renderIOS(c))
	wantLines(t, out, "extended-lsa only", "segment-routing mpls", "segment-routing prefix-sid-map advertise-local", "segment-routing prefix-sid-map receive disable",
		"ipv6 ospf prefix-attributes n-flag-clear", "ospfv3 2 ipv4 prefix-attributes n-flag-clear")
	again, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if marshal(again) != marshal(c) {
		t.Errorf("round trip:\n%s\n%s", marshal(c), marshal(again))
	}
}
