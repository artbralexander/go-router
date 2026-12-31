package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestFlexOSPF6Wire compares with bytes laid out by hand from the figures of RFC 9350,
// RFC 9492 and RFC 8362, with the numbers of IANA's OSPFv3 Extended-LSA Sub-TLVs.
func TestFlexOSPF6Wire(t *testing.T) {
	a := flexAttr{Group: flexGroup{}.with(1), Delay: 1500, HasDelay: true, TE: 1 << 30, HasTE: true, SRLG: []uint32{7}}
	want := srHex(t, "000b 002c 04 00 0000 10000000  0014 0004 00000002  000c 0004 00000007  0016 0004 40000000  000e 0008 000005dc 000005dc")
	if got := ospf6ASLA(a); string(got) != string(want) {
		t.Errorf("link attributes\n%x, want\n%x", got, want)
	}
	wide := flexAttr{Group: flexGroup{}.with(33)}
	if got, want := ospf6ASLA(wide), srHex(t, "000b 0014 04 00 0000 10000000  0015 0008 00000000 00000002"); string(got) != string(want) {
		t.Errorf("extended group\n%x, want\n%x", got, want)
	}
	link := router6Link{Type: link6P2P, Metric: 10, IfaceID: 5, NbrIfaceID: 6, NbrRouterID: 7}
	l, ok := decodeE6Link(slices.Concat(binaryLink(link), ospf6AdjSID(srAdjSID{Label: 15001}), ospf6ASLA(a)))
	if !ok || len(l.ASLA) != 1 || len(l.SIDs) != 1 {
		t.Fatalf("%v %+v", ok, l)
	}
	subs, _ := flexChoose(l.ASLA)
	if got := ospf6AttrTypes.decode(subs); !jsonEqual(got, a) {
		t.Errorf("read back %+v", got)
	}
	want = srHex(t, "001a 0008 81 80 0000 00000064")
	if got := ospf6PrefixMetric(ospfFAPM{129, true, 100}); string(got) != string(want) {
		t.Errorf("prefix metric\n%x, want\n%x", got, want)
	}
	faam := srHex(t, "0021 0008 80 000000 00000009")
	if got := ospf6ASBRMetric(128, 9); string(got) != string(faam) {
		t.Errorf("metric of an AS boundary router\n%x, want\n%x", got, faam)
	}
	// the whole E-Inter-Area-Router LSA: options, metric and router, then the sub-TLVs
	body := encodeInterRtr6LSA(0x33, 12, 0xc0000263)
	got, ok := extendLSA6(lsa6InterRtr, body, false, true, e6Subs{rtr: func(rid uint32) []byte {
		if rid != 0xc0000263 {
			t.Errorf("router %x", rid)
		}
		return ospf6ASBRMetric(128, 9)
	}})
	if want := srHex(t, "0004 0018 00000033 0000000c c0000263  0021 0008 80 000000 00000009"); !ok || string(got) != string(want) {
		t.Errorf("inter-area router\n%x, want\n%x", got, want)
	}
	if _, ok := extendLSA6(lsa6InterRtr, body, false, true, e6Subs{rtr: func(uint32) []byte { return nil }}); ok {
		t.Error("a sparse LSA without anything new")
	}
	rid, ms, ok := decodeE6ASBR(append(slices.Clone(got[4:]), ospf6ASBRMetric(128, 55)...))
	if !ok || rid != 0xc0000263 || !maps.Equal(ms, map[uint8]uint32{128: 9}) {
		t.Errorf("%v %x %v, want the first of two metrics", ok, rid, ms)
	}
	for _, b := range []string{"", "00000033 0000000c c00002", "00000033 0000000c c0000263 0021 0009 80"} {
		if _, _, ok := decodeE6ASBR(srHex(t, b)); ok {
			t.Errorf("%q is accepted", b)
		}
	}
	if _, ms, ok := decodeE6ASBR(srHex(t, "00000033 0000000c c0000263 0021 0004 80000000")); !ok || len(ms) != 0 {
		t.Errorf("a metric of the wrong length: %v %v", ok, ms)
	}
	// definition and algorithms are the TLVs 16 and 8 of the router information LSA, as in OSPFv2
	ri := encodeOSPFRI(ospfSRInfo{Algos: []uint8{0, 128}, Defs: []flexDef{{Algo: 128, Metric: flexMetricDelay, Priority: 200}}})
	if want := srHex(t, "0008 0002 0080 0000  0010 0004 80 01 00 c8"); string(ri) != string(want) {
		t.Errorf("router information\n%x, want\n%x", ri, want)
	}
}

// flex6Fam is the address family of a lab network.
type flex6Fam struct{ v4, only bool }

func (f flex6Fam) String() string { return fmt.Sprintf("ipv4=%v,only=%v", f.v4, f.only) }

func (f flex6Fam) host(n int) string {
	if f.v4 {
		return fmt.Sprintf("192.0.2.%d/32", n)
	}
	return fmt.Sprintf("2001:db8::%d/128", n)
}

func (f flex6Fam) cfg() OSPF6Config {
	c := OSPF6Config{v4: f.v4}
	c.ExtendedOnly = f.only
	return c
}

func (f flex6Fam) link(seg string, net, n int, area string, cost int, colours ...string) labIf6 {
	i := labIf6{seg: seg, ll: fmt.Sprintf("fe80::%d:%d", net, n), area: area, cost: cost}
	if f.v4 {
		i.addr = fmt.Sprintf("10.0.%d.%d/24", net, n)
	}
	i.opts.Affinity = colours
	return i
}

func flex6LAN(i labIf6) labIf6 { i.bcast = true; return i }

// router makes a router with a loopback that has the SIDs ID, 800+ID (128) and 900+ID (129).
func (f flex6Fam) router(l *ospf6Lab, name string, id int, area string, cfg OSPF6Config, a FlexAlgoIGP, delay map[string]uint32, ifs ...labIf6) (*srTestNode, *OSPF6) {
	lo := f.host(id)
	cfg.FlexAlgoIGP = a
	one := srLoopMap(map[string]uint32{lo: uint32(id)})
	x, o := l.srRouter(name, fmt.Sprint("192.0.2.", id), cfg, one, append([]labIf6{{addr: lo, area: area, loop: true}}, ifs...)...)
	x.sr.configure(flexParamsOf(one, map[string]uint32{"128 " + lo: uint32(800 + id), "129 " + lo: uint32(900 + id)}, delay), nil, nil)
	return x, o
}

func flexOSPF6Reconfigure(o *OSPF6, change func(*OSPF6Config)) {
	o.mu.Lock()
	c := *o.cfg
	o.mu.Unlock()
	change(&c)
	o.reconfigure(&c)
}

var flex6Fams = []flex6Fam{{false, false}, {false, true}, {true, false}, {true, true}}

// TestFlexOSPF6Network is TestFlexISISNetwork's square in OSPFv3, for both address families
// and both kinds of extended LSAs.
func TestFlexOSPF6Network(t *testing.T) {
	t.Parallel()
	for _, f := range flex6Fams {
		t.Run(f.String(), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			bits := []AffinityBit{{"RED", 3}}
			algos := FlexAlgoIGP{Affinities: bits, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128}, {Algorithm: 129}}}
			defs := FlexAlgoIGP{Affinities: bits, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay"}, {Algorithm: 129, Advertise: true, ExcludeAny: []string{"RED"}}}}
			a, oa := f.router(l, "a", 1, "", f.cfg(), algos, map[string]uint32{"a-b": 1000, "a-c": 10, "a-d": 5000},
				f.link("ab", 1, 1, "", 10, "RED"), f.link("ac", 2, 1, "", 30, "RED"), f.link("ad", 3, 1, "", 100))
			b, _ := f.router(l, "b", 2, "", f.cfg(), algos, map[string]uint32{"b-b": 1000, "b-c": 1000},
				f.link("ab", 1, 2, "", 10, "RED"), f.link("bd", 4, 2, "", 10))
			c, _ := f.router(l, "c", 3, "", f.cfg(), algos, map[string]uint32{"c-b": 10, "c-c": 20},
				f.link("ac", 2, 3, "", 30, "RED"), flex6LAN(f.link("cd", 5, 3, "", 30)))
			d, od := f.router(l, "d", 4, "", f.cfg(), defs, map[string]uint32{"d-b": 1000, "d-c": 20, "d-d": 5000},
				f.link("bd", 4, 4, "", 10), flex6LAN(f.link("cd", 5, 4, "", 30)), f.link("ad", 3, 4, "", 100))
			net := srTestNet{a, b, c, d}
			net.mustFollow(t, a, 16004, "a b d")
			net.mustFollow(t, a, 16804, "a c d")
			net.mustFollow(t, d, 16801, "d c a")
			net.mustFollow(t, a, 16904, "a d")
			net.mustFollow(t, b, 16901, "b d a")
			net.mustFollow(t, b, 16802, "b") // its own

			v := a.sr.view(oa.name())
			i := slices.IndexFunc(v.FlexAlgos, func(x FlexAlgoStatus) bool { return x.Algorithm == 129 })
			if i < 0 || !v.FlexAlgos[i].Active || v.FlexAlgos[i].Area != "0.0.0.0" || !slices.Equal(v.FlexAlgos[i].Definition.ExcludeAny, []string{"RED"}) {
				t.Errorf("status of algorithm 129: %+v", v.FlexAlgos)
			}
			// what SR policies, BGP colours and the pop at the penultimate router ask for
			if x := v.Flex[128][pfx(f.host(4))]; x == nil || len(x.Paths) != 1 || len(x.Adverts) != 1 || x.Adverts[0].Index != 804 {
				t.Errorf("SID of d in algorithm 128: %+v", x)
			}
			// d sends each of the LSAs in the form that its mode says
			od.mu.Lock()
			var text []string
			for _, x := range od.lsdb {
				if x.Adv == od.rid && x.Age() < ospf6MaxLSAAge {
					text = append(text, od.lsaText(x)...)
				}
			}
			od.mu.Unlock()
			wantLines(t, strings.Join(text, "\n"), "128", "129", "Metric Type: Delay")

			flexOSPF6Reconfigure(oa, func(c *OSPF6Config) { c.FlexAlgos = c.FlexAlgos[1:] })
			eventually(t, 20*time.Second, "a's SID of algorithm 128 gone at c", func() bool {
				_, at := c.lfib.get(16801)
				_, still := a.lfib.get(16804)
				return !at && !still
			})
			net.mustFollow(t, c, 16804, "c d")
			net.mustFollow(t, a, 16904, "a d")
			if n := ospf6Full(oa); n != 3 {
				t.Errorf("a has %d neighbors after the change", n)
			}

			// the colour goes from the link a-b: algorithm 129 can use it
			flexOSPF6Reconfigure(oa, func(c *OSPF6Config) {
				c.Interfaces = slices.Clone(c.Interfaces)
				c.Interfaces[1].Affinity = nil
			})
			net.mustFollow(t, a, 16904, "a b d")

			flexOSPF6Reconfigure(od, func(c *OSPF6Config) { c.FlexAlgoIGP = algos })
			eventually(t, 20*time.Second, "the algorithms without a definition are gone everywhere", func() bool {
				for _, x := range net {
					for i := range uint32(4) {
						for _, n := range []uint32{16801 + i, 16901 + i} {
							if _, ok := x.lfib.get(n); ok {
								return false
							}
						}
					}
				}
				return true
			})
			net.mustFollow(t, a, 16004, "a b d")
		})
	}
}

// TestFlexOSPF6Areas is TestFlexOSPFAreas: the M flag chooses the border router.
func TestFlexOSPF6Areas(t *testing.T) {
	t.Parallel()
	for _, f := range flex6Fams {
		for _, m := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s,prefix-metric=%v", f, m), func(t *testing.T) {
				t.Parallel()
				l := newOSPF6Lab(t)
				x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}}
				one := "0.0.0.1"
				a, _ := f.router(l, "a", 1, one, f.cfg(), x, map[string]uint32{"a-b": 900, "a-c": 10}, f.link("ab", 1, 1, one, 10), f.link("ac", 2, 1, one, 40))
				b, _ := f.router(l, "b", 2, "", f.cfg(), x, map[string]uint32{"b-b": 900, "b-c": 5}, f.link("ab", 1, 2, one, 10), f.link("bd", 3, 2, "", 10))
				c, _ := f.router(l, "c", 3, "", f.cfg(), x, map[string]uint32{"c-b": 10, "c-c": 5}, f.link("ac", 2, 3, one, 40), f.link("cd", 4, 3, "", 10))
				d, _ := f.router(l, "d", 4, "", f.cfg(), x, map[string]uint32{"d-b": 5, "d-c": 5}, f.link("bd", 3, 4, "", 10), f.link("cd", 4, 4, "", 10))
				net := srTestNet{a, b, c, d}
				net.mustFollow(t, d, 16801, map[bool]string{false: "d b a", true: "d c a"}[m])
				net.mustFollow(t, a, 16804, "a c d")
				if ps, _ := d.lfib.get(16801); len(ps) != 1 || !slices.Equal(ps[0].Out, []uint32{16801}) {
					t.Errorf("d sends %+v, want label 16801: the border router needs it", ps)
				}
			})
		}
	}
}

// TestFlexOSPF6External: a redistributed connected prefix with a SID of an algorithm, whose
// router is in the backbone, in another area (which takes the metric of an AS boundary
// router with the M flag) or in an NSSA whose border router translates it.
func TestFlexOSPF6External(t *testing.T) {
	t.Parallel()
	for _, f := range flex6Fams {
		for _, where := range []string{"backbone", "area", "nssa"} {
			for _, m := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s,%s,prefix-metric=%v", f, where, m), func(t *testing.T) {
					t.Parallel()
					l := newOSPF6Lab(t)
					x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}}
					cfg, area := f.cfg(), "0.0.0.1"
					switch where {
					case "backbone":
						area = "0.0.0.0"
					case "nssa":
						cfg.Areas = []OSPF6AreaConf{{ID: area, Type: "nssa"}}
					}
					asbr := cfg
					asbr.Redistribute = []string{"connected"}
					ext := map[bool]string{false: "2001:db8:99::1/128", true: "203.0.113.1/32"}[f.v4]
					lo := f.host(1)
					a, oa := f.router(l, "a", 1, area, asbr, x, map[string]uint32{"a-b": 10}, f.link("ab", 1, 1, area, 0))
					testConnected(oa.mrib, ext)
					a.addrs = append(a.addrs, pfx(ext))
					a.sr.configure(flexParamsOf(srLoopMap(map[string]uint32{ext: 9, lo: 1}), map[string]uint32{"128 " + ext: 809, "128 " + lo: 801}, map[string]uint32{"a-b": 10}), nil, nil)
					b, ob := f.router(l, "b", 2, "", cfg, x, map[string]uint32{"b-b": 10, "b-c": 10}, f.link("ab", 1, 2, area, 0), f.link("bc", 2, 2, "", 0))
					c, _ := f.router(l, "c", 3, "", f.cfg(), x, map[string]uint32{"c-b": 10}, f.link("bc", 2, 3, "", 0))
					net := srTestNet{a, b, c}
					net.mustFollow(t, c, 16009, "c b a")
					net.mustFollow(t, c, 16809, "c b a")
					ob.mu.Lock()
					faam := 0
					for k, y := range ob.lsdb {
						if k.Adv != ob.rid || k.Type != lsa6EInterRtr {
							continue
						}
						_, ts, _ := e6Body(k.Type, y.body())
						for _, tl := range ts {
							if _, ms, ok := decodeE6ASBR(tl.v); ok && ms[128] == 10 {
								faam++
							}
						}
					}
					ob.mu.Unlock()
					if want := where != "backbone" && m; (faam == 1) != want {
						t.Errorf("%d metrics of the AS boundary router, want one: %v", faam, want)
					}
				})
			}
		}
	}
}

// TestFlexOSPF6OldRouter: a router in the area without extended LSAs floods them and
// forwards ordinary traffic; no path of an algorithm goes through it.
func TestFlexOSPF6OldRouter(t *testing.T) {
	t.Parallel()
	f := flex6Fam{}
	l := newOSPF6Lab(t)
	x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true}}}
	a, oa := f.router(l, "a", 1, "", f.cfg(), x, nil, f.link("ab", 1, 1, "", 10), f.link("ac", 2, 1, "", 50))
	l.router("b", "192.0.2.2", OSPF6Config{}, f.link("ab", 1, 2, "", 10), f.link("bd", 3, 2, "", 10))
	c, _ := f.router(l, "c", 3, "", f.cfg(), x, nil, f.link("ac", 2, 3, "", 50), f.link("cd", 4, 3, "", 50))
	d, _ := f.router(l, "d", 4, "", f.cfg(), x, nil, f.link("bd", 3, 4, "", 10), f.link("cd", 4, 4, "", 50))
	if r := ospf6WantRoute(t, oa, f.host(4), 20); r.NextHop.WithZone("") != ip("fe80::1:2") {
		t.Errorf("the ordinary route goes to %v", r.NextHop)
	}
	net := srTestNet{a, c, d}
	net.mustFollow(t, a, 16804, "a c d")
	net.mustFollow(t, d, 16801, "d c a")
}

// flex6Rig is a router with one neighbor of which every LSA can be written by hand.
func flex6Rig(t *testing.T, cfg OSPF6Config) (*OSPF6, *flex6Router) {
	if cfg.Area == "" {
		cfg.Area = "0.0.0.0"
	}
	area := addrToU32(ip(cfg.Area))
	w := &flex6World{asbr: -1, links: []flex6Link{{area: area, ends: []flex6End{{0, flexEdge{IGP: 10}}, {1, flexEdge{IGP: 10}}}}}}
	cfg.SR = &SRIGPConfig{MPLS: true}
	r := &flex6Router{id: 1, algo: true, loopArea: area}
	w.add(t, r, cfg, false)
	o := r.o
	o.originateAll()
	put6(o, lsa6Router, 0, 2, encodeRouter6LSA(0, 0x33, []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 10, NbrIfaceID: 10, NbrRouterID: o.rid}}))
	put6(o, lsa6IntraPfx, 0, 2, encodeIntraPfx6LSA(lsa6Router, 0, docRID(2), []pfx6{{Prefix: flex6Host(2)}}))
	put6(o, lsa6EIntraPfx, 0, 2, flex6Extend(t, lsa6IntraPfx, encodeIntraPfx6LSA(lsa6Router, 0, docRID(2), []pfx6{{Prefix: flex6Host(2)}}), 802))
	return o, r
}

// put6 installs an LSA of router n in area 0 or with AS scope.
func put6(o *OSPF6, typ uint16, id uint32, n byte, body []byte) {
	k := lsa6Key{Type: typ, ID: id, Adv: docRID(n)}
	seq := int32(initialSeq)
	if c := o.lsdb[k]; c != nil {
		seq = c.Seq + 1
	}
	o.install(buildLSA6(k, seq, body))
}

func flex6Extend(t *testing.T, typ uint16, body []byte, index uint32, fapm ...ospfFAPM) []byte {
	b, ok := extendLSA6(typ, body, false, true, e6Subs{pfx: func(netip.Prefix) (uint8, []byte) {
		subs := ospf6PrefixSID(srPrefixSID{Index: index, Algo: 128})
		for _, m := range fapm {
			subs = append(subs, ospf6PrefixMetric(m)...)
		}
		return 0, subs
	}})
	if !ok {
		t.Fatal("not extended")
	}
	return b
}

func flex6RI(algos []uint8, defs ...flexDef) []byte {
	return encodeOSPFRI(ospfSRInfo{Algos: algos, SRGB: []SRBlock{{16000, 23999}}, Defs: defs})
}

// TestFlexOSPF6Definitions: whose definition counts, and what this router does with one
// that it does not understand.
func TestFlexOSPF6Definitions(t *testing.T) {
	cfg := OSPF6Config{}
	low := 10
	cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Priority: &low}}
	o, _ := flex6Rig(t, cfg)
	status := func() (bool, string, string) {
		t.Helper()
		o.spf()
		st := o.flexStatus()
		if len(st) != 1 {
			t.Fatalf("%+v", st)
		}
		by := ""
		if st[0].Definition != nil {
			by = st[0].Definition.Node + " " + st[0].Definition.MetricType
		}
		return st[0].Active, by, st[0].Reason
	}
	has := func() bool { return o.srs.flex.best(128, flex6Host(2)) != nil }
	def := func(prio, metric uint8) flexDef { return flexDef{Algo: 128, Priority: prio, Metric: metric} }

	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.1 ") || !has() {
		t.Errorf("our own definition: %v %q", on, by)
	}
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0}, def(5, 0)))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.1 ") || has() {
		t.Errorf("a lower priority, and the other does not take part: %v %q %v", on, by, has())
	}
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}, def(200, flexMetricDelay)))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.2 ") || has() {
		t.Errorf("a higher priority, and a link without a delay: %v %q %v", on, by, has())
	}
	// a rule that this router does not know: it leaves the algorithm and does not take the
	// next best definition, for the others do not (RFC 9350 section 5.3)
	for name, d := range map[string]string{"an unknown rule": "80 00 00 c8 0063 0000", "metric type 200": "80 c8 00 c8", "calculation type 7": "80 00 07 c8",
		"an unknown flag": "80 00 00 c8 0004 0004 40000000"} {
		v := srHex(t, d)
		b := append(flex6RI([]uint8{0, 128}), appendOTLV(nil, 16, v)...)
		put6(o, lsa6RI, 0, 2, b)
		on, _, why := status()
		if on || why == "" || has() {
			t.Errorf("%s: takes part %v, reason %q", name, on, why)
		}
		if a := o.srs.flex.area(0).active(); len(a) != 0 {
			t.Errorf("%s: announces algorithms %v", name, a)
		}
	}
	// a definition with AS scope counts for a router that can be reached, but not beside
	// one with area scope of the same router
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
	put6(o, lsa6RIAS, 0, 2, flex6RI(nil, def(200, flexMetricDelay)))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.2 ") {
		t.Errorf("AS scope: %v %q", on, by)
	}
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}, def(5, 0)))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.1 ") {
		t.Errorf("area scope goes first: %v %q", on, by)
	}
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
	put6(o, lsa6RIAS, 0, 2, flex6RI([]uint8{0}))
	put6(o, lsa6RIAS, 0, 9, flex6RI(nil, def(250, flexMetricDelay)))
	put6(o, lsa6RI, 0, 9, flex6RI([]uint8{0, 128}, def(250, flexMetricDelay)))
	if on, by, _ := status(); !on || !strings.HasPrefix(by, "192.0.2.1 ") {
		t.Errorf("a router that cannot be reached defines it: %v %q", on, by)
	}
	// nobody defines it
	o.cfg.FlexAlgos[0].Advertise = false
	if on, _, why := status(); on || why == "" {
		t.Errorf("no definition: %v %q", on, why)
	}
}

// TestFlexOSPF6PrefixMetrics: what a missing metric of the algorithm means with the M flag
// and without it (RFC 9350 section 13.1).
func TestFlexOSPF6PrefixMetrics(t *testing.T) {
	far, ext := pfx("2001:db8:77::1/128"), pfx("2001:db8:78::1/128")
	for _, m := range []bool{false, true} {
		cfg := OSPF6Config{}
		cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true, PrefixMetric: m}}
		o, _ := flex6Rig(t, cfg)
		put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
		put6(o, lsa6Router, 0, 2, encodeRouter6LSA(1, 0x33, []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 10, NbrIfaceID: 10, NbrRouterID: o.rid}}))
		inter, rtr := encodeInterPfx6LSA(30, far), encodeInterRtr6LSA(0x33, 40, docRID(9))
		e2, e1 := encodeExternal6LSA(ext, 50, true, netip.Addr{}), encodeExternal6LSA(ext, 50, false, netip.Addr{})
		put6(o, lsa6InterPfx, 1, 2, inter)
		put6(o, lsa6InterRtr, 1, 2, rtr)
		metric := func(p netip.Prefix) string {
			o.spf()
			r := o.srs.flex.best(128, p)
			if r == nil {
				return "none"
			}
			return fmt.Sprint(r.metric, " ", r.dist)
		}
		want := func(what string, p netip.Prefix, without, with string) {
			t.Helper()
			if got := metric(p); got != map[bool]string{false: without, true: with}[m] {
				t.Errorf("M flag %v, %s: %s, want %s or, with the flag, %s", m, what, got, without, with)
			}
		}
		put6(o, lsa6EInterPfx, 1, 2, flex6Extend(t, lsa6InterPfx, inter, 877))
		want("inter-area, no metric", far, "40 0", "none")
		put6(o, lsa6EInterPfx, 1, 2, flex6Extend(t, lsa6InterPfx, inter, 877, ospfFAPM{Algo: 129, Metric: 1}, ospfFAPM{Algo: 128, Metric: 3}, ospfFAPM{Algo: 128, Metric: 9}))
		want("inter-area", far, "40 0", "13 0")
		put6(o, lsa6EInterPfx, 1, 2, flex6Extend(t, lsa6InterPfx, inter, 877, ospfFAPM{Algo: 128, Metric: 0xfffffff8}))
		want("inter-area, a metric that saturates", far, "40 0", fmt.Sprint(uint32(1<<32-1), " 0"))

		put6(o, lsa6External, 1, 9, e2)
		put6(o, lsa6EExternal, 1, 9, flex6Extend(t, lsa6External, e2, 878, ospfFAPM{Algo: 128, E2: true, Metric: 6}))
		want("external, no metric of its router", ext, "50 50", "none")
		er, _ := extendLSA6(lsa6InterRtr, rtr, false, true, e6Subs{rtr: func(uint32) []byte { return ospf6ASBRMetric(128, 4) }})
		put6(o, lsa6EInterRtr, 1, 2, er)
		want("external type 2", ext, "50 50", "6 14")
		put6(o, lsa6EExternal, 1, 9, flex6Extend(t, lsa6External, e2, 878, ospfFAPM{Algo: 128, Metric: 6}))
		want("type 2 for the IGP, type 1 for the algorithm", ext, "50 50", "20 0")
		put6(o, lsa6External, 1, 9, e1)
		want("external type 1", ext, "100 0", "20 0")
		put6(o, lsa6EExternal, 1, 9, flex6Extend(t, lsa6External, e1, 878))
		want("external, no metric", ext, "100 0", "none")
	}
}

// TestFlexOSPF6Forwarding: a forwarding address is reached as the algorithm reaches the one
// router that has it.
func TestFlexOSPF6Forwarding(t *testing.T) {
	cfg := OSPF6Config{}
	cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true}}
	o, _ := flex6Rig(t, cfg)
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
	put6(o, lsa6Router, 0, 2, encodeRouter6LSA(3, 0x33, []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 10, NbrIfaceID: 10, NbrRouterID: o.rid}}))
	put6(o, lsa6InterPfx, 1, 2, encodeInterPfx6LSA(30, pfx("2001:db8:70::/48")))
	put6(o, lsa6IntraPfx, 0, 2, encodeIntraPfx6LSA(lsa6Router, 0, docRID(2), []pfx6{{Prefix: flex6Host(2)}, {Prefix: pfx("2001:db8:71::/64"), Metric: 5}, {Prefix: pfx("2001:db8:72::/64"), Metric: 5}}))
	put6(o, lsa6IntraPfx, 0, 9, encodeIntraPfx6LSA(lsa6Router, 0, docRID(9), []pfx6{{Prefix: pfx("2001:db8:72::/64")}}))
	ext := pfx("2001:db8:78::1/128")
	for fwd, want := range map[string]string{
		"2001:db8::2":    "50 10", // the router's loopback
		"2001:db8:71::9": "50 15", // a network that it alone has
		"2001:db8:72::9": "none",  // two routers have the network
		"2001:db8:70::9": "50 40", // in another area
		"2001:db8:7f::9": "none",  // nobody has it
	} {
		b := encodeExternal6LSA(ext, 50, true, ip(fwd))
		put6(o, lsa6External, 1, 2, b)
		put6(o, lsa6EExternal, 1, 2, flex6Extend(t, lsa6External, b, 878))
		o.spf()
		got := "none"
		if r := o.srs.flex.best(128, ext); r != nil {
			got = fmt.Sprint(r.metric, " ", r.dist)
		}
		if got != want {
			t.Errorf("forwarding address %s: %s, want %s", fwd, got, want)
		}
	}
}

// TestFlexOSPF6NeighborGone: SPF runs while the LSAs still have a link whose neighbor has just
// gone. In a router without a backbone the ways to other areas then lead nowhere.
func TestFlexOSPF6NeighborGone(t *testing.T) {
	cfg := OSPF6Config{Area: "0.0.0.1"}
	cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true}}
	o, _ := flex6Rig(t, cfg)
	put := func(typ uint16, id uint32, n byte, body []byte) {
		k := lsa6Key{Type: typ, ID: id, Adv: docRID(n)}
		if typ != lsa6External && typ != lsa6EExternal {
			k.Scope = 1
		}
		o.install(buildLSA6(k, initialSeq, body))
	}
	put(lsa6RI, 0, 2, flex6RI([]uint8{0, 128}))
	put(lsa6Router, 0, 2, encodeRouter6LSA(1, 0x33, []router6Link{{Type: link6P2P, Metric: 10, IfaceID: 10, NbrIfaceID: 10, NbrRouterID: o.rid}}))
	put(lsa6InterRtr, 1, 2, encodeInterRtr6LSA(0x33, 40, docRID(9)))
	put(lsa6InterPfx, 1, 2, encodeInterPfx6LSA(30, pfx("2001:db8:70::/48")))
	plain, fwd := pfx("2001:db8:78::1/128"), pfx("2001:db8:78::2/128")
	for id, e := range map[uint32][]byte{1: encodeExternal6LSA(plain, 50, true, netip.Addr{}), 2: encodeExternal6LSA(fwd, 50, true, ip("2001:db8:70::9"))} {
		put(lsa6External, id, 9, e)
		put(lsa6EExternal, id, 9, flex6Extend(t, lsa6External, e, 877+id))
	}
	o.spf()
	for _, p := range []netip.Prefix{plain, fwd} {
		if o.srs.flex.best(128, p) == nil {
			t.Fatalf("no route to %v with the neighbor up", p)
		}
	}
	for _, i := range o.ifaces {
		for _, n := range i.nbrs {
			n.state = nbrInit
		}
	}
	o.spf()
	for _, p := range []netip.Prefix{plain, fwd} {
		if r := o.srs.flex.best(128, p); r != nil {
			t.Errorf("%v has a route without a next hop: %+v", p, r)
		}
	}
}

// ---------------------------------------------------------------- SRv6

// srv6FlexOSPF6 adds a router whose segment routing is SRv6 only.
func srv6FlexOSPF6(t *testing.T, l *ospf6Lab, name string, id int, cfg OSPF6Config, a FlexAlgoIGP, delay map[string]uint32, locs []srv6Loc, ifs ...labIf6) (*OSPF6, *srv6Node) {
	var node *srv6Node
	cfg.FlexAlgoIGP = a
	l.prep = func(o *OSPF6) {
		w := srv6TestWant()
		w.Locators, w.VRFs, w.Domain, w.Links = locs, nil, nil, flexLinks{Delay: delay}
		n, f := testSRv6(t, w)
		for i, ic := range o.cfg.Interfaces {
			f.links[ic.Name] = srv6Link{Index: 100 + i, MTU: 1500, Up: true}
			w.Domain = append(w.Domain, ic.Name)
		}
		n.configure(w)
		n.sync()
		node, o.srv6 = n, func() *srv6Node { return n }
		for _, x := range locs {
			o.cfg.SRv6Locators = append(o.cfg.SRv6Locators, x.Name)
		}
		n.subscribe(o.srv6Changed)
	}
	o := l.router(name, fmt.Sprint("192.0.2.", id), cfg, ifs...)
	l.prep = nil
	go node.Run(l.ctx)
	return o, node
}

// srv6Walk6 follows a packet to p; the link-local address of router N ends in N.
func srv6Walk6(rs []*OSPF6, from int, p string) string {
	path := fmt.Sprint(from)
	for at := from; len(path) < 40; {
		x, ok := rs[at-1].route(p)
		if !ok {
			return path + " ?"
		}
		b := x.NextHop.WithZone("").As16()
		at = int(b[15])
		path += fmt.Sprint(" ", at)
		rs[at-1].mu.Lock()
		own := rs[at-1].srv6Own(pfx(p))
		rs[at-1].mu.Unlock()
		if own {
			return path
		}
	}
	return path + " loop"
}

func mustWalk6(t *testing.T, rs []*OSPF6, from int, p, want string) {
	t.Helper()
	got := ""
	defer func() {
		if got != want {
			t.Logf("a packet to %s from %d goes %q, want %q", p, from, got, want)
		}
	}()
	eventually(t, 30*time.Second, "the path to a locator", func() bool { got = srv6Walk6(rs, from, p); return got == want })
}

// TestSRv6FlexOSPF6Network is TestSRv6FlexNetwork in OSPFv3.
func TestSRv6FlexOSPF6Network(t *testing.T) {
	t.Parallel()
	for _, only := range []bool{false, true} {
		t.Run(fmt.Sprintf("only=%v", only), func(t *testing.T) {
			t.Parallel()
			f := flex6Fam{only: only}
			l := newOSPF6Lab(t)
			algo := func(define bool) FlexAlgoIGP {
				return FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: define, Metric: "delay"}}}
			}
			locs := func(id int) []srv6Loc {
				return []srv6Loc{testLoc("A", fmt.Sprintf("fc00:0:%d::/48", id), false), testFlexLoc("F", fmt.Sprintf("fc00:80:%d::/48", id), 128)}
			}
			r1, n1 := srv6FlexOSPF6(t, l, "a", 1, f.cfg(), algo(false), map[string]uint32{"a-a": 1000, "a-b": 10}, locs(1), f.link("l12", 12, 1, "", 10), f.link("l13", 13, 1, "", 50))
			r2, _ := srv6FlexOSPF6(t, l, "b", 2, f.cfg(), algo(false), map[string]uint32{"b-a": 1000, "b-b": 1000}, locs(2), f.link("l12", 12, 2, "", 10), f.link("l24", 24, 2, "", 10))
			r3, _ := srv6FlexOSPF6(t, l, "c", 3, f.cfg(), algo(false), map[string]uint32{"c-a": 10, "c-b": 20}, nil, f.link("l13", 13, 3, "", 50), f.link("l34", 34, 3, "", 50))
			r4, _ := srv6FlexOSPF6(t, l, "d", 4, f.cfg(), algo(true), map[string]uint32{"d-a": 1000, "d-b": 20}, locs(4), f.link("l24", 24, 4, "", 10), f.link("l34", 34, 4, "", 50))
			rs := []*OSPF6{r1, r2, r3, r4}
			mustWalk6(t, rs, 1, "fc00:0:4::/48", "1 2 4")
			mustWalk6(t, rs, 1, "fc00:80:4::/48", "1 3 4")
			mustWalk6(t, rs, 4, "fc00:80:1::/48", "4 3 1")
			mustWalk6(t, rs, 2, "fc00:80:1::/48", "2 1")
			if x, _ := r1.route("fc00:80:4::/48"); x.Metric != 30 || x.Proto != "ospf6" {
				t.Errorf("%+v, want the delay as the metric", x)
			}
			// the locator is in the Locator LSA only
			var n4 *ospf6SRv6Node
			eventually(t, 20*time.Second, "4's SIDs at 1", func() bool {
				n4 = srv6NodeOf(r1, "0.0.0.0", "192.0.2.4")
				return n4 != nil && n4.Capable && len(n4.Adj) == 4 && len(n4.Locators) == 2
			})
			// a dynamic path of a policy over SRv6 with the algorithm
			path := func() string {
				n := &srte6Net{st: n1.state(), nodes: n1.topology(), reach: func(sid netip.Addr) string {
					if _, ok := r1.route(netip.PrefixFrom(sid, 48).Masked().String()); !ok {
						return "no route"
					}
					return ""
				}}
				x, _, why := n.evaluate(ip("fc00:0:4::9"), &srteCand{Dynamic: true, Algo: 128})
				if x == nil {
					return why
				}
				return fmt.Sprint(x.Lists[0].Segs)
			}
			eventually(t, 10*time.Second, "a policy goes to 4's End SID of the algorithm", func() bool { return path() == "[fc00:80:4:1::]" })
			r1.mu.Lock()
			for k, x := range r1.view() {
				if k.Type == lsa6IntraPfx {
					_, _, _, ps := decodeIntraPfx6LSA(x.body())
					for _, p := range ps {
						if pfx("fc00:80::/32").Contains(p.Prefix.Addr()) {
							t.Errorf("locator %s is an ordinary prefix", p.Prefix)
						}
					}
				}
			}
			r1.mu.Unlock()
			eventually(t, 10*time.Second, "4's locator in 1's border", func() bool { return slices.Contains(n1.state().Border, pfx("fc00:80:4::/48")) })
			eventually(t, 10*time.Second, "the locators in 1's status", func() bool {
				st := r1.FlexStatus()
				return st.Proto == "ospf6" && len(st.Flex) == 1 && st.Flex[0].Active && len(st.Flex[0].Locators) == 2 && st.Flex[0].Locators[1].Node == "192.0.2.4" && st.Flex[0].Locators[1].Unused == "" && len(st.Nodes) == 4
			})
			if p := r1.srv6LocatorProblems(); len(p) != 0 {
				t.Errorf("problems %v", p)
			}

			flexOSPF6Reconfigure(r3, func(c *OSPF6Config) { c.FlexAlgos = nil })
			mustWalk6(t, rs, 1, "fc00:80:4::/48", "1 2 4")
			eventually(t, 20*time.Second, "3 has no route of an algorithm it does not run", func() bool { _, ok := r3.route("fc00:80:4::/48"); return !ok })

			flexOSPF6Reconfigure(r4, func(c *OSPF6Config) { c.FlexAlgoIGP = algo(false) })
			eventually(t, 20*time.Second, "the routes are gone without a definition", func() bool {
				_, a := r1.route("fc00:80:4::/48")
				_, b := r2.route("fc00:80:1::/48")
				return !a && !b
			})
			eventually(t, 20*time.Second, "4 announces the ordinary locator only", func() bool {
				n := srv6NodeOf(r1, "0.0.0.0", "192.0.2.4")
				return n != nil && len(n.Locators) == 1 && len(n.Adj) == 2
			})
			eventually(t, 10*time.Second, "the policy has no path", func() bool {
				return path() == "router 192.0.2.4 announces no End SID in a locator of algorithm 128"
			})
			if p := strings.Join(r4.srv6LocatorProblems(), "\n"); !strings.Contains(p, "locator F is not announced in OSPFv3 area 0.0.0.0: no router advertises a definition") {
				t.Errorf("problems %q", p)
			}
			mustWalk6(t, rs, 1, "fc00:0:4::/48", "1 2 4")
		})
	}
}

// TestSRv6FlexOSPF6Areas: locators go between areas with the algorithm's metric, whatever
// the M flag says (RFC 9350 section 13.1).
func TestSRv6FlexOSPF6Areas(t *testing.T) {
	t.Parallel()
	for _, m := range []bool{false, true} {
		t.Run(fmt.Sprint("prefix-metric ", m), func(t *testing.T) {
			t.Parallel()
			f := flex6Fam{}
			l := newOSPF6Lab(t)
			x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}}
			mk := func(name string, id int, delay map[string]uint32, ifs ...labIf6) *OSPF6 {
				o, _ := srv6FlexOSPF6(t, l, name, id, f.cfg(), x, delay, []srv6Loc{testFlexLoc("F", fmt.Sprintf("fc00:80:%d::/48", id), 128)}, ifs...)
				return o
			}
			one := "0.0.0.1"
			rs := []*OSPF6{
				mk("a", 1, map[string]uint32{"a-a": 900, "a-b": 10}, f.link("ab", 1, 1, one, 10), f.link("ac", 2, 1, one, 40)),
				mk("b", 2, map[string]uint32{"b-a": 900, "b-b": 5}, f.link("ab", 1, 2, one, 10), f.link("bd", 3, 2, "", 10)),
				mk("c", 3, map[string]uint32{"c-a": 10, "c-b": 5}, f.link("ac", 2, 3, one, 40), f.link("cd", 4, 3, "", 10)),
				mk("d", 4, map[string]uint32{"d-a": 5, "d-b": 5}, f.link("bd", 3, 4, "", 10), f.link("cd", 4, 4, "", 10)),
			}
			mustWalk6(t, rs, 4, "fc00:80:1::/48", "4 3 1")
			mustWalk6(t, rs, 1, "fc00:80:4::/48", "1 3 4")
			if r, _ := rs[3].route("fc00:80:1::/48"); r == nil || r.Metric != 15 {
				t.Errorf("%+v, want metric 15", r)
			}
			rs[1].mu.Lock()
			for k, y := range rs[1].lsdb { // what came from the backbone does not go back
				if k.Adv == rs[1].rid && k.Type == lsa6Locator && k.Scope == 0 && y.Age() < ospf6MaxLSAAge {
					if ls, _ := decodeOSPF6Locators(y.body()); len(ls) != 1 || ls[0].Prefix == pfx("fc00:80:4::/48") {
						t.Errorf("b says in the backbone: %+v", ls)
					}
				}
			}
			rs[1].mu.Unlock()
		})
	}
}

// TestSRv6FlexOSPF6Doubtful: what a router must not route to, or not by the algorithm.
func TestSRv6FlexOSPF6Doubtful(t *testing.T) {
	cfg := OSPF6Config{}
	cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true}, {Algorithm: 129, Advertise: true}}
	o, _ := flex6Rig(t, cfg)
	put6(o, lsa6RI, 0, 2, flex6RI([]uint8{0, 128, 129}))
	n := func(i int) netip.Prefix { return pfx(fmt.Sprintf("fc00:90:%d::/48", i)) }
	put6(o, lsa6IntraPfx, 0, 2, encodeIntraPfx6LSA(lsa6Router, 0, docRID(2), []pfx6{{Prefix: n(3), Metric: 5}}))
	put := func(typ uint16, id uint32, l ospf6Locator) { put6(o, typ, id, 2, encodeOSPF6Locator(l, nil)) }
	put(lsa6Locator, 2, ospf6Locator{Prefix: n(2), Type: loc6Intra, Algo: 128, Metric: 7})
	put(lsa6Locator, 3, ospf6Locator{Prefix: n(3), Type: loc6Intra, Algo: 128})
	put(lsa6Locator, 4, ospf6Locator{Prefix: n(4), Type: loc6Intra, Algo: 130})
	put(lsa6Locator, 5, ospf6Locator{Prefix: n(5), Type: loc6Intra, Algo: 128})
	put6(o, lsa6Locator, 5, 9, encodeOSPF6Locator(ospf6Locator{Prefix: n(2), Type: loc6Intra, Algo: 129}, nil)) // of a router that cannot be reached
	put(lsa6Locator, 6, ospf6Locator{Prefix: n(6), Type: loc6Intra, Algo: 129, Metric: loc6Unreach})
	put(lsa6Locator, 7, ospf6Locator{Prefix: flex6Loc(1), Type: loc6Intra, Algo: 128})
	put(lsa6Locator, 8, ospf6Locator{Prefix: n(8), Type: loc6Inter, Algo: 128, Metric: 3})
	put(lsa6Locator, 9, ospf6Locator{Prefix: n(9), Type: loc6NSSA2, Algo: 128, Metric: 3}) // no NSSA
	put(lsa6LocatorAS, 10, ospf6Locator{Prefix: n(2), Type: 3, Algo: 128, Metric: 1})      // area scope goes first
	put(lsa6LocatorAS, 11, ospf6Locator{Prefix: n(5), Type: 3, Algo: 129, Metric: 1})      // in two algorithms
	put(lsa6LocatorAS, 12, ospf6Locator{Prefix: n(12), Type: 3, Algo: 128, Metric: 1})
	o.spf()
	for p, m := range map[netip.Prefix]uint32{n(2): 17, n(8): 13, n(12): 11, n(3): 15} {
		if r := o.routes[p]; r == nil || r.Metric != m || r.NextHop.WithZone("") != ip("fe80::1:2") {
			t.Errorf("%s: %+v, want metric %d", p, r, m)
		}
	}
	for _, p := range []netip.Prefix{n(4), n(5), n(6), n(9), flex6Loc(1)} {
		if r := o.routes[p]; r != nil {
			t.Errorf("a route to %s: %+v", p, r)
		}
	}
	for p, why := range map[netip.Prefix]string{n(3): "ordinary prefix", n(5): "several algorithms", flex6Loc(1): "of this router"} {
		if !strings.Contains(o.srs.flex.locUnused[p], why) {
			t.Errorf("%s: %q, want %q", p, o.srs.flex.locUnused[p], why)
		}
	}
}

// TestSRv6FlexOSPF6NSSA: the translator of an NSSA passes on the locator of an algorithm.
func TestSRv6FlexOSPF6NSSA(t *testing.T) {
	t.Parallel()
	f := flex6Fam{}
	l := newOSPF6Lab(t)
	x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true}}}
	one, nssa := "0.0.0.1", f.cfg()
	nssa.Areas = []OSPF6AreaConf{{ID: one, Type: "nssa"}}
	mk := func(name string, id int, cfg OSPF6Config, ifs ...labIf6) *OSPF6 {
		o, _ := srv6FlexOSPF6(t, l, name, id, cfg, x, nil, []srv6Loc{testFlexLoc("F", fmt.Sprintf("fc00:80:%d::/48", id), 128)}, ifs...)
		return o
	}
	a := mk("a", 1, nssa, f.link("ab", 1, 1, one, 10))
	b := mk("b", 2, nssa, f.link("ab", 1, 2, one, 10), f.link("bc", 2, 2, "", 10))
	c := mk("c", 3, f.cfg(), f.link("bc", 2, 3, "", 10))
	mustWalk6(t, []*OSPF6{a, b, c}, 3, "fc00:80:1::/48", "3 2 1")
	for id, o := range map[uint32]uint8{77: pfxOptP | ospf6PfxAC, 78: 0} { // the second may not leave the area
		b.mu.Lock()
		p := pfx(fmt.Sprintf("fc00:90:%d::/48", id))
		b.install(buildLSA6(lsa6Key{Type: lsa6Locator, ID: id, Adv: a.rid, Scope: 1}, initialSeq, encodeOSPF6Locator(ospf6Locator{Prefix: p, Type: loc6NSSA2, Algo: 128, Metric: 20, Options: o}, nil)))
		b.mu.Unlock()
	}
	r := ospf6WantRoute(t, c, "fc00:90:77::/48", 20)
	if r.NextHop.WithZone("") != ip("fe80::2:2") {
		t.Errorf("next hop %v", r.NextHop)
	}
	n := srv6NodeOf(c, "", "192.0.2.2")
	if n == nil || len(n.Locators) != 1 || n.Locators[0].Type != 4 || n.Locators[0].Algo != 128 || n.Locators[0].Options != ospf6PfxAC {
		t.Errorf("%+v", n)
	}
	if _, ok := c.route("fc00:90:78::/48"); ok {
		t.Error("a locator without the P bit left the NSSA")
	}
}

// TestFlexOSPF6Changes: leaving an algorithm takes back every LSA that was there for it.
func TestFlexOSPF6Changes(t *testing.T) {
	t.Parallel()
	f := flex6Fam{}
	l := newOSPF6Lab(t)
	x := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay"}}}
	locs := []srv6Loc{testFlexLoc("F", "fc00:80:1::/48", 128)}
	a, _ := srv6FlexOSPF6(t, l, "a", 1, f.cfg(), x, map[string]uint32{"a-a": 10}, locs, f.link("ab", 1, 1, "", 10))
	b, _ := srv6FlexOSPF6(t, l, "b", 2, f.cfg(), x, map[string]uint32{"b-a": 10}, nil, f.link("ab", 1, 2, "", 10))
	ospf6WantRoute(t, b, "fc00:80:1::/48", 10)
	flexOSPF6Reconfigure(a, func(c *OSPF6Config) { c.FlexAlgos, c.SRv6Locators = nil, nil })
	eventually(t, 20*time.Second, "nothing but the LSAs of RFC 5340", func() bool {
		_, still := b.route("fc00:80:1::/48")
		return !still && a.ownLSAs(func(k lsa6Key) bool { return !lsa6Legacy(k.Type) }) == 0
	})
	// b forwards for the algorithm without a locator of its own, and says so
	if n := b.ownLSAs(func(k lsa6Key) bool { return k.Type == lsa6RI || k.Type == lsa6ERouter }); n != 2 {
		t.Errorf("b has %d LSAs, want its algorithms and the delay of its link", n)
	}
}

// ---------------------------------------------------------------- configuration

const flexOSPF6Conf = `router-id 192.0.2.1
interface eth0
 ipv6 address 2001:db8:12::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf affinity flex-algo
  name RED
 ipv6 ospf te-metric flex-algo 50
!
interface eth1
 ip address 10.0.0.1/24
 ipv6 address 2001:db8:13::1/64
 ospfv3 2 ipv4 area 0
 ospfv3 2 ipv4 affinity flex-algo
  name BLUE
 ospfv3 2 ipv4 te-metric flex-algo 60
!
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv6 algorithm 128
   2001:db8::1/128 index 801 range 1
  exit-address-family
!
ipv6 router ospf 1
 affinity-map RED bit-position 4
 flex-algo 128
  advertise-definition
  metric-type delay
  priority 200
  prefix-metric
  affinity
   exclude-any
    name RED
 segment-routing mpls
!
router ospfv3 2
 affinity-map BLUE bit-position 5
 affinity-map RED bit-position 4
 flex-algo 129
 flex-algo 130
 segment-routing mpls
 !
 address-family ipv4 unicast
  affinity-map RED bit-position 9
  flex-algo 130
   advertise-definition
   metric-type igp-metric
 exit-address-family
`

func TestFlexOSPF6Config(t *testing.T) {
	c, err := parseIOS(flexOSPF6Conf)
	if err != nil {
		t.Fatal(err)
	}
	o := c.ospf6In("", false)
	if o == nil || len(o.FlexAlgos) != 1 || len(o.definitions()) != 1 || o.definitions()[0].Priority != 200 || !o.definitions()[0].PrefixMetric || !slices.Equal(o.definitions()[0].ExcludeAny.bits(), []int{4}) {
		t.Errorf("ipv6 router ospf: %+v", o)
	} else if i := o.Interfaces[0]; !slices.Equal(i.Affinity, []string{"RED"}) || i.TEMetric != 50 {
		t.Errorf("interface: %+v", i)
	}
	o = c.ospf6In("", true)
	if o == nil || len(o.FlexAlgos) != 2 || len(o.definitions()) != 1 || o.definitions()[0].Algo != 130 {
		t.Errorf("router ospfv3: %+v", o)
	} else {
		red, _ := o.affinityBit("RED") // the address family's goes before the process's
		blue, _ := o.affinityBit("BLUE")
		if i := o.Interfaces[0]; red != 9 || blue != 5 || !slices.Equal(i.Affinity, []string{"BLUE"}) || i.TEMetric != 60 {
			t.Errorf("RED %d, BLUE %d, interface %+v", red, blue, i)
		}
	}
	out := renderIOS(c)
	wantLines(t, out, " ipv6 ospf affinity flex-algo\n  name RED", " ipv6 ospf te-metric flex-algo 50", " ospfv3 2 ipv4 affinity flex-algo\n  name BLUE",
		" ospfv3 2 ipv4 te-metric flex-algo 60", "  affinity-map RED bit-position 9", "  flex-algo 130\n   advertise-definition")
	again, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if marshal(again) != marshal(c) || renderIOS(again) != out {
		t.Errorf("round trip:\n%s\n%s", marshal(c), marshal(again))
	}
	// a colour without a bit is reported for the family it is in
	text := strings.Replace(flexOSPF6Conf, "  name BLUE", "  name GREEN", 1)
	if c, err = parseIOS(text); err != nil {
		t.Fatal(err)
	}
	if n := strings.Join(c.flexUnmapped(), "\n"); !strings.Contains(n, "GREEN") || !strings.Contains(n, "ospfv3") {
		t.Errorf("%q", n)
	}
}

// Flexible algorithms run in the default table: what a VRF's family inherits of them has
// no effect, and what is typed for it is refused.
func TestFlexOSPF6ConfigVRF(t *testing.T) {
	text := `router-id 192.0.2.1
vrf definition red
 address-family ipv6
!
router ospfv3 1
 flex-algo 128
  advertise-definition
 !
 address-family ipv6 unicast vrf red
  %s
 exit-address-family
`
	c, err := parseIOS(fmt.Sprintf(text, "passive-interface default"))
	if err != nil {
		t.Fatal(err)
	}
	if o := c.ospf6In("red", false); o == nil || len(o.FlexAlgos) != 0 {
		t.Errorf("%+v", o)
	}
	if _, err := parseIOS(fmt.Sprintf(text, "flex-algo 129")); err == nil || !strings.Contains(err.Error(), "default table") {
		t.Errorf("flex-algo in a VRF: %v", err)
	}
}

func TestCLIShowFlexOSPF6(t *testing.T) {
	way := []lfibPath{{NextHop: ip("fe80::2"), Ifindex: 7, Iface: "eth0"}}
	flex := func(area string) []FlexAlgoStatus {
		d := &FlexDefStatus{Node: "192.0.2.2", Priority: 200, MetricType: "Min Unidirectional Link Delay"}
		return []FlexAlgoStatus{{Algorithm: 128, Area: area, Active: true, Definition: d, Local: &FlexDefStatus{Priority: 128},
			Nodes:  []FlexNodeStatus{{Node: "192.0.2.2", Metric: 30, Paths: way}},
			Routes: []FlexRouteStatus{{Prefix: flex6Host(2), Metric: 30, Index: 802, Node: "192.0.2.2", Paths: way}}}}
	}
	st := SRStatus{State: "enabled", IGPs: []SRIGPStatus{{Proto: "ospf6", Self: "192.0.2.1", Ready: true, Flex: flex("0.0.0.0")}, {Proto: ospf6IPv4, Self: "192.0.2.1", Ready: true, Flex: flex("0.0.0.4")}}}
	inst := func(family, vrf string) (i OSPFv3Instance) { i.Process, i.Family, i.VRF = 1, family, vrf; return i }
	c, out := newStatusCLI(t, map[string]any{"/api/segment-routing": st, "/api/ospfv3": []OSPFv3Instance{inst("ipv6", ""), inst("ipv4", ""), inst("ipv6", "red")}})
	for _, l := range []string{"show ipv6 ospf flex-algo", "show ipv6 ospf flex-algo 128", "show ospfv3 ipv6 flex-algo 128"} {
		if got := cliRun(t, c, out, l); !strings.Contains(got, "0.0.0.0") || !strings.Contains(l, "ospfv3") && strings.Contains(got, "0.0.0.4") || !strings.Contains(got, "192.0.2.2") {
			t.Errorf("%s:\n%s", l, got)
		}
	}
	got := cliRun(t, c, out, "show ospfv3 flex-algo")
	wantLines(t, got, "0.0.0.0", "0.0.0.4", "% Flexible algorithms run in the default table only")
	for _, l := range []string{"show ipv6 ospf topology flex-algo 128", "show ospfv3 ipv4 topology flex-algo 128", "show ipv6 ospf rib flex-algo 128", "show ospfv3 ipv4 rib flex-algo 128"} {
		wantLines(t, cliRun(t, c, out, l), "192.0.2.2", "fe80::2", "30")
	}
}

// The configurations of lab/srv6/flex.sh with OSPFv3: a typing error is found here in no
// time.
func TestFlexOSPF6LabConfigs(t *testing.T) {
	t.Setenv("IGP", "ospf")
	t.Setenv("RTR", "router ospfv3 1")
	for n, c := range labScriptConfigs(t, "lab/srv6/flex.sh", "start_go() {", "r1", "r2", "r3", "r4", "r5") {
		o := c.ospf6In("", false)
		if o == nil || c.ISIS != nil || len(o.FlexAlgos) != 1 || len(o.Interfaces) < 2 || len(srv6WantOf(c).Notes) != 0 {
			t.Errorf("%s: %+v", n, o)
			continue
		}
		if want := map[string]int{"r1": 2, "r3": 2, "r5": 1}[n]; len(o.SRv6Locators) != want {
			t.Errorf("%s announces %v", n, o.SRv6Locators)
		}
		if areas := map[string]string{"r5": "0.0.0.1"}[n]; areas != "" && o.Interfaces[0].Area != areas {
			t.Errorf("%s: area %s", n, o.Interfaces[0].Area)
		}
	}
}
