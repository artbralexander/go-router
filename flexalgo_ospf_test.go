package main

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// TestFlexOSPFWire compares with bytes laid out by hand from the figures of RFC 9350 and
// RFC 9492.
func TestFlexOSPFWire(t *testing.T) {
	d := flexDef{Algo: 129, Metric: flexMetricTE, Priority: 10, IncludeAny: flexGroup{}.with(2), PrefixMetric: true}
	want := srHex(t, "0010 0014 81 02 00 0a  0002 0004 00000004  0004 0004 80000000")
	if got := ospfFlexDef(&d); string(got) != string(want) {
		t.Errorf("definition\n%x, want\n%x", got, want)
	}
	if got, ok := decodeOSPFFlexDef(want[4:]); !ok || !jsonEqual(got, d) {
		t.Errorf("read back %+v %v", got, ok)
	}
	a := flexAttr{Group: flexGroup{}.with(1), Delay: 1500, HasDelay: true, TE: 1 << 30, HasTE: true, SRLG: []uint32{7}}
	want = srHex(t, "000a 002c 04 00 0000 10000000  0013 0004 00000002  000b 0004 00000007  0016 0004 40000000  000d 0008 000005dc 000005dc")
	if got := ospfASLA(a); string(got) != string(want) {
		t.Errorf("link attributes\n%x, want\n%x", got, want)
	}
	x, err := decodeOSPFExtLink(encodeOSPFExtLink(ospfExtLink{Type: linkP2P, ID: 1, Data: 2, Attr: a, SIDs: []srAdjSID{{Label: 24000}}}))
	if err != nil || len(x.ASLA) != 1 || len(x.SIDs) != 1 {
		t.Fatalf("extended link %+v %v", x, err)
	}
	subs, _ := flexChoose(x.ASLA)
	if got := ospfAttrTypes.decode(subs); !jsonEqual(got, a) {
		t.Errorf("read back %+v", got)
	}
	if _, ok := decodeOSPFASLA(srHex(t, "01 00 0000 10")); ok {
		t.Error("a mask of one octet is accepted")
	}
	want = srHex(t, "0003 0008 81 80 0000 00000064")
	if got := ospfPrefixMetric(ospfFAPM{129, true, 100}); string(got) != string(want) {
		t.Errorf("prefix metric\n%x, want\n%x", got, want)
	}
	p := ospfExtPrefix{RouteType: ospfRTInter, Prefix: pfx("192.0.2.1/32"), Node: true,
		SIDs: []srPrefixSID{{Index: 1, Node: true}, {Index: 901, Node: true, Algo: 129}}, FAPM: []ospfFAPM{{Algo: 129, Metric: 5}}}
	if got, err := decodeOSPFExtPrefix(encodeOSPFExtPrefix(p)); err != nil || len(got) != 1 || !jsonEqual(got[0], p) {
		t.Errorf("extended prefix %+v %v", got, err)
	}
	twice := p
	twice.SIDs = append(slices.Clone(p.SIDs), srPrefixSID{Index: 902, Algo: 129})
	if f := flexOnly(twice); f == nil || len(f.SIDs) != 0 {
		t.Errorf("two SIDs of one algorithm: %+v, want none", f)
	}
}

// flexOSPF makes a router with a loopback 192.0.2.ID that has the SIDs ID, 800+ID (128)
// and 900+ID (129).
func (l *ospfLab) flexOSPF(name string, id int, area string, cfg OSPFConfig, f FlexAlgoIGP, delay map[string]uint32, ifs ...labIf) (*srTestNode, *OSPF) {
	lo := fmt.Sprintf("192.0.2.%d/32", id)
	cfg.FlexAlgoIGP = f
	one := srLoopMap(map[string]uint32{lo: uint32(id)})
	x, o := l.srRouter(name, fmt.Sprint("192.0.2.", id), cfg, one, append([]labIf{{addr: lo, area: area, loop: true}}, ifs...)...)
	x.sr.configure(flexParamsOf(one, map[string]uint32{"128 " + lo: uint32(800 + id), "129 " + lo: uint32(900 + id)}, delay), nil, nil)
	return x, o
}

func flexOSPFReconfigure(o *OSPF, change func(*OSPFConfig)) {
	o.mu.Lock()
	c := *o.cfg
	o.mu.Unlock()
	change(&c)
	o.reconfigure(&c)
}

// TestFlexOSPFNetwork is TestFlexISISNetwork's square in OSPFv2.
func TestFlexOSPFNetwork(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	red := FlexAlgoIface{Affinity: []string{"RED"}}
	bits := []AffinityBit{{"RED", 3}}
	algos := FlexAlgoIGP{Affinities: bits, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128}, {Algorithm: 129}}}
	defs := FlexAlgoIGP{Affinities: bits, FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay"}, {Algorithm: 129, Advertise: true, ExcludeAny: []string{"RED"}}}}
	a, oa := l.flexOSPF("a", 1, "", OSPFConfig{}, algos, map[string]uint32{"a-b": 1000, "a-c": 10, "a-d": 5000},
		labIf{seg: "ab", addr: "10.0.1.1/24", cost: 10, flex: red}, labIf{seg: "ac", addr: "10.0.2.1/24", cost: 30, flex: red}, labIf{seg: "ad", addr: "10.0.3.1/24", cost: 100})
	b, _ := l.flexOSPF("b", 2, "", OSPFConfig{}, algos, map[string]uint32{"b-b": 1000, "b-c": 1000},
		labIf{seg: "ab", addr: "10.0.1.2/24", cost: 10, flex: red}, labIf{seg: "bd", addr: "10.0.4.2/24", cost: 10})
	c, _ := l.flexOSPF("c", 3, "", OSPFConfig{}, algos, map[string]uint32{"c-b": 10, "c-c": 20},
		labIf{seg: "ac", addr: "10.0.2.3/24", cost: 30, flex: red}, labIf{seg: "cd", addr: "10.0.5.3/24", cost: 30, bcast: true})
	d, od := l.flexOSPF("d", 4, "", OSPFConfig{}, defs, map[string]uint32{"d-b": 1000, "d-c": 20, "d-d": 5000},
		labIf{seg: "bd", addr: "10.0.4.4/24", cost: 10}, labIf{seg: "cd", addr: "10.0.5.4/24", cost: 30, bcast: true}, labIf{seg: "ad", addr: "10.0.3.4/24", cost: 100})
	net := srTestNet{a, b, c, d}
	net.mustFollow(t, a, 16004, "a b d")
	net.mustFollow(t, a, 16804, "a c d")
	net.mustFollow(t, d, 16801, "d c a")
	net.mustFollow(t, a, 16904, "a d")
	net.mustFollow(t, b, 16901, "b d a")

	flexOSPFReconfigure(oa, func(c *OSPFConfig) { c.FlexAlgos = c.FlexAlgos[1:] })
	eventually(t, 20*time.Second, "a's SID of algorithm 128 gone at c", func() bool {
		_, at := c.lfib.get(16801)
		_, still := a.lfib.get(16804)
		return !at && !still
	})
	net.mustFollow(t, a, 16904, "a d")

	flexOSPFReconfigure(od, func(c *OSPFConfig) { c.FlexAlgoIGP = algos })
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
}

// TestFlexOSPFAreas: a in area 1, d in the backbone, and two border routers. The metric of
// the algorithm on the prefix (the M flag) chooses the one with the shorter delay.
func TestFlexOSPFAreas(t *testing.T) {
	t.Parallel()
	for _, m := range []bool{false, true} {
		t.Run(fmt.Sprint("prefix-metric ", m), func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			f := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}}
			one := "0.0.0.1"
			a, _ := l.flexOSPF("a", 1, one, OSPFConfig{}, f, map[string]uint32{"a-b": 900, "a-c": 10},
				labIf{seg: "ab", addr: "10.0.1.1/24", area: one, cost: 10}, labIf{seg: "ac", addr: "10.0.2.1/24", area: one, cost: 40})
			b, _ := l.flexOSPF("b", 2, "", OSPFConfig{}, f, map[string]uint32{"b-b": 900, "b-c": 5},
				labIf{seg: "ab", addr: "10.0.1.2/24", area: one, cost: 10}, labIf{seg: "bd", addr: "10.0.3.2/24", cost: 10})
			c, _ := l.flexOSPF("c", 3, "", OSPFConfig{}, f, map[string]uint32{"c-b": 10, "c-c": 5},
				labIf{seg: "ac", addr: "10.0.2.3/24", area: one, cost: 40}, labIf{seg: "cd", addr: "10.0.4.3/24", cost: 10})
			d, _ := l.flexOSPF("d", 4, "", OSPFConfig{}, f, map[string]uint32{"d-b": 5, "d-c": 5},
				labIf{seg: "bd", addr: "10.0.3.4/24", cost: 10}, labIf{seg: "cd", addr: "10.0.4.4/24", cost: 10})
			net := srTestNet{a, b, c, d}
			net.mustFollow(t, d, 16801, map[bool]string{false: "d b a", true: "d c a"}[m])
			net.mustFollow(t, a, 16804, "a c d")
			if ps, _ := d.lfib.get(16801); len(ps) != 1 || !slices.Equal(ps[0].Out, []uint32{16801}) {
				t.Errorf("d sends %+v, want label 16801: the border router needs it", ps)
			}
		})
	}
}

// TestFlexOSPFExternal: a redistributed connected prefix with a SID of an algorithm, in the
// backbone and through an NSSA whose border router translates it.
func TestFlexOSPFExternal(t *testing.T) {
	t.Parallel()
	for _, area := range []string{"0.0.0.0", "0.0.0.1"} {
		t.Run("area "+area, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			f := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: true}}}
			var cfg OSPFConfig
			if area != "0.0.0.0" {
				cfg.Areas = []OSPFAreaConf{{ID: area, Type: "nssa"}}
			}
			asbr := cfg
			asbr.Redistribute = []string{"connected"}
			ext := "203.0.113.1/32"
			a, oa := l.flexOSPF("a", 1, area, asbr, f, map[string]uint32{"a-b": 10}, labIf{seg: "ab", addr: "10.0.1.1/24", area: area})
			testConnected(oa.mrib, ext)
			a.addrs = append(a.addrs, pfx(ext))
			a.sr.configure(flexParamsOf(srLoopMap(map[string]uint32{ext: 9}), map[string]uint32{"128 " + ext: 809}, map[string]uint32{"a-b": 10}), nil, nil)
			b, _ := l.flexOSPF("b", 2, "", cfg, f, map[string]uint32{"b-b": 10, "b-c": 10}, labIf{seg: "ab", addr: "10.0.1.2/24", area: area}, labIf{seg: "bc", addr: "10.0.2.2/24"})
			c, _ := l.flexOSPF("c", 3, "", OSPFConfig{}, f, map[string]uint32{"c-b": 10}, labIf{seg: "bc", addr: "10.0.2.3/24"})
			net := srTestNet{a, b, c}
			net.mustFollow(t, c, 16009, "c b a")
			net.mustFollow(t, c, 16809, "c b a")
		})
	}
}
