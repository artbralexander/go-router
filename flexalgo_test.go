package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- shortest paths

// flexUsable says the rules of RFC 9350 section 13 again, on sets of colours, so that the
// computation is not checked with its own code.
func flexUsable(d *flexDef, e *flexEdge) (cost uint32, ok bool) {
	have := map[int]bool{}
	for _, b := range e.Attr.Group.bits() {
		have[b] = true
	}
	hits := func(g flexGroup) (n int) {
		for _, b := range g.bits() {
			if have[b] {
				n++
			}
		}
		return n
	}
	if d.ExcludeAny != nil && hits(d.ExcludeAny) > 0 ||
		d.IncludeAny != nil && hits(d.IncludeAny) == 0 ||
		d.IncludeAll != nil && hits(d.IncludeAll) < len(d.IncludeAll.bits()) {
		return 0, false
	}
	for _, g := range e.Attr.SRLG {
		if slices.Contains(d.ExcludeSRLG, g) {
			return 0, false
		}
	}
	switch d.Metric {
	case flexMetricDelay:
		return e.Attr.Delay, e.Attr.HasDelay
	case flexMetricTE:
		return e.Attr.TE, e.Attr.HasTE
	}
	return e.IGP, !e.NoUse
}

func flexTestGraph(rng *rand.Rand) flexGraph {
	g := flexGraph{}
	n := 3 + rng.Intn(7)
	name := func(i int) string { return fmt.Sprint("r", i) }
	for i := range n {
		x := &flexNode{Algos: []uint8{0}, NoTransit: rng.Intn(12) == 0}
		if rng.Intn(8) > 0 {
			x.Algos = append(x.Algos, 128)
		}
		g[name(i)] = x
	}
	edge := func(to string) flexEdge {
		e := flexEdge{To: to, IGP: 1 + uint32(rng.Intn(4)), NoUse: rng.Intn(20) == 0}
		if rng.Intn(6) > 0 {
			e.Attr.Delay, e.Attr.HasDelay = 1+uint32(rng.Intn(4)), true
		}
		if rng.Intn(6) > 0 {
			e.Attr.TE, e.Attr.HasTE = 1+uint32(rng.Intn(4)), true
		}
		for _, b := range []int{0, 1, 33} {
			if rng.Intn(3) == 0 {
				e.Attr.Group = e.Attr.Group.with(b)
			}
		}
		if rng.Intn(5) == 0 {
			e.Attr.SRLG = []uint32{uint32(rng.Intn(3))}
		}
		return e
	}
	for range n + rng.Intn(2*n) {
		a, b := rng.Intn(n), rng.Intn(n)
		if a == b {
			continue
		}
		g[name(a)].Edges = append(g[name(a)].Edges, edge(name(b)))
		if rng.Intn(15) > 0 { // else a link that only one end knows
			g[name(b)].Edges = append(g[name(b)].Edges, edge(name(a)))
		}
	}
	for l := range rng.Intn(3) {
		lan := &flexNode{LAN: true}
		ln := fmt.Sprint("lan", l)
		g[ln] = lan
		for i := range n {
			if rng.Intn(2) == 0 {
				g[name(i)].Edges = append(g[name(i)].Edges, edge(ln))
				lan.Edges = append(lan.Edges, flexEdge{To: name(i)})
			}
		}
	}
	return g
}

func flexTestDef(rng *rand.Rand) *flexDef {
	d := &flexDef{Algo: 128, Metric: uint8(rng.Intn(3))}
	group := func() (g flexGroup) {
		if rng.Intn(3) > 0 {
			return nil
		}
		return g.with([]int{0, 1, 33}[rng.Intn(3)]).with(rng.Intn(2))
	}
	d.ExcludeAny, d.IncludeAny, d.IncludeAll = group(), group(), group()
	if rng.Intn(4) == 0 {
		d.ExcludeSRLG = []uint32{uint32(rng.Intn(3))}
	}
	return d
}

// flexBrute finds distances by trying every way to be shorter until there is none.
func flexBrute(g flexGraph, from string, d *flexDef) map[string]uint32 {
	dist := map[string]uint32{from: 0}
	for again := true; again; {
		again = false
		for u, n := range g {
			du, ok := dist[u]
			if !ok || n.NoTransit && u != from {
				continue
			}
			for i := range n.Edges {
				e := &n.Edges[i]
				to := g[e.To]
				if !to.LAN && !slices.Contains(to.Algos, d.Algo) ||
					!slices.ContainsFunc(to.Edges, func(b flexEdge) bool { return b.To == u }) {
					continue
				}
				c, ok := uint32(0), true
				if !n.LAN {
					c, ok = flexUsable(d, e)
				}
				if old, have := dist[e.To]; ok && (!have || du+c < old) {
					dist[e.To], again = du+c, true
				}
			}
		}
	}
	return dist
}

func TestFlexSPFAgainstBruteForce(t *testing.T) {
	seed, iter := int64(envInt("LAB_SEED", 1)), envInt("LAB_ITER", 4000)
	rng := rand.New(rand.NewSource(seed))
	found := 0
	for run := range iter {
		g, d := flexTestGraph(rng), flexTestDef(rng)
		tree := flexSPF(g, "r0", d)
		want := flexBrute(g, "r0", d)
		if len(tree) != len(want) {
			t.Fatalf("run %d: %d vertices, want %d\n%+v", run, len(tree), len(want), d)
		}
		from := map[string]map[string]uint32{}
		for n := range g {
			from[n] = flexBrute(g, n, d)
		}
		for v, dv := range want {
			x := tree[v]
			if x == nil || x.Dist != dv {
				t.Fatalf("run %d: %s: %+v, want distance %d\n%+v", run, v, x, dv, d)
			}
			if v == "r0" || g[v].LAN {
				continue
			}
			found++
			var hops []flexHop
			for i := range g["r0"].Edges {
				e := &g["r0"].Edges[i]
				c, ok := flexUsable(d, e)
				if !ok || !slices.ContainsFunc(g[e.To].Edges, func(b flexEdge) bool { return b.To == "r0" }) {
					continue
				}
				nbrs := []string{e.To}
				if g[e.To].LAN {
					nbrs = nil
					for _, m := range g[e.To].Edges {
						if m.To != "r0" && slices.ContainsFunc(g[m.To].Edges, func(b flexEdge) bool { return b.To == e.To }) {
							nbrs = append(nbrs, m.To)
						}
					}
				}
				for _, n := range nbrs {
					if !slices.Contains(g[n].Algos, d.Algo) {
						continue
					}
					rest, ok := from[n][v]
					if h := (flexHop{i, n}); ok && c+rest == dv && !(g[n].NoTransit && n != v) && !slices.Contains(hops, h) {
						hops = append(hops, h)
					}
				}
			}
			slices.SortFunc(hops, func(a, b flexHop) int {
				if a.Edge != b.Edge {
					return a.Edge - b.Edge
				}
				return strings.Compare(a.Node, b.Node)
			})
			if !slices.Equal(hops, x.First) {
				t.Fatalf("run %d: first hops to %s are %v, want %v\n%+v", run, v, x.First, hops, d)
			}
		}
	}
	if found < iter {
		t.Errorf("only %d routers were reached in %d networks: the test says little", found, iter)
	}
}

func TestFlexMetricSaturates(t *testing.T) {
	big := flexEdge{To: "b", Attr: flexAttr{TE: 0xfffffff0, HasTE: true}}
	g := flexGraph{"a": {Edges: []flexEdge{big}}, "b": {Algos: []uint8{128}, Edges: []flexEdge{{To: "a"}, {To: "c", Attr: big.Attr}}},
		"c": {Algos: []uint8{128}, Edges: []flexEdge{{To: "b"}}}}
	if v := flexSPF(g, "a", &flexDef{Algo: 128, Metric: flexMetricTE})["c"]; v == nil || v.Dist != 1<<32-1 {
		t.Errorf("distance over two links of almost the largest metric: %+v", v)
	}
}

// ---------------------------------------------------------------- definitions

func TestFlexElection(t *testing.T) {
	o := func(algo, prio uint8, id uint64) flexOffer {
		return flexOffer{flexDef: flexDef{Algo: algo, Priority: prio}, ID: id, Node: fmt.Sprint(id)}
	}
	offers := []flexOffer{o(128, 100, 9), o(128, 200, 1), o(128, 200, 3), o(128, 200, 2), o(129, 255, 7)}
	if d := flexElect(offers, 128); d == nil || d.ID != 3 {
		t.Errorf("elected %+v, want the highest priority, then the highest ID", d)
	}
	if d := flexElect(offers, 130); d != nil {
		t.Errorf("a definition nobody made: %+v", d)
	}
	offers[2].Unsupported = "metric type 9"
	a := flexDecide([]FlexAlgoConfig{{Algorithm: 128}, {Algorithm: 129}, {Algorithm: 130}}, offers)
	if got := a.active(); !slices.Equal(got, []uint8{129}) {
		t.Errorf("active %v, want only 129: 128's definition is not supported, 130 has none", got)
	}
	for _, n := range []uint8{128, 130} {
		if a.algos[n].reason == "" {
			t.Errorf("no reason why algorithm %d is not active", n)
		}
	}
	if (*flexArea)(nil).has(128) || (*flexArea)(nil).active() != nil {
		t.Error("an area without a computation has algorithms")
	}
}

// TestFlexISISWire compares with bytes laid out by hand from the figures of RFC 9350 and
// RFC 9479.
func TestFlexISISWire(t *testing.T) {
	d := flexDef{Algo: 128, Metric: flexMetricDelay, Priority: 200, PrefixMetric: true, ExcludeAny: flexGroup{}.with(0), IncludeAll: flexGroup{}.with(33), ExcludeSRLG: []uint32{7, 8}}
	want := srHex(t, "1a 24 80 01 00 c8  01 04 00000001  03 08 00000000 00000002  04 04 80000000  05 08 00000007 00000008")
	if got := isisFlexDef(&d); string(got) != string(want) {
		t.Errorf("definition\n%x, want\n%x", got, want)
	}
	if got, ok := decodeISISFlexDef(want[2:]); !ok || !jsonEqual(got, d) {
		t.Errorf("read back %+v %v", got, ok)
	}
	for _, x := range []struct {
		hex, why    string
		ok, unknown bool
	}{
		{"80 01 00 c8", "no rules", true, false},
		{"80 01 00", "short", false, false},
		{"7f 01 00 c8", "not a flexible algorithm", false, false},
		{"80 03 00 c8", "metric type 3", true, true},
		{"80 00 01 c8", "calculation type 1", true, true},
		{"80 00 00 c8 01 04 00000001 01 04 00000002", "a rule twice", false, false},
		{"80 00 00 c8 01 03 000001", "a rule of three octets", false, false},
		{"80 00 00 c8 09 00", "an unknown rule", true, true},
		{"80 00 00 c8 04 01 40", "an unknown flag", true, true},
	} {
		got, ok := decodeISISFlexDef(srHex(t, x.hex))
		if ok != x.ok || ok && (got.Unsupported != "") != x.unknown {
			t.Errorf("%s: %+v %v", x.why, got, ok)
		}
	}
	a := flexAttr{Group: flexGroup{}.with(1), Delay: 1500, HasDelay: true, TE: 20, HasTE: true}
	want = srHex(t, "10 18  01 00 10  03 04 00000002  12 03 000014  22 08 000005dc 000005dc")
	if got := isisASLA(a); string(got) != string(want) {
		t.Errorf("link attributes\n%x, want\n%x", got, want)
	}
	as, ok := decodeISISASLA(want[2:])
	subs, legacy := flexChoose([]flexASLA{as})
	if got := isisAttrTypes.decode(subs); !ok || legacy || !jsonEqual(got, a) {
		t.Errorf("read back %+v %v %v", got, ok, legacy)
	}
	nbr := isisNode{0, 0, 0, 0, 0, 2, 0}
	want = srHex(t, "ee 1b  00000000000200 01 00 10  0c 06 04 0a000101 08 04 0a000102  00000064")
	if got := isisAppSRLG(nbr, ip("10.0.1.1"), ip("10.0.1.2"), []uint32{100}); string(got) != string(want) {
		t.Errorf("shared risk groups\n%x, want\n%x", got, want)
	}
	if g, ok := decodeISISAppSRLG(want[2:]); !ok || g.to != nbr || g.local != ip("10.0.1.1") || !slices.Equal(g.groups, []uint32{100}) || !g.asla.ours {
		t.Errorf("read back %+v %v", g, ok)
	}
}

// TestFlexLinkAttributes: which advertisement counts (RFC 9479 section 4.2).
func TestFlexLinkAttributes(t *testing.T) {
	te := func(m string) string { return "1203" + m }
	for _, x := range []struct {
		name string
		asla []string // of sub-TLV 16
		te   uint32
		has  bool
	}{
		{"none: the ordinary ones do not count", nil, 0, false},
		{"ours", []string{"010010" + te("000005")}, 5, true},
		{"for other applications", []string{"010080" + te("000005")}, 0, false},
		{"for all", []string{"0000" + te("000006")}, 6, true},
		{"ours goes before the one for all", []string{"0000" + te("000006"), "010010" + te("000005")}, 5, true},
		{"the first of ours", []string{"010010" + te("000007"), "010010" + te("000005")}, 7, true},
		{"the L flag: the ordinary ones", []string{"810010"}, 9, true},
	} {
		l := isisFlexLink{legacy: isisSubs(srHex(t, te("000009")))}
		for _, h := range x.asla {
			a, ok := decodeISISASLA(srHex(t, h))
			if !ok {
				t.Fatalf("%s: malformed", x.name)
			}
			l.asla = append(l.asla, a)
		}
		if a := (&isisFlexNode{}).attr(&l); a.TE != x.te || a.HasTE != x.has {
			t.Errorf("%s: %+v, want %d %v", x.name, a, x.te, x.has)
		}
	}
	// a group in both forms: the short one is the first word of the long one
	a := isisAttrTypes.decode(isisSubs(srHex(t, "0e08 00000000 00000002 0304 00000001")))
	if !slices.Equal(a.Group.bits(), []int{0, 33}) {
		t.Errorf("colours %v, want 0 and 33", a.Group.bits())
	}
}

// ---------------------------------------------------------------- networks

// flexParamsOf makes parameters: SIDs of algorithms ("128 192.0.2.1/32" to index) and
// delays per interface.
func flexParamsOf(c *SRMPLSConfig, flex map[string]uint32, delay map[string]uint32) *srParams {
	p := compileSR(c)
	p.Flex, p.Delay = map[uint8][]srMapping{}, delay
	for k, i := range flex {
		a, s, _ := strings.Cut(k, " ")
		n := uint8(atoi(a))
		p.Flex[n] = append(p.Flex[n], srMapping{Prefix: pfx(s), Index: i, Range: 1, Pref: srDefaultPreference})
	}
	return p
}

// follow sends a packet with a label from a router and returns the routers it crosses, the
// first of equal paths at each.
func (n srTestNet) follow(from *srTestNode, label uint32) string {
	at := from
	path := []string{at.name}
	for range 20 {
		ps, ok := at.lfib.get(label)
		if !ok || len(ps) == 0 {
			return strings.Join(append(path, "?"), " ")
		}
		h := ps[0]
		if !h.NextHop.IsValid() {
			return strings.Join(path, " ")
		}
		if at = n.owner(h.NextHop); at == nil {
			return strings.Join(append(path, "nobody"), " ")
		}
		path = append(path, at.name)
		if h.Untagged {
			return strings.Join(append(path, "untagged"), " ")
		}
		if len(h.Out) == 0 {
			return strings.Join(path, " ")
		}
		label = h.Out[0]
	}
	return strings.Join(append(path, "loop"), " ")
}

func (n srTestNet) mustFollow(t *testing.T, from *srTestNode, label uint32, want string) {
	t.Helper()
	got := ""
	defer func() {
		if got != want {
			t.Logf("label %d from %s goes %q, want %q", label, from.name, got, want)
		}
	}()
	eventually(t, 30*time.Second, "the path of an algorithm", func() bool { got = n.follow(from, label); return got == want })
}

func flexReconfigure(s *ISIS, change func(*ISISConfig)) {
	s.mu.Lock()
	c := *s.cfg
	s.mu.Unlock()
	change(&c)
	s.reconfigure(&c)
}

// flexISISSeed is every TLV of flexible algorithms in IS-IS, for the random input tests.
func flexISISSeed() []byte {
	d := flexDef{Algo: 128, Metric: 1, Priority: 9, PrefixMetric: true, ExcludeAny: flexGroup{5}, IncludeAny: flexGroup{0, 2}, ExcludeSRLG: []uint32{7}}
	nbr := isisNode{0, 0, 0, 0, 0, 2, 0}
	b := isisRouterCap(ip("192.0.2.1"), 0, isisFlexDef(&d), isisFlexDef(&d))
	for _, e := range appendISReach(nil, nbr, 10, [][]byte{isisASLA(flexAttr{Group: flexGroup{1, 2}, Delay: 9, HasDelay: true, TE: 3, HasTE: true})}) {
		b = appendTLV(b, tlvExtISReach, e)
	}
	b = append(b, isisAppSRLG(nbr, ip("10.0.1.1"), ip("10.0.1.2"), []uint32{100})...)
	loc := isisPassLocator(pfx("fc00:80:1::/48"), 128, 300, true)
	b = append(b, packTLVs(tlvSRv6Locator, []byte{0, 0}, [][]byte{loc, isisPassLocator(pfx("fc00:80:1::/48"), 129, 1, false), loc})[0]...)
	sid := append(isisPrefixSID(srPrefixSID{Index: 801, Algo: 128}), isisFAPM(128, 77)...)
	return appendTLV(b, tlvExtIPReach, withPrefixSubs(appendIPReach(nil, pfx("192.0.2.1/32"), 10, true), false, sid))
}

func flexISISFuzz(b []byte) {
	n := &isisFlexNode{prefixes: map[netip.Prefix]*isisFlexPrefix{}, defs: map[uint8]*flexDef{}}
	for _, t := range parseTLVs(b) {
		n.read(t, 0, true)
	}
	for i := range n.links {
		n.attr(&n.links[i])
	}
	n.srv6.usable()
}

func flexIf(name string, colours ...string) ISISIfaceConf {
	c := fastIf(name)
	c.Affinity = colours
	return c
}

// TestFlexISISNetwork: a square with a diagonal. The IGP takes a-b-d; the delay prefers
// a-c-d; the rules without RED take the slow direct link a-d. A LAN is part of it.
func TestFlexISISNetwork(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	red := FlexAlgoIGP{Affinities: []AffinityBit{{"RED", 3}}}
	algos := red
	algos.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128}, {Algorithm: 129}}
	defs := red
	defs.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay"}, {Algorithm: 129, Advertise: true, ExcludeAny: []string{"RED"}}}
	router := func(name string, id int, f FlexAlgoIGP, delay map[string]uint32, ifs []isisIf, confs ...ISISIfaceConf) (*srTestNode, *ISIS) {
		lo := fmt.Sprintf("192.0.2.%d/32", id)
		cfg := isisCfg(name, fmt.Sprintf("%04d", id), "", append([]ISISIfaceConf{loopIf("lo")}, confs...)...)
		cfg.FlexAlgoIGP = f
		x := n.srRouter(cfg, srLoopMap(map[string]uint32{lo: uint32(id)}), append([]isisIf{{"lo", "", lo}}, ifs...)...)
		x.sr.configure(flexParamsOf(srLoopMap(map[string]uint32{lo: uint32(id)}), map[string]uint32{"128 " + lo: uint32(800 + id), "129 " + lo: uint32(900 + id)}, delay), nil, nil)
		return x, n.rtrs[len(n.rtrs)-1].s
	}
	metric := func(c ISISIfaceConf, m int) ISISIfaceConf { c.Metric = m; return c }
	lan := func(c ISISIfaceConf) ISISIfaceConf { c.Network = "broadcast"; return c }
	a, sa := router("a", 1, algos, map[string]uint32{"e1": 1000, "e2": 10, "e3": 5000},
		[]isisIf{{"e1", "ab", "10.0.1.1/24"}, {"e2", "ac", "10.0.2.1/24"}, {"e3", "ad", "10.0.3.1/24"}},
		flexIf("e1", "RED"), metric(flexIf("e2", "RED"), 30), metric(flexIf("e3"), 100))
	b, _ := router("b", 2, algos, map[string]uint32{"e1": 1000, "e2": 1000},
		[]isisIf{{"e1", "ab", "10.0.1.2/24"}, {"e2", "bd", "10.0.4.2/24"}}, flexIf("e1", "RED"), flexIf("e2"))
	c, _ := router("c", 3, algos, map[string]uint32{"e1": 10, "e2": 20},
		[]isisIf{{"e1", "ac", "10.0.2.3/24"}, {"e2", "cd", "10.0.5.3/24"}}, metric(flexIf("e1", "RED"), 30), metric(lan(flexIf("e2")), 30))
	d, sd := router("d", 4, defs, map[string]uint32{"e1": 1000, "e2": 20, "e3": 5000},
		[]isisIf{{"e1", "bd", "10.0.4.4/24"}, {"e2", "cd", "10.0.5.4/24"}, {"e3", "ad", "10.0.3.4/24"}},
		flexIf("e1"), metric(lan(flexIf("e2")), 30), metric(flexIf("e3"), 100))
	net := srTestNet{a, b, c, d}
	n.start()
	net.mustFollow(t, a, 16004, "a b d")
	net.mustFollow(t, a, 16804, "a c d")
	net.mustFollow(t, d, 16801, "d c a")
	net.mustFollow(t, a, 16904, "a d")
	net.mustFollow(t, b, 16901, "b d a")
	net.mustFollow(t, b, 16802, "b") // its own

	v := a.sr.view("isis")
	i := slices.IndexFunc(v.FlexAlgos, func(x FlexAlgoStatus) bool { return x.Algorithm == 129 })
	if i < 0 || !v.FlexAlgos[i].Active || v.FlexAlgos[i].Definition == nil || !slices.Equal(v.FlexAlgos[i].Definition.ExcludeAny, []string{"RED"}) {
		t.Errorf("status of algorithm 129: %+v", v.FlexAlgos)
	}

	// a leaves out the algorithm: nobody sends packets of it through a any more
	flexReconfigure(sa, func(c *ISISConfig) { c.FlexAlgos = c.FlexAlgos[1:] })
	eventually(t, 20*time.Second, "a's SID of algorithm 128 gone at c", func() bool {
		_, at := c.lfib.get(16801)
		_, still := a.lfib.get(16804)
		return !at && !still
	})
	net.mustFollow(t, c, 16804, "c d")
	net.mustFollow(t, a, 16904, "a d")

	// nobody defines the algorithms: no router takes part (RFC 9350 section 5.3)
	flexReconfigure(sd, func(c *ISISConfig) { c.FlexAlgoIGP = algos })
	eventually(t, 20*time.Second, "the algorithms without a definition are gone everywhere", func() bool {
		for _, x := range net {
			for i := range uint32(4) {
				for _, l := range []uint32{16801 + i, 16901 + i} {
					if _, ok := x.lfib.get(l); ok {
						return false
					}
				}
			}
		}
		return true
	})
	net.mustFollow(t, a, 16004, "a b d")
}

// TestFlexISISLevels: a prefix of level 1 in level 2 and back, with the algorithm's own
// metric (the M flag), which chooses the border router.
func TestFlexISISLevels(t *testing.T) {
	t.Parallel()
	for _, m := range []bool{false, true} {
		t.Run(fmt.Sprint("prefix-metric ", m), func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			f := FlexAlgoIGP{FlexAlgos: []FlexAlgoConfig{{Algorithm: 128, Advertise: true, Metric: "delay", PrefixMetric: m}}}
			router := func(name string, id int, typ string, delay map[string]uint32, ifs []isisIf, confs ...ISISIfaceConf) *srTestNode {
				lo := fmt.Sprintf("192.0.2.%d/32", id)
				cfg := isisCfg(name, fmt.Sprintf("%04d", id), typ, append([]ISISIfaceConf{loopIf("lo")}, confs...)...)
				cfg.FlexAlgoIGP, cfg.LeakL2L1 = f, typ == "level-1-2"
				x := n.srRouter(cfg, srLoopMap(map[string]uint32{lo: uint32(id)}), append([]isisIf{{"lo", "", lo}}, ifs...)...)
				x.sr.configure(flexParamsOf(srLoopMap(map[string]uint32{lo: uint32(id)}), map[string]uint32{"128 " + lo: uint32(800 + id)}, delay), nil, nil)
				return x
			}
			typ := func(name, l string, metric int) ISISIfaceConf {
				c := fastIf(name)
				c.CircuitType, c.Metric = l, metric
				return c
			}
			// a - {b, c} - d. The IGP's metric prefers b, the delay c, in level 1
			a := router("a", 1, "level-1", map[string]uint32{"e1": 900, "e2": 10}, []isisIf{{"e1", "ab", "10.0.1.1/24"}, {"e2", "ac", "10.0.2.1/24"}}, typ("e1", "", 10), typ("e2", "", 40))
			b := router("b", 2, "level-1-2", map[string]uint32{"e1": 900, "e2": 5}, []isisIf{{"e1", "ab", "10.0.1.2/24"}, {"e2", "bd", "10.0.3.2/24"}}, typ("e1", "level-1", 10), typ("e2", "level-2-only", 10))
			c := router("c", 3, "level-1-2", map[string]uint32{"e1": 10, "e2": 5}, []isisIf{{"e1", "ac", "10.0.2.3/24"}, {"e2", "cd", "10.0.4.3/24"}}, typ("e1", "level-1", 40), typ("e2", "level-2-only", 10))
			d := router("d", 4, "", map[string]uint32{"e1": 5, "e2": 5}, []isisIf{{"e1", "bd", "10.0.3.4/24"}, {"e2", "cd", "10.0.4.4/24"}}, typ("e1", "", 10), typ("e2", "", 10))
			net := srTestNet{a, b, c, d}
			n.start()
			// without the flag the metric of the prefix is the IGP's, and b wins by it
			want := map[bool]string{false: "d b a", true: "d c a"}[m]
			net.mustFollow(t, d, 16801, want)
			net.mustFollow(t, a, 16804, "a c d")
			// the penultimate router of the area does not pop: the border router needs the label
			if ps, _ := d.lfib.get(16801); len(ps) != 1 || !slices.Equal(ps[0].Out, []uint32{16801}) {
				t.Errorf("d sends %+v, want label 16801", ps)
			}
		})
	}
}

// TestFlexISISSpace: a link whose adjacency SIDs need several entries has its
// attributes in each, and a prefix with more algorithms than fit keeps its entry valid.
func TestFlexISISSpace(t *testing.T) {
	asla := isisASLA(flexAttr{Group: flexGroup{}.with(255), Delay: 5, HasDelay: true})
	subs := [][]byte{asla}
	for i := range 40 {
		subs = append(subs, isisAdjSID(srAdjSID{Label: uint32(20000 + i), LAN: true}))
	}
	ents := appendISReach(nil, [7]byte{1}, 10, subs)
	if len(ents) < 2 {
		t.Fatalf("%d entries", len(ents))
	}
	n := &isisFlexNode{}
	for _, e := range ents {
		if len(e) > 255 {
			t.Errorf("an entry of %d octets", len(e))
		}
		n.read(tlv{tlvExtISReach, e}, 0, true)
	}
	for _, l := range n.links {
		if a := n.attr(&l); !a.HasDelay || !a.Group.has(255) {
			t.Errorf("an entry without the link's attributes: %+v", a)
		}
	}
	d := flexDef{Algo: 200, ExcludeAny: flexGroup{}.with(255), IncludeAll: flexGroup{}.with(254), IncludeAny: flexGroup{}.with(253), PrefixMetric: true, ExcludeSRLG: make([]uint32, 16)}
	s := &ISIS{routerID: ip("192.0.2.1")}
	var defs [][]byte
	for range 5 {
		defs = append(defs, isisFlexDef(&d))
	}
	got := 0
	for _, c := range s.packCaps(defs) {
		v := parseTLVs(c)
		if len(v) != 1 {
			t.Fatalf("a capability TLV that is not one: %d octets", len(c))
		}
		for _, x := range parseTLVs(v[0].v[5:]) {
			if o, ok := decodeISISFlexDef(x.v); ok && jsonEqual(o, d) {
				got++
			}
		}
	}
	if got != 5 {
		t.Errorf("%d of 5 large definitions survive", got)
	}
}

// ---------------------------------------------------------------- configuration

const flexConfigText = `segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
  exit-address-family
  address-family ipv4 algorithm 128
   192.0.2.1/32 index 801 range 1
  exit-address-family
  address-family ipv6 algorithm 129
   2001:db8::1/128 absolute 16901 range 1
  exit-address-family
!
performance-measurement
 interface Ethernet1
  delay-measurement
   advertise-delay 1500
!
interface Ethernet1
 ip address 10.0.0.1 255.255.255.0
 srlg gid 100
 ip router isis
 isis affinity flex-algo
  name BLUE
  name RED
 isis te-metric flex-algo 20
 ip ospf 1 area 0
 ip ospf affinity flex-algo
  name GOLD
 ip ospf te-metric flex-algo 4000000000
!
router ospf 1
 router-id 192.0.2.1
 segment-routing mpls
 affinity-map GOLD bit-position 200
 flex-algo 130
  advertise-definition
  metric-type te-metric
  affinity
   include-any
    name GOLD
!
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
 affinity-map BLUE bit-position 1
 affinity-map RED bit-position 0
 flex-algo 128
  advertise-definition
  metric-type delay
  priority 200
  prefix-metric
  affinity
   exclude-any
    name RED
   include-all
    name BLUE
  srlg exclude-any 100
 flex-algo 129
!
`

func TestFlexIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(flexConfigText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(flexConfigText, "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "!" && !strings.Contains(text, l) {
			t.Errorf("%q is not in the saved configuration", l)
		}
	}
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !jsonEqual(c, again) {
		t.Errorf("the configuration changes when it is saved and loaded:\n%s", text)
	}
	p := compileSR(c.srMPLS())
	c.flexParams(p)
	ifn := c.ISIS.Interfaces[0].Name
	if i, ok := p.forAlgo(129).connected(pfx("2001:db8::1/128")); !ok || i != 901 {
		t.Errorf("absolute 16901 in algorithm 129: index %d %v", i, ok)
	}
	if _, ok := p.forAlgo(129).connected(pfx("192.0.2.1/32")); ok {
		t.Error("algorithm 129 has the SID of algorithm 128")
	}
	a := c.ISIS.attrs(p, &c.ISIS.Interfaces[0].FlexAlgoIface, ifn)
	if !slices.Equal(a.Group.bits(), []int{0, 1}) || a.Delay != 1500 || a.TE != 20 || !slices.Equal(a.SRLG, []uint32{100}) {
		t.Errorf("attributes of %s: %+v", ifn, a)
	}
	// as IOS shows it: the affinities closed with exit-fa-affinity
	if _, err := parseIOS("router-id 192.0.2.1\nrouter isis\n net 49.0001.0000.0000.0001.00\n affinity-map RED bit-position 0\n flex-algo 128\n  affinity\n   exclude-any\n    name RED\n   exit-fa-affinity-attr\n  exit-fa-affinity\n  priority 5\n"); err != nil {
		t.Errorf("exit-fa-affinity: %v", err)
	}
	// a definition with a colour that has no bit is not advertised, and says why
	c.ISIS.Affinities = c.ISIS.Affinities[:1] // BLUE
	if ds := c.ISIS.definitions(); len(ds) != 0 {
		t.Errorf("a definition without its rule is advertised: %+v", ds)
	}
	if _, why := c.ISIS.definition(&c.ISIS.FlexAlgos[0]); !strings.Contains(why, "RED") {
		t.Errorf("reason %q", why)
	}
}

func TestFlexConfigErrors(t *testing.T) {
	for _, x := range []struct{ json, want string }{
		{`{"router_id":"192.0.2.1","isis":{"net":"49.0001.0000.0000.0001.00","flex_algo":[{"algorithm":127}]}}`, "128-255"},
		{`{"router_id":"192.0.2.1","isis":{"net":"49.0001.0000.0000.0001.00","flex_algo":[{"algorithm":128,"metric_type":"hops"}]}}`, "metric-type"},
		{`{"router_id":"192.0.2.1","isis":{"net":"49.0001.0000.0000.0001.00","affinity_map":[{"name":"a","bit_position":256}]}}`, "bit-position"},
	} {
		if _, err := parseConfig([]byte(x.json)); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want an error with %q", x.json, err, x.want)
		}
	}
}

func TestFlexShow(t *testing.T) {
	c, err := parseIOS(flexConfigText)
	if err != nil {
		t.Fatal(err)
	}
	conf := &c.ISIS.FlexAlgoIGP
	d, _ := conf.definition(&conf.FlexAlgos[0])
	other := d
	other.Priority, other.Metric = 100, flexMetricIGP
	a := flexDecide(conf.FlexAlgos, []flexOffer{{d, "0000.0000.0001", 1}, {other, "0000.0000.0002", 2}})
	r := a.algos[128]
	way := []PathNH{{Addr: ip("10.0.0.2"), Ifindex: 7}}
	r.nodes["0000.0000.0002"] = &flexReach{1500, way}
	r.offer(pfx("192.0.2.2/32"), flexRoute{metric: 1500, paths: way, adverts: []srAdvert{{srPrefixSID{Index: 802, Node: true}, "0000.0000.0002", 1500}}})
	r.offer(pfx("192.0.2.9/32"), flexRoute{metric: 1500, paths: way}) // without a SID
	r.finish(8)
	w := flexShown{proto: "isis", algo: 128, names: map[string]string{"0000.0000.0002": "r2"}, areas: a.status("level-2", "0000.0000.0001", conf)[:1]}
	cl, _, _ := newVRFCLI(t)
	var buf strings.Builder
	cl.out = &buf
	cl.showFlexAlgo(w)
	cl.showFlexTopology(w)
	cl.showFlexRIB(w)
	w.algo, w.areas = 129, a.status("level-2", "0000.0000.0001", conf)[1:]
	cl.showFlexAlgo(w)
	for _, want := range []string{"Flex-Algo 128:", "Definition Priority: 200", "Definition Source: 0000.0000.0001, (Local)", "Definition Equal to Local: Yes",
		"Definition Metric Type: Delay", "Prefix Metric: Yes", "Exclude-any Affinities: RED", "Include-all Affinities: BLUE", "SRLGs: 100", "Disabled: No",
		"not used: r2, priority 100", "IS-IS Level-2", "192.0.2.2/32", "802", "10.0.0.2", "Disabled: Yes (no router advertises a definition)"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("%q is missing in\n%s", want, buf.String())
		}
	}
	if strings.Contains(buf.String(), "192.0.2.9") {
		t.Error("a prefix without a SID is listed")
	}
	t.Log("\n" + buf.String())
}

// TestFlexComputeLabels: SIDs of an algorithm swap labels but are never pushed by routes,
// and need a neighbor with a label.
func TestFlexComputeLabels(t *testing.T) {
	v := srTestView()
	p := pfx("192.0.2.3/32")
	ad := srAd("r3", 803, 10)
	ad.Algo = 128
	v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r3", 3, 10)}}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{128: {p: {Paths: via("10.0.0.2"), Adverts: []srAdvert{ad}}},
		129: {pfx("192.0.2.9/32"): {Paths: via("10.0.0.99"), Adverts: []srAdvert{srAd("r3", 909, 10)}}}}
	res := srCompute(testSRParams(), []*srView{v}, func(netip.Prefix, netip.Addr) (uint32, bool) { return 77, true }, 1)
	if e := res.lfib[16803]; e.Algo != 128 || e.FEC != p || len(e.Paths) != 1 {
		t.Errorf("label of algorithm 128: %+v", e)
	}
	if e := res.lfib[16003]; e.Algo != 0 || len(e.Paths) != 1 {
		t.Errorf("the ordinary label: %+v", e)
	}
	if e, ok := res.lfib[16909]; ok {
		t.Errorf("a path through a neighbor without segment routing: %+v", e)
	}
	for nh, l := range res.labels[p] {
		if l == 16803 {
			t.Errorf("IP packets via %s get the algorithm's label", nh)
		}
	}
	if len(res.conflicts) != 0 {
		t.Errorf("a prefix with SIDs in two algorithms is a conflict: %v", res.conflicts)
	}
}
