package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Random OSPFv3 networks with areas, compared with a computation of their own: flexBrute
// for an area and flex6World.want for what the border routers pass on. The routers are real
// instances without sockets, and round takes the place of the protocol between them.

type flex6Link struct {
	area uint32
	ends []flex6End // two of a point-to-point link; of a LAN any number, the first is the DR
	lan  bool
}

type flex6End struct {
	r int
	e flexEdge // To is not used
}

type flex6Router struct {
	id       int
	o        *OSPF6
	x        *srTestNode
	algo     bool // takes part in 128 if it can
	def      *flexDef
	loopArea uint32
}

type flex6World struct {
	rs    []*flex6Router
	links []flex6Link
	asbr  int // -1: none
}

func flex6Host(id int) netip.Prefix { return pfx(fmt.Sprintf("2001:db8::%d/128", id)) }
func flex6Loc(id int) netip.Prefix  { return pfx(fmt.Sprintf("fc00:80:%d::/48", id)) }

var (
	flex6Ext  = pfx("2001:db8:99::1/128")
	flex6Bits = []AffinityBit{{"A", 0}, {"B", 1}, {"C", 33}}
)

func flex6Names(g flexGroup) (out []string) {
	for _, b := range flex6Bits {
		if g.has(b.Bit) {
			out = append(out, b.Name)
		}
	}
	return out
}

// flex6Random makes a network of a backbone and up to two areas.
func flex6Random(t *testing.T, rng *rand.Rand) *flex6World {
	w := &flex6World{asbr: -1}
	n, areas := 4+rng.Intn(6), 1+rng.Intn(3)
	member := make([][]int, areas)
	for i := range n {
		a := rng.Intn(areas)
		if i < areas {
			a = i
		}
		member[a] = append(member[a], i)
		if a != 0 && (rng.Intn(3) == 0 || len(member[a]) == 1) { // a border router
			member[0] = append(member[0], i)
		} else if rng.Intn(3) == 0 {
			w.asbr = i
		}
	}
	edge := func() (e flexEdge) {
		e.IGP = 1 + uint32(rng.Intn(6))
		if rng.Intn(8) > 0 {
			e.Attr.Delay, e.Attr.HasDelay = 1+uint32(rng.Intn(6)), true
		}
		if rng.Intn(8) > 0 {
			e.Attr.TE, e.Attr.HasTE = 1+uint32(rng.Intn(6)), true
		}
		for _, b := range []int{0, 1, 33} {
			if rng.Intn(4) == 0 {
				e.Attr.Group = e.Attr.Group.with(b)
			}
		}
		if rng.Intn(6) == 0 {
			e.Attr.SRLG = []uint32{uint32(rng.Intn(3))}
		}
		return e
	}
	for a, ms := range member {
		for i := 1; i < len(ms); i++ { // mostly connected
			if rng.Intn(12) > 0 {
				w.links = append(w.links, flex6Link{area: uint32(a), ends: []flex6End{{ms[i], edge()}, {ms[rng.Intn(i)], edge()}}})
			}
		}
		for range rng.Intn(len(ms) + 1) {
			if x, y := ms[rng.Intn(len(ms))], ms[rng.Intn(len(ms))]; x != y {
				w.links = append(w.links, flex6Link{area: uint32(a), ends: []flex6End{{x, edge()}, {y, edge()}}})
			}
		}
		if len(ms) > 2 && rng.Intn(2) == 0 {
			l := flex6Link{area: uint32(a), lan: true}
			for _, i := range rng.Perm(len(ms))[:2+rng.Intn(len(ms)-1)] {
				l.ends = append(l.ends, flex6End{ms[i], edge()})
			}
			w.links = append(w.links, l)
		}
	}
	only := rng.Intn(3) == 0
	for i := range n {
		r := &flex6Router{id: i + 1, algo: rng.Intn(8) > 0}
		for a := range areas {
			if slices.Contains(member[a], i) && a > 0 {
				r.loopArea = uint32(a)
			}
		}
		if len(member) > 1 && slices.Contains(member[0], i) {
			r.loopArea = 0
		}
		cfg := OSPF6Config{Area: "0.0.0.0"}
		cfg.ExtendedOnly = only
		plain := !r.algo && rng.Intn(2) == 0 // a router without segment routing
		if !plain {
			cfg.SR = &SRIGPConfig{MPLS: true}
		}
		if r.algo {
			c := FlexAlgoConfig{Algorithm: 128}
			if rng.Intn(3) == 0 || i == 0 {
				d := flexTestDef(rng)
				d.Priority, d.PrefixMetric = uint8(1+rng.Intn(3)), rng.Intn(2) == 0
				prio := int(d.Priority)
				c.Advertise, c.Priority, c.PrefixMetric = true, &prio, d.PrefixMetric
				c.Metric = map[uint8]string{flexMetricDelay: "delay", flexMetricTE: "te"}[d.Metric]
				c.ExcludeAny, c.IncludeAny, c.IncludeAll = flex6Names(d.ExcludeAny), flex6Names(d.IncludeAny), flex6Names(d.IncludeAll)
				for _, g := range d.ExcludeSRLG {
					c.ExcludeSRLG = append(c.ExcludeSRLG, g)
				}
				r.def = d
			}
			cfg.FlexAlgoIGP = FlexAlgoIGP{Affinities: flex6Bits, FlexAlgos: []FlexAlgoConfig{c}}
		}
		w.add(t, r, cfg, i == w.asbr)
	}
	return w
}

// add makes the instance of a router, with its neighbors as if they were there already.
func (w *flex6World) add(t *testing.T, r *flex6Router, cfg OSPF6Config, asbr bool) {
	i := len(w.rs)
	w.rs = append(w.rs, r)
	o, err := newOSPF6(&cfg, u32ToAddr(docRID(byte(r.id))), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	r.o, o.log = o, discardLogger()
	host := flex6Host(r.id)
	one := srLoopMap(map[string]uint32{host.String(): uint32(r.id), flex6Ext.String(): 99})
	ps := flexParamsOf(one, map[string]uint32{"128 " + host.String(): uint32(800 + r.id), "128 " + flex6Ext.String(): 899}, map[string]uint32{})
	ps.SRLG = map[string][]uint32{}
	r.x = &srTestNode{name: fmt.Sprint(r.id)}
	r.x.sr, r.x.lfib, _ = testSR(o.mrib)
	o.sr = r.x.sr
	o.attach(&ospf6Iface{cfg: OSPF6IfaceConf{Name: "lo"}, ifc: &ifaceInfo{Name: "lo", Index: 1, Loop: true, Addr6: []netip.Prefix{host}}, id: 1, passive: true, state: "Passive"}, r.loopArea)
	names := []string{}
	addr := func(l, e int) netip.Addr { return ip(fmt.Sprintf("fe80::%d:%d", l+1, e+1)) }
	for li, l := range w.links {
		for ei, e := range l.ends {
			if e.r != i {
				continue
			}
			nm := fmt.Sprint("e", li)
			names = append(names, nm)
			ic := OSPF6IfaceConf{Name: nm}
			ic.Affinity, ic.TEMetric = flex6Names(e.e.Attr.Group), 0
			if e.e.Attr.HasTE {
				ic.TEMetric = e.e.Attr.TE
			}
			if e.e.Attr.HasDelay {
				ps.Delay[nm] = e.e.Attr.Delay
			}
			if len(e.e.Attr.SRLG) > 0 {
				ps.SRLG[nm] = e.e.Attr.SRLG
			}
			f := &ospf6Iface{cfg: ic, ifc: &ifaceInfo{Name: nm, Index: 10 + li, MTU: 1500, LL: addr(li, ei)}, id: uint32(10 + li),
				p2p: !l.lan, cost: uint16(e.e.IGP), prio: 1, state: "Point-To-Point", nbrs: map[uint32]*ospf6Nbr{}}
			if l.lan {
				f.dr, f.state = docRID(byte(l.ends[0].r+1)), "DROther"
			}
			for ni, n := range l.ends {
				if n.r == i {
					continue
				}
				st := nbrFull
				if l.lan && ei != 0 && ni != 0 {
					st = nbrTwoWay
				}
				rid := docRID(byte(n.r + 1))
				f.nbrs[rid] = &ospf6Nbr{ifc: f, rid: rid, addr: addr(li, ni), ifID: uint32(10 + li), state: st, lsReq: map[lsa6Key]*lsa6{}, rxmt: map[lsa6Key]*lsa6{}}
			}
			r.x.addrs = append(r.x.addrs, netip.PrefixFrom(f.ifc.LL, 128))
			o.attach(f, l.area)
		}
	}
	r.x.sr.configure(ps, nil, nil)
	if r.algo { // SRv6 beside the labels
		sw := srv6TestWant()
		sw.Locators, sw.VRFs, sw.Domain = []srv6Loc{testFlexLoc("F", flex6Loc(r.id).String(), 128)}, nil, names
		node, _ := testSRv6(t, sw)
		o.srv6 = func() *srv6Node { return node }
		o.cfg.SRv6Locators = []string{"F"}
	}
	if asbr {
		o.redist[flex6Ext] = igpExternal{Route: Route{Metric: 7, Proto: "connected"}}
	}
}

// flood gives every database what the others' has of its own.
func (w *flex6World) flood() (changed bool) {
	for _, r := range w.rs {
		o := r.o
		db := map[lsa6Key]*lsa6{}
		for k, l := range o.lsdb {
			if k.Adv == o.rid && l.Age() < ospf6MaxLSAAge {
				db[k] = l
			}
		}
		for _, n := range w.rs {
			if n == r {
				continue
			}
			for k, l := range n.o.lsdb {
				if k.Adv != n.o.rid || l.Age() >= ospf6MaxLSAAge || lsa6FloodScope(k.Type) == lsa6ScopeLink {
					continue
				}
				if lsa6FloodScope(k.Type) == lsa6ScopeAS || slices.ContainsFunc(o.ifaces, func(i *ospf6Iface) bool { return i.area == k.Scope }) {
					db[k] = l
				}
			}
		}
		for k, l := range db {
			if c := o.lsdb[k]; c == nil || !bytes.Equal(c.body(), l.body()) {
				changed = true
			}
		}
		changed = changed || len(db) != len(o.lsdb)
		o.lsdb, o.viewed = db, nil
	}
	return changed
}

func (w *flex6World) settle(t *testing.T) {
	t.Helper()
	for n := 0; ; n++ {
		for _, r := range w.rs {
			o := r.o
			for _, do := range []func(){o.originateAll, o.spf, o.srOriginate} {
				o.lastOrig = map[lsa6Key]time.Time{} // time passes
				do()
			}
		}
		if !w.flood() {
			break
		}
		if n > 30 {
			t.Fatal("the routers do not come to an end")
		}
	}
	for _, r := range w.rs {
		if res := r.x.sr.res.Load(); res != nil {
			r.x.sr.syncLFIB(res.lfib)
		}
	}
}

type flex6Way struct {
	rank         int
	metric, dist uint32
	area         uint32
}

func flex6Less(a, b *flex6Way) bool {
	switch {
	case b == nil:
		return true
	case a.rank != b.rank:
		return a.rank < b.rank
	case a.metric != b.metric:
		return a.metric < b.metric
	}
	return a.dist < b.dist
}

// flex6Truth is what the network has to come to, computed with everything known.
type flex6Truth struct {
	w     *flex6World
	defs  map[uint32]map[int]*flexDef          // per area as each router sees it: only who can be reached offers
	dist  map[uint32]map[int]map[string]uint32 // 128's, from a router within an area
	base  map[uint32]map[int]map[string]uint32 // the IGP's
	areas map[int][]uint32
}

func (w *flex6World) truth() *flex6Truth {
	x := &flex6Truth{w: w, defs: map[uint32]map[int]*flexDef{}, dist: map[uint32]map[int]map[string]uint32{}, base: map[uint32]map[int]map[string]uint32{}, areas: map[int][]uint32{}}
	for i, r := range w.rs {
		for _, f := range r.o.ifaces {
			if !slices.Contains(x.areas[i], f.area) {
				x.areas[i] = append(x.areas[i], f.area)
			}
		}
		slices.Sort(x.areas[i])
	}
	for a := range uint32(3) {
		g := flexGraph{}
		for i := range w.rs {
			if slices.Contains(x.areas[i], a) {
				g[fmt.Sprint(i)] = &flexNode{Algos: []uint8{0}}
			}
		}
		for li, l := range w.links {
			if l.area != a {
				continue
			}
			lan := fmt.Sprint("lan", li)
			if l.lan {
				g[lan] = &flexNode{LAN: true}
			}
			for ei, e := range l.ends {
				n, d := g[fmt.Sprint(e.r)], e.e
				if d.To = lan; !l.lan {
					d.To = fmt.Sprint(l.ends[1-ei].r)
				} else {
					g[lan].Edges = append(g[lan].Edges, flexEdge{To: fmt.Sprint(e.r)})
				}
				n.Edges = append(n.Edges, d)
			}
		}
		x.defs[a], x.dist[a], x.base[a] = map[int]*flexDef{}, map[int]map[string]uint32{}, map[int]map[string]uint32{}
		for i := range w.rs {
			if slices.Contains(x.areas[i], a) {
				x.base[a][i] = flexBrute(g, fmt.Sprint(i), &flexDef{})
			}
		}
		for i := range x.base[a] {
			best := -1
			for j, r := range w.rs {
				if _, ok := x.base[a][i][fmt.Sprint(j)]; ok && r.def != nil && (best < 0 || r.def.Priority >= w.rs[best].def.Priority) {
					best = j // the higher priority, then the higher router ID
				}
			}
			if best >= 0 {
				x.defs[a][i] = w.rs[best].def
			}
		}
		for i, r := range w.rs {
			if r.algo && x.defs[a][i] != nil {
				g[fmt.Sprint(i)].Algos = append(g[fmt.Sprint(i)].Algos, 128)
			}
		}
		for i := range x.base[a] {
			if x.in(a, i) {
				x.dist[a][i] = flexBrute(g, fmt.Sprint(i), x.defs[a][i])
			}
		}
	}
	return x
}

func (x *flex6Truth) in(a uint32, i int) bool { return x.w.rs[i].algo && x.defs[a][i] != nil }

// over is the way from i to something behind j, by a table of distances.
func over(m map[uint32]map[int]map[string]uint32, a uint32, i, j int) (uint32, bool) {
	d, ok := m[a][i][fmt.Sprint(j)]
	return d, ok
}

// baseWay is the IGP's route from i to the loopback of j, or to the router if asbr is set.
func (x *flex6Truth) baseWay(i, j int, pa uint32) (best *flex6Way) {
	if d, ok := over(x.base, pa, i, j); ok && slices.Contains(x.areas[i], pa) {
		return &flex6Way{metric: d, area: pa}
	}
	return x.inter(i, func(b int, a uint32) (uint32, bool) {
		return x.baseSays(b, j, a, pa)
	}, x.base)
}

// baseSays is what border router b tells area a about j: the backbone hears only of what b
// reaches within an area, the others what b reaches at all.
func (x *flex6Truth) baseSays(b, j int, a, pa uint32) (uint32, bool) {
	if a == 0 {
		if pa == 0 || !slices.Contains(x.areas[b], pa) {
			return 0, false
		}
		return over(x.base, pa, b, j)
	}
	w := x.baseWay(b, j, pa)
	if w == nil || w.area == a || w.rank == 1 && w.area != 0 {
		return 0, false
	}
	return w.metric, true
}

// inter is the best way over a border router of the area that tells i about the others.
func (x *flex6Truth) inter(i int, says func(b int, a uint32) (uint32, bool), m map[uint32]map[int]map[string]uint32) (best *flex6Way) {
	a := x.areas[i][0]
	for b := range x.w.rs {
		if b == i || len(x.areas[b]) < 2 || !slices.Contains(x.areas[b], a) {
			continue
		}
		d, ok := over(m, a, i, b)
		if !ok {
			continue
		}
		if s, ok := says(b, a); ok {
			if w := (&flex6Way{rank: 1, metric: d + s, area: a}); flex6Less(w, best) {
				best = w
			}
		}
	}
	return best
}

const (
	flex6SID = iota
	flex6Locator
	flex6ASBR
)

// way is the algorithm's way from i to the SID or locator of j, or to j as an AS boundary
// router.
func (x *flex6Truth) way(kind, i, j int, pa uint32) *flex6Way {
	if slices.Contains(x.areas[i], pa) && x.in(pa, i) {
		if d, ok := over(x.dist, pa, i, j); ok {
			return &flex6Way{metric: d, area: pa}
		}
	}
	a := x.areas[i][0]
	if !x.in(a, i) {
		return nil
	}
	if kind == flex6ASBR && a == 0 && !x.defs[0][i].PrefixMetric {
		if _, ok := x.baseSays(i, j, 0, pa); ok {
			return nil // the backbone sends its packets for j here: they would go round
		}
	}
	return x.inter(i, func(b int, a uint32) (uint32, bool) {
		base, ok := x.baseSays(b, j, a, pa) // the ordinary route decides if there is an advertisement
		if kind == flex6ASBR && !x.defs[a][i].PrefixMetric {
			// Nothing says that the border router reaches it in the algorithm: that is what
			// the metrics of prefixes and AS boundary routers are for (RFC 9350 section 13.1).
			return base, ok
		}
		if !x.in(a, b) || !ok && kind != flex6Locator {
			return 0, false
		}
		var w *flex6Way
		if a != 0 {
			w = x.way(kind, b, j, pa)
		} else if d, ok := over(x.dist, pa, b, j); ok && pa != 0 {
			w = &flex6Way{metric: d, area: pa} // only what is within an area goes into the backbone
		}
		if w == nil || w.area == a {
			return 0, false
		}
		if kind == flex6Locator {
			return w.metric, true
		}
		if x.defs[a][b].PrefixMetric {
			return w.metric, true
		}
		return base, true
	}, x.dist)
}

func TestFlexOSPF6RandomNetworks(t *testing.T) {
	seed, iter := int64(envInt("LAB_SEED", 1)), envInt("LAB_ITER", 250)
	var intra, inter, ext, metric, lost int
	for run := range iter {
		rng := rand.New(rand.NewSource(seed + int64(run)))
		w := flex6Random(t, rng)
		w.settle(t)
		x := w.truth()
		net := srTestNet{}
		for _, r := range w.rs {
			net = append(net, r.x)
		}
		fail := func(f string, a ...any) {
			t.Helper()
			for i, r := range w.rs {
				t.Logf("router %d: areas %v, takes part %v, definition %+v", r.id, x.areas[i], r.algo, r.def)
			}
			for _, l := range w.links {
				t.Logf("link in area %d, LAN %v: %+v", l.area, l.lan, l.ends)
			}
			t.Fatalf("LAB_SEED=%d LAB_ITER=1: %s", seed+int64(run), fmt.Sprintf(f, a...))
		}
		for i, r := range w.rs {
			f := r.o.srs.flex
			for _, a := range x.areas[i] {
				if got := f.area(a).has(128); got != x.in(a, i) {
					fail("router %d in area %d takes part: %v, want %v", r.id, a, got, !got)
				} else if got && !jsonEqual(f.areas[a].algos[128].def.Metric, x.defs[a][i].Metric) {
					fail("router %d in area %d elected %+v, want %+v", r.id, a, f.areas[a].algos[128].def, x.defs[a][i])
				}
			}
			// stuck reports whether a packet is lost at a border router that has no way itself.
			// Others can still count on it: it says that it reaches an AS boundary router only
			// with the M flag, and it takes the ways of other border routers in the backbone
			// only, although it may be on the path to one of them in another area.
			stuck := func(path string, way func(k int) *flex6Way) bool {
				f := strings.Fields(path)
				if len(f) < 2 || f[len(f)-1] != "?" {
					return false
				}
				k := slices.IndexFunc(w.rs, func(y *flex6Router) bool { return y.x.name == f[len(f)-2] })
				if k == i || len(x.areas[k]) < 2 || way(k) != nil {
					return false
				}
				lost++
				return true
			}
			check := func(what string, got *flexRoute, want *flex6Way) {
				t.Helper()
				if (got == nil) != (want == nil) || got != nil && (got.rank != want.rank || got.metric != want.metric || got.dist != want.dist) {
					fail("router %d to %s: %+v, want %+v", r.id, what, got, want)
				}
			}
			for j, y := range w.rs {
				if i == j || !y.algo {
					continue
				}
				if x.in(y.loopArea, j) {
					sid := x.way(flex6SID, i, j, y.loopArea)
					check(fmt.Sprint("the SID of ", y.id), f.best(128, flex6Host(y.id)), sid)
					path := net.follow(r.x, uint32(16800+y.id))
					if got := lastWord(path) == y.x.name; got != (sid != nil) && !stuck(path, func(k int) *flex6Way { return x.way(flex6SID, k, j, y.loopArea) }) {
						fail("router %d to the SID of %d goes %q, want a path: %v", r.id, y.id, path, sid != nil)
					}
					if sid != nil && sid.rank == 0 {
						intra++
					} else if sid != nil {
						inter++
						if x.defs[sid.area][i].PrefixMetric {
							metric++
						}
					}
				}
				locOf := func(k int) *flex6Way { // it is announced in every area where the router takes part
					if !slices.ContainsFunc(x.areas[j], func(a uint32) bool { return x.in(a, j) }) {
						return nil
					}
					return x.locWay(k, j)
				}
				loc := locOf(i)
				check(fmt.Sprint("the locator of ", y.id), f.bestLoc(128, flex6Loc(y.id)), loc)
				if loc != nil {
					if got := w.walk(i, flex6Loc(y.id)); got != y.id && (got >= 0 || !stuck(w.rs[-got-1].x.name+" ?", locOf)) {
						fail("a packet from %d to the locator of %d ends at %d", r.id, y.id, got)
					}
				}
			}
			if j := w.asbr; j >= 0 && j != i && w.rs[j].algo {
				a := x.areas[j][0]
				way := func(k int) *flex6Way {
					if !x.in(a, j) {
						return nil
					}
					w := x.way(flex6ASBR, k, j, a)
					if w != nil && x.defs[w.area][k].PrefixMetric && !x.defs[a][j].PrefixMetric {
						return nil // its LSA has no metric of the algorithm
					}
					return w
				}
				want := way(i)
				if want != nil {
					want = &flex6Way{rank: 5, metric: 7, dist: want.metric}
					ext++
				}
				check("the external prefix", f.best(128, flex6Ext), want)
				if path := net.follow(r.x, 16899); (lastWord(path) == w.rs[j].x.name) != (want != nil) && !stuck(path, way) {
					fail("router %d to the external prefix goes %q", r.id, path)
				}
			}
		}
	}
	t.Logf("%d networks: %d ways within an area, %d between areas (%d by the algorithm's own metric), %d external; %d packets lost at border routers", iter, intra, inter, metric, ext, lost)
	if iter >= 250 && (intra < 1000 || inter < 150 || metric < 70 || ext < 100) {
		t.Error("the networks say too little")
	}
}

func lastWord(s string) string { return s[bytes.LastIndexByte([]byte(s), ' ')+1:] }

// locWay is the way to a locator, which a border router has in all of its areas.
func (x *flex6Truth) locWay(i, j int) *flex6Way {
	if best := x.locIntra(i, j); best != nil || !x.in(x.areas[i][0], i) {
		return best
	}
	return x.inter(i, func(b int, a uint32) (uint32, bool) {
		if b == j {
			return 0, false // it says itself that it has it
		}
		w := x.locIntra(b, j)
		if w == nil && a != 0 { // the backbone hears only of what is within an area
			w = x.locWay(b, j)
		}
		if w == nil || w.area == a || !x.in(a, b) {
			return 0, false
		}
		return w.metric, true
	}, x.dist)
}

func (x *flex6Truth) locIntra(i, j int) (best *flex6Way) {
	for _, a := range x.areas[i] { // within an area
		if x.in(a, i) && x.in(a, j) && slices.Contains(x.areas[j], a) {
			if d, ok := over(x.dist, a, i, j); ok {
				if w := (&flex6Way{metric: d, area: a}); flex6Less(w, best) {
					best = w
				}
			}
		}
	}
	return best
}

// walk follows a packet to a locator over the first of equal paths.
func (w *flex6World) walk(from int, p netip.Prefix) int {
	at := w.rs[from]
	for range 30 {
		if at.o.srv6Own(p) {
			return at.id
		}
		r := at.o.routes[p]
		if r == nil {
			return -at.id
		}
		next := slices.IndexFunc(w.rs, func(y *flex6Router) bool {
			return slices.ContainsFunc(y.x.addrs, func(a netip.Prefix) bool { return a.Addr() == r.NextHop.WithZone("") })
		})
		if next < 0 {
			return 0
		}
		at = w.rs[next]
	}
	return 0
}
