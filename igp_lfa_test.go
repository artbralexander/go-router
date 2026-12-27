package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// lfaNet is a random network: nr routers, point-to-point links and LANs, all metrics
// asymmetric. The router under test is node 0.
type lfaNet struct {
	g    *lfaGraph
	nr   int
	adjs []lfaAdj
}

func randomLFANet(rnd *rand.Rand) *lfaNet {
	n := &lfaNet{g: &lfaGraph{}, nr: 4 + rnd.Intn(6)}
	for i := 0; i < n.nr; i++ {
		n.g.node(fmt.Sprint("r", i))
	}
	cost := func() uint32 { return uint32(1 + rnd.Intn(8)) }
	ifindex := 0
	adj := func(to int, c uint32, lan int) {
		ifindex = max(ifindex, 1)
		n.adjs = append(n.adjs, lfaAdj{node: to, cost: c, ifindex: ifindex, lan: lan, v4: netip.AddrFrom4([4]byte{10, byte(ifindex), 0, byte(to)})})
	}
	link := func(a, b int) {
		x, y := cost(), cost()
		n.g.edge(a, b, x)
		n.g.edge(b, a, y)
		if ifindex++; a == 0 {
			adj(b, x, -1)
		} else if b == 0 {
			adj(a, y, -1)
		}
	}
	for i := 1; i < n.nr; i++ {
		link(rnd.Intn(i), i)
	}
	for i := rnd.Intn(2 * n.nr); i > 0; i-- {
		if a, b := rnd.Intn(n.nr), rnd.Intn(n.nr); a != b {
			link(a, b)
		}
	}
	for i := rnd.Intn(3); i > 0; i-- {
		on := rnd.Perm(n.nr)[:2+rnd.Intn(3)]
		lan := n.g.node("lan")
		ifindex++
		var own uint32
		for _, r := range on {
			c := cost()
			n.g.edge(r, lan, c)
			n.g.edge(lan, r, 0)
			if r == 0 {
				own = c
			}
		}
		for _, r := range on {
			if own != 0 && r != 0 {
				adj(r, own, lan)
			}
		}
	}
	return n
}

// passes reports whether a packet from "from" to the nearest of ends may pass one of the
// nodes bad: every router uses any of its shortest paths, as before the failure.
func (n *lfaNet) passes(from int, ends []lfaEnd, bad ...int) bool {
	toEnd := func(i int) uint64 { return lfaDist(n.g.distances(i, nil), ends) }
	seen := map[int]bool{}
	var walk func(i int) bool
	walk = func(i int) bool {
		if slices.Contains(bad, i) {
			return true
		}
		if seen[i] {
			return false
		}
		seen[i] = true
		d := toEnd(i)
		for _, e := range n.g.out[i] {
			if toEnd(e.to)+uint64(e.cost) == d && walk(e.to) {
				return true
			}
		}
		return false
	}
	return walk(from)
}

// TestLFALoopFree checks every alternate against what the other routers would really do
// with the packet, and that none is missed.
func TestLFALoopFree(t *testing.T) {
	found, node, none := 0, 0, 0
	for seed := int64(0); seed < 1500; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		n := randomLFANet(rnd)
		c := newLFACalc(n.g, 0, n.adjs, nil)
		for dst := 1; dst < n.nr; dst++ {
			all := []lfaEnd{{dst, uint32(rnd.Intn(5))}}
			if rnd.Intn(3) == 0 {
				all = append(all, lfaEnd{1 + rnd.Intn(n.nr-1), uint32(rnd.Intn(5))})
			}
			ds := lfaDist(c.dself, all)
			// what a protocol knows: the ends this router's own best paths lead to
			known := slices.DeleteFunc(slices.Clone(all), func(e lfaEnd) bool { return c.dself[e.node]+uint64(e.cost) != ds })
			var prim []int
			for i, a := range n.adjs {
				if uint64(a.cost)+lfaDist(c.dnbr[a.node], known) == ds && (len(prim) == 0 || n.adjs[prim[0]].ifindex == a.ifindex) {
					prim = append(prim, i)
				}
			}
			if len(prim) == 0 {
				continue // the best path is over a LAN without an adjacency of ours
			}
			rp, ok := c.repair(known, prim, false)
			if !ok {
				none++
				if len(known) == len(all) {
					for i, a := range n.adjs {
						if !slices.Contains(prim, i) && a.ifindex != n.adjs[prim[0]].ifindex && !n.passes(a.node, all, 0) {
							t.Fatalf("seed %d dst %d: %s is an alternate, none found", seed, dst, n.g.names[a.node])
						}
					}
				}
				continue
			}
			found++
			a := n.adjs[rp.adj]
			if n.passes(a.node, all, 0) {
				t.Fatalf("seed %d dst %d: the alternate %s may send the packet back", seed, dst, n.g.names[a.node])
			}
			for _, p := range prim {
				e := n.adjs[p]
				if rp.iface && a.ifindex == e.ifindex {
					t.Fatalf("seed %d: not interface-disjoint", seed)
				}
				if rp.node && n.passes(a.node, all, e.node) {
					t.Fatalf("seed %d dst %d: %s does not avoid %s", seed, dst, n.g.names[a.node], n.g.names[e.node])
				}
				if rp.lan && e.lan >= 0 && n.passes(a.node, all, e.lan) {
					t.Fatalf("seed %d dst %d: %s does not avoid the LAN", seed, dst, n.g.names[a.node])
				}
			}
			if rp.ecmp != (rp.metric == ds) || rp.metric < ds {
				t.Fatalf("seed %d: metric %d, primary %d", seed, rp.metric, ds)
			}
			if rp.node {
				node++
			}
		}
	}
	t.Logf("%d alternates, %d of them node-protecting; %d prefixes without", found, node, none)
	if found < 1000 || node < 200 || none < 200 {
		t.Error("the networks test too little")
	}
}

// Router s has e as next hop to d, and two alternates: a (cheap, behind e) and b (dear,
// around e).
func lfaTieNet() (*lfaCalc, []lfaEnd) {
	g := &lfaGraph{}
	s, e, d, a, b := g.node("s"), g.node("e"), g.node("d"), g.node("a"), g.node("b")
	both := func(x, y int, c uint32) { g.edge(x, y, c); g.edge(y, x, c) }
	both(s, e, 10)
	both(e, d, 10)
	both(s, a, 10)
	both(a, e, 5)
	both(s, b, 30)
	both(b, d, 10)
	adj := func(n int, c uint32, i int) lfaAdj {
		return lfaAdj{node: n, cost: c, ifindex: i, lan: -1, v4: netip.AddrFrom4([4]byte{10, 0, 0, byte(n)})}
	}
	return newLFACalc(g, s, []lfaAdj{adj(e, 10, 1), adj(a, 10, 2), adj(b, 30, 3)}, nil), []lfaEnd{{d, 0}}
}

func TestLFATieBreak(t *testing.T) {
	c, ends := lfaTieNet()
	for _, x := range []struct {
		ties []FRRTie
		want string
	}{
		{nil, "a"},
		{[]FRRTie{{Attr: "node-protecting", Index: 1}, {Attr: "lowest-metric", Index: 2}}, "b"},
		{[]FRRTie{{Attr: "node-protecting", Index: 9}, {Attr: "lowest-metric", Index: 2}}, "a"},
		{[]FRRTie{{Attr: "node-protecting", Index: 9, Required: true}, {Attr: "lowest-metric", Index: 2}}, ""},
		{[]FRRTie{{Attr: "primary-path", Index: 1, Required: true}}, ""},
		{[]FRRTie{{Attr: "secondary-path", Index: 1, Required: true}, {Attr: "downstream", Index: 2, Required: true}}, "a"},
	} {
		c.ties = lfaDefaultTies
		if x.ties != nil {
			c.ties = (&FRRConfig{Ties: x.ties}).ties("")
		}
		got := ""
		if r, ok := c.repair(ends, []int{0}, false); ok {
			got = c.g.names[c.adjs[r.adj].node]
		}
		if got != x.want {
			t.Errorf("%v: repair through %q, want %q", x.ties, got, x.want)
		}
	}
	c.ties, c.adjs[1].noCand = lfaDefaultTies, true
	if r, ok := c.repair(ends, []int{0}, false); !ok || c.adjs[r.adj].ifindex != 3 || !r.node {
		t.Errorf("candidate disable: %+v %v", r, ok)
	}
	// where the neighbors have nothing, another method may (TI-LFA)
	c.adjs[2].noCand = true
	c.beyond = func(*lfaCalc, []lfaEnd, []int) (lfaRepair, bool) {
		return lfaRepair{adj: 2, labels: []uint32{16001}, metric: 60, iface: true}, true
	}
	r := &Route{Prefix: pfx("203.0.113.0/24"), Proto: "ospf", NextHop: c.adjs[0].v4, Ifindex: 1, Metric: 20}
	v := c.protect(r, ends, func(i int) string { return fmt.Sprint("eth", i) }, nil)
	if r.Backup == nil || !slices.Equal(r.Backup.Labels, []uint32{16001}) || r.Backup.Ifindex != 3 || v.Repair == nil || v.Repair.Iface != "eth3" {
		t.Errorf("repair with labels: %+v, %+v", r.Backup, v)
	}
}

// ---- the RIB

func TestFastRerouteRIB(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	for i := 1; i <= 3; i++ {
		m.Set(&Route{Prefix: pfx(fmt.Sprintf("192.0.2.%d/28", i*16)), Proto: "connected", Ifindex: i})
	}
	hop := func(i int) netip.Addr { return ip(fmt.Sprintf("192.0.2.%d", i*16+1)) }
	route := func(p string, i int) *Route {
		return &Route{Prefix: pfx(p), Proto: "ospf", Distance: 110, Metric: 20, NextHop: hop(i), Ifindex: i}
	}
	single, multi, plain := route("198.51.100.0/24", 1), route("203.0.113.0/24", 1), route("192.0.2.128/25", 1)
	single.repair, single.Backup = true, route("198.51.100.0/24", 2)
	multi.repair, multi.Alt = true, []PathNH{{Addr: hop(3), Ifindex: 3}}
	plain.Alt = []PathNH{{Addr: hop(3), Ifindex: 3}}
	for _, r := range []*Route{single, multi, plain} {
		m.Set(r)
	}
	want := func(what string, s, mu string) {
		t.Helper()
		text := func(p string) string {
			r := fib.routes[pfx(p)]
			var out []string
			for _, h := range r.paths() {
				out = append(out, fmt.Sprint(h.Ifindex))
			}
			return strings.Join(out, "+")
		}
		if a, b, c := text("198.51.100.0/24"), text("203.0.113.0/24"), text("192.0.2.128/25"); a != s || b != mu || c != "1+3" {
			t.Errorf("%s: %s, %s, %s; want %s, %s, 1+3", what, a, b, c, s, mu)
		}
	}
	want("start", "1", "1+3")
	if n := m.FailNeighbor(1, hop(1), true); n != 2 {
		t.Errorf("%d prefixes switched, want 2", n)
	}
	want("neighbor lost", "2", "3")
	for _, fr := range m.ForwardingRoutes() { // what LDP switches transit traffic by
		if fr.Prefix == single.Prefix && (len(fr.Paths) != 1 || fr.Paths[0].Addr != hop(2)) {
			t.Errorf("label switched traffic goes to %+v", fr.Paths)
		}
	}
	if !m.BackupActive(pfx("198.51.100.0/24")) {
		t.Error("the backup is not reported in use")
	}
	m.FailNeighbor(1, hop(1), true) // twice
	m.FailNeighbor(1, hop(1), false)
	want("neighbor back", "1", "1+3")
	m.FailLink(1, true)
	want("link lost", "2", "3")
	m.FailLink(2, true)
	want("both lost", "1", "3") // nothing better: as the protocol says
	m.FailLink(1, false)
	m.FailLink(2, false)
	want("links back", "1", "1+3")

	// the protocol converges to the same path: nothing to write, the backup is gone
	m.FailLink(1, true)
	next := route("198.51.100.0/24", 2)
	next.Metric = 30
	m.Set(next)
	if r := fib.routes[pfx("198.51.100.0/24")]; r.Ifindex != 2 || m.BackupActive(pfx("198.51.100.0/24")) {
		t.Errorf("after convergence: %+v", r)
	}
	m.Delete("ospf", pfx("198.51.100.0/24"))
	m.Delete("ospf", pfx("203.0.113.0/24"))
	if m.npic != 0 {
		t.Errorf("npic = %d with no protected route left", m.npic)
	}
}

// ---- the protocols

func frrLow(ties ...FRRTie) *FRRConfig {
	return &FRRConfig{Areas: map[string]string{"": "low"}, Ties: ties}
}

func wantBackup(t *testing.T, what string, get func() (*Route, bool), via string) {
	t.Helper()
	last := ""
	defer func() {
		if t.Failed() {
			t.Logf("%s: last %s", what, last)
		}
	}()
	eventually(t, 30*time.Second, what+" repaired through "+via, func() bool {
		r, ok := get()
		last = fmt.Sprintf("%v %+v", ok, r)
		if ok && r.Backup != nil {
			last += fmt.Sprintf(" backup %+v", *r.Backup)
		}
		if via == "" {
			return ok && r.Backup == nil
		}
		return ok && r.Backup != nil && r.Backup.NextHop.String() == via
	})
}

// r1, r2 and r3 are a triangle, r4 (another area) hangs on r2 and r3.
func TestFastRerouteOSPF(t *testing.T) {
	t.Parallel()
	steady(t, ospfLabDead, ospfLabSlack, func() error {
		l := newOSPFLab(t)
		cfg := OSPFConfig{}
		cfg.FastReroute = frrLow()
		r1 := l.router("r1", "1.1.1.1", cfg,
			labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{seg: "s13", addr: "10.0.13.1/24", cost: 12, bcast: true}, labIf{addr: "10.1.1.1/32", loop: true})
		r2 := l.router("r2", "2.2.2.2", OSPFConfig{},
			labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 10},
			labIf{seg: "s24", addr: "10.0.24.2/24", cost: 10, area: "0.0.0.1"}, labIf{addr: "10.2.2.2/32", loop: true})
		l.router("r3", "3.3.3.3", OSPFConfig{},
			labIf{seg: "s13", addr: "10.0.13.3/24", cost: 12, bcast: true}, labIf{seg: "s23", addr: "10.0.23.3/24", cost: 10},
			labIf{seg: "s34", addr: "10.0.34.3/24", cost: 10, area: "0.0.0.1"})
		l.router("r4", "4.4.4.4", OSPFConfig{Area: "0.0.0.1"},
			labIf{seg: "s24", addr: "10.0.24.4/24", cost: 10}, labIf{seg: "s34", addr: "10.0.34.4/24", cost: 10}, labIf{addr: "10.4.4.4/32", loop: true})
		get := func(p string) func() (*Route, bool) { return func() (*Route, bool) { return r1.route(p) } }

		wantBackup(t, "a router's own address", get("10.2.2.2/32"), "10.0.13.3")
		wantBackup(t, "another area", get("10.4.4.4/32"), "10.0.13.3")
		addStatic(r2, "198.51.100.0/24")
		r2.reconf(func(c *OSPFConfig) { c.Redistribute = []string{"static"} })
		wantBackup(t, "an external route", get("198.51.100.0/24"), "10.0.13.3")
		view := func(p string) (v lfaView) {
			for _, s := range r1.FRRStatus() {
				for _, x := range s.Routes {
					if x.Prefix == p {
						v = x
					}
				}
			}
			return v
		}
		if v := view("10.4.4.4/32"); v.Repair == nil || v.Repair.Iface != "r1-b" || v.RepairVia != "3.3.3.3" || !slices.Contains(v.Attrs, "interface-disjoint") || v.Area != "0.0.0.0" {
			t.Errorf("view %+v", v)
		}
		// the main RIB has it, and uses it when the link fails
		p := pfx("10.2.2.2/32")
		testConnected(r1.mrib, "10.0.13.0/24")
		r1.mrib.FailLink(10, true)
		if !r1.mrib.BackupActive(p) {
			t.Error("link loss does not switch to the repair path")
		}
		r1.mrib.FailLink(10, false)

		// in place, without an adjacency lost
		before := r1.adjacencies()
		r1.reconf(func(c *OSPFConfig) { c.Interfaces[1].NoCandidate = true })
		wantBackup(t, "candidate disable", get("10.2.2.2/32"), "")
		r1.reconf(func(c *OSPFConfig) { c.Interfaces[1].NoCandidate, c.Interfaces[0].NoProtection = false, true })
		eventually(t, 15*time.Second, "protection disable", func() bool { return strings.Contains(view("10.2.2.2/32").Why, "protection is disabled") })
		r1.reconf(func(c *OSPFConfig) {
			c.Interfaces[0].NoProtection = false
			c.FastReroute = &FRRConfig{Areas: map[string]string{"0.0.0.0": "high"}}
		})
		wantBackup(t, "priority high: a host route", get("10.2.2.2/32"), "10.0.13.3")
		wantBackup(t, "priority high: a subnet", get("198.51.100.0/24"), "")
		r1.reconf(func(c *OSPFConfig) { c.FastReroute = nil })
		wantBackup(t, "fast-reroute removed", get("10.2.2.2/32"), "")
		if r, _ := r1.route("10.2.2.2/32"); r.repair {
			t.Error("still guarded")
		}
		if after := r1.adjacencies(); after != before {
			return fmt.Errorf("adjacencies were reset:\n%s\n%s", before, after)
		}
		return nil
	})
}

func TestFastRerouteOSPF6(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	cfg := OSPF6Config{}
	cfg.FastReroute = frrLow()
	r1 := l.router("r1", "1.1.1.1", cfg,
		labIf6{seg: "s12", ll: "fe80::1:2", cost: 10}, labIf6{seg: "s13", ll: "fe80::1:3", cost: 12, bcast: true})
	l.router("r2", "2.2.2.2", OSPF6Config{},
		labIf6{seg: "s12", ll: "fe80::2:1", cost: 10}, labIf6{seg: "s23", ll: "fe80::2:3", cost: 10},
		labIf6{seg: "s24", ll: "fe80::2:4", cost: 10, area: "0.0.0.1"}, labIf6{addr: "2001:db8:2::2/128", loop: true})
	l.router("r3", "3.3.3.3", OSPF6Config{},
		labIf6{seg: "s13", ll: "fe80::3:1", cost: 12, bcast: true}, labIf6{seg: "s23", ll: "fe80::3:2", cost: 10},
		labIf6{seg: "s34", ll: "fe80::3:4", cost: 10, area: "0.0.0.1"})
	l.router("r4", "4.4.4.4", OSPF6Config{Area: "0.0.0.1"},
		labIf6{seg: "s24", ll: "fe80::4:2", cost: 10}, labIf6{seg: "s34", ll: "fe80::4:3", cost: 10}, labIf6{addr: "2001:db8:4::4/128", loop: true})
	for _, p := range []string{"2001:db8:2::2/128", "2001:db8:4::4/128"} {
		wantBackup(t, p, func() (*Route, bool) { return r1.route(p) }, "fe80::3:1")
	}
}

func TestFastRerouteISIS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	bcast := func(name string, m int) ISISIfaceConf {
		c := fastIf(name)
		c.Network, c.Metric = "broadcast", m
		return c
	}
	lo := ISISIfaceConf{Name: "lo", Passive: true}
	c1 := isisCfg("r1", "0000.0000.0001", "level-1-2", fastIf("eth0"), bcast("eth1", 12), lo)
	c1.FastReroute = &FRRConfig{Levels: map[string]string{"level-1": "all", "level-2": "all"}}
	r1 := n.router(c1, isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"eth1", "l13", "10.0.13.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
	n.router(isisCfg("r2", "0000.0000.0002", "level-1-2", fastIf("eth0"), fastIf("eth1"), lo),
		isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"eth1", "l23", "10.0.23.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
	n.router(isisCfg("r3", "0000.0000.0003", "level-1-2", bcast("eth0", 12), fastIf("eth1"), lo),
		isisIf{"eth0", "l13", "10.0.13.3/24"}, isisIf{"eth1", "l23", "10.0.23.3/24"}, isisIf{"lo", "", "3.3.3.3/32"})
	n.start()
	wantBackup(t, "2.2.2.2/32", func() (*Route, bool) { r, ok := r1.route("2.2.2.2/32"); return &r, ok }, "10.0.13.3")
	wantBackup(t, "3.3.3.3/32", func() (*Route, bool) { r, ok := r1.route("3.3.3.3/32"); return &r, ok }, "10.0.12.2")
	found := false
	for _, s := range r1.s.FRRStatus() {
		for _, v := range s.Routes {
			found = found || s.Level == 1 && v.Prefix == "2.2.2.2/32" && v.Repair != nil && v.Repair.Iface == "eth1" && v.RepairVia == "r3"
		}
	}
	if !found {
		t.Errorf("status %+v", r1.s.FRRStatus())
	}
}

// ---- configuration

const frrConfigText = `router-id 192.0.2.1
interface eth0
 ip address 192.0.2.1 255.255.255.0
 ip router isis
 isis fast-reroute candidate level-2 disable
 isis fast-reroute protection level-1 disable
interface eth1
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip ospf 1 area 0.0.0.0
 ip ospf fast-reroute per-prefix candidate disable
 ip ospf fast-reroute per-prefix protection disable
 ipv6 ospf 1 area 0.0.0.0
 ipv6 ospf fast-reroute per-prefix candidate disable
ip prefix-list IMPORTANT seq 5 permit 203.0.113.0/24
route-map HIGH permit 10
 match ip address prefix-list IMPORTANT
router ospf 1
 fast-reroute per-prefix enable prefix-priority low
 fast-reroute per-prefix enable area 0.0.0.1 prefix-priority high
 fast-reroute per-prefix tie-break node-protecting required index 10
 fast-reroute per-prefix tie-break lowest-metric index 20
 prefix-priority high route-map HIGH
ipv6 router ospf 1
 fast-reroute per-prefix enable prefix-priority high
router isis
 net 49.0001.0000.0000.0001.00
 fast-reroute per-prefix level-1 route-map HIGH
 fast-reroute per-prefix level-2 all
 fast-reroute tie-break level-2 node-protecting 10
`

func TestFastRerouteConfig(t *testing.T) {
	c := mustIOS(t, frrConfigText)
	text := renderIOS(c)
	for _, l := range strings.Split(frrConfigText, "\n") {
		if strings.Contains(l, "fast-reroute") || strings.Contains(l, "prefix-priority") {
			if !strings.Contains(text, l+"\n") {
				t.Errorf("not rendered: %q", l)
			}
		}
	}
	if again := renderIOS(mustIOS(t, text)); again != text {
		t.Errorf("round trip:\n%s\n%s", text, again)
	}
	if got := c.OSPF.FastReroute.area(0) + c.OSPF.FastReroute.area(1); got != "lowhigh" {
		t.Errorf("areas: %s", got)
	}
	for _, bad := range [][2]string{
		{"route-map HIGH\n fast-reroute per-prefix level-2", "route-map NONE\n fast-reroute per-prefix level-2"},
		{"lowest-metric index 20", "lowest-metric index 10"},
	} {
		if _, err := parseIOS(strings.Replace(frrConfigText, bad[0], bad[1], 1)); err == nil {
			t.Errorf("accepted %q", bad[1])
		}
	}
	if c := mustIOS(t, "router-id 192.0.2.1\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n ip ospf 1 area 0\nrouter ospf 1\n"); c.OSPF.FastReroute != nil {
		t.Error("on without being configured")
	}
}

func TestFastRerouteShow(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/fast-reroute": []FRRStatus{{Protocol: "ospf", RouterID: "10.0.0.1", Enabled: true, TookUS: 120, Routes: []lfaView{
		{Prefix: "203.0.113.0/24", Area: "0.0.0.0", Metric: 20, Via: []lfaHop{{ip("192.0.2.2"), "eth1"}}, Repair: &lfaHop{ip("198.51.100.3"), "eth2"},
			RepairVia: "10.0.0.3", RMetric: 32, Attrs: []string{"interface-disjoint", "node-protecting"}},
		{Prefix: "203.0.113.64/26", Area: "0.0.0.0", Metric: 30, Via: []lfaHop{{ip("192.0.2.2"), "eth1"}}, Why: "no loop-free alternate"},
	}}}})
	got := cliRun(t, c, out, "show ip ospf fast-reroute")
	wantLines(t, got, "OSPF Router with ID (10.0.0.1)", "203.0.113.0/24, metric 20, area 0.0.0.0", "via 192.0.2.2, eth1",
		"repair path via 198.51.100.3, eth2, router 10.0.0.3, metric 32", "attributes: interface-disjoint, node-protecting", "no repair path: no loop-free alternate")
	if got := cliRun(t, c, out, "show ip ospf fast-reroute 203.0.113.70"); strings.Contains(got, "203.0.113.0/24") || !strings.Contains(got, "203.0.113.64/26") {
		t.Errorf("longest match:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show ip ospf fast-reroute prefix-summary"), "0.0.0.0", "50%")
	for _, cmd := range []string{"show isis fast-reroute", "show ipv6 ospf fast-reroute", "show ospfv3 1 ipv6 fast-reroute 2001:db8::/32", "show ip ospf vrf red fast-reroute"} {
		cliRun(t, c, out, cmd)
	}
	if v, rest := frrQuery("ospf6", "ipv6")([]string{"x"}); v.Encode() != (url.Values{"protocol": {"ospf6"}, "af": {"ipv6"}}).Encode() || len(rest) != 1 {
		t.Error(v, rest)
	}
}

// A neighbor whose LSA or LSP does not have its link to this router yet is no alternate: its
// way back through this router does not show.
func TestLFANeedsTheLinkBack(t *testing.T) {
	for _, lan := range []bool{false, true} {
		for _, cut := range []string{"", "neighbor", "lan"} {
			if cut == "lan" && !lan {
				continue
			}
			// s-d 10, s-n 10, d-n 50: n goes to d through s
			g := &lfaGraph{}
			s, d, n, l := g.node("s"), g.node("d"), g.node("n"), -1
			both := func(x, y int, a, b uint32) { g.edge(x, y, a); g.edge(y, x, b) }
			both(s, d, 10, 10)
			both(d, n, 5, 50)
			if lan {
				l = g.node("lan")
				g.edge(s, l, 10)
				g.edge(l, n, 0)
				if cut != "neighbor" {
					g.edge(n, l, 10)
				}
				if cut != "lan" {
					g.edge(l, s, 0)
				}
			} else {
				g.edge(s, n, 10)
				if cut == "" {
					g.edge(n, s, 10)
				}
			}
			adjs := []lfaAdj{{node: d, cost: 10, ifindex: 1, lan: -1, v4: ip("10.0.1.2")}, {node: n, cost: 10, ifindex: 2, lan: l, v4: ip("10.0.2.2")}}
			if rp, ok := newLFACalc(g, s, adjs, nil).repair([]lfaEnd{{d, 0}}, []int{0}, false); ok {
				t.Errorf("lan %v, no link from %q: %+v", lan, cut, rp)
			}
		}
	}
}

// The same with each protocol's database: r3's LSA or LSP loses its link to r1.
func TestFastRerouteLinkBackOSPF(t *testing.T) {
	t.Parallel()
	for _, bcast := range []bool{false, true} {
		l := newOSPFLab(t)
		cfg := OSPFConfig{}
		cfg.FastReroute = frrLow()
		r1 := l.router("r1", "1.1.1.1", cfg, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{seg: "s13", addr: "10.0.13.1/24", cost: 10, bcast: bcast})
		l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
		l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s13", addr: "10.0.13.3/24", cost: 10, bcast: bcast}, labIf{seg: "s23", addr: "10.0.23.3/24", cost: 10})
		get := func() (*Route, bool) { return r1.route("10.2.2.2/32") }
		wantBackup(t, "r2", get, "10.0.13.3")
		r1.mu.Lock()
		k := lsaKey{lsaRouter, addrToU32(ip("3.3.3.3")), addrToU32(ip("3.3.3.3")), 0}
		old := r1.lsdb[k]
		fl, links := decodeRouterLSA(old.body())
		links = slices.DeleteFunc(links, func(x routerLink) bool { return x.Data == addrToU32(ip("10.0.13.3")) && x.Type != linkStub })
		r1.lsdb[k] = buildLSA(k, old.Options, old.Seq, encodeRouterLSA(fl, links))
		r1.spf()
		var why []lfaView
		for _, v := range r1.lfa.views {
			if v.Prefix == "10.2.2.2/32" {
				why = append(why, v)
			}
		}
		r1.lsdb[k] = old
		r1.mu.Unlock()
		if len(why) != 1 || why[0].Repair != nil {
			t.Errorf("broadcast %v: %+v", bcast, why)
		}
	}
}

func TestFastRerouteLinkBackOSPF6(t *testing.T) {
	t.Parallel()
	for _, bcast := range []bool{false, true} {
		l := newOSPF6Lab(t)
		cfg := OSPF6Config{}
		cfg.FastReroute = frrLow()
		r1 := l.router("r1", "1.1.1.1", cfg, labIf6{seg: "s12", ll: "fe80::1:2", cost: 10}, labIf6{seg: "s13", ll: "fe80::1:3", cost: 10, bcast: bcast})
		l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s12", ll: "fe80::2:1", cost: 10}, labIf6{seg: "s23", ll: "fe80::2:3", cost: 10}, labIf6{addr: "2001:db8:2::2/128", loop: true})
		l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "s13", ll: "fe80::3:1", cost: 10, bcast: bcast}, labIf6{seg: "s23", ll: "fe80::3:2", cost: 10})
		wantBackup(t, "r2", func() (*Route, bool) { return r1.route("2001:db8:2::2/128") }, "fe80::3:1")
		r1.mu.Lock()
		cut := 0
		for k, old := range r1.lsdb {
			if k.Type != lsa6Router || k.Adv != addrToU32(ip("3.3.3.3")) {
				continue
			}
			fl, opts, links := decodeRouter6LSA(old.body())
			n := len(links)
			links = slices.DeleteFunc(links, func(x router6Link) bool { return x.NbrRouterID != addrToU32(ip("2.2.2.2")) })
			cut += n - len(links)
			r1.lsdb[k] = buildLSA6(k, old.Seq, encodeRouter6LSA(fl, opts, links))
			defer func() { r1.mu.Lock(); r1.lsdb[k] = old; r1.mu.Unlock() }()
		}
		r1.spf()
		var why []lfaView
		for _, v := range r1.lfa.views {
			if v.Prefix == "2001:db8:2::2/128" {
				why = append(why, v)
			}
		}
		r1.mu.Unlock()
		if cut != 1 || len(why) != 1 || why[0].Repair != nil {
			t.Errorf("broadcast %v: %d links cut, %+v", bcast, cut, why)
		}
	}
}

func TestFastRerouteLinkBackISIS(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"", "broadcast"} {
		n, r := mtTriangle(t, network, "", "", "")
		s := r[0].s
		s.cfg.FastReroute = &FRRConfig{Levels: map[string]string{"level-2": "all"}}
		n.start()
		wantBackup(t, "r2", func() (*Route, bool) { x, ok := r[0].route("2.2.2.2/32"); return &x, ok }, "10.0.13.3")
		s.mu.Lock()
		lv := s.lv[2]
		nodes := s.parseNodes(lv)
		r3 := nodes[nodeOf(r[2].s.sys, 0)]
		for nb := range r3.nbrs {
			for _, c := range s.circuits {
				if nb == nodeOf(s.sys, 0) || c.lan && nb == isisNode(c.ls[2].lanID) {
					delete(r3.nbrs, nb)
				}
			}
		}
		lv.lfa = nil
		s.spfTree(lv, nodes, 0)
		var why []lfaView
		for _, v := range lv.lfa.views {
			if v.Prefix == "2.2.2.2/32" {
				why = append(why, v)
			}
		}
		s.mu.Unlock()
		if len(why) != 1 || why[0].Repair != nil {
			t.Errorf("%q: %+v", network, why)
		}
	}
}
