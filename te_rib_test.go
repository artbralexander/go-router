package main

import (
	"math/rand"
	"net/netip"
	"slices"
	"testing"
)

// TestTEAutorouteLoopFree: in random networks every router has random tunnels with random
// metrics. A packet is followed over every choice each router has, tunnel or not: it always
// arrives, and no router sees it twice outside a tunnel.
func TestTEAutorouteLoopFree(t *testing.T) {
	used := 0
	for seed := int64(0); seed < 1500; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		n := randomLFANet(rnd)
		trees := make([]*teAutoTree, n.nr)
		tails := make([][]int, n.nr)
		for i := range n.nr {
			var ms []*TEAutoMetric
			for range rnd.Intn(4) {
				tails[i] = append(tails[i], rnd.Intn(n.nr))
				var m *TEAutoMetric
				switch rnd.Intn(3) {
				case 0:
					m = &TEAutoMetric{Relative: true, Value: rnd.Intn(21) - 10}
				case 1:
					m = &TEAutoMetric{Value: 1 + rnd.Intn(12)}
				}
				ms = append(ms, m)
			}
			trees[i] = newTEAutoTree(n.g, i, tails[i], ms)
		}
		for dst := 0; dst < n.nr; dst++ {
			end := []lfaEnd{{dst, 0}}
			toDst := func(i int) uint64 { return n.g.distances(i, nil)[dst] }
			var walk func(i int, path []int)
			walk = func(i int, path []int) {
				if i == dst {
					return
				}
				if slices.Contains(path, i) {
					t.Fatalf("seed %d: the packet for %s comes back to %s: %v", seed, n.g.names[dst], n.g.names[i], path)
				}
				path = append(slices.Clone(path), i)
				if i < n.nr { // a router with its tunnels; the others are LANs
					if via, _ := trees[i].route(end); len(via) > 0 {
						for _, v := range via {
							used++
							walk(tails[i][v], path)
						}
						return
					}
				}
				d, found := toDst(i), false
				for _, e := range n.g.out[i] {
					if (e.to == dst || !n.g.noTransit[e.to]) && toDst(e.to) != lfaInf && toDst(e.to)+uint64(e.cost) == d {
						found = true
						walk(e.to, path)
					}
				}
				if !found && d != lfaInf {
					t.Fatalf("seed %d: no way from %s to %s", seed, n.g.names[i], n.g.names[dst])
				}
			}
			for i := range n.nr {
				if toDst(i) != lfaInf {
					walk(i, nil)
				}
			}
		}
	}
	if used < 1000 {
		t.Errorf("only %d ways through tunnels", used)
	}
}

func TestTEAutorouteMetric(t *testing.T) {
	// self -10- a -10- b -10- c, self -25- c
	g := &lfaGraph{}
	for _, n := range []string{"self", "a", "b", "c"} {
		g.node(n)
	}
	for _, e := range [][3]int{{0, 1, 10}, {1, 2, 10}, {2, 3, 10}, {0, 3, 25}} {
		g.edge(e[0], e[1], uint32(e[2]))
		g.edge(e[1], e[0], uint32(e[2]))
	}
	for _, x := range []struct {
		m    *TEAutoMetric // of the tunnel to b
		b, c uint64        // the distances
		cVia bool
	}{
		{nil, 20, 25, false},
		{&TEAutoMetric{Relative: true, Value: -5}, 15, 25, true},
		{&TEAutoMetric{Relative: true, Value: -8}, 12, 22, true},
		{&TEAutoMetric{Value: 1}, 1, 11, true},
		{&TEAutoMetric{Relative: true, Value: 5}, 20, 25, false}, // worse than the IGP's path
	} {
		tr := newTEAutoTree(g, 0, []int{2}, []*TEAutoMetric{x.m})
		if tr.dist[2] != x.b || tr.dist[3] != x.c || (len(tr.via[3]) > 0) != x.cVia || (len(tr.via[2]) > 0) != (x.m == nil || x.m.Value != 5) {
			t.Errorf("%+v: %+v", x.m, tr)
		}
	}
}

// teFIB counts what is deleted: a move is a replace.
type teFIB struct {
	fakeFIB
	deleted int
}

func (f *teFIB) Delete(r *Route) error { f.deleted++; return f.fakeFIB.Delete(r) }

func (f *teFIB) route(p string) *Route {
	r, ok := f.routes[pfx(p)]
	if !ok {
		return nil
	}
	return &r
}

// teRIB is a default table: 10.0.1.0/24 on ifindex 1 with the neighbor 10.0.1.2, and
// Tunnel1 (ifindex 9) to 192.0.2.4.
func teRIB() (*MainRIB, *teFIB, *map[int]teForward) {
	f := &teFIB{fakeFIB: fakeFIB{routes: map[netip.Prefix]Route{}}}
	m := newMainRIB(f)
	testConnected(m, "10.0.1.0/24")
	tun := &map[int]teForward{}
	m.SetTunnels(func() map[int]teForward { return *tun })
	return m, f, tun
}

func TestTERoutes(t *testing.T) {
	m, f, tun := teRIB()
	up := func(labels ...uint32) {
		*tun = map[int]teForward{9: {Name: "Tunnel1", Tail: ip("192.0.2.4"), Path: lfibPath{NextHop: ip("10.0.1.2"), Ifindex: 1, Out: labels}}}
		m.TunnelsChanged()
	}
	down := func() {
		*tun = map[int]teForward{9: {Name: "Tunnel1", Tail: ip("192.0.2.4")}}
		m.TunnelsChanged()
	}
	want := func(p, nh string, ifx int, labels ...uint32) {
		t.Helper()
		r := f.route(p)
		if nh == "" {
			if r != nil {
				t.Errorf("%s: %+v, want none", p, r)
			}
			return
		}
		if r == nil || r.NextHop != ip(nh) || r.Ifindex != ifx || !slices.Equal(r.Labels, labels) {
			t.Errorf("%s: %+v, want %s on %d with %v", p, r, nh, ifx, labels)
		}
	}
	down()
	plain := &Route{Prefix: pfx("192.0.2.4/32"), NextHop: ip("10.0.1.3"), Ifindex: 1, Proto: "ospf", Distance: 110, Metric: 20}
	auto := *plain
	auto.NextHop, auto.Ifindex, auto.Backup, auto.repair = ip("192.0.2.4"), 9, plain, true
	behind := &Route{Prefix: pfx("192.0.2.5/32"), NextHop: ip("192.0.2.4"), Ifindex: 9, Proto: "ospf", Distance: 110, Metric: 30, repair: true,
		Backup: &Route{Prefix: pfx("192.0.2.5/32"), NextHop: ip("10.0.1.3"), Ifindex: 1, Proto: "ospf", Distance: 110, Metric: 30}}
	m.Set(&auto)
	m.Set(behind)
	m.Set(&Route{Prefix: pfx("203.0.113.0/24"), Ifindex: 9, Proto: "static", Distance: 1})
	m.Set(&Route{Prefix: pfx("203.0.113.0/24"), NextHop: ip("10.0.1.3"), Ifindex: 1, Proto: "isis", Distance: 115})
	m.Set(&Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("192.0.2.4"), Proto: "bgp", Distance: 200})
	m.Set(&Route{Prefix: pfx("198.51.101.0/24"), NextHop: ip("192.0.2.5"), Proto: "bgp", Distance: 200, Labels: []uint32{77}, lu: true})
	// down: everything goes the IGP's way
	want("192.0.2.4/32", "10.0.1.3", 1)
	want("192.0.2.5/32", "10.0.1.3", 1)
	want("203.0.113.0/24", "10.0.1.3", 1)
	want("198.51.100.0/24", "10.0.1.3", 1)
	up(100)
	want("192.0.2.4/32", "10.0.1.2", 1, 100)
	want("192.0.2.5/32", "10.0.1.2", 1, 100)
	want("203.0.113.0/24", "10.0.1.2", 1, 100)
	want("198.51.100.0/24", "10.0.1.2", 1, 100)
	// the tail does not know label 77, which is 192.0.2.5's: around the tunnel
	want("198.51.101.0/24", "10.0.1.3", 1, 77)
	if ps := m.Transport(ip("192.0.2.4")); len(ps) != 1 || ps[0].Addr != ip("10.0.1.2") || !slices.Equal(ps[0].Labels, []uint32{100}) {
		t.Errorf("transport to the tail: %+v", ps)
	}
	// moved: only labels change
	n := f.deleted
	up(200, 201)
	want("192.0.2.4/32", "10.0.1.2", 1, 200, 201)
	want("198.51.100.0/24", "10.0.1.2", 1, 200, 201)
	want("203.0.113.0/24", "10.0.1.2", 1, 200, 201)
	if f.deleted != n {
		t.Error("a route was deleted while the tunnel moved")
	}
	// the tail gives labels over a targeted LDP session
	m.SetLabeler(func(fec netip.Prefix, nh netip.Addr) (uint32, bool) {
		if nh == ip("192.0.2.4") && fec == pfx("192.0.2.5/32") {
			return 55, true
		}
		return ldpImplicitNull, nh == ip("10.0.1.3")
	})
	m.Relabel()
	want("192.0.2.5/32", "10.0.1.2", 1, 200, 201, 55)
	want("198.51.101.0/24", "10.0.1.2", 1, 200, 201, 55, 77)
	if ps := m.Transport(ip("192.0.2.5")); len(ps) != 1 || !slices.Equal(ps[0].Labels, []uint32{200, 201, 55}) {
		t.Errorf("transport behind the tail: %+v", ps)
	}
	down()
	want("192.0.2.4/32", "10.0.1.3", 1)
	want("192.0.2.5/32", "10.0.1.3", 1)
	want("203.0.113.0/24", "10.0.1.3", 1)
	want("198.51.100.0/24", "10.0.1.3", 1)
	want("198.51.101.0/24", "10.0.1.3", 1, 77)
}
