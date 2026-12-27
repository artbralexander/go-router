package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Whatever order interfaces get and lose a subnet in, before or after the routes through it,
// the kernel ends with the routes of a router that has just started.
func TestSharedSubnetAnyOrder(t *testing.T) {
	p4, p6 := pfx("192.0.2.0/24"), pfx("2001:db8::/64")
	names := []string{"up0", "lan0", "Loopback0", "eth2"}
	routes := func(m *MainRIB) []func() {
		set := func(r Route) func() { return func() { m.Set(&r) } }
		return []func(){
			set(Route{Prefix: pfx("0.0.0.0/0"), NextHop: ip("192.0.2.9"), Proto: "static", Distance: 1}),
			set(Route{Prefix: pfx("::/0"), NextHop: ip("2001:db8::9"), Proto: "static", Distance: 1}),
			set(Route{Prefix: pfx("10.8.0.0/16"), NextHop: ip("192.0.2.7"), Proto: "static", Distance: 1, Weight: 3,
				Alt: []PathNH{{Addr: ip("198.51.100.8"), Weight: 1}, {Addr: ip("192.0.2.8"), Weight: 1}}}),
			set(Route{Prefix: pfx("10.9.0.0/16"), NextHop: ip("192.0.2.9"), Proto: "bgp", Distance: distEBGP}),
			set(Route{Prefix: pfx("2001:db8:9::/48"), NextHop: ip("2001:db8::9"), Proto: "bgp", Distance: distIBGP}),
			set(Route{Prefix: pfx("10.10.0.0/16"), NextHop: ip("10.9.0.1"), Proto: "bgp", Distance: distIBGP}), // through another BGP route
			set(Route{Prefix: pfx("10.11.0.0/16"), NextHop: ip("192.0.2.9"), Ifindex: 1, Proto: "static", Distance: 1}),
		}
	}
	type have map[netip.Prefix][]string
	index := map[string]int{"wan0": 50}
	for i, n := range names {
		index[n] = i + 1
	}
	first := func(l []string) string {
		out := l[0]
		for _, n := range l {
			if connectedBefore(n, out) {
				out = n
			}
		}
		return out
	}
	base := func() have {
		return have{pfx("198.51.100.0/24"): {"wan0"}}
	}
	run := func(m *MainRIB, h have) {
		c := map[netip.Prefix]*Route{}
		for p, l := range h {
			if len(l) > 0 {
				c[p] = &Route{Prefix: p, Proto: "connected", Ifindex: index[first(l)], shared: len(l) > 1}
			}
		}
		m.Replace("connected", c)
	}
	dump := func(f *fakeFIB) string {
		var l []string
		for p, r := range f.routes {
			s := p.String()
			for _, h := range r.paths() {
				s += fmt.Sprintf(" via %v if %d weight %d", h.Addr, h.Ifindex, h.Weight)
			}
			l = append(l, s)
		}
		slices.Sort(l)
		return strings.Join(l, "\n")
	}
	explicit := 0
	for seed := range int64(300) {
		rnd := rand.New(rand.NewSource(seed))
		f := &fakeFIB{routes: map[netip.Prefix]Route{}}
		m := newMainRIB(f)
		h := base()
		todo := routes(m)
		rnd.Shuffle(len(todo), func(i, j int) { todo[i], todo[j] = todo[j], todo[i] })
		for len(todo) > 0 || rnd.Intn(8) > 0 {
			if len(todo) > 0 && rnd.Intn(2) == 0 {
				todo[0]()
				todo = todo[1:]
				continue
			}
			i := rnd.Intn(len(names))
			p := []netip.Prefix{p4, p6}[rnd.Intn(2)]
			if at := slices.Index(h[p], names[i]); at < 0 {
				h[p] = append(h[p], names[i])
			} else {
				h[p] = slices.Delete(h[p], at, at+1)
			}
			run(m, h)
		}
		run(m, h) // perhaps no interface changed at all
		ff := &fakeFIB{routes: map[netip.Prefix]Route{}}
		fresh := newMainRIB(ff)
		run(fresh, h)
		for _, set := range routes(fresh) {
			set()
		}
		if got, want := dump(f), dump(ff); got != want {
			t.Fatalf("seed %d, interfaces %v:\n%s\nafter a start:\n%s", seed, h, got, want)
		}
		for p, d := range map[netip.Prefix]string{p4: "0.0.0.0/0", p6: "::/0"} {
			r, ok := f.routes[pfx(d)]
			ifs := h[p]
			want := 0
			if len(ifs) > 1 {
				want = index[first(ifs)]
				explicit++
			}
			if ok != (len(ifs) > 0) || r.Ifindex != want {
				t.Fatalf("seed %d: %s installed %v through interface %d, want %d of %v", seed, d, ok, r.Ifindex, want, ifs)
			}
		}
	}
	if explicit < 50 {
		t.Errorf("only %d shared subnets were tried", explicit)
	}
}

func TestConnMoves(t *testing.T) {
	list := func(s string) (out []kernelConn) {
		for _, d := range strings.Fields(s) {
			out = append(out, kernelConn{Dev: d, Metric: 256})
		}
		return
	}
	for have, want := range map[string]string{
		"up0 lan0": "up0", "lan0 up0": "", "c b a": "b c", "b a c": "b c", "a c b": "c", "b": "", "Loopback0 up0": "Loopback0",
		"b a b": "", // not understood
	} {
		var got []string
		for _, r := range connMoves(list(have)) {
			got = append(got, r.Dev)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: moves %v, want %q", have, got, want)
		}
	}
	if m := connMoves([]kernelConn{{Dev: "b", Metric: 100}, {Dev: "a", Metric: 256}}); m != nil {
		t.Errorf("routes with metrics of their own moved: %v", m)
	}
}
