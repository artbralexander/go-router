package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestTEWire(t *testing.T) {
	a := teAttrs{Local: ip("10.0.0.1"), Remote: ip("10.0.0.2"), Metric: 77, HasMetric: true, Flags: 0x80000001, Max: 125000000, Reservable: 93750000, HasBW: true}
	for i := range a.Free {
		a.Free[i] = uint64(i) * 1250000
	}
	l := ospfTELSA{IsLink: true, Type: ospfTEP2P, ID: 0xc0000202, teAttrs: a}
	if got, err := decodeOSPFTE(encodeOSPFTE(l)); err != nil || !reflect.DeepEqual(got, l) {
		t.Errorf("ospf link: %v\n got %+v\nwant %+v", err, got, l)
	}
	r := ospfTELSA{Router: ip("192.0.2.1")}
	both := l
	both.Router = ip("192.0.2.5")
	if got, err := decodeOSPFTE(append(encodeOSPFTE(ospfTELSA{Router: both.Router}), encodeOSPFTE(l)...)); err != nil || !reflect.DeepEqual(got, both) { // FRR
		t.Errorf("address and link in one LSA: %+v %v", got, err)
	}
	if got, err := decodeOSPFTE(encodeOSPFTE(r)); err != nil || got != r {
		t.Errorf("ospf router address: %+v %v", got, err)
	}
	// the example of the format in RFC 3630: a TLV of type 2 whose first sub-TLV is the
	// link type, padded to four bytes
	if b := encodeOSPFTE(l); !slices.Equal(b[:12], []byte{0, 2, 0, byte(len(b) - 4), 0, 1, 0, 1, 1, 0, 0, 0}) {
		t.Errorf("link TLV starts % x", b[:12])
	}
	if got := decodeISISTE(slices.Concat(encodeISISTE(a)...)); got != a {
		t.Errorf("isis: got %+v\nwant %+v", got, a)
	}
	for _, f := range []float32{float32(math.NaN()), -1, float32(math.Inf(-1))} {
		if v := teUnfloat(be32(math.Float32bits(f))); v != 0 {
			t.Errorf("bandwidth %v read as %d", f, v)
		}
	}
	if v := teUnfloat(be32(math.Float32bits(float32(math.Inf(1))))); v != 1e15 {
		t.Errorf("infinite bandwidth read as %d", v)
	}
}

// randTEView makes a network of n routers with point-to-point links and LANs.
func randTEView(r *rand.Rand, n int) *teView {
	v := &teView{Proto: "ospf", Area: "0.0.0.0", Self: "n0", Nodes: map[string]*teNode{}}
	for i := range n {
		id := fmt.Sprintf("n%d", i)
		v.Nodes[id] = &teNode{ID: id, Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), NoTransit: r.IntN(8) == 0}
	}
	attrs := func(local, remote netip.Addr) teLink {
		l := teLink{IGP: uint32(1 + r.IntN(5)), teAttrs: teAttrs{Local: local, Remote: remote, HasBW: r.IntN(12) != 0, Flags: uint32(r.IntN(4)), Metric: uint32(r.IntN(6)), HasMetric: r.IntN(3) != 0}}
		for p := range l.Free {
			l.Free[p] = uint64(r.IntN(4)) * 1000
		}
		slices.Sort(l.Free[:])
		slices.Reverse(l.Free[:])
		return l
	}
	seg := byte(0)
	add := func(i int, l teLink) { x := v.Nodes[fmt.Sprintf("n%d", i)]; x.Links = append(x.Links, l) }
	for range n + r.IntN(n) {
		a, b := r.IntN(n), r.IntN(n)
		if a == b {
			continue
		}
		seg++
		x, y := netip.AddrFrom4([4]byte{10, 0, seg, 1}), netip.AddrFrom4([4]byte{10, 0, seg, 2})
		l, m := attrs(x, y), attrs(y, x)
		l.To, m.To = fmt.Sprintf("n%d", b), fmt.Sprintf("n%d", a)
		add(a, l)
		if r.IntN(10) != 0 { // else the other side does not have the link
			add(b, m)
		}
	}
	if r.IntN(2) == 0 {
		seg++
		for _, i := range r.Perm(n)[:3] {
			l := attrs(netip.AddrFrom4([4]byte{10, 0, seg, byte(i + 1)}), netip.Addr{})
			l.To, l.LAN = fmt.Sprintf("10.0.%d.1", seg), true
			add(i, l)
		}
	}
	return v
}

// TestTECSPFBruteForce compares the calculation with every loop-free path of random networks.
func TestTECSPFBruteForce(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 7))
	found, none := 0, 0
	for round := range 4000 {
		v := randTEView(r, 3+r.IntN(4))
		q := teRequest{To: v.Nodes[fmt.Sprintf("n%d", 1+r.IntN(len(v.Nodes)-1))].Addr, Bytes: uint64(r.IntN(3)) * 1000, Setup: uint8(r.IntN(8)), IGP: r.IntN(2) == 0,
			Affinity: TEAffinity{uint32(r.IntN(4)), uint32(r.IntN(4))}, Avoid: map[netip.Addr]bool{}, Own: map[netip.Addr]uint64{}}
		var links []netip.Addr
		for _, n := range v.Nodes {
			for _, l := range n.Links {
				links = append(links, l.Local)
			}
		}
		slices.SortFunc(links, netip.Addr.Compare)
		if len(links) > 0 && r.IntN(3) == 0 {
			q.Avoid[links[r.IntN(len(links))]] = true
		}
		if len(links) > 0 && r.IntN(3) == 0 {
			q.Own[links[r.IntN(len(links))]] = 1000
		}
		var excluded netip.Addr
		if len(links) > 0 && r.IntN(4) == 0 {
			excluded = links[r.IntN(len(links))]
			q.Hops = []TEHop{{Index: 1, Addr: excluded.String(), Exclude: true}}
		}
		best := tePathCost{metric: math.MaxUint64}
		ok := false
		var walk func(at string, c tePathCost, used map[string]bool)
		walk = func(at string, c tePathCost, used map[string]bool) {
			n := v.Nodes[at]
			if n.Addr == q.To {
				if !ok || c.compare(best) < 0 {
					best, ok = c, true
				}
				return
			}
			if n.NoTransit && at != v.Self {
				return
			}
			for i := range n.Links {
				l := &n.Links[i]
				if !l.HasBW || l.Free[q.Setup]+q.Own[l.Local] < q.Bytes || l.Flags&q.Affinity.Mask != q.Affinity.Value&q.Affinity.Mask {
					continue
				}
				for pid, p := range v.Nodes {
					if used[pid] {
						continue
					}
					for _, b := range p.Links {
						if b.LAN != l.LAN || !l.LAN && (l.To != pid || b.To != at || l.Remote != b.Local) || l.LAN && b.To != l.To {
							continue
						}
						bad := false
						for _, a := range []netip.Addr{l.Local, b.Local, p.Addr} {
							bad = bad || q.Avoid[a] || a == excluded
						}
						if bad {
							continue
						}
						used[pid] = true
						walk(pid, tePathCost{c.metric + l.metric(q.IGP), min(c.width, l.Free[q.Setup]+q.Own[l.Local]), c.hops + 1}, used)
						delete(used, pid)
					}
				}
			}
		}
		walk(v.Self, tePathCost{width: math.MaxUint64}, map[string]bool{v.Self: true})
		path, c, err := v.cspf(q)
		if (err == nil) != ok {
			t.Fatalf("round %d: cspf says %v, there is a path: %v", round, err, ok)
		}
		if !ok {
			none++
			continue
		}
		found++
		// the metric and the bandwidth are the best there are; hops only break ties
		if c.metric != best.metric || c.width != best.width {
			t.Fatalf("round %d: cost %+v, best is %+v", round, c, best)
		}
		// the same path given hop by hop is accepted and costs the same
		q.Hops = nil
		for i, s := range path {
			q.Hops = append(q.Hops, TEHop{Index: i + 1, Addr: s.In.String()})
		}
		if p, x, err := v.cspf(q); err != nil || x != c || !slices.Equal(p, path) {
			t.Fatalf("round %d: explicit %v: %v %+v, want %+v", round, q.Hops, err, x, c)
		}
	}
	if found < 500 || none < 500 {
		t.Errorf("%d paths found, %d requests without one: the networks test too little", found, none)
	}
}

func TestTECSPFReasons(t *testing.T) {
	v := &teView{Self: "a", Nodes: map[string]*teNode{}}
	link := func(a, b, x, y string, free uint64, flags uint32) {
		for _, s := range [][4]string{{a, b, x, y}, {b, a, y, x}} {
			n := v.Nodes[s[0]]
			if n == nil {
				n = &teNode{ID: s[0], Addr: ip("192.0.2." + fmt.Sprint(s[0][0]-'a'+1))}
				v.Nodes[s[0]] = n
			}
			l := teLink{To: s[1], IGP: 10, teAttrs: teAttrs{Local: ip(s[2]), Remote: ip(s[3]), HasBW: true, Flags: flags}}
			for i := range l.Free {
				l.Free[i] = free
			}
			n.Links = append(n.Links, l)
		}
	}
	link("a", "b", "10.0.1.1", "10.0.1.2", 1000, 1)
	link("b", "c", "10.0.2.1", "10.0.2.2", 500, 1)
	v.Nodes["d"] = &teNode{ID: "d", Addr: ip("192.0.2.4")}
	to := ip("192.0.2.3")
	for _, x := range []struct {
		r    teRequest
		want string
	}{
		{teRequest{To: to, Bytes: 800}, "no path with enough bandwidth"},
		{teRequest{To: to, Affinity: TEAffinity{0, 0xffff}}, "no path whose links have the attribute flags"},
		{teRequest{To: to, Avoid: map[netip.Addr]bool{ip("10.0.2.1"): true}}, "no path without the links that failed"},
		{teRequest{To: ip("192.0.2.4")}, "no path"},
		{teRequest{To: ip("192.0.2.9")}, "192.0.2.9 is not in the topology"},
		{teRequest{To: to, Hops: []TEHop{{Addr: "10.0.1.2"}}}, "the explicit path ends before 192.0.2.3"},
		{teRequest{To: to, Hops: []TEHop{{Addr: "10.0.2.2"}}}, "no path over the strict hop 10.0.2.2"},
		{teRequest{To: to, Hops: []TEHop{{Addr: "192.0.2.2"}, {Addr: "192.0.2.3", Loose: true}}}, ""},
		{teRequest{To: to, Hops: []TEHop{{Addr: "192.0.2.3", Loose: true}}}, ""},
	} {
		_, _, err := v.cspf(x.r)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != x.want {
			t.Errorf("%+v: %q, want %q", x.r, got, x.want)
		}
	}
}
