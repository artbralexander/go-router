package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestOSPF6UnknownLSATypes(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	nine := addrToU32(ip("9.9.9.9"))
	k := func(typ uint16) lsa6Key { return lsa6Key{Type: typ, ID: 1, Adv: nine} }
	area, as, noU := k(0xa00c), k(0xc010), k(0x200d)
	l.prep = func(o *OSPF6) {
		if o.rid == addrToU32(ip("1.1.1.1")) {
			for _, x := range []lsa6Key{area, as, noU} {
				if x == noU {
					x.Scope = 10 // no U-bit: known on this link only
				}
				o.lsdb[x] = buildLSA6(x, initialSeq, []byte{0, 1, 0, 0})
			}
		}
	}
	l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s12", ll: "fe80::1", cost: 10}, labIf6{addr: "2001:db8:1::1/128", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s12", ll: "fe80::2", cost: 10}, labIf6{seg: "s23", ll: "fe80::3", cost: 10})
	r3 := l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "s23", ll: "fe80::4", cost: 10})
	ospf6WantRoute(t, r3, "2001:db8:1::1/128", 0)
	has := func(o *OSPF6, typ uint16) bool { return hasLSAType(o, typ) }
	eventually(t, 10*time.Second, "unknown LSAs", func() bool {
		return has(r2, area.Type) && has(r2, as.Type) && has(r2, noU.Type) && has(r3, area.Type) && has(r3, as.Type)
	})
	if has(r3, noU.Type) {
		t.Error("an unknown LSA without the U-bit must stay on its link")
	}
	stub := &ospf6Iface{ar: &ospf6Area{stub: true}, area: 1}
	if stub.accepts(as.Type) || stub.accepts(0xe001) || stub.accepts(lsa6NSSA) || !stub.accepts(area.Type) {
		t.Error("stub area: AS scope, the reserved scope and type 7 are refused, area scope is not")
	}
}

func TestOSPF6SummariesAreRefreshed(t *testing.T) {
	t.Parallel()
	_, r2, r3 := stubNet(t, nil, nil)
	ospf6WantRoute(t, r3, "2001:db8:1::1/128", 0)
	r2.mu.Lock()
	seqs := map[lsa6Key]int32{}
	for k, l := range r2.lsdb {
		if k.Type == lsa6InterPfx && k.Adv == r2.rid {
			l.at, seqs[k] = time.Now().Add(-(lsRefreshTime+1)*time.Second), l.Seq
		}
	}
	r2.mu.Unlock()
	if len(seqs) == 0 {
		t.Fatal("no inter-area prefix LSAs")
	}
	eventually(t, 10*time.Second, "new instances", func() bool {
		r2.mu.Lock()
		defer r2.mu.Unlock()
		for k, s := range seqs {
			if l := r2.lsdb[k]; l == nil || l.Seq <= s || l.Age() > 60 {
				return false
			}
		}
		return true
	})
}

// r1 (area 1) - r2 (ABR) - r3 (ABR) - r4 (area 2, ASBR): r1 finds r4 only if r2 passes
// on the ASBR it knows from r3 over the backbone.
func TestOSPF6ASBRTwoAreasAway(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{Area: "0.0.0.1"}, labIf6{seg: "a", ll: "fe80::1", cost: 10})
	l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "a", ll: "fe80::2", area: "0.0.0.1", cost: 10}, labIf6{seg: "b", ll: "fe80::3", cost: 10})
	l.router("r3", "3.3.3.3", OSPF6Config{}, labIf6{seg: "b", ll: "fe80::4", cost: 10}, labIf6{seg: "c", ll: "fe80::5", area: "0.0.0.2", cost: 10})
	r4 := l.router("r4", "4.4.4.4", OSPF6Config{Area: "0.0.0.2", Redistribute: []string{"static"}}, labIf6{seg: "c", ll: "fe80::6", cost: 10})
	r4.mrib.Set(&Route{Prefix: pfx("2001:db8:ee::/48"), NextHop: ip("fe80::99"), Proto: "static", Distance: 1, Tag: 99})
	r := ospf6WantRoute(t, r1, "2001:db8:ee::/48", 0)
	if r.NextHop != ip("fe80::2") || r.Tag != 99 {
		t.Errorf("%+v, want via fe80::2 with tag 99", r)
	}
}

// rig6 is router 1.1.1.1 with point-to-point links to 2.2.2.2 (ifindex 7) and 3.3.3.3 (8).
func rig6(t *testing.T) (*OSPF6, func(k lsa6Key, body []byte)) {
	t.Helper()
	o, err := newOSPF6(&OSPF6Config{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40}, ip("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	o.log = discardLogger()
	for n, rid := range []uint32{0x02020202, 0x03030303} {
		i := &ospf6Iface{ifc: &ifaceInfo{Name: "eth" + string(rune('0'+n)), Index: 7 + n, MTU: 1500, LL: ip("fe80::1"),
			Addr6: []netip.Prefix{netip.PrefixFrom(ip("2001:db8:7::1"), 64)}}, id: uint32(7 + n), p2p: true, cost: 10, nbrs: map[uint32]*ospf6Nbr{}}
		if n == 1 {
			i.ifc.Addr6 = nil
		}
		i.nbrs[rid] = &ospf6Nbr{ifc: i, rid: rid, addr: ip("fe80::" + string(rune('2'+n))), state: nbrFull, ifID: 7}
		i.ar = o.areas[0]
		if i.ar == nil {
			t.Fatal("no backbone area")
		}
		i.ar.ifaces = append(i.ar.ifaces, i)
		o.ifaces = append(o.ifaces, i)
	}
	return o, func(k lsa6Key, body []byte) { o.lsdb[k] = buildLSA6(k, initialSeq, body) }
}

func TestOSPF6RouterBitsAndFragments(t *testing.T) {
	r1, r2, r3, r4 := uint32(0x01010101), uint32(0x02020202), uint32(0x03030303), uint32(0x04040404)
	const all = ospf6OptV6 | ospf6OptE | ospf6OptR
	o, add := rig6(t)
	p2p := func(m uint16, id, nid, nbr uint32) router6Link { return router6Link{link6P2P, m, id, nid, nbr} }
	r2Opts := func(opts uint32) {
		add(lsa6Key{lsa6Router, 0, r2, 0}, encodeRouter6LSA(0, opts, []router6Link{p2p(10, 7, 7, r1)}))
		add(lsa6Key{lsa6Router, 1, r2, 0}, encodeRouter6LSA(0, opts, []router6Link{p2p(10, 9, 9, r4)})) // a second LSA
	}
	add(lsa6Key{lsa6Router, 0, r1, 0}, encodeRouter6LSA(0, all, []router6Link{p2p(10, 7, 7, r2), p2p(10, 8, 7, r3)}))
	add(lsa6Key{lsa6Router, 0, r3, 0}, encodeRouter6LSA(0, all, []router6Link{p2p(10, 7, 8, r1), p2p(50, 9, 10, r4)}))
	add(lsa6Key{lsa6Router, 0, r4, 0}, encodeRouter6LSA(0, all, []router6Link{p2p(10, 9, 9, r2), p2p(10, 10, 9, r3)}))
	for _, r := range []uint32{r2, r4} {
		p := netip.PrefixFrom(ip(map[uint32]string{r2: "2001:db8:2::2", r4: "2001:db8:4::4"}[r]), 128)
		add(lsa6Key{lsa6IntraPfx, 0, r, 0}, encodeIntraPfx6LSA(lsa6Router, 0, r, []pfx6{{Prefix: p}}))
	}
	want := func(what, p, nh string, metric uint32) {
		t.Helper()
		o.spf()
		r := o.routes[pfx(p)]
		if nh == "" {
			if r != nil {
				t.Errorf("%s: %s must have no route, got %+v", what, p, r)
			}
		} else if r == nil || r.NextHop != ip(nh) || r.Metric != metric {
			t.Errorf("%s: %s: %+v, want via %s metric %d", what, p, r, nh, metric)
		}
	}
	r2Opts(all)
	want("links in a second router LSA", "2001:db8:4::4/128", "fe80::2", 20)
	r2Opts(all &^ ospf6OptR) // "stub-router" in FRR
	want("R-bit clear", "2001:db8:4::4/128", "fe80::3", 60)
	want("R-bit clear, the host itself", "2001:db8:2::2/128", "fe80::2", 10)
	r2Opts(all &^ ospf6OptV6)
	want("V6-bit clear", "2001:db8:2::2/128", "", 0)
}

func TestOSPF6ForwardingAddressAndTag(t *testing.T) {
	r1, r2 := uint32(0x01010101), uint32(0x02020202)
	const all = ospf6OptV6 | ospf6OptE | ospf6OptR
	o, add := rig6(t)
	add(lsa6Key{lsa6Router, 0, r1, 0}, encodeRouter6LSA(0, all, []router6Link{{link6P2P, 10, 7, 7, r2}}))
	add(lsa6Key{lsa6Router, 0, r2, 0}, encodeRouter6LSA(2, all, []router6Link{{link6P2P, 10, 7, 7, r1}}))
	add(lsa6Key{lsa6IntraPfx, 0, r1, 0}, encodeIntraPfx6LSA(lsa6Router, 0, r1, []pfx6{{Prefix: pfx("2001:db8:7::/64")}}))
	ext := func(id uint32, p, fwd string) {
		var f netip.Addr
		if fwd != "" {
			f = ip(fwd)
		}
		add(lsa6Key{lsa6External, id, r2, 0}, tagExternal6(encodeExternal6LSA(pfx(p), 20, true, f), 77))
	}
	ext(1, "2001:db8:a::/48", "")
	ext(2, "2001:db8:b::/48", "2001:db8:7::50")
	ext(3, "2001:db8:c::/48", "2001:db8:ffff::1")
	ext(4, "2001:db8:d::/48", "2001:db8:7::1")
	o.spf()
	for p, nh := range map[string]string{"2001:db8:a::/48": "fe80::2", "2001:db8:b::/48": "2001:db8:7::50"} {
		if r := o.routes[pfx(p)]; r == nil || r.NextHop != ip(nh) || r.Ifindex != 7 || r.Tag != 77 {
			t.Errorf("%s: %+v, want via %s", p, r, nh)
		}
	}
	for _, p := range []string{"2001:db8:c::/48", "2001:db8:d::/48"} {
		if r := o.routes[pfx(p)]; r != nil {
			t.Errorf("%s: forwarding address unreachable or our own: %+v", p, r)
		}
	}
}

func TestOSPF6NSSAForwardingAddress(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := nssaNet(t, nssa1, nssa1)
	r1.mrib.Set(&Route{Prefix: pfx("2001:db8:aa::/48"), NextHop: ip("fe80::99"), Proto: "static", Distance: 1, Tag: 5})
	if r := ospf6WantRoute(t, r3, "2001:db8:aa::/48", 0); r.Tag != 5 {
		t.Errorf("tag %d", r.Tag)
	}
	r2.mu.Lock()
	defer r2.mu.Unlock()
	for k, l := range r2.lsdb {
		if k.Type == lsa6NSSA && k.Adv == r1.rid {
			e, _ := decodeExt6(l.body())
			if e.Fwd != ip("2001:db8:1::1") || !nssa6Propagate(l.body()) {
				t.Errorf("type 7 LSA: %+v", e)
			}
		}
		if k.Type == lsa6Router && k.Adv == r2.rid {
			if f, _, _ := decodeRouter6LSA(l.body()); f&0x10 != 0 {
				t.Error("the Nt bit says always translate; an elected translator must not set it")
			}
		}
	}
}

func TestOSPF6SequenceContinuesAfterAFlush(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "a", ll: "fe80::1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{Redistribute: []string{"static"}}, labIf6{seg: "a", ll: "fe80::2", cost: 10})
	seqs := func() map[lsa6Key]int32 {
		r1.mu.Lock()
		defer r1.mu.Unlock()
		m := map[lsa6Key]int32{}
		for k, l := range r1.lsdb {
			if k.Type == lsa6External {
				m[k] = l.Seq
			}
		}
		return m
	}
	st := &Route{Prefix: pfx("2001:db8:ee::/48"), NextHop: ip("fe80::99"), Proto: "static", Distance: 1}
	r2.mrib.Set(st)
	ospf6WantRoute(t, r1, "2001:db8:ee::/48", 0)
	first := seqs()
	r2.mrib.Delete("static", st.Prefix)
	eventually(t, 10*time.Second, "the flush to leave the database", func() bool {
		r2.mu.Lock()
		defer r2.mu.Unlock()
		for k := range r2.lsdb {
			if k.Type == lsa6External {
				return false
			}
		}
		return len(seqs()) == 0
	})
	r2.mrib.Set(&Route{Prefix: st.Prefix, NextHop: st.NextHop, Proto: "static", Distance: 1})
	ospf6WantRoute(t, r1, "2001:db8:ee::/48", 0)
	for k, s := range seqs() {
		if old, same := first[k]; same && s <= old {
			t.Errorf("%+v: sequence number %#x after a flush at %#x", k, uint32(s), uint32(old))
		}
	}
}
