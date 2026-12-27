package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The LSAs by RFC 9513: sections 7.1 (locator TLV), 8 (End SID), 9.1 and 9.2 (End.X), 10
// (SID structure), 2 (capabilities) and RFC 8476 (MSD).
func TestSRv6OSPF6Bytes(t *testing.T) {
	end := srv6SID{SID: ip("fc00:0:1:1::"), Behavior: sidEnd, Block: 24, Node: 24, Func: 16}
	x := srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX, Block: 24, Node: 24, Func: 16}
	fwd := ip("2001:db8::1")
	loc := ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra, Metric: 7}
	ext := ospf6Locator{Prefix: pfx("fc00::/16"), Type: 6, Algo: 128, Options: 0x80, Fwd: &fwd, Tag: 5}
	for name, v := range map[string]struct {
		got  []byte
		want string
	}{
		"locator": {encodeOSPF6Locator(loc, &end), "00010030" + "01003000" + "00000007" + "fc00000000010000" +
			"0001001c" + "00000001" + "fc000000000100010000000000000000" + "000a0004" + "18181000"},
		"external": {encodeOSPF6Locator(ext, nil), "00010028" + "06801080" + "00000000" + "fc000000" +
			"00020010" + "20010db8000000000000000000000001" + "00030004" + "00000005"},
		"End.X":        {ospf6EndX(x, 0), "001f0020" + "00050000" + "00000000" + "fc000000000100410000000000000000" + "001e0004" + "18181000"},
		"LAN End.X":    {ospf6EndX(x, 0x0a000002), "00200024" + "00050000" + "00000000" + "0a000002" + "fc000000000100410000000000000000" + "001e0004" + "18181000"},
		"capabilities": {encodeOSPFRI(ospfSRInfo{Algos: []uint8{0}, SRv6: true, MSD: map[uint8]int{45: 10, 41: 10}}), "00080001" + "00000000" + "00140004" + "00000000" + "000c0004" + "290a2d0a"},
	} {
		if g := hex.EncodeToString(v.got); g != v.want {
			t.Errorf("%s\n got %s\nwant %s", name, g, v.want)
		}
	}
	ls, ok := decodeOSPF6Locators(append(encodeOSPF6Locator(loc, &end), encodeOSPF6Locator(ext, nil)...))
	if !ok || len(ls) != 2 || ls[0].Prefix != loc.Prefix || ls[0].Metric != 7 || len(ls[0].SIDs) != 1 || ls[0].SIDs[0].SID != end.SID || ls[0].SIDs[0].Func != 16 ||
		ls[1].Prefix != ext.Prefix || *ls[1].Fwd != fwd || ls[1].Tag != 5 || ls[1].Algo != 128 || ls[1].Options != 0x80 {
		t.Errorf("%v %+v", ok, ls)
	}
	i, err := decodeOSPFRI(encodeOSPFRI(ospfSRInfo{Algos: []uint8{0}, SRv6: true, MSD: map[uint8]int{41: 9}}))
	if err != nil || !i.SRv6 || i.MSD[41] != 9 {
		t.Errorf("%+v %v", i, err)
	}
	link := binaryLink(router6Link{Type: link6Transit, Metric: 10, IfaceID: 5, NbrIfaceID: 6, NbrRouterID: 0x0a000001})
	l, ok := decodeE6Link(slices.Concat(link, ospf6EndX(x, 0), ospf6EndX(x, 0x0a000002), ospf6AdjSID(srAdjSID{Label: 15001})))
	if !ok || len(l.SIDs) != 1 || len(l.SRv6) != 2 || l.SRv6[0].Neighbor != "10.0.0.1" || l.SRv6[1].Neighbor != "10.0.0.2" || l.SRv6[1].SID != x.SID {
		t.Errorf("%v %+v", ok, l)
	}
}

// binaryLink is a link as in the Router LSA.
func binaryLink(l router6Link) []byte { return encodeRouter6LSA(0, 0, []router6Link{l})[4:] }

// What a neighbor sends wrong is left out, and only that.
func TestSRv6OSPF6ParseErrors(t *testing.T) {
	good := srv6SID{SID: ip("fc00:0:1:1::"), Behavior: sidEnd, Block: 24, Node: 24, Func: 16}
	outside, long := good, good
	outside.SID, long.Arg = ip("fc00:0:2:1::"), 80
	l := ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: loc6Intra}
	for name, s := range map[string]*srv6SID{"outside the locator": &outside, "more than 128 bits": &long} {
		if ls, ok := decodeOSPF6Locators(encodeOSPF6Locator(l, s)); !ok || len(ls) != 1 || len(ls[0].SIDs) != 0 {
			t.Errorf("%s: %v %+v", name, ok, ls)
		}
	}
	b := encodeOSPF6Locator(l, &good)
	tlv := parsedTLV(b)
	twice := appendOTLV(nil, locTLV, append(slices.Clone(tlv), tlv[16:]...)) // the same SID again
	if ls, _ := decodeOSPF6Locators(twice); len(ls) != 1 || len(ls[0].SIDs) != 1 {
		t.Errorf("a SID twice: %+v", ls)
	}
	two := slices.Clone(tlv[20:]) // two structures in one SID
	two = append(two, ospf6SIDStruct(locTLVStruct, good)...)
	if ls, _ := decodeOSPF6Locators(appendOTLV(nil, locTLV, appendOTLV(slices.Clone(tlv[:16]), locTLVEnd, two))); len(ls) != 1 || len(ls[0].SIDs) != 0 {
		t.Errorf("two structures: %+v", ls)
	}
	for name, change := range map[string]func(v []byte){
		"route type 0": func(v []byte) { v[0] = 0 }, "route type 7": func(v []byte) { v[0] = 7 }, "no length": func(v []byte) { v[2] = 0 }, "129 bits": func(v []byte) { v[2] = 129 },
	} {
		v := slices.Clone(tlv)
		change(v)
		if ls, _ := decodeOSPF6Locators(appendOTLV(nil, locTLV, v)); len(ls) != 0 {
			t.Errorf("%s: %+v", name, ls)
		}
	}
	for n := range b {
		decodeOSPF6Locators(b[:n])
	}
}

func docRID(n byte) uint32 { return addrToU32(netip.AddrFrom4([4]byte{192, 0, 2, n})) }

// srv6OSPF6Node gives an instance in memory a runtime with one locator.
func srv6OSPF6Node(t *testing.T, o *OSPF6, loc string) *srv6Node {
	w := srv6TestWant()
	w.Locators, w.VRFs, w.Domain = []srv6Loc{testLoc("A", loc, false)}, nil, nil
	node, f := testSRv6(t, w)
	for n, ic := range o.cfg.Interfaces {
		f.links[ic.Name] = srv6Link{Index: 100 + n, MTU: 1500, Up: true}
		w.Domain = append(w.Domain, ic.Name)
	}
	node.configure(w)
	node.sync()
	o.srv6 = func() *srv6Node { return node }
	o.cfg.SRv6Locators = []string{"A"}
	node.subscribe(o.srv6Changed)
	return node
}

func srv6NodeOf(o *OSPF6, area, router string) *ospf6SRv6Node {
	for _, n := range o.SRv6Status() {
		if n.Area == area && n.Router == router {
			return n
		}
	}
	return nil
}

// Three areas, a LAN in the backbone, and a router in the middle that knows nothing of SRv6:
// everybody has a route to every locator, knows whose it is and closes the border for it.
func TestSRv6OSPF6Network(t *testing.T) {
	t.Parallel()
	for _, only := range []bool{false, true} {
		t.Run(fmt.Sprintf("only=%v", only), func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			nodes := map[string]*srv6Node{}
			loc := func(n string) string { return "fc00:0:" + n + "::/48" }
			l.prep = func(o *OSPF6) {
				rid := u32ToAddr(o.rid).String()
				if n := rid[strings.LastIndex(rid, ".")+1:]; n != "3" { // c knows nothing of SRv6
					node := srv6OSPF6Node(t, o, loc(n))
					nodes[n] = node
					go node.Run(l.ctx)
				}
			}
			cfg := OSPF6Config{}
			cfg.ExtendedOnly = only
			link := func(seg string, net, n int, area string) labIf6 {
				return labIf6{seg: seg, ll: fmt.Sprintf("fe80::%d:%d", net, n), area: area, cost: 10, bcast: seg == "lan"}
			}
			// a (area 1) - b - lan (b, c, d) - d - e (area 2)
			a := l.router("a", "192.0.2.1", cfg, link("ab", 1, 1, "0.0.0.1"))
			b := l.router("b", "192.0.2.2", cfg, link("ab", 1, 2, "0.0.0.1"), link("lan", 2, 2, ""))
			c := l.router("c", "192.0.2.3", cfg, link("lan", 2, 3, ""))
			l.router("d", "192.0.2.4", cfg, link("lan", 2, 4, ""), link("de", 3, 4, "0.0.0.2"))
			e := l.router("e", "192.0.2.5", cfg, link("de", 3, 5, "0.0.0.2"))
			for p, m := range map[string]uint32{loc("2"): 10, loc("4"): 20, loc("5"): 30} {
				ospf6WantRoute(t, a, p, m)
			}
			ospf6WantRoute(t, c, loc("1"), 20)
			ospf6WantRoute(t, e, loc("1"), 30)

			eventually(t, 20*time.Second, "b in the database of a", func() bool {
				n := srv6NodeOf(a, "0.0.0.1", "192.0.2.2")
				return n != nil && n.Capable && n.MSD[msdSRv6MaxSL] == srv6MSD && len(n.Adj) == 1 && n.Adj[0].Neighbor == "192.0.2.1" && len(n.Locators) == 3
			})
			n := srv6NodeOf(a, "0.0.0.1", "192.0.2.2")
			for _, x := range n.Locators {
				own := x.Prefix == pfx(loc("2"))
				if own != (x.Type == loc6Intra) || own != (len(x.SIDs) == 1) || !own && x.Type != loc6Inter {
					t.Errorf("%+v", x)
				}
			}
			// on the LAN every router has a SID for each neighbor with SRv6 or without
			for _, x := range []struct {
				o      *OSPF6
				router string
				nbrs   []string
			}{{c, "192.0.2.2", []string{"192.0.2.3", "192.0.2.4"}}, {b, "192.0.2.4", []string{"192.0.2.2", "192.0.2.3"}}} {
				eventually(t, 20*time.Second, "End.X SIDs on the LAN of "+x.router, func() bool {
					n := srv6NodeOf(x.o, "0.0.0.0", x.router)
					if n == nil {
						return false
					}
					var nbrs []string
					for _, s := range n.Adj {
						nbrs = append(nbrs, s.Neighbor)
					}
					slices.Sort(nbrs)
					return slices.Equal(nbrs, x.nbrs)
				})
			}
			eventually(t, 20*time.Second, "the locators of all areas in the border of e", func() bool {
				st := nodes["5"].state()
				for _, n := range []string{"1", "2", "4", "5"} {
					if !slices.Contains(st.Border, pfx(loc(n))) {
						return false
					}
				}
				return true
			})
			if x := srv6NodeOf(b, "0.0.0.0", "192.0.2.3"); x != nil {
				t.Errorf("c announces %+v", x)
			}
			b.mu.Lock()
			var text []string
			for _, x := range b.lsdb {
				if x.Adv == b.rid && x.Scope == 1 {
					text = append(text, b.lsaText(x)...)
				}
			}
			b.mu.Unlock()
			wantLines(t, strings.Join(text, "\n"), "SRv6 Locator: fc00:0:2::/48, Route Type: intra-area, Algorithm: 0, Metric: 0", "SRv6 End SID: fc00:0:2:1:: End",
				"SRv6 Locator: fc00:0:4::/48, Route Type: inter-area, Algorithm: 0, Metric: 10", "SRv6: supported", "SRv6 adjacency SID: ")

			// taken out of the configuration, e's locator goes everywhere, and what e said with it
			e.mu.Lock()
			cf := *e.cfg
			e.mu.Unlock()
			cf.SRv6Locators = nil
			e.reconfigure(&cf)
			eventually(t, 20*time.Second, "e's locator gone at a", func() bool {
				_, ok := a.route(loc("5"))
				return !ok && !slices.Contains(nodes["1"].state().Border, pfx(loc("5")))
			})
			eventually(t, 20*time.Second, "e's LSAs gone", func() bool {
				return e.ownLSAs(func(k lsa6Key) bool {
					return k.Type == lsa6RI || k.Type == lsa6Locator || !only && lsa6Extended(k.Type)
				}) == 0
			})
			eventually(t, 20*time.Second, "e's End.X SIDs gone", func() bool {
				return !slices.ContainsFunc(nodes["5"].state().SIDs, func(s srv6SID) bool { return s.Iface != "" })
			})
		})
	}
}

// Locators in Locator LSAs alone: which give a route, by the rules of RFC 9513 section 5 and 7.
func TestSRv6OSPF6LocatorOnly(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	var node *srv6Node
	l.prep = func(o *OSPF6) {
		if o.rid == docRID(1) {
			node = srv6OSPF6Node(t, o, "fc00:0:1::/48")
		}
	}
	a := l.router("a", "192.0.2.1", OSPF6Config{}, labIf6{seg: "ab", ll: "fe80::1", cost: 10})
	b := l.router("b", "192.0.2.2", OSPF6Config{}, labIf6{seg: "ab", ll: "fe80::2", cost: 10}, labIf6{addr: "fc00:0:9::1/128", loop: true})
	ospf6WantRoute(t, a, "fc00:0:9::1/128", 10)
	put := func(k uint16, id uint32, adv uint32, l ospf6Locator) {
		a.install(buildLSA6(lsa6Key{Type: k, ID: id, Adv: adv}, initialSeq, encodeOSPF6Locator(l, nil)))
	}
	a.mu.Lock()
	n := func(i int) netip.Prefix { return pfx(fmt.Sprintf("fc00:0:%d::/48", i)) }
	put(lsa6Locator, 101, b.rid, ospf6Locator{Prefix: n(20), Type: loc6Intra, Metric: 5})
	put(lsa6Locator, 102, b.rid, ospf6Locator{Prefix: n(20), Type: loc6Intra, Metric: 1}) // the lower ID counts
	put(lsa6Locator, 103, b.rid, ospf6Locator{Prefix: n(21), Type: loc6Inter, Metric: 6})
	put(lsa6Locator, 104, b.rid, ospf6Locator{Prefix: n(22), Type: loc6Intra, Algo: 128})
	put(lsa6Locator, 105, b.rid, ospf6Locator{Prefix: n(23), Type: loc6Intra, Metric: loc6Unreach})
	put(lsa6LocatorAS, 106, b.rid, ospf6Locator{Prefix: n(24), Type: 4, Metric: 30, Tag: 9})
	put(lsa6LocatorAS, 107, b.rid, ospf6Locator{Prefix: n(25), Type: 3, Metric: 30})
	put(lsa6LocatorAS, 108, b.rid, ospf6Locator{Prefix: n(20), Type: 3, Metric: 1}) // area scope wins
	put(lsa6LocatorAS, 109, b.rid, ospf6Locator{Prefix: n(26), Type: loc6Intra})    // no such scope
	put(lsa6Locator, 110, b.rid, ospf6Locator{Prefix: n(27), Type: 5})              // no NSSA
	put(lsa6Locator, 111, docRID(9), ospf6Locator{Prefix: n(28), Type: loc6Intra})
	put(lsa6Locator, 112, b.rid, ospf6Locator{Prefix: n(1), Type: loc6Intra})                               // our own
	put(lsa6Locator, 113, b.rid, ospf6Locator{Prefix: pfx("2000::/3"), Type: loc6Intra})                    // too short for the border
	put(lsa6Locator, 114, b.rid, ospf6Locator{Prefix: pfx("fc00:0:9::1/128"), Type: loc6Intra, Metric: 99}) // an ordinary prefix wins
	a.spf()
	for p, m := range map[netip.Prefix]uint32{n(20): 15, n(21): 16, n(24): 30, n(25): 40, pfx("fc00:0:9::1/128"): 10} {
		if r := a.routes[p]; r == nil || r.Metric != m || r.NextHop.WithZone("") != ip("fe80::2") {
			t.Errorf("%s: %+v, want metric %d", p, r, m)
		}
	}
	if r := a.routes[n(24)]; r != nil && r.Tag != 9 {
		t.Errorf("tag %d", r.Tag)
	}
	for _, i := range []int{1, 22, 23, 26, 27, 28} {
		if r := a.routes[n(i)]; r != nil {
			t.Errorf("a route to %s: %+v", n(i), r)
		}
	}
	a.mu.Unlock()
	node.sync()
	border := node.state().Border
	for _, i := range []int{1, 20, 21, 22, 23, 24, 25, 27, 28} { // SIDs of the domain, with a route or not
		if !slices.Contains(border, n(i)) {
			t.Errorf("%s is not in the border: %v", n(i), border)
		}
	}
	if slices.Contains(border, pfx("2000::/3")) {
		t.Error("a neighbor cut off half of the Internet")
	}
	// the runtime stops: nothing of it is announced
	a.mu.Lock()
	defer a.mu.Unlock()
	a.srv6 = func() *srv6Node { return nil }
	a.originateAll()
	a.srOriginate()
	for k, x := range a.lsdb {
		if k.Adv == a.rid && x.Age() < ospf6MaxLSAAge && (k.Type == lsa6RI || k.Type == lsa6Locator || lsa6Extended(k.Type)) {
			t.Errorf("still there: %+v", k)
		}
	}
}

// A locator that an ASBR of an NSSA has as a type 7 route is one for the rest of the network.
func TestSRv6OSPF6NSSA(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	l.prep = func(o *OSPF6) {
		if o.rid != docRID(1) {
			go srv6OSPF6Node(t, o, fmt.Sprintf("fc00:0:%d::/48", o.rid&255)).Run(l.ctx)
		}
	}
	nssa := OSPF6Config{Areas: []OSPF6AreaConf{{ID: "0.0.0.1", Type: "nssa"}}}
	asbr := nssa
	asbr.Redistribute = []string{"connected"}
	a := l.router("a", "192.0.2.1", asbr, labIf6{addr: "2001:db8::1/128", area: "0.0.0.1", loop: true}, labIf6{seg: "ab", ll: "fe80::1:1", area: "0.0.0.1"})
	testConnected(a.mrib, "fc00:0:7::/48")
	b := l.router("b", "192.0.2.2", nssa, labIf6{seg: "ab", ll: "fe80::1:2", area: "0.0.0.1"}, labIf6{seg: "bc", ll: "fe80::2:2"})
	c := l.router("c", "192.0.2.3", OSPF6Config{}, labIf6{seg: "bc", ll: "fe80::2:3"})
	ospf6WantRoute(t, c, "fc00:0:7::/48", 0)
	b.mu.Lock()
	b.install(buildLSA6(lsa6Key{Type: lsa6Locator, ID: 77, Adv: a.rid, Scope: 1}, initialSeq, encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:7::/48"), Type: loc6NSSA2, Metric: 20}, nil)))
	b.mu.Unlock()
	eventually(t, 20*time.Second, "the locator with AS scope at c", func() bool {
		n := srv6NodeOf(c, "", "192.0.2.2")
		return n != nil && len(n.Locators) == 1 && n.Locators[0].Prefix == pfx("fc00:0:7::/48") && n.Locators[0].Type == 4 && n.Locators[0].Fwd != nil
	})
}

// Without "segment-routing srv6 locator" the LSAs are the ones of earlier releases.
func TestSRv6OSPF6OffByDefault(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	l.prep = func(o *OSPF6) {
		srv6OSPF6Node(t, o, "fc00:0:1::/48")
		o.cfg.SRv6Locators = nil
	}
	a := l.router("a", "192.0.2.1", OSPF6Config{}, labIf6{seg: "ab", ll: "fe80::1"})
	b := l.router("b", "192.0.2.2", OSPF6Config{}, labIf6{seg: "ab", ll: "fe80::2"}, labIf6{addr: "2001:db8::2/128", loop: true})
	ospf6WantRoute(t, a, "2001:db8::2/128", 0)
	if n := b.ownLSAs(func(k lsa6Key) bool { return !lsa6Legacy(k.Type) }); n != 0 {
		t.Errorf("%d new LSAs", n)
	}
	if _, ok := a.route("fc00:0:1::/48"); ok {
		t.Error("the locator is announced")
	}
}

const srv6OSPF6Conf = `router-id 192.0.2.1
segment-routing srv6
 locators
  locator A
   prefix fc00:0:1::/48
  locator F
   prefix fc00:0:81::/48
   algorithm 128
!
interface lo
 ipv6 address 2001:db8::1/128
 ipv6 ospf 1 area 0
!
`

func TestSRv6OSPF6Config(t *testing.T) {
	for name, x := range map[string]struct{ conf, want, note string }{
		"ipv6 router ospf": {"ipv6 router ospf 1\n segment-routing srv6 locator A\n", " segment-routing srv6 locator A", ""},
		"flexible algorithm": {"ipv6 router ospf 1\n segment-routing srv6 locator A\n segment-routing srv6 locator F\n", " segment-routing srv6 locator F",
			"OSPFv3: locator F belongs to algorithm 128"},
		"address family": {"router ospfv3 1\n address-family ipv6 unicast\n  segment-routing srv6 locator A\n", "  segment-routing srv6 locator A", ""},
		"ipv4":           {"router ospfv3 1\n address-family ipv4 unicast\n  segment-routing srv6 locator A\n", "  segment-routing srv6 locator A", "OSPFv3 address family ipv4"},
	} {
		text := srv6OSPF6Conf + x.conf
		if strings.HasPrefix(x.conf, "router ospfv3") {
			text = strings.Replace(text, "ipv6 ospf 1 area 0", "ospfv3 1 ipv6 area 0", 1)
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := renderIOS(c)
		if !strings.Contains(out, x.want+"\n") {
			t.Errorf("%s: %s", name, out)
		}
		again, err := parseIOS(out)
		if err != nil || renderIOS(again) != out {
			t.Errorf("%s: round trip: %v", name, err)
		}
		if n := strings.Join(srv6WantOf(c).Notes, "\n"); (n == "") != (x.note == "") || !strings.Contains(n, x.note) {
			t.Errorf("%s: notes %q", name, n)
		}
		if o := c.ospf6In("", false); name != "ipv4" && (o == nil || !slices.Contains(o.SRv6Locators, "A")) {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// After a restart the End.X SIDs of OSPFv3's neighbors are there before OSPFv3 is.
func TestSRv6OSPF6Handover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain")
	c, err := parseIOS(srv6OSPF6Conf + "ipv6 router ospf 1\n segment-routing srv6 locator A\n")
	if err != nil {
		t.Fatal(err)
	}
	node, _ := testSRv6(t, srv6TestWant())
	node.handover = path
	adj := []srv6Adj{{Iface: "eth0", Neighbor: ip("fe80::2"), Key: "ospf6-192.0.2.2"}}
	node.setAdjacencies(srv6OSPF6Name, []string{"A"}, adj)
	node.saveHandover()
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatal(err)
	}
	has := func(c *Config) bool {
		next, _ := testSRv6(t, srv6TestWant())
		next.resume(path, c)
		next.sync()
		return slices.ContainsFunc(next.state().SIDs, func(s srv6SID) bool { return s.Iface == "eth0" && s.Installed })
	}
	if !has(c) {
		t.Error("the SID is not there after the restart")
	}
	c.OSPF6 = nil
	if has(c) {
		t.Error("a SID for an OSPFv3 that does not run")
	}
}

func TestCLIShowOSPF6SRv6(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{"/api/ospf6/srv6": []ospf6SRv6Node{
		{Area: "0.0.0.0", Router: "192.0.2.1", Self: true, Capable: true, Locators: []ospf6Locator{{Prefix: pfx("fc00:0:1::/48"), Type: 1, SIDs: []isisSID{{SID: ip("fc00:0:1:1::"), Name: "End"}}}},
			Adj: []isisSID{{SID: ip("fc00:0:1:41::"), Name: "End.X", Neighbor: "192.0.2.2"}}},
		{Router: "192.0.2.3", Locators: []ospf6Locator{{Prefix: pfx("fc00:0:3::/48"), Type: 4, Metric: loc6Unreach}}}}})
	for _, l := range []string{"show ospfv3 segment-routing srv6 locators", "show ipv6 ospf segment-routing srv6 locators"} {
		wantLines(t, cliRun(t, c, out, l), "OSPFv3 SRv6 locators, Area 0.0.0.0", "  192.0.2.1 (this router)", "    Locator fc00:0:1::/48, intra-area, algorithm 0, metric 0", "      fc00:0:1:1:: End",
			"    Adjacency 192.0.2.2: fc00:0:1:41:: End.X", "OSPFv3 SRv6 locators, AS scope", "    Locator fc00:0:3::/48, external 2, algorithm 0, metric unreachable")
	}
}

// Segment routing with MPLS and with IPv6 in one OSPFv3: one router information LSA and one
// extended router LSA for both. Without SRv6 the labels stay.
func TestSRv6OSPF6BesideMPLS(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	var net srTestNet
	var os [2]*OSPF6
	for i := range os {
		host, n := fmt.Sprintf("2001:db8::%d/128", i+1), fmt.Sprint(i+1)
		x, o := l.srRouter("r"+n, "192.0.2."+n, OSPF6Config{}, srLoopMap(map[string]uint32{host: uint32(i + 1)}), labIf6{addr: host, loop: true}, labIf6{seg: "ab", ll: "fe80::" + n})
		o.mu.Lock()
		node := srv6OSPF6Node(t, o, "fc00:0:"+n+"::/48")
		o.dirty, o.spfDirty = true, true
		o.mu.Unlock()
		go node.Run(l.ctx)
		net, os[i] = append(net, x), o
	}
	net.mustForward(t, "2001:db8::1/128", "2001:db8::2/128")
	ospf6WantRoute(t, os[0], "fc00:0:2::/48", 0)
	both := func() (srgb, srv6 bool, labels, sids int) {
		o := os[0]
		o.mu.Lock()
		defer o.mu.Unlock()
		for k, x := range o.lsdb {
			if k.Adv != docRID(2) || x.Age() >= ospf6MaxLSAAge {
				continue
			}
			if k.Type == lsa6RI {
				i, _ := decodeOSPFRI(x.body())
				srgb, srv6 = len(i.SRGB) == 1, i.SRv6
			}
			if k.Type == lsa6ERouter {
				_, ts, _ := e6Body(k.Type, x.body())
				for _, tl := range ts {
					if e, ok := decodeE6Link(tl.v); ok {
						labels, sids = labels+len(e.SIDs), sids+len(e.SRv6)
					}
				}
			}
		}
		return
	}
	eventually(t, 20*time.Second, "both in the LSAs", func() bool {
		a, b, n, m := both()
		return a && b && n == 1 && m == 1
	})
	os[1].mu.Lock()
	cf := *os[1].cfg
	os[1].mu.Unlock()
	cf.SRv6Locators = nil
	os[1].reconfigure(&cf)
	eventually(t, 20*time.Second, "the labels alone", func() bool {
		a, b, n, m := both()
		return a && !b && n == 1 && m == 0
	})
	net.mustForward(t, "2001:db8::1/128", "2001:db8::2/128")
}

// The configurations of lab/srv6/ospf6.sh, which takes minutes to find a typing error.
func TestSRv6OSPF6LabConfigs(t *testing.T) {
	for n, c := range labScriptConfigs(t, "lab/srv6/ospf6.sh", "addgroup -S frr", "r1", "r2", "r3") {
		w := srv6WantOf(c)
		if o := c.ospf6In("", false); o == nil || !slices.Equal(o.SRv6Locators, []string{"MAIN"}) || len(w.Locators) != 1 || len(w.Notes) != 0 || !w.Source.IsValid() {
			t.Errorf("%s: %+v", n, w)
		}
	}
}
