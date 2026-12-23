package main

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// The TLVs by RFC 9352: sections 2 (capabilities, 25), 7.1 (locator TLV 27), 7.2 (End
// SID, 5), 8.1 and 8.2 (End.X, 43, and LAN End.X, 44), 9 (SID structure, 1).
func TestSRv6ISISBytes(t *testing.T) {
	l := testLoc("A", "fc00:0:1::/48", false)
	end := srv6SID{SID: ip("fc00:0:1:1::"), Behavior: sidEnd, Block: 24, Node: 24, Func: 16}
	x := srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX, Block: 24, Node: 24, Func: 16}
	lan := sysID{0, 0, 0, 0, 0, 2}
	for name, v := range map[string]struct {
		got  []byte
		want string
	}{
		"capability": {isisSRv6Cap(ip("10.255.0.1")), "f212" + "0aff0001" + "00" + "19020000" + "130100" + "1704" + "290a" + "2d0a"},
		"locator": {isisLocatorEntry(l, &end), "00000000" + "00" + "00" + "30" + "fc0000000001" +
			"1c" + "051a" + "00" + "0001" + "fc000000000100010000000000000000" + "06" + "0104" + "18181000"},
		"locator without SID": {isisLocatorEntry(l, nil), "00000000" + "00" + "00" + "30" + "fc0000000001" + "00"},
		"End.X":               {isisEndXSub(x, nil), "2b1c" + "000000" + "0005" + "fc000000000100410000000000000000" + "06" + "0104" + "18181000"},
		"LAN End.X":           {isisEndXSub(x, &lan), "2c22" + "000000000002" + "000000" + "0005" + "fc000000000100410000000000000000" + "06" + "0104" + "18181000"},
	} {
		if g := hex.EncodeToString(v.got); g != v.want {
			t.Errorf("%s\n got %s\nwant %s", name, g, v.want)
		}
	}
	name := func(s sysID) string { return hex.EncodeToString(s[:]) }
	var info isisSRv6Info
	info.add(append(append(parseTLVs(isisSRv6Cap(ip("10.255.0.1"))),
		tlv{tlvSRv6Locator, append([]byte{0, 0}, isisLocatorEntry(l, &end)...)}),
		tlv{tlvExtISReach, isisNbrEntries([7]byte{0, 0, 0, 0, 0, 2}, 10, [][]byte{isisEndXSub(x, nil), isisEndXSub(x, &lan)})[0]}), name)
	if !info.Capable || !slices.Equal(info.Algos, []uint8{0}) || info.MSD[msdSRv6MaxSL] != srv6MSD || len(info.Locators) != 1 || len(info.Adj) != 2 {
		t.Fatalf("%+v", info)
	}
	if g := info.Locators[0]; g.Prefix != l.Prefix || len(g.SIDs) != 1 || g.SIDs[0].SID != end.SID || g.SIDs[0].Func != 16 || g.SIDs[0].Name != "End" {
		t.Errorf("%+v", g)
	}
	for _, g := range info.Adj {
		if g.SID != x.SID || g.Neighbor != "000000000002" || g.Name != "End.X" {
			t.Errorf("%+v", g)
		}
	}
}

func TestSRv6ISISParseErrors(t *testing.T) {
	good := append([]byte{0, 0}, isisLocatorEntry(testLoc("A", "fc00:0:1::/48", false), nil)...)
	for name, b := range map[string][]byte{
		"empty": {}, "header": {0}, "cut": good[:12], "size 0": append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0}, 0),
		"size 129": append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 129}, make([]byte, 20)...), "sub-TLVs too long": append(slices.Clone(good[:len(good)-1]), 9),
	} {
		if ls, err := parseLocatorTLV(b); err == nil || len(ls) != 0 {
			t.Errorf("%s: %v %v", name, ls, err)
		}
	}
	// an End SID outside its locator is ignored
	out := srv6SID{SID: ip("fc00:0:2:1::"), Behavior: sidEnd}
	ls, err := parseLocatorTLV(append([]byte{0, 0}, isisLocatorEntry(testLoc("A", "fc00:0:1::/48", false), &out)...))
	if err != nil || len(ls) != 1 || len(ls[0].SIDs) != 0 {
		t.Errorf("%+v %v", ls, err)
	}
}

func TestSRv6ISISManyNeighbors(t *testing.T) {
	var subs [][]byte
	for i := 0; i < 20; i++ {
		n := sysID{0, 0, 0, 0, 1, byte(i)}
		subs = append(subs, isisEndXSub(srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX}, &n))
	}
	ents := isisNbrEntries([7]byte{0, 0, 0, 0, 0, 2, 1}, 10, subs)
	seen := 0
	for _, e := range ents {
		if len(e) > 255 || int(e[10]) != len(e)-11 {
			t.Errorf("entry of %d bytes, says %d", len(e), e[10])
		}
		seen += len(parseEndX(e[11:], isisNode{}, func(sysID) string { return "" }))
	}
	if seen != 20 || len(ents) < 3 {
		t.Errorf("%d SIDs in %d entries", seen, len(ents))
	}
	if e := isisNbrEntries([7]byte{1}, 10, nil); len(e) != 1 || len(e[0]) != 11 {
		t.Errorf("%v", e)
	}
}

// Two routers learn each other's locators, SIDs and routes, on a point-to-point link and
// on a LAN; the locator closes the border of the other one, and goes with SRv6.
func TestSRv6ISISTwoRouters(t *testing.T) {
	t.Parallel()
	for _, lan := range []bool{false, true} {
		n := newISISNet(t)
		var nodes [2]*srv6Node
		var fakes [2]*fakeSRv6
		var rs [2]*isisRouter
		locs := []string{"fc00:0:1::/48", "fc00:0:2::/48"}
		for i := range rs {
			ic := fastIf("eth0")
			if lan {
				ic.Network = "broadcast"
			}
			cfg := isisCfg([]string{"r1", "r2"}[i], []string{"0000.0000.0001", "0000.0000.0002"}[i], "", ic)
			cfg.SRv6Locators = []string{"A"}
			rs[i] = n.router(cfg, isisIf{"eth0", "l12", []string{"10.0.12.1/24", "10.0.12.2/24"}[i]})
			w := srv6TestWant()
			w.Locators, w.VRFs = []srv6Loc{testLoc("A", locs[i], false)}, nil
			nodes[i], fakes[i] = testSRv6(t, w)
			node, s := nodes[i], rs[i].s
			s.srv6 = func() *srv6Node { return node }
			node.subscribe(s.srv6Changed)
			go node.Run(n.ctx)
			inner := s.resolve
			ll := []string{"fe80::1", "fe80::2"}[i]
			s.resolve = func(name, addr string) (*ifaceInfo, error) {
				x, err := inner(name, addr)
				if err != nil {
					return nil, err
				}
				c := *x
				c.LL = ip(ll)
				return &c, nil
			}
		}
		n.start()
		wantRoute(t, rs[0], locs[1], "")
		wantRoute(t, rs[1], locs[0], "")
		eventually(t, 20*time.Second, "r2's SIDs at r1", func() bool {
			for _, x := range rs[0].s.SRv6Status() {
				if x.Name == "r2" && x.Capable && len(x.Locators) == 1 && len(x.Locators[0].SIDs) == 1 && len(x.Adj) == 1 && x.Adj[0].Neighbor == "r1" {
					return pfx(locs[1]).Contains(x.Adj[0].SID)
				}
			}
			return false
		})
		eventually(t, 10*time.Second, "r2's locator in r1's border", func() bool {
			st := nodes[0].state()
			return slices.Contains(st.Border, pfx(locs[1]))
		})
		// SRv6 is taken out of IS-IS on r2
		rs[1].s.mu.Lock()
		rs[1].s.cfg.SRv6Locators = nil
		rs[1].s.markDirty()
		rs[1].s.mu.Unlock()
		eventually(t, 20*time.Second, "r2's locator gone at r1", func() bool {
			_, ok := rs[0].route(locs[1])
			return !ok && !slices.Contains(nodes[0].state().Border, pfx(locs[1]))
		})
	}
}

// A router that announces its locator in the locator TLV only is reached all the same;
// one with another algorithm or topology is not routed to.
func TestSRv6ISISLocatorWithoutReachability(t *testing.T) {
	s, c := isisRig(t, "wide", 10)
	node, _ := testSRv6(t, srv6TestWant())
	s.srv6 = func() *srv6Node { return node }
	c.adjs[0].ipv6 = []netip.Addr{ip("fe80::2")}
	s.originate(s.lv[2])
	ent := func(p string, algo byte) []byte {
		e := isisLocatorEntry(testLoc("X", p, false), nil)
		e[5] = algo
		return e
	}
	peerLSP(s, appendTLV(nil, tlvExtISReach, []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 10, 0}),
		packTLVs(tlvSRv6Locator, []byte{0, 0}, [][]byte{ent("fc00:0:2::/48", 0), ent("fc00:0:3::/48", 128)})[0],
		packTLVs(tlvSRv6Locator, []byte{0, 2}, [][]byte{ent("fc00:0:4::/48", 0)})[0])
	s.spf(s.lv[2])
	if r := s.lv[2].routes[pfx("fc00:0:2::/48")]; r == nil || r.NextHop.WithZone("") != ip("fe80::2") || r.Metric != 10 {
		t.Errorf("%+v", r)
	}
	for _, p := range []string{"fc00:0:3::/48", "fc00:0:4::/48"} {
		if s.lv[2].routes[pfx(p)] != nil {
			t.Errorf("a route to %s", p)
		}
	}
	node.sync()
	if b := node.state().Border; !slices.Contains(b, pfx("fc00:0:3::/48")) {
		t.Errorf("border %v", b)
	}
	id := lspID{0, 0, 0, 0, 0, 2}
	if d := strings.Join(s.describeLSP(s.lv[2].lsdb[id]), "\n"); !strings.Contains(d, "SRv6 Locator: fc00:0:3::/48 (Metric: 0, Algorithm: 128)") {
		t.Error(d)
	}
}

// Without "segment-routing srv6 locator" the LSP is the one of earlier releases.
func TestSRv6ISISOffByDefault(t *testing.T) {
	plain, _ := isisRig(t, "wide", 10)
	with, _ := isisRig(t, "wide", 10)
	node, _ := testSRv6(t, srv6TestWant())
	with.srv6 = func() *srv6Node { return node }
	f1, i1 := plain.ownTLVs(plain.lv[2])
	f2, i2 := with.ownTLVs(with.lv[2])
	if string(slices.Concat(append(f1, i1...)...)) != string(slices.Concat(append(f2, i2...)...)) {
		t.Error("the LSP changed")
	}
}
