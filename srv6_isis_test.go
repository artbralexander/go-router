package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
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
		"capability": {isisRouterCap(ip("10.255.0.1"), 0, isisSRv6Caps()...), "f212" + "0aff0001" + "00" + "19020000" + "130100" + "1704" + "290a" + "2d0a"},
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
	lan3 := sysID{0, 0, 0, 0, 0, 3} // the LAN form names its neighbor itself
	var info isisSRv6Info
	info.add(append(append(parseTLVs(isisRouterCap(ip("10.255.0.1"), 0, isisSRv6Caps()...)),
		tlv{tlvSRv6Locator, append([]byte{0, 0}, isisLocatorEntry(l, &end)...)}),
		tlv{tlvExtISReach, appendISReach(nil, [7]byte{0, 0, 0, 0, 0, 2}, 10, [][]byte{isisEndXSub(x, nil), isisEndXSub(x, &lan3)})[0]}), name)
	if !info.Capable || !slices.Equal(info.Algos, []uint8{0}) || info.MSD[msdSRv6MaxSL] != srv6MSD || len(info.Locators) != 1 || len(info.Adj) != 2 {
		t.Fatalf("%+v", info)
	}
	if g := info.Locators[0]; g.Prefix != l.Prefix || len(g.SIDs) != 1 || g.SIDs[0].SID != end.SID || g.SIDs[0].Func != 16 || g.SIDs[0].Name != "End" {
		t.Errorf("%+v", g)
	}
	for i, g := range info.Adj {
		if g.SID != x.SID || g.Neighbor != []string{"000000000002", "000000000003"}[i] || g.Name != "End.X" {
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
	ents := appendISReach(nil, [7]byte{0, 0, 0, 0, 0, 2, 1}, 10, subs)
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
	if e := appendISReach(nil, [7]byte{1}, 10, nil); len(e) != 1 || len(e[0]) != 11 {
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

// srv6ISISNode gives an instance in memory a runtime with one locator.
func srv6ISISNode(t *testing.T, r *isisRouter, loc string) *srv6Node {
	w := srv6TestWant()
	w.Locators, w.VRFs, w.Domain = []srv6Loc{testLoc("A", loc, false)}, nil, []string{"eth0", "eth1"}
	node, f := testSRv6(t, w)
	f.links["eth1"] = srv6Link{Index: 77, MTU: 1500, Up: true}
	r.s.srv6 = func() *srv6Node { return node }
	r.s.cfg.SRv6Locators = []string{"A"}
	node.subscribe(r.s.srv6Changed)
	return node
}

// With multi-topology the locators are in the topology of IPv6, and so are the End.X SIDs
// (RFC 9352 section 8); routes to them go around a link without IPv6.
func TestSRv6ISISMultiTopology(t *testing.T) {
	for _, mode := range []string{"", "on", "transition"} {
		t.Run(orStr(mode, "off"), func(t *testing.T) {
			t.Parallel()
			n, r := mtTriangle(t, "", mode, mode, mode)
			for i := range r {
				go srv6ISISNode(t, r[i], fmt.Sprintf("fc00:0:%d::/48", i+1)).Run(n.ctx)
			}
			n.start()
			if mode == "on" {
				wantRoute(t, r[0], "fc00:0:2::/48", "fe80::3")
				if x, _ := r[0].route("fc00:0:2::/48"); x.Metric != 20 {
					t.Errorf("metric %d", x.Metric)
				}
			}
			wantRoute(t, r[0], "fc00:0:3::/48", "fe80::3")
			mts := map[string][]uint16{"": {0}, "on": {mtIPv6}, "transition": {0, mtIPv6}}[mode]
			var r3 isisSRv6Node
			eventually(t, 20*time.Second, "r3's SIDs at r1", func() bool {
				for _, x := range r[0].s.SRv6Status() {
					if r3 = x; x.Name == "r3" && len(x.Adj) == 2 && len(x.Locators) == len(mts) {
						return true
					}
				}
				return false
			})
			for _, l := range r3.Locators {
				if !slices.Contains(mts, l.MT) || len(l.SIDs) != 1 {
					t.Errorf("locator %+v", l)
				}
			}
			// which TLV each SID is in: the second topology's may come with a later LSP
			want := map[uint8]int{}
			for _, mt := range mts {
				want[map[uint16]uint8{0: tlvExtISReach, mtIPv6: tlvMTISReach}[mt]] = 2
			}
			var why string
			defer func() {
				if t.Failed() {
					t.Log(why)
				}
			}()
			eventually(t, 20*time.Second, "r3's LSP with its End.X SIDs in every topology", func() bool {
				r[0].s.mu.Lock()
				defer r[0].s.mu.Unlock()
				sids, lines, text := map[uint8]int{}, 0, ""
				for id, l := range r[0].s.lv[2].lsdb {
					if sysOfLSP(id) != r[2].s.sys {
						continue
					}
					x := strings.Join(r[0].s.describeLSP(l), "\n")
					text, lines = text+x+"\n", lines+strings.Count(x, "SRv6 adjacency SID")
					for _, x := range parseTLVs(l.raw[27:]) {
						if x.t == tlvExtISReach || x.t == tlvMTISReach {
							i := &isisSRv6Info{}
							i.add([]tlv{x}, r[0].s.name)
							sids[x.t] += len(i.Adj)
						}
					}
				}
				why = fmt.Sprintf("End.X SIDs per TLV: %v, want %v; %d lines\n%s", sids, want, lines, text)
				return lines == 2*len(mts) && sids[tlvExtISReach] == want[tlvExtISReach] && sids[tlvMTISReach] == want[tlvMTISReach] &&
					(mode != "on" || strings.Contains(text, "SRv6 Locator: fc00:0:3::/48 (Metric: 0, Algorithm: 0) in ipv6-unicast"))
			})
		})
	}
}

// A locator in the IPv6 topology's locator TLV alone gives a route with multi-topology.
func TestSRv6ISISLocatorOnlyMT(t *testing.T) {
	ni := &isisNodeInfo{srv6: &isisSRv6Info{Locators: []isisLocator{{Prefix: pfx("fc00:0:4::/48"), Metric: 3, MT: mtIPv6}, {Prefix: pfx("fc00:0:5::/48"), MT: 7}}}}
	s, _ := isisRig(t, "wide", 10)
	node, _ := testSRv6(t, srv6TestWant())
	s.srv6 = func() *srv6Node { return node }
	s.srv6Learn(s.lv[2], map[isisNode]*isisNodeInfo{{0, 0, 0, 0, 0, 9}: ni})
	if len(ni.prefixes) != 0 || len(ni.mt.prefixes) != 1 || ni.mt.prefixes[pfx("fc00:0:4::/48")].metric != 3 {
		t.Errorf("%+v", ni)
	}
	node.sync()
	if b := node.state().Border; !slices.Contains(b, pfx("fc00:0:5::/48")) { // still a part of the domain
		t.Errorf("border %v", b)
	}
}

// Through a graceful restart of IS-IS the neighbors have one and the same End.X SIDs, and
// the restarting router has them in its kernel before IS-IS says anything.
func TestSRv6ISISGracefulRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var r2s []*srv6Node
	started, begin := make(chan int, 2), time.Now()
	g := newGRRig(t, "", true, func(r *isisRouter) {
		for i := range r.s.cfg.Interfaces { // no hold time matters here: a machine that stops for 5 s must not end one
			r.s.cfg.Interfaces[i].HelloMultiplier = 100
		}
		host := r.s.cfg.Hostname
		r.v6("eth0", "fe80::"+host[1:])
		if host != "r2" {
			return
		}
		r.v6("eth1", "fe80::2")
		node := srv6ISISNode(t, r, "fc00:0:2::/48")
		file := fmt.Sprintf("%s/%d", dir, len(r2s))
		node.resume(file, &Config{ISIS: r.s.cfg})
		node.sync()
		n := 0
		for _, x := range node.state().SIDs {
			if x.Iface != "" && x.Installed {
				n++
			}
		}
		started <- n
		r2s = append(r2s, node)
		ctx, stop := context.WithCancel(context.Background())
		t.Cleanup(stop)
		go node.Run(ctx)
	})
	if n := <-started; n != 0 {
		t.Errorf("%d End.X SIDs without neighbors", n)
	}
	var lsps string // r2's in r1's database, for the message
	texts := func() string {
		s := g.r1.s
		s.mu.Lock()
		defer s.mu.Unlock()
		var out []string
		for _, lv := range s.lv {
			if lv == nil {
				continue
			}
			for id, l := range lv.lsdb {
				if sysOfLSP(id) == g.r2.s.sys {
					out = append(out, fmt.Sprintf("level %d %x:", lv.n, id))
					out = append(out, s.describeLSP(l)...)
				}
			}
		}
		return strings.Join(out, "\n  ")
	}
	seen := func() (out []netip.Addr) {
		for _, x := range g.r1.s.SRv6Status() {
			if x.Name == "r2" && x.Level == 1 {
				for _, e := range x.Adj {
					out = append(out, e.SID)
				}
			}
		}
		return out
	}
	eventually(t, 20*time.Second, "r2's End.X SIDs at r1", func() bool { return len(seen()) == 2 })
	was := seen()
	eventually(t, 10*time.Second, "the file for the next process", func() bool {
		b, _ := os.ReadFile(dir + "/0")
		return strings.Count(string(b), `"Key"`) == 2 && os.WriteFile(dir+"/1", b, 0o600) == nil
	})
	changed := make(chan []netip.Addr, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if now := seen(); !slices.Equal(now, was) {
				lsps = fmt.Sprintf("%v after the start of the test:\n  ", time.Since(begin)) + texts()
				changed <- now
				return
			}
		}
	}()
	r2, _ := g.restart(true)
	if n := <-started; n != 2 {
		t.Errorf("%d End.X SIDs at the start of the new process, want 2", n)
	}
	wantRoute(t, r2, "3.3.3.3/32", "10.0.23.3")
	<-done
	select {
	case now := <-changed:
		t.Errorf("r1 saw %v, before %v\n%s\nr2's restart: %+v", now, was, lsps, r2.s.Status().GR)
	default:
	}
}

// What a process leaves for the next one: the border and the SIDs of the adjacencies.
func TestSRv6Handover(t *testing.T) {
	file := t.TempDir() + "/api.sock.srv6-domain"
	conf := &Config{ISIS: &ISISConfig{NET: "49.0001.0000.0000.0002.00", SRv6Locators: []string{"A"}}}
	adj := []srv6Adj{{Iface: "eth0", Neighbor: ip("fe80::9"), Key: "000000000001"}}
	first, _ := testSRv6(t, srv6TestWant())
	first.resume(file, conf)
	first.setAdjacencies("isis", []string{"A"}, adj)
	first.setRemote("isis", []netip.Prefix{pfx("fc00:0:3::/48")})
	first.setRemote("bgp", []netip.Prefix{pfx("fc00:0:4:40::/128")})
	first.sync()
	sid := func(n *srv6Node) (a netip.Addr) {
		for _, x := range n.state().SIDs {
			if x.Iface != "" && x.Installed {
				a = x.SID
			}
		}
		return a
	}
	was := sid(first)
	if !was.IsValid() {
		t.Fatal("no End.X SID")
	}
	first.stop(true)

	next, f := testSRv6(t, srv6TestWant())
	now := time.Now()
	next.now = func() time.Time { return now }
	next.resume(file, conf)
	next.sync()
	if sid(next) != was {
		t.Errorf("End.X %v, was %v", sid(next), was)
	}
	for _, p := range []string{"fc00:0:3::/48", "fc00:0:4:40::"} {
		if !strings.Contains(f.guard, p) {
			t.Errorf("%s is not behind the border:\n%s", p, f.guard)
		}
	}
	next.setRemote("isis", nil) // IS-IS starts to learn: nothing is taken away yet
	next.sync()
	if !strings.Contains(f.guard, "fc00:0:3::/48") {
		t.Error("the border opened during the restart")
	}
	now = now.Add(srv6RestartHold + time.Second)
	next.sync()
	if strings.Contains(f.guard, "fc00:0:3::/48") {
		t.Error("the old locators stay for ever")
	}
	// another locator in IS-IS: its adjacencies come from IS-IS alone
	next.setRemote("isis", []netip.Prefix{pfx("fc00:0:3::/48")})
	next.saveHandover()
	other, f := testSRv6(t, srv6TestWant())
	other.resume(file, &Config{ISIS: &ISISConfig{NET: "49", SRv6Locators: []string{"U"}}})
	other.sync()
	if sid(other).IsValid() || !strings.Contains(f.guard, "fc00:0:3::/48") {
		t.Errorf("%v\n%s", sid(other), f.guard)
	}
	other.stop(false)
	if _, err := os.Stat(file); err == nil {
		t.Error("a full stop leaves the file")
	}
}

// Segment routing with MPLS and with IPv6 in one IS-IS: one Router Capability TLV that
// names the algorithms once, the SIDs of both in one neighbor entry, labels and locators
// at the other router. Turning SRv6 off leaves the labels.
func TestSRv6ISISBesideMPLS(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	locs := []string{"fc00:0:1::/48", "fc00:0:2::/48"}
	loops := []string{"192.0.2.1/32", "192.0.2.2/32"}
	var rs [2]*isisRouter
	var nodes [2]*srv6Node
	var net srTestNet
	for i := range rs {
		cfg := isisCfg([]string{"r1", "r2"}[i], []string{"0001", "0002"}[i], "", loopIf("lo"), fastIf("eth0"))
		cfg.SRv6Locators = []string{"A"}
		cfg.FlexAlgos = []FlexAlgoConfig{{Algorithm: 128, Advertise: i == 1}} // flexalgo_isis.go
		cfg.Interfaces[1].TEMetric = 7
		cfg.TE = &TEIGPConfig{Levels: []int{2}} // te_isis.go
		addr := []string{"10.0.12.1/24", "10.0.12.2/24"}[i]
		rs[i] = n.router(cfg, isisIf{"lo", "", loops[i]}, isisIf{"eth0", "l12", addr})
		net = append(net, n.srOn(rs[i], srLoopMap(map[string]uint32{loops[i]: uint32(i + 1)}), loops[i], addr))
		s := rs[i].s
		s.te = labTE("eth0")
		tc := *s.te.conf
		tc.RID = map[string]netip.Addr{"isis": pfx(loops[i]).Addr()}
		s.te.configure(time.Now(), &tc)
		s.te.step(time.Now())()
		s.teAttach()
		nodes[i] = srv6ISISNode(t, rs[i], locs[i])
		go nodes[i].Run(n.ctx)
		inner, ll := rs[i].s.resolve, ip([]string{"fe80::1", "fe80::2"}[i])
		rs[i].s.resolve = func(name, addr string) (*ifaceInfo, error) {
			x, err := inner(name, addr)
			if err != nil {
				return nil, err
			}
			c := *x
			c.LL = ll
			return &c, nil
		}
	}
	n.start()
	net.mustForward(t, loops...)
	wantRoute(t, rs[0], locs[1], "")
	wantRoute(t, rs[1], locs[0], "")
	var last string
	defer func() {
		if t.Failed() {
			t.Log(last)
		}
	}()
	eventually(t, 20*time.Second, "SIDs of both data planes in r2's own LSP", func() bool {
		s := rs[1].s
		s.mu.Lock()
		defer s.mu.Unlock()
		caps, nbr := 0, false
		var algos [][]byte
		seen := map[byte]int{}
		fixed, items := s.ownTLVs(s.lv[2])
		for _, b := range append(fixed, items...) {
			for _, t := range parseTLVs(b) {
				switch t.t {
				case tlvRouterCap:
					caps++
					for _, x := range parseTLVs(t.v[5:]) {
						seen[x.t]++
						if x.t == isisSubSRAlgo {
							algos = append(algos, x.v)
						}
					}
				case tlvExtISReach:
					adj, endX, attrs, te := false, false, false, 0
					for _, x := range parseTLVs(t.v[11 : 11+int(t.v[10])]) {
						adj = adj || x.t == isisSubAdjSID
						endX = endX || x.t == nbrSubEndX
						attrs = attrs || x.t == isisSubASLA
						if x.t == isisSubTELocal || x.t == isisSubTERes || x.t == isisSubTEFree {
							te++ // each once
						}
					}
					nbr = nbr || adj && endX && attrs && te == 3
				}
			}
		}
		last = fmt.Sprintf("%d capability TLVs with %v, algorithms %v, both SIDs and the link attributes of flexible algorithms and tunnels in one entry: %v", caps, seen, algos, nbr)
		return caps == 1 && len(algos) == 1 && slices.Equal(algos[0], []byte{0, 128}) && seen[capSubSRv6] == 1 && seen[isisSubSRCap] == 1 && seen[isisSubFAD] == 1 && nbr
	})
	nodes[1].configure(srv6Want{})
	eventually(t, 20*time.Second, "r2's locator to go at r1", func() bool {
		_, ok := rs[0].route(locs[1])
		return !ok
	})
	net.mustForward(t, loops...)
}

func TestSRv6BesideMPLSConfig(t *testing.T) {
	const text = `hostname r1
router-id 192.0.2.1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ipv6 address 2001:db8::1/128
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4
   192.0.2.1/32 index 1 range 1
segment-routing srv6
 encapsulation source-address 2001:db8::1
 locators
  locator MAIN
   prefix fc00:0:1::/48
router isis
 net 49.0001.0000.0000.0001.00
 segment-routing mpls
 segment-routing srv6 locator MAIN
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.srMPLS() == nil || c.SRv6 == nil || !c.ISIS.SR.on() || !slices.Equal(c.ISIS.SRv6Locators, []string{"MAIN"}) {
		t.Fatalf("one of them is missing: %+v %+v %+v", c.SegmentRouting, c.SRv6, c.ISIS)
	}
	saved := renderIOS(c)
	again, err := parseIOS(saved)
	if err != nil || !jsonEqual(c, again) {
		t.Errorf("not the same after saving: %v\n%s", err, saved)
	}
	for _, off := range []string{"mpls", "srv6"} {
		g := newModelRig(t, text)
		g.mustApply(t, "no segment-routing "+off, "end")
		c := g.r.config()
		if (c.srMPLS() != nil) != (off == "srv6") || (c.SRv6 != nil) != (off == "mpls") {
			t.Errorf("no segment-routing %s: mpls %v, srv6 %v", off, c.srMPLS() != nil, c.SRv6 != nil)
		}
	}
}
