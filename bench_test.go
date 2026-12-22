package main

import (
	"fmt"
	"net/netip"
	"testing"
)

// Benchmarks of the control plane's hot paths, with allocations. They measure this
// machine and this build: use them to compare a change with what was there before
// (bash lab/test.sh bench saves the numbers; docs/operations.md says how to compare), not
// as a statement about a router's capacity. Nothing here forwards a packet.

func benchPrefix(i int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(11 + i>>16), byte(i >> 8), byte(i), 0}), 24)
}

func benchBGP(b *testing.B, pc *PolicyConfig, in NeighborConfig) (*BGP, []*session) {
	pol, err := compilePolicy(pc, 65000)
	if err != nil {
		b.Fatal(err)
	}
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	testConnected(m, "10.0.0.0/8")
	g := &BGP{cfg: &BGPConfig{ASN: 65000}, mrib: m, dests: map[nlri]*bgpDest{}, sessions: map[*session]struct{}{}, pol: pol, log: discardLogger()}
	all := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	var peers []*session
	for i := 0; i < 4; i++ {
		c := in
		c.RemoteAS = uint32(65002 + i)
		peers = append(peers, &session{peer: &Peer{addr: netip.AddrFrom4([4]byte{10, 0, byte(i), 2}), cfg: c},
			local4: netip.AddrFrom4([4]byte{10, 0, byte(i), 1}), families: all, adjOut: map[nlri]struct{}{}})
	}
	return g, peers
}

func benchAttrs(peer, n int) *pathAttrs {
	path := []uint32{uint32(65002 + peer)}
	for j := 0; j < n%4; j++ {
		path = append(path, uint32(64600+j))
	}
	return &pathAttrs{Origin: originIGP, NextHop: netip.AddrFrom4([4]byte{10, 0, byte(peer), 2}),
		ASPath: []asSegment{{asSequence, path}}, Communities: []uint32{65002<<16 | uint32(n%7)}}
}

// BenchmarkBGPInsertWithdraw: a route learned from one peer and withdrawn again, in a
// table that already holds 20,000 prefixes.
func BenchmarkBGPInsertWithdraw(b *testing.B) {
	g, peers := benchBGP(b, nil, NeighborConfig{})
	for i := 0; i < 20000; i++ {
		g.addPath(peers[0], prefixNLRI(benchPrefix(i)), benchAttrs(0, i), nil)
	}
	a := benchAttrs(1, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := prefixNLRI(benchPrefix(30000 + i%1000))
		g.addPath(peers[1], n, a, nil)
		g.withdrawPath(peers[1], n)
	}
}

// BenchmarkBGPBestPath: a prefix with four paths; one of them changes, so the best path
// is selected again.
func BenchmarkBGPBestPath(b *testing.B) {
	g, peers := benchBGP(b, nil, NeighborConfig{})
	for i := 0; i < 1000; i++ {
		for p := range peers {
			g.addPath(peers[p], prefixNLRI(benchPrefix(i)), benchAttrs(p, i+p), nil)
		}
	}
	alt := [2]*pathAttrs{benchAttrs(2, 0), benchAttrs(2, 3)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g.addPath(peers[2], prefixNLRI(benchPrefix(i%1000)), alt[i&1], nil)
	}
}

// BenchmarkBGPFullTableLoad: 100,000 prefixes from one peer into an empty table.
func BenchmarkBGPFullTableLoad(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		g, peers := benchBGP(b, nil, NeighborConfig{})
		attrs := [8]*pathAttrs{}
		for j := range attrs {
			attrs[j] = benchAttrs(0, j)
		}
		b.StartTimer()
		for j := 0; j < 100000; j++ {
			g.addPath(peers[0], prefixNLRI(benchPrefix(j)), attrs[j&7], nil)
		}
	}
}

var benchPolicy = &PolicyConfig{
	PrefixLists: map[string][]PrefixListEntry{
		"NO-DEFAULT": {{Seq: 5, Action: "deny", Prefix: "0.0.0.0/0"}, {Seq: 10, Action: "permit", Prefix: "0.0.0.0/0", LE: 32}},
		"CUSTOMERS":  {{Seq: 5, Action: "permit", Prefix: "11.0.0.0/8", LE: 24}, {Seq: 10, Action: "permit", Prefix: "12.0.0.0/8", LE: 24}},
	},
	RouteMaps: map[string][]RouteMapEntry{"IN": {
		{Seq: 10, Action: "deny", Match: RouteMapMatch{Origin: "incomplete"}},
		{Seq: 20, Action: "permit", Match: RouteMapMatch{PrefixList: "CUSTOMERS"}, Set: RouteMapSet{LocalPref: u32(200), Community: []string{"65000:100"}, CommunityAdditive: true}},
		{Seq: 30, Action: "permit", Set: RouteMapSet{Weight: u32(100)}},
	}},
}

// BenchmarkBGPImportWithRouteMap: the same insert and withdraw as above, through an
// inbound prefix-list and a three-entry route-map.
func BenchmarkBGPImportWithRouteMap(b *testing.B) {
	g, peers := benchBGP(b, benchPolicy, NeighborConfig{RouteMapIn: "IN", PrefixListIn: "NO-DEFAULT"})
	a := benchAttrs(1, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := prefixNLRI(benchPrefix(i % 4096))
		g.addPath(peers[1], n, a, nil)
		g.withdrawPath(peers[1], n)
	}
}

// BenchmarkRouteMapApply: the route-map alone.
func BenchmarkRouteMapApply(b *testing.B) {
	pol, err := compilePolicy(benchPolicy, 65000)
	if err != nil {
		b.Fatal(err)
	}
	a := benchAttrs(1, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := *a
		pol.Apply("IN", &polRoute{n: prefixNLRI(benchPrefix(i % 4096)), a: &c, peer: a.NextHop})
	}
}

// BenchmarkRIBSetDelete: a route of one protocol into the main RIB (50,000 routes
// there already) and out again, with the FIB call that follows.
func BenchmarkRIBSetDelete(b *testing.B) {
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	testConnected(m, "10.0.0.0/8")
	nh := netip.MustParseAddr("10.0.0.2")
	for i := 0; i < 50000; i++ {
		m.Set(&Route{Prefix: benchPrefix(i), NextHop: nh, Proto: "bgp", Distance: 20})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := benchPrefix(60000 + i%1000)
		m.Set(&Route{Prefix: p, NextHop: nh, Proto: "ospf", Distance: 110})
		m.Delete("ospf", p)
	}
}

// BenchmarkRIBPreferenceChange: a prefix two protocols have a route for; the better
// one comes and goes, so the installed route changes both times.
func BenchmarkRIBPreferenceChange(b *testing.B) {
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	testConnected(m, "10.0.0.0/8")
	nh, nh2 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	for i := 0; i < 1000; i++ {
		m.Set(&Route{Prefix: benchPrefix(i), NextHop: nh, Proto: "ospf", Distance: 110})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := benchPrefix(i % 1000)
		m.Set(&Route{Prefix: p, NextHop: nh2, Proto: "bgp", Distance: 20})
		m.Delete("bgp", p)
	}
}

// benchConfig is a router with n neighbors, n prefix-list entries, n static routes.
func benchConfig(n int) string {
	text := "hostname big\nrouter-id 10.255.0.1\nip routing\nipv6 unicast-routing\ninterface eth0\n ip address 10.0.0.1 255.255.0.0\n!\n"
	for i := 0; i < n; i++ {
		text += fmt.Sprintf("ip prefix-list PL%d seq %d permit 11.%d.%d.0/24 le 32\n", i%20, 5+i*5, i>>8, i&255)
		text += fmt.Sprintf("ip route 12.%d.%d.0/24 10.0.1.%d\n", i>>8, i&255, 1+i%200)
	}
	for i := 0; i < 20; i++ {
		text += fmt.Sprintf("route-map RM%d permit 10\n match ip address prefix-list PL%d\n set local-preference %d\n!\n", i, i, 100+i)
	}
	text += "router bgp 65000\n"
	for i := 0; i < n; i++ {
		text += fmt.Sprintf(" neighbor 10.0.%d.%d remote-as %d\n", 2+i>>7, 1+i&127, 65001+i)
	}
	text += " address-family ipv4 unicast\n"
	for i := 0; i < n; i++ {
		text += fmt.Sprintf("  neighbor 10.0.%d.%d activate\n  neighbor 10.0.%d.%d route-map RM%d in\n", 2+i>>7, 1+i&127, 2+i>>7, 1+i&127, i%20)
	}
	return text + " exit-address-family\n!\n"
}

// BenchmarkConfigParse: a 500-neighbor configuration from IOS text to a validated model.
func BenchmarkConfigParse(b *testing.B) {
	text := benchConfig(500)
	if _, err := parseIOS(text); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := parseIOS(text); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkConfigRender: the same model back to text.
func BenchmarkConfigRender(b *testing.B) {
	c, err := parseIOS(benchConfig(500))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		renderIOS(c)
	}
}

// BenchmarkReconcileOneChange: what "one neighbor's description changed" costs in the
// reconciler of that 500-neighbor router: the comparison of every unit's configuration
// and one update. The units' own work is not in it (they are recorders here).
func BenchmarkReconcileOneChange(b *testing.B) {
	text := benchConfig(500)
	var cfgs [2]*Config
	for i := range cfgs {
		c, err := parseIOS(text + fmt.Sprintf("router bgp 65000\n neighbor 10.0.2.1 description change %d\n", i))
		if err != nil {
			b.Fatal(err)
		}
		cfgs[i] = canonicalConfig(c)
	}
	r := &Router{inventory: func() ([]ifaceView, error) { return []ifaceView{{Name: "eth0", Physical: true}}, nil }, cfg: cfgs[0], mrib: newMainRIB(nil)}
	m := newUnitModel(r)
	if _, err := r.rec.apply(nil, cfgs[0]); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.rec.apply(cfgs[i&1], cfgs[(i+1)&1]); err != nil {
			b.Fatal(err)
		}
		m.log = m.log[:0]
	}
}

// BenchmarkUpdateDecode: one UPDATE with 200 prefixes, from the wire.
func BenchmarkUpdateDecode(b *testing.B) {
	u := &bgpUpdateMsg{Attrs: benchAttrs(0, 3)}
	for i := 0; i < 200; i++ {
		u.NLRI = append(u.NLRI, benchPrefix(i))
	}
	wire := encodeUpdate(u, true)
	body := wire[19:]
	if _, err := decodeUpdate(body, true); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(wire)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := decodeUpdate(body, true); err != nil {
			b.Fatal(err)
		}
	}
}
