package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// queued drains a session's send queue, returning message types and bodies.
func queued(s *session) (types []uint8, bodies [][]byte) {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	for _, m := range s.queue {
		types = append(types, m[18])
		bodies = append(bodies, m[bgpHeaderLen:])
	}
	s.queue = nil
	return
}

// softBGP is policyBGP with registered peers, established sessions and send queues.
func softBGP(t *testing.T, pc *PolicyConfig, ebgpCfg NeighborConfig) (*BGP, *session, *session) {
	t.Helper()
	b, se, si := policyBGP(t, pc, ebgpCfg)
	b.cfg.Neighbors = []NeighborConfig{se.peer.cfg, si.peer.cfg}
	b.cfg.Neighbors[0].Address, b.cfg.Neighbors[1].Address = "10.0.0.2", "10.0.1.2"
	b.peers = map[netip.Addr]*Peer{}
	for _, s := range []*session{se, si} {
		s.peer.est = s
		s.qsig = make(chan struct{}, 1)
		s.adjIn = adjInFor(s.peer.cfg)
		b.peers[s.peer.addr] = s.peer
		b.sessions[s] = struct{}{}
	}
	b.networks, b.redist, b.netRM = map[netip.Prefix]bool{}, map[netip.Prefix]Route{}, map[netip.Prefix]string{}
	return b, se, si
}

func TestSoftReconfigInboundStored(t *testing.T) {
	permitAll := &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"IN": {{Seq: 10, Action: "permit"}}}}
	b, se, _ := softBGP(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"ONLY10": {{Seq: 5, Action: "permit", Prefix: "10.0.0.0/8", LE: 32}}},
		RouteMaps:   map[string][]RouteMapEntry{"IN": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "ONLY10"}}}},
	}, NeighborConfig{RouteMapIn: "IN", SoftReconfigIn: true})
	attrs := func() *pathAttrs {
		return &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	}
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: attrs(), NLRI: []netip.Prefix{pfx("10.1.0.0/16"), pfx("192.168.9.0/24")}})
	if _, ok := b.dests[prefixNLRI(pfx("192.168.9.0/24"))]; ok {
		t.Fatal("192.168.9.0/24 must be denied by the inbound route-map")
	}
	if len(se.adjIn) != 2 {
		t.Fatalf("Adj-RIB-In must keep denied routes too: %d", len(se.adjIn))
	}
	in, err := b.AdjRIBIn("10.0.0.2")
	if err != nil || len(in) != 2 || !in[0].Best || in[1].Best {
		t.Fatalf("received-routes %v %+v", err, in)
	}

	// new policy, soft clear in: re-evaluated from storage, nothing sent to the peer
	b.pol = mustPolicy(t, permitAll)
	queued(se)
	if err := b.ClearSoft("10.0.0.2", true, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.dests[prefixNLRI(pfx("192.168.9.0/24"))]; !ok {
		t.Fatal("soft clear in must install the newly permitted route")
	}
	if types, _ := queued(se); len(types) != 0 {
		t.Fatalf("stored soft reconfiguration must not send anything to the peer: %v", types)
	}

	// a withdrawal removes the route from the Adj-RIB-In as well
	b.handleUpdate(se, &bgpUpdateMsg{Withdrawn: []netip.Prefix{pfx("10.1.0.0/16")}})
	if _, ok := se.adjIn[prefixNLRI(pfx("10.1.0.0/16"))]; ok {
		t.Fatal("withdrawn route still stored")
	}
}

func TestSoftReconfigRouteRefresh(t *testing.T) {
	b, se, si := softBGP(t, nil, NeighborConfig{})
	if _, err := b.AdjRIBIn("10.0.0.2"); err == nil || !strings.Contains(err.Error(), "soft reconfiguration not enabled") {
		t.Fatalf("received-routes without soft-reconfiguration: %v", err)
	}
	se.refresh = true
	queued(se)
	if err := b.ClearSoft("10.0.0.2", true, false); err != nil {
		t.Fatal(err)
	}
	types, bodies := queued(se)
	if len(types) != 2 || types[0] != bgpRouteRefresh || types[1] != bgpRouteRefresh {
		t.Fatalf("expected a ROUTE-REFRESH per family, got %v", types)
	}
	if !bytes.Equal(bodies[0], []byte{0, 1, 0, 1}) || !bytes.Equal(bodies[1], []byte{0, 2, 0, 1}) {
		t.Fatalf("route refresh bodies %x", bodies)
	}
	// a peer without route refresh and without stored routes cannot be soft reset
	si.refresh = false
	if err := b.ClearSoft("10.0.1.2", true, false); err == nil || !strings.Contains(err.Error(), "hard reset") {
		t.Fatalf("expected a hard-reset error, got %v", err)
	}
	if err := b.ClearSoft("10.9.9.9", true, true); err == nil {
		t.Fatal("unknown neighbor must fail")
	}
}

func TestRouteRefreshReceived(t *testing.T) {
	b, se, _ := softBGP(t, nil, NeighborConfig{})
	b.mu.Lock()
	b.setLocal(prefixNLRI(pfx("172.16.0.0/24")), &pathAttrs{Origin: originIGP}, nil)
	b.setLocal(prefixNLRI(pfx("2001:db8:172::/64")), &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	queued(se)
	b.routeRefresh(se, []byte{0, 1, 0, 1}) // IPv4 unicast only
	types, bodies := queued(se)
	if len(types) != 2 || types[0] != bgpUpdate || types[1] != bgpUpdate {
		t.Fatalf("expected the IPv4 route and End-of-RIB, got %v", types)
	}
	u, err := decodeUpdate(bodies[0], se.as4)
	if err != nil || len(u.NLRI) != 1 || u.NLRI[0] != pfx("172.16.0.0/24") {
		t.Fatalf("refresh update %v %+v", err, u)
	}
	if eor, _ := decodeUpdate(bodies[1], se.as4); len(eor.NLRI) != 0 || len(eor.Withdrawn) != 0 {
		t.Fatal("second message must be End-of-RIB")
	}
	if got := encodeRouteRefresh(famEVPN); got[18] != bgpRouteRefresh || binary.BigEndian.Uint16(got[19:]) != 25 || got[22] != 70 {
		t.Fatalf("encodeRouteRefresh %x", got)
	}
}

func TestSoftOutWithdrawsDenied(t *testing.T) {
	b, se, _ := softBGP(t, nil, NeighborConfig{RouteMapOut: "OUT"})
	b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"OUT": {{Seq: 10, Action: "permit"}}}})
	n := prefixNLRI(pfx("172.16.0.0/24"))
	b.mu.Lock()
	b.setLocal(n, &pathAttrs{Origin: originIGP}, nil)
	b.mu.Unlock()
	if _, ok := se.adjOut[n]; !ok {
		t.Fatal("route not advertised")
	}
	out, err := b.AdjRIBOut("10.0.0.2")
	if err != nil || len(out) != 1 || out[0].ASPath != "65000" || out[0].NextHop != "10.0.0.1" {
		t.Fatalf("advertised-routes %v %+v", err, out)
	}
	b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"OUT": {{Seq: 10, Action: "deny"}}}})
	queued(se)
	if err := b.ClearSoft("*", false, true); err != nil {
		t.Fatal(err)
	}
	types, bodies := queued(se)
	if _, ok := se.adjOut[n]; ok || len(types) != 1 {
		t.Fatalf("soft out must withdraw the now denied route: %v", types)
	}
	if u, _ := decodeUpdate(bodies[0], se.as4); len(u.Withdrawn) != 1 {
		t.Fatalf("expected a withdrawal: %+v", u)
	}
}

func TestApplyPolicyLive(t *testing.T) {
	b, se, si := softBGP(t, nil, NeighborConfig{SoftReconfigIn: true})
	si.refresh = true
	b.mu.Lock()
	b.importPath(se, prefixNLRI(pfx("10.1.0.0/16")), 0, &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	se.adjIn[prefixNLRI(pfx("10.1.0.0/16"))] = adjInRoute{attrs: &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}}
	b.mu.Unlock()

	cfg := &BGPConfig{ASN: 65000, Neighbors: []NeighborConfig{
		{Address: "10.0.0.2", RemoteAS: 65002, SoftReconfigIn: true, RouteMapIn: "LP"},
		{Address: "10.0.1.2", RemoteAS: 65000, SoftReconfigIn: true},
	}}
	pol := mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"LP": {{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(300)}}}}})
	queued(si)
	b.ApplyPolicy(cfg, pol)
	if d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; d == nil || d.best.Attrs.LocalPref != 300 {
		t.Fatalf("new inbound policy not applied from stored routes: %+v", d)
	}
	if se.peer.cfg.RouteMapIn != "LP" {
		t.Fatal("neighbor configuration not updated")
	}
	// soft-reconfiguration newly enabled on the iBGP peer: route refresh, then storage
	types, _ := queued(si) // the re-evaluated route (UPDATE) and a ROUTE-REFRESH per family
	if !bytes.Contains(types, []byte{bgpRouteRefresh, bgpRouteRefresh}) || si.adjIn == nil {
		t.Fatalf("enabling soft-reconfiguration must request a refresh and start storing: %v %v", types, si.adjIn)
	}
	// disabling drops the storage
	cfg.Neighbors[0].SoftReconfigIn = false
	se.refresh = true
	b.ApplyPolicy(cfg, pol)
	if se.adjIn != nil {
		t.Fatal("disabling soft-reconfiguration must drop the stored routes")
	}
}

func TestPolicyOnlyChange(t *testing.T) {
	parse := func(s string) *Config {
		t.Helper()
		c, err := parseIOS(s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	base := "router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65002\n"
	rm := "route-map RM permit 10\n set local-preference 200\n"
	old := parse(base)
	for name, c := range map[string]struct {
		text string
		want bool
	}{
		"route-map added and applied": {base + " neighbor 10.0.0.2 route-map RM in\n" + rm, true},
		"soft-reconfiguration":        {base + " neighbor 10.0.0.2 soft-reconfiguration inbound\n", true},
		"send-community":              {base + " no neighbor 10.0.0.2 send-community large\n", true},
		"new neighbor":                {base + " neighbor 10.0.0.3 remote-as 65003\n", false},
		"hostname":                    {"hostname x\n" + base, false},
		"remote-as":                   {"router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65009\n", false},
	} {
		if got := policyOnlyChange(old, parse(c.text)); got != c.want {
			t.Errorf("%s: policyOnlyChange = %v, want %v", name, got, c.want)
		}
	}
	// a JSON configuration and its IOS rendering describe the same router
	data, err := os.ReadFile("lab/gorouter.json")
	if err != nil {
		t.Fatal(err)
	}
	lab, err := configFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if !policyOnlyChange(lab, parse(renderIOS(lab))) {
		t.Error("lab JSON config and its IOS rendering must compare equal outside policy")
	}
	if policyOnlyChange(parse("router-id 1.1.1.1\n"), parse("router-id 1.1.1.1\n")) {
		t.Error("no BGP: nothing to apply live")
	}
}

func TestIOSSoftReconfiguration(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65002\n address-family ipv4 unicast\n  neighbor 10.0.0.2 soft-reconfiguration inbound\n exit-address-family\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.BGP.Neighbors[0].SoftReconfigIn {
		t.Fatal("soft-reconfiguration inbound not parsed")
	}
	if text := renderIOS(c); !strings.Contains(text, " neighbor 10.0.0.2 soft-reconfiguration inbound\n") {
		t.Fatalf("not rendered:\n%s", text)
	}
}

func TestCLISoftClearAndAdjRIB(t *testing.T) {
	f, c, out := newFakeRouter(t)
	for cmd, want := range map[string]string{
		"clear ip bgp 10.91.1.3 soft":    "10.91.1.3 soft",
		"clear ip bgp 10.91.1.3 soft in": "10.91.1.3 in",
		"clear ip bgp * soft out":        "* out",
		"clear ip bgp 10.91.1.3 in":      "10.91.1.3 in",
		"clear ip bgp 2001:db8::2 soft":  "2001:db8::2 soft",
		"clear ip bgp 10.91.1.3":         "10.91.1.3",
	} {
		f.clears = nil
		got := cliRun(t, c, out, cmd)
		if len(f.clears) != 1 || f.clears[0] != want {
			t.Errorf("%s: posted %q, want %q (%s)", cmd, f.clears, want, got)
		}
		if strings.Contains(cmd, "soft") && !strings.Contains(got, "sessions kept") {
			t.Errorf("%s: output %q", cmd, got)
		}
	}
	got := cliRun(t, c, out, "show ip bgp neighbors 10.91.1.3 received-routes")
	wantLines(t, got, "198.51.100.0/24", "65002 65099 i", "Total number of prefixes 2")
	if strings.Contains(got, "*>") {
		t.Errorf("received-routes are pre-policy, not best paths:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp neighbors 10.91.4.3 received-routes")
	wantLines(t, got, "% Inbound soft reconfiguration not enabled")
	got = cliRun(t, c, out, "show bgp ipv4 unicast neighbors 10.91.1.3 advertised-routes")
	wantLines(t, got, "*>  172.16.0.0/24", "65001 65001 i", "Total number of prefixes 1")
}
