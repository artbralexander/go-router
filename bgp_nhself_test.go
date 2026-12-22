package main

import (
	"strings"
	"testing"
)

// nhSelfRig is a route reflector (AS 65000) with an eBGP neighbor and two route
// reflector clients, one of which (dst) gets cfg.
func nhSelfRig(t *testing.T, cfg NeighborConfig) (b *BGP, ebgp, src, dst *session) {
	t.Helper()
	b, _, _ = policyBGP(t, nil, NeighborConfig{})
	b.routerID = ip("192.0.2.1")
	all := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	ebgp = &session{peer: &Peer{addr: ip("203.0.113.2"), cfg: NeighborConfig{RemoteAS: 65002}}, remoteID: ip("203.0.113.2"),
		local4: ip("203.0.113.1"), families: all, adjOut: map[nlri]struct{}{}}
	src = &session{peer: &Peer{addr: ip("198.51.100.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000, RRClient: true}},
		remoteID: ip("198.51.100.2"), local4: ip("198.51.100.1"), families: all, adjOut: map[nlri]struct{}{}}
	cfg.RemoteAS, cfg.RRClient = 65000, true
	dst = &session{peer: &Peer{addr: ip("198.51.100.6"), ibgp: true, cfg: cfg}, remoteID: ip("198.51.100.6"),
		local4: ip("198.51.100.5"), families: all, adjOut: map[nlri]struct{}{}}
	return
}

// next-hop-self rewrites eBGP-learned and local routes, but a reflected iBGP route
// keeps its client's next hop unless "all" (FRR "force") is given, as on IOS and FRR.
func TestNextHopSelfReflectedRoutes(t *testing.T) {
	learned := func(s *session, nh string) *bgpPath {
		a := &pathAttrs{Origin: originIGP, NextHop: ip(nh), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
		if s.peer.ibgp {
			a.ASPath, a.LocalPref, a.HasLocalPref = nil, 100, true
		}
		return &bgpPath{NLRI: prefixNLRI(pfx("192.0.2.128/25")), Attrs: a, src: s}
	}
	for _, tc := range []struct {
		name                    string
		cfg                     NeighborConfig
		ebgpNH, reflNH, localNH string
	}{
		{"no next-hop-self", NeighborConfig{}, "203.0.113.2", "198.51.100.2", "198.51.100.5"},
		{"next-hop-self", NeighborConfig{NextHopSelf: true}, "198.51.100.5", "198.51.100.2", "198.51.100.5"},
		{"next-hop-self all", NeighborConfig{NextHopSelf: true, NextHopSelfAll: true}, "198.51.100.5", "198.51.100.5", "198.51.100.5"},
		{"all without the plain flag (JSON)", NeighborConfig{NextHopSelfAll: true}, "198.51.100.5", "198.51.100.5", "198.51.100.5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, ebgp, src, dst := nhSelfRig(t, tc.cfg)
			if a := b.exportAttrs(dst, learned(ebgp, "203.0.113.2")); a == nil || a.NextHop != ip(tc.ebgpNH) {
				t.Errorf("eBGP-learned route: %+v, want next hop %s", a, tc.ebgpNH)
			}
			a := b.exportAttrs(dst, learned(src, "198.51.100.2"))
			if a == nil || a.NextHop != ip(tc.reflNH) {
				t.Errorf("reflected route: %+v, want next hop %s", a, tc.reflNH)
			} else if a.OriginatorID != ip("198.51.100.2") || len(a.ClusterList) != 1 {
				t.Errorf("reflected route lost its reflection attributes: %+v", a)
			}
			local := &bgpPath{NLRI: prefixNLRI(pfx("198.51.100.128/25")), Attrs: &pathAttrs{Origin: originIGP}}
			if a := b.exportAttrs(dst, local); a == nil || a.NextHop != ip(tc.localNH) {
				t.Errorf("local route: %+v, want next hop %s", a, tc.localNH)
			}
		})
	}
}

func TestNextHopSelfAllIOS(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"next-hop-self", "next-hop-self"},
		{"next-hop-self all", "next-hop-self all"},
		{"next-hop-self force", "next-hop-self all"},
	} {
		for _, af := range []bool{false, true} {
			text := "router-id 192.0.2.1\nrouter bgp 65000\n neighbor 198.51.100.6 remote-as 65000\n neighbor 198.51.100.6 " + tc.line + "\n"
			if af {
				text = "router-id 192.0.2.1\nrouter bgp 65000\n neighbor 198.51.100.6 remote-as 65000\n address-family ipv4 unicast\n  neighbor 198.51.100.6 " + tc.line + "\n exit-address-family\n"
			}
			c, err := parseIOS(text)
			if err != nil {
				t.Fatalf("%q: %v", tc.line, err)
			}
			n := c.BGP.Neighbors[0]
			if !n.NextHopSelf || n.NextHopSelfAll != (tc.want != "next-hop-self") {
				t.Fatalf("%q: %+v", tc.line, n)
			}
			out := renderIOS(c)
			if !strings.Contains(out, " neighbor 198.51.100.6 "+tc.want+"\n") {
				t.Fatalf("%q renders as:\n%s", tc.line, out)
			}
			c2, err := parseIOS(out)
			if err != nil || !jsonEqual(c, c2) {
				t.Fatalf("%q does not round-trip: %v", tc.line, err)
			}
		}
	}
	// the plain form after "all" replaces it, as on IOS
	c, err := parseIOS("router-id 192.0.2.1\nrouter bgp 65000\n neighbor 198.51.100.6 remote-as 65000\n neighbor 198.51.100.6 next-hop-self all\n neighbor 198.51.100.6 next-hop-self\n")
	if err != nil || c.BGP.Neighbors[0].NextHopSelfAll {
		t.Fatalf("plain next-hop-self must clear all: %v %+v", err, c.BGP.Neighbors[0])
	}
}

// Old configurations: next-hop-self keeps loading as plain next-hop-self.
func TestNextHopSelfOldJSON(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"192.0.2.1","bgp":{"asn":65000,"neighbors":[{"address":"198.51.100.6","remote_as":65000,"next_hop_self":true}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if n := c.BGP.Neighbors[0]; !n.NextHopSelf || n.NextHopSelfAll {
		t.Fatalf("%+v", n)
	}
}

// Adding or changing next-hop-self (and the other outbound-only settings) sends
// the routes again; it neither resets the session nor asks for a route refresh.
func TestNextHopSelfChangeIsSoft(t *testing.T) {
	b, se, si := softBGP(t, nil, NeighborConfig{})
	si.peer.cfg.RRClient = true
	b.cfg.Neighbors[1].RRClient = true
	b.routerID = ip("192.0.2.1")
	b.mu.Lock()
	b.importPath(se, prefixNLRI(pfx("192.0.2.128/25")), 0, &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	b.mu.Unlock()
	queued(si)

	steps := []struct {
		name string
		set  func(n *NeighborConfig)
		nh   string // next hop of the route resent to si, "" for nothing sent
	}{
		{"next-hop-self", func(n *NeighborConfig) { n.NextHopSelf = true }, "10.0.1.1"},
		{"next-hop-self all", func(n *NeighborConfig) { n.NextHopSelfAll = true }, ""}, // eBGP route: same next hop
		{"remove-private-as all", func(n *NeighborConfig) { n.RemovePrivateAS = "all" }, ""},
		{"as-override", func(n *NeighborConfig) { n.ASOverride = true }, ""},
		{"no next-hop-self", func(n *NeighborConfig) { n.NextHopSelf, n.NextHopSelfAll = false, false }, "10.0.0.2"},
	}
	for _, st := range steps {
		cfg := *b.cfg
		cfg.Neighbors = append([]NeighborConfig(nil), b.cfg.Neighbors...)
		st.set(&cfg.Neighbors[1])
		peer := b.peers[si.peer.addr]
		if err := b.reconfigure(&cfg, b.pol, false); err != nil {
			t.Fatal(err)
		}
		if b.peers[si.peer.addr] != peer || peer.est != si {
			t.Fatalf("%s: the session was reset", st.name)
		}
		if _, ok := b.sessions[si]; !ok {
			t.Fatalf("%s: the session was removed", st.name)
		}
		types, bodies := queued(si)
		for _, ty := range types {
			if ty != bgpUpdate {
				t.Fatalf("%s: only UPDATEs expected (no route refresh, no NOTIFICATION): %v", st.name, types)
			}
		}
		if st.nh == "" {
			continue
		}
		if len(bodies) != 1 {
			t.Fatalf("%s: want one UPDATE, got %v", st.name, types)
		}
		u, err := decodeUpdate(bodies[0], si.as4)
		if err != nil || u.Attrs == nil || u.Attrs.NextHop != ip(st.nh) {
			t.Fatalf("%s: resent route %v %+v, want next hop %s", st.name, err, u, st.nh)
		}
	}
	if !si.peer.cfg.ASOverride || si.peer.cfg.RemovePrivateAS != "all" {
		t.Fatalf("running neighbor configuration not updated: %+v", si.peer.cfg)
	}
}

// The outbound-only settings are cleared by neighborPolicy, so the reconciler
// takes the soft path for them; inbound and session settings still differ.
func TestNeighborPolicyOutboundOnly(t *testing.T) {
	base := NeighborConfig{Address: "198.51.100.6", RemoteAS: 65000}
	for _, f := range []func(n *NeighborConfig){
		func(n *NeighborConfig) { n.NextHopSelf = true },
		func(n *NeighborConfig) { n.NextHopSelfAll = true },
		func(n *NeighborConfig) { n.NextHopUnchanged = true },
		func(n *NeighborConfig) { n.ASOverride = true },
		func(n *NeighborConfig) { n.RemovePrivateAS = "replace" },
	} {
		m := base
		f(&m)
		if !jsonEqual(neighborPolicy(base), neighborPolicy(m)) {
			t.Errorf("%+v resets the session", m)
		}
	}
	m := base
	m.HoldTime = 30
	if jsonEqual(neighborPolicy(base), neighborPolicy(m)) {
		t.Error("a session setting must still reset the session")
	}
}
