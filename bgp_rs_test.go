package main

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBGPOpenASCheck(t *testing.T) {
	c := &BGPConfig{ASN: 65001, ConfedID: 100, ConfedPeers: []uint32{65002}}
	for _, x := range []struct {
		want, got uint32
		ok        bool
	}{
		{65010, 65010, true},
		{65010, 65011, false},
		{0, 65010, true},  // external: any other AS
		{0, 65001, false}, // external: never our own AS
		{0, 65002, false}, // nor a confederation member
		{0, 100, false},   // nor the confederation identifier
		{0, 0, false},
	} {
		if got := openASOK(c, x.want, x.got); got != x.ok {
			t.Errorf("want %d, OPEN %d: ok %v", x.want, x.got, got)
		}
	}
}

func TestBGPRemoteASResolve(t *testing.T) {
	bg := &BGPConfig{ASN: 65001, PeerGroups: map[string]NeighborConfig{
		"EXT": {RemoteASType: "external", RouteServer: true},
		"NUM": {RemoteAS: 65020},
	}}
	if n := bg.effective(NeighborConfig{Address: "10.0.0.1", RemoteASType: "internal"}); n.RemoteAS != 65001 {
		t.Errorf("internal: %+v", n)
	}
	if n := bg.effective(NeighborConfig{Address: "10.0.0.2", PeerGroup: "EXT"}); n.RemoteAS != 0 || n.RemoteASType != "external" || !n.RouteServer {
		t.Errorf("external from the group: %+v", n)
	}
	// the neighbor's own remote-as wins over the group's, in either form
	if n := bg.effective(NeighborConfig{Address: "10.0.0.3", PeerGroup: "EXT", RemoteAS: 65030}); n.RemoteAS != 65030 || n.RemoteASType != "" {
		t.Errorf("number over group external: %+v", n)
	}
	if n := bg.effective(NeighborConfig{Address: "10.0.0.4", PeerGroup: "NUM", RemoteASType: "external"}); n.RemoteAS != 0 || n.RemoteASType != "external" {
		t.Errorf("external over group number: %+v", n)
	}
}

func TestBGPRemoteASValidation(t *testing.T) {
	base := func(n NeighborConfig) *Config {
		n.Address = "10.0.0.2"
		return &Config{BGP: &BGPConfig{ASN: 65001, Neighbors: []NeighborConfig{n}}}
	}
	for _, x := range []struct {
		n   NeighborConfig
		err string
	}{
		{NeighborConfig{RemoteASType: "external"}, ""},
		{NeighborConfig{RemoteASType: "internal", RRClient: true}, ""},
		{NeighborConfig{RemoteASType: "external", RouteServerClient: true}, ""},
		{NeighborConfig{RemoteAS: 65002, RouteServer: true}, ""},
		{NeighborConfig{RemoteASType: "outside"}, "must be external or internal"},
		{NeighborConfig{RemoteAS: 65002, RemoteASType: "external"}, "mutually exclusive"},
		{NeighborConfig{RemoteASType: "external", RRClient: true}, "needs an iBGP neighbor"},
		{NeighborConfig{RemoteASType: "internal", RouteServerClient: true}, "need an eBGP neighbor"},
		{NeighborConfig{RemoteAS: 65002, RouteServer: true, RouteServerClient: true}, "both"},
	} {
		err := base(x.n).validateBGP()
		if x.err == "" && err != nil || x.err != "" && (err == nil || !strings.Contains(err.Error(), x.err)) {
			t.Errorf("%+v: %v, want %q", x.n, err, x.err)
		}
	}
	c := &Config{BGP: &BGPConfig{ASN: 65001, PeerGroups: map[string]NeighborConfig{"SITES": {RemoteASType: "external"}},
		ListenRanges: []ListenRange{{Prefix: "10.255.0.0/16", PeerGroup: "SITES"}}}}
	if err := c.validateBGP(); err != nil {
		t.Errorf("listen range with an external group: %v", err)
	}
}

func TestBGPEnforceFirstAS(t *testing.T) {
	n := prefixNLRI(pfx("10.9.0.0/16"))
	path := func(as ...uint32) *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, as}}}
	}
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.addPath(se, n, path(65099, 65002), nil)
	if b.dests[n] != nil {
		t.Fatal("eBGP path whose first AS is not the neighbor's was accepted")
	}
	b.addPath(se, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2")}, nil)
	if b.dests[n] != nil {
		t.Fatal("empty AS path from an eBGP neighbor was accepted")
	}
	b.addPath(se, n, path(65002, 65099), nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Fatal("good path rejected")
	}
	// the bad update replaces the good one: treat as withdraw
	b.addPath(se, n, path(65099), nil)
	if d := b.dests[n]; d != nil && d.best != nil {
		t.Fatal("bad update did not withdraw the earlier path")
	}
	// iBGP paths carry no first AS of the neighbor
	b.addPath(si, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Fatal("iBGP path rejected")
	}

	// a transparent route server passes on the originator's AS first
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{RouteServer: true})
	b.addPath(se, n, path(65099), nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Fatal("path through a route server rejected")
	}

	// "remote-as external" checks against the AS learned from the OPEN
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	se.peer.cfg.RemoteAS, se.peer.cfg.RemoteASType = 0, "external"
	se.peer.learnedAS.Store(65050)
	b.addPath(se, n, path(65002), nil)
	if b.dests[n] != nil {
		t.Fatal("first AS checked against the wrong AS")
	}
	b.addPath(se, n, path(65050), nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Fatal("path from the learned AS rejected")
	}
}

func TestBGPRouteServerClientExport(t *testing.T) {
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	mk := func(addr string, as uint32, cfg NeighborConfig) *session {
		cfg.RemoteAS = as
		return &session{peer: &Peer{addr: ip(addr), cfg: cfg}, local4: ip("10.0.9.1"), families: se.families, adjOut: map[nlri]struct{}{}}
	}
	client := mk("10.0.9.2", 65003, NeighborConfig{RouteServerClient: true})
	plain := mk("10.0.9.3", 65004, NeighborConfig{})
	n := prefixNLRI(pfx("10.8.0.0/16"))
	b.addPath(se, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}},
		MED: 30, HasMED: true, Communities: []uint32{65002<<16 | 7}}, nil)
	best := b.dests[n].best

	a := b.exportAttrs(client, best)
	if a == nil || a.asPathString() != "65002" || a.NextHop != ip("10.0.0.2") || !a.HasMED || a.MED != 30 ||
		communitiesString(a.Communities) != "65002:7" {
		t.Fatalf("to a route-server client: %+v", a)
	}
	a = b.exportAttrs(plain, best)
	if a == nil || a.asPathString() != "65000 65002" || a.NextHop != ip("10.0.9.1") || a.HasMED {
		t.Fatalf("to a normal eBGP neighbor: %+v", a)
	}
	// next-hop-self still applies on request; our own routes carry our AS
	client.peer.cfg.NextHopSelf = true
	if a = b.exportAttrs(client, best); a == nil || a.NextHop != ip("10.0.9.1") {
		t.Fatalf("next-hop-self toward a client: %+v", a)
	}
	l := &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP, NextHop: ip("10.0.9.1")}, learned: time.Now()}
	if a = b.exportAttrs(client, l); a == nil || a.asPathString() != "65000" {
		t.Fatalf("local route to a client: %+v", a)
	}
	// a path that holds the client's own AS is not sent to it
	b.addPath(se, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002, 65003}}}}, nil)
	if a = b.exportAttrs(client, b.dests[n].best); a != nil {
		t.Fatalf("loop toward the client: %+v", a)
	}
}

func TestBGPRemoteASExternalLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := newMainRIB(nil), newMainRIB(nil)
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteASType: "external", Port: pb, LocalAddress: "127.0.0.1"}}}, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks:  []string{"10.20.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	waitFor(t, 10*time.Second, "route over a remote-as external session", func() bool { return selected(ribA, "10.20.0.0/16") != nil })
	if st := a.NeighborStatus(); len(st) != 1 || st[0].RemoteAS != 65002 || st[0].Type != "ebgp" {
		t.Fatalf("status %+v", st)
	}
}

func TestBGPRouteServerVRFRoundTrip(t *testing.T) {
	const base = "router-id 10.0.0.1\nvrf definition RED\n rd 65010:1\nrouter bgp 65010\n address-family ipv4 vrf RED\n  neighbor 10.0.0.2 remote-as "
	for _, tc := range []struct{ as, role, wantErr string }{
		{"65020", "route-server-client", ""},
		{"external", "route-server", ""},
		{"external", "route-server-client", ""},
		{"internal", "route-reflector-client", ""},
		{"internal", "route-server", "need an eBGP"},
		{"65010", "route-server-client", "need an eBGP"},
		{"external", "route-reflector-client", "needs an iBGP"},
	} {
		t.Run(tc.as+"-"+tc.role, func(t *testing.T) {
			c, err := parseIOS(base + tc.as + "\n  neighbor 10.0.0.2 " + tc.role + "\n")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want %s, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := renderIOS(c)
			again, err := parseIOS(out)
			if err != nil || !strings.Contains(out, "remote-as "+tc.as+"\n") || !strings.Contains(out, "neighbor 10.0.0.2 "+tc.role+"\n") || renderIOS(again) != out {
				t.Fatalf("round trip: %v\n%s", err, out)
			}
		})
	}
}

func TestBGPListenRangePeerRoles(t *testing.T) {
	for _, tc := range []struct{ as, role, want string }{
		{"internal", "route-server-client", "need an eBGP"},
		{"65010", "route-server", "need an eBGP"},
		{"external", "route-reflector-client", "needs an iBGP"},
	} {
		_, err := parseIOS("router-id 10.0.0.1\nrouter bgp 65010\n bgp listen range 10.0.0.0/24 peer-group SITES\n neighbor SITES peer-group\n neighbor SITES remote-as " + tc.as + "\n neighbor SITES " + tc.role + "\n")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %s: %v", tc.as, tc.role, err)
		}
	}
}

func TestBGPRouteServerIOSRoundTrip(t *testing.T) {
	txt := `router-id 10.255.0.1
router bgp 65010
 bgp listen range 10.255.0.0/16 peer-group SITES
 neighbor SITES peer-group
 neighbor SITES remote-as external
 neighbor SITES route-server-client
 neighbor 10.255.1.1 remote-as external
 neighbor 10.255.1.1 route-server
 neighbor 10.255.1.2 remote-as internal
 neighbor 10.255.1.3 peer-group SITES
 neighbor 10.255.1.3 remote-as 65020
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	if g := c.BGP.PeerGroups["SITES"]; g.RemoteASType != "external" || !g.RouteServerClient {
		t.Fatalf("group %+v", g)
	}
	ns := c.BGP.Neighbors
	if len(ns) != 3 || ns[0].RemoteASType != "external" || !ns[0].RouteServer || ns[1].RemoteASType != "internal" ||
		ns[2].RemoteAS != 65020 || ns[2].RemoteASType != "" {
		t.Fatalf("neighbors %+v", ns)
	}
	out := renderIOS(c)
	for _, l := range []string{" neighbor SITES remote-as external", " neighbor SITES route-server-client",
		" neighbor 10.255.1.1 route-server", " neighbor 10.255.1.2 remote-as internal"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("render lacks %q:\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("re-parse: %v\n%s", err, out)
	}
	if out2 := renderIOS(c2); out2 != out {
		t.Fatalf("round trip differs:\n%s\n---\n%s", out, out2)
	}
	// a later remote-as replaces the earlier form
	c, err = parseIOS("router-id 1.1.1.1\nrouter bgp 65010\n neighbor 10.0.0.1 remote-as external\n neighbor 10.0.0.1 remote-as 65030\n")
	if err != nil || c.BGP.Neighbors[0].RemoteAS != 65030 || c.BGP.Neighbors[0].RemoteASType != "" {
		t.Fatalf("replace: %v %+v", err, c)
	}
}
