package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The AS-migration setup: router bgp 64500, neighbor in AS 64500 that is configured with
// remote-as 65005, and local-as 65005 no-prepend replace-as toward it.
func migrationNeighbor() NeighborConfig {
	return NeighborConfig{Address: "192.0.2.2", RemoteAS: 64500, LocalAS: 65005, LocalASNoPrepend: true, LocalASReplace: true}
}

func TestLocalASSessionKind(t *testing.T) {
	bg := &BGPConfig{ASN: 64500, ConfedID: 64999, ConfedPeers: []uint32{64501}}
	for _, c := range []struct {
		name         string
		n            NeighborConfig
		la           uint32
		ibgp, confed bool
	}{
		{"no local-as, same AS", NeighborConfig{RemoteAS: 64500}, 0, true, false},
		{"no local-as, other AS", NeighborConfig{RemoteAS: 65010}, 0, false, false},
		{"migration: remote-as is our AS", migrationNeighbor(), 65005, false, false},
		{"local-as toward an external AS", NeighborConfig{RemoteAS: 65010, LocalAS: 65005}, 65005, false, false},
		{"remote-as external", NeighborConfig{RemoteASType: "external", LocalAS: 65005}, 65005, false, false},
		// ignored, never refused: older configurations must keep booting
		{"local-as is our AS", NeighborConfig{RemoteAS: 64500, LocalAS: 64500}, 0, true, false},
		{"local-as is the remote-as", NeighborConfig{RemoteAS: 65010, LocalAS: 65010}, 0, false, false},
		{"remote-as internal", NeighborConfig{RemoteAS: 64500, RemoteASType: "internal", LocalAS: 65005}, 0, true, false},
		{"route-reflector client", NeighborConfig{RemoteAS: 64500, LocalAS: 65005, RRClient: true}, 0, true, false},
		{"confederation peer", NeighborConfig{RemoteAS: 64501, LocalAS: 65005}, 0, false, true},
	} {
		if got := bg.effectiveLocalAS(c.n); got != c.la {
			t.Errorf("%s: local-as in effect %d, want %d", c.name, got, c.la)
		}
		if ibgp, confed := bg.neighborKind(c.n); ibgp != c.ibgp || confed != c.confed {
			t.Errorf("%s: ibgp %v confed %v, want %v %v", c.name, ibgp, confed, c.ibgp, c.confed)
		}
	}
}

func TestLocalASOpenAS(t *testing.T) {
	b := &BGP{cfg: &BGPConfig{ASN: 64500, ConfedID: 64999, ConfedPeers: []uint32{64501}}, log: discardLogger()}
	for _, c := range []struct {
		n    NeighborConfig
		want uint32
	}{
		{migrationNeighbor(), 65005},
		{NeighborConfig{Address: "192.0.2.3", RemoteAS: 65010, LocalAS: 65005}, 65005},
		{NeighborConfig{Address: "192.0.2.4", RemoteAS: 65010}, 64999},                 // confederation identifier outside
		{NeighborConfig{Address: "192.0.2.5", RemoteAS: 64500}, 64500},                 // iBGP
		{NeighborConfig{Address: "192.0.2.6", RemoteAS: 64500, LocalAS: 64500}, 64500}, // ignored
		{NeighborConfig{Address: "192.0.2.7", RemoteAS: 64501, LocalAS: 65005}, 64500}, // confederation peer: ignored
	} {
		p, err := b.buildPeer(c.n)
		if err != nil {
			t.Fatal(err)
		}
		if got := b.openAS(p); got != c.want {
			t.Errorf("%s: OPEN AS %d, want %d", c.n.Address, got, c.want)
		}
	}
	p, _ := b.buildPeer(migrationNeighbor())
	if p.ibgp || p.confed || p.localAS != 65005 {
		t.Errorf("migration neighbor must be external with local-as 65005: %+v", p)
	}
}

// A route whose AS path holds the local-as is a loop, as on IOS; allowas-in applies.
func TestLocalASLoopCheck(t *testing.T) {
	n := prefixNLRI(pfx("198.51.100.0/24"))
	path := ebgpAttrs(65002)
	path.ASPath = []asSegment{{asSequence, []uint32{65002, 64512, 65003}}}
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512, LocalASNoPrepend: true})
	b.addPath(se, n, path, nil)
	if d := b.dests[n]; d != nil && d.best != nil {
		t.Errorf("route with the local-as in its path accepted: %v", asPath(d.best.Attrs))
	}
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalAS: 64512, LocalASNoPrepend: true, AllowASIn: 1})
	b.addPath(se, n, path, nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Error("allowas-in 1 must accept one occurrence of the local-as")
	}
	// without local-as, 64512 is just another AS
	b, se, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.addPath(se, n, path, nil)
	if d := b.dests[n]; d == nil || d.best == nil {
		t.Error("route dropped without a local-as")
	}
}

// Configurations an older release accepted keep loading, whatever their local-as.
func TestLocalASOldConfigurationsLoad(t *testing.T) {
	for _, conf := range []string{
		"router bgp 64500\n neighbor 192.0.2.2 remote-as 64500\n neighbor 192.0.2.2 local-as 64500\n",
		"router bgp 64500\n neighbor 192.0.2.2 remote-as 65010\n neighbor 192.0.2.2 local-as 65010\n",
		"router bgp 64500\n neighbor 192.0.2.2 remote-as 64500\n neighbor 192.0.2.2 local-as 65005\n neighbor 192.0.2.2 route-reflector-client\n",
		"router bgp 64500\n neighbor 192.0.2.2 remote-as internal\n neighbor 192.0.2.2 local-as 65005\n",
		"router bgp 64500\n neighbor 192.0.2.2 remote-as 64500\n neighbor 192.0.2.2 local-as 65005 no-prepend replace-as\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + conf); err != nil {
			t.Errorf("%q: %v", conf, err)
		}
	}
}

func TestLocalASShowNeighbors(t *testing.T) {
	b := &BGP{cfg: &BGPConfig{ASN: 64500}, log: discardLogger(), peers: map[netip.Addr]*Peer{}}
	p, err := b.buildPeer(migrationNeighbor())
	if err != nil {
		t.Fatal(err)
	}
	b.peers[p.addr] = p
	st := b.NeighborStatus()
	if len(st) != 1 || st[0].LocalAS != 65005 || !st[0].LocalASNoPrepend || !st[0].LocalASReplace || st[0].Type != "ebgp" {
		t.Fatalf("status %+v", st)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/bgp/neighbors", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) })
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"RouterID": "192.0.2.1", "ASN": 64500, "hostname": "r1"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	got := cliRun(t, c, out, "show ip bgp neighbors 192.0.2.2")
	wantLines(t, got, "BGP neighbor is 192.0.2.2, remote AS 64500, local AS 65005 no-prepend replace-as, external link")
}

// Two speakers in AS 64500: A presents local-as 65005 to B, which is configured with
// remote-as 65005. The session must come up as eBGP, and B must see A's routes from 65005
// alone (replace-as).
func TestLocalASLive(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	a, err := newBGP(&BGPConfig{ASN: 64500, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 64500, Port: pb, LocalAddress: "127.0.0.1",
			LocalAS: 65005, LocalASNoPrepend: true, LocalASReplace: true, AllowASIn: 1}}}, ip("192.0.2.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 64500, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks:  []string{"10.20.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65005, Passive: true}}}, ip("192.0.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)

	waitFor(t, 10*time.Second, "route from A at B", func() bool { return selected(ribB, "10.10.0.0/16") != nil })
	waitFor(t, 10*time.Second, "route from B at A", func() bool { return selected(ribA, "10.20.0.0/16") != nil })
	if r := selected(ribB, "10.10.0.0/16"); r.Distance != distEBGP {
		t.Errorf("B: route from A is not eBGP: %+v", r)
	}
	for _, r := range b.RIBStatus() {
		if r.Prefix == "10.10.0.0/16" && r.ASPath != "65005" {
			t.Errorf("B: AS path %q, want 65005 alone", r.ASPath)
		}
	}
	st := a.NeighborStatus()
	if len(st) != 1 || st[0].State != "Established" || st[0].Type != "ebgp" || st[0].LocalAS != 65005 {
		t.Errorf("A: status %+v", st)
	}
	if st := b.NeighborStatus(); len(st) != 1 || st[0].Type != "ebgp" {
		t.Errorf("B: status %+v", st)
	}
}

// The help once said the opposite of what the keywords do.
func TestLocalASHelp(t *testing.T) {
	for word, want := range map[string]string{
		"no-prepend": "Do not prepend local-as to updates from ebgp peers",
		"replace-as": "Replace the real AS with the local-as in updates to this neighbor",
	} {
		found := false
		var walk func(ns []*cliNode, seen map[*cliNode]bool)
		walk = func(ns []*cliNode, seen map[*cliNode]bool) {
			for _, n := range ns {
				if seen[n] {
					continue
				}
				seen[n] = true
				if n.word == word {
					found = true
					if n.help != want {
						t.Errorf("%s: %q", word, n.help)
					}
				}
				walk(n.children, seen)
			}
		}
		var find func(ns []*cliNode, seen map[*cliNode]bool) // other commands have a replace-as too
		find = func(ns []*cliNode, seen map[*cliNode]bool) {
			for _, n := range ns {
				if seen[n] {
					continue
				}
				seen[n] = true
				if n.word == "local-as" {
					walk(n.children, map[*cliNode]bool{})
				} else {
					find(n.children, seen)
				}
			}
		}
		find(iosGrammar()[modeBGP].children, map[*cliNode]bool{})
		if !found {
			t.Errorf("no %s", word)
		}
	}
}
