package main

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestBFDStrictLive(t *testing.T) {
	t.Parallel()
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4"}, BFD: passive, BFDStrict: passive}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		if !passive {
			c.Networks = []string{"192.0.2.0/24"}
		}
		b, err := newBGP(c, ip(local), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a, b := mk("127.0.0.1", "127.0.0.2", 65001, 65002, false), mk("127.0.0.2", "127.0.0.1", 65002, 65001, true)
	engine := newBFD(nil)
	engine.dial = func(peer, local netip.Addr, _ string, multi bool) (bfdSender, error) {
		return &bfdMemSender{local: local, peer: peer, multi: multi}, nil
	}
	b.bfd = engine
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	go a.Run(ctx)

	p := b.peerAt(ip("127.0.0.1"))
	waitFor(t, 12*time.Second, "pending incoming connection", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.bfdw.keys) > 0 && len(p.sessions) > 0
	})
	set := func(st uint8) {
		engine.mu.Lock()
		var out []func()
		for _, sess := range engine.sessions {
			out = append(out, engine.setState(sess, st, 0, time.Now())...)
		}
		engine.mu.Unlock()
		runAll(out)
	}
	check := func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.est != nil }
	if check() {
		t.Fatal("established too early")
	}
	set(bfdUp)
	waitFor(t, 6*time.Second, "initial advertisement", func() bool { return check() && len(b.RIBStatus()) == 1 })
	set(bfdDown)
	waitFor(t, 5*time.Second, "BFD withdrawal", func() bool { return !check() && len(b.RIBStatus()) == 0 })
	set(bfdUp)
	waitFor(t, 12*time.Second, "recovery", func() bool { return check() && len(b.RIBStatus()) == 1 })
}
func TestBFDMode(t *testing.T) {
	for _, mode := range []string{"single-hop", "multi-hop"} {
		c, e := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65001\n neighbor 10.0.0.2 fall-over bfd " + mode + " strict-mode profile quick\n address-family ipv4 unicast\n  neighbor 10.0.0.2 activate\n exit-address-family\n")
		if e != nil {
			t.Fatal(e)
		}
		n := c.BGP.Neighbors[0]
		s := renderIOS(c)
		d, e := parseIOS(s)
		if e != nil || !reflect.DeepEqual(c, d) || !n.BFDStrict || n.BFDMode != mode || !n.BFD || n.BFDProfile != "quick" {
			t.Fatal(s, e, n, d.BGP.Neighbors[0])
		}
		b := newBFD(nil)
		b.dial = func(peer, local netip.Addr, _ string, multi bool) (bfdSender, error) {
			return &bfdMemSender{local: local, peer: peer, multi: multi}, nil
		}
		n.TTLSecurity = 1
		p := &Peer{cfg: n, bgp: &BGP{bfd: b, log: discardLogger()}, addr: ip(n.Address)}
		multi := mode == "multi-hop"
		cancel := b.Watch(p.addr, netip.Addr{}, "", multi, "", func(bool) {})
		for _, sess := range b.sessions {
			runAll(b.setState(sess, bfdUp, 0, time.Now()))
		}
		p.startBFD()
		if len(b.sessions) != 1 || !p.bfdReady() {
			t.Fatal("failed to join active session", mode)
		}
		p.endBFD()
		cancel()
	}
	o, e := decodeOpen(encodeOpen(&bgpOpenMsg{RouterID: ip("1.1.1.1"), ASN: 65000, BFDStrict: true})[bgpHeaderLen:])
	if e != nil || !o.BFDStrict {
		t.Fatal(o, e)
	}
}

// Adding, changing and removing BFD leaves the BGP session alone, and the neighbor's BFD
// session does not see a failure when ours goes.
func TestBGPBFDChangesInPlace(t *testing.T) {
	b, _, si := softBGP(t, nil, NeighborConfig{})
	b.log = discardLogger()
	w := newBFDWire()
	prof := BFDConfig{Profiles: []BFDProfile{{Name: "fast", MinRx: 20, MinTx: 20}, {Name: "slow", MinRx: 60, MinTx: 60}}}
	ours, peers := w.node(t, "10.0.1.1", prof), w.node(t, "10.0.1.2", prof)
	b.bfd = ours
	p := si.peer
	p.bgp = b
	local := "10.0.1.1"
	b.cfg.Neighbors[1].LocalAddress, p.cfg.LocalAddress = local, local
	b.cfg.Neighbors[1].PeerGroup, p.cfg.PeerGroup = "G", "G"
	b.cfg.PeerGroups = map[string]NeighborConfig{"G": {}}
	p.startBFD() // as run does
	defer p.endBFD()
	apply := func(what string, group string, set func(n *NeighborConfig)) {
		t.Helper()
		cfg := *b.cfg
		cfg.Neighbors = slices.Clone(cfg.Neighbors)
		cfg.PeerGroups = maps.Clone(cfg.PeerGroups)
		if group != "" {
			g := cfg.PeerGroups[group]
			set(&g)
			cfg.PeerGroups[group] = g
		} else {
			set(&cfg.Neighbors[1])
		}
		if err := b.reconfigure(&cfg, b.pol, false); err != nil {
			t.Fatal(err)
		}
		if b.peers[p.addr] != p || p.est != si {
			t.Fatalf("%s: the BGP session was reset", what)
		}
		if types, _ := queued(si); len(types) != 0 {
			t.Fatalf("%s: messages sent: %v", what, types)
		}
	}
	state := func() (st uint8, tx uint32, n int) {
		ours.mu.Lock()
		defer ours.mu.Unlock()
		for _, s := range ours.sessions {
			st, tx = s.state, s.cfgTx
		}
		return st, tx, len(ours.sessions)
	}
	up := func(what string, tx uint32) {
		t.Helper()
		waitFor(t, 10*time.Second, what, func() bool { st, x, n := state(); return st == bfdUp && x == tx && n == 1 })
	}
	queued(si)
	// the neighbor's side: a BGP session watched by its own BFD
	conn, far := net.Pipe()
	defer conn.Close()
	defer far.Close()
	theirs := &Peer{bgp: &BGP{bfd: peers, log: discardLogger()}, addr: ip(local), ibgp: p.ibgp, est: &session{conn: conn},
		cfg: NeighborConfig{BFD: true, BFDProfile: "fast", LocalAddress: "10.0.1.2"}}
	theirs.startBFD()
	defer theirs.endBFD()
	key := bfdKey{ip(local), ip("10.0.1.2"), "", p.ibgp}
	alive := func(what string) {
		t.Helper()
		if conn.SetDeadline(time.Now().Add(time.Hour)) != nil {
			t.Fatalf("%s: the neighbor reset the BGP session", what)
		}
	}

	apply("strict mode", "", func(n *NeighborConfig) { n.BFD, n.BFDStrict, n.BFDProfile = true, true, "fast" })
	up("the new session", 20000)
	id := func() (d uint32) {
		ours.mu.Lock()
		defer ours.mu.Unlock()
		for _, s := range ours.sessions {
			d = s.myDisc
		}
		return d
	}
	was := id()
	apply("another profile", "", func(n *NeighborConfig) { n.BFDProfile = "slow" })
	up("the slower session", 60000)
	if id() != was {
		t.Error("a profile change made another BFD session")
	}
	alive("another profile")
	other := "multi-hop"
	if p.ibgp {
		other = "single-hop"
	}
	apply("the other mode", "", func(n *NeighborConfig) { n.BFDMode = other })
	if _, _, n := state(); n != 1 || id() == was {
		t.Error("the other mode needs another session")
	}
	apply("the mode back", "", func(n *NeighborConfig) { n.BFDMode = "" })
	up("the session again", 60000)
	apply("no bfd", "", func(n *NeighborConfig) { n.setBFD(bfdSettings{}) })
	if _, _, n := state(); n != 0 {
		t.Error("a BFD session is left")
	}
	// it hears AdminDown, not silence
	waitFor(t, 5*time.Second, "the neighbor's BFD session down", func() bool {
		peers.mu.Lock()
		defer peers.mu.Unlock()
		return peers.sessions[key].state == bfdDown
	})
	time.Sleep(300 * time.Millisecond) // longer than the detection time
	alive("no bfd")
	if theirs.dead.Load() {
		t.Error("the neighbor's routes count as failed")
	}

	apply("bfd in the group", "G", func(n *NeighborConfig) { n.BFD = true })
	up("the group's session", 300000)
	// a neighbor of a listen range follows its group too
	p.dynamic = "10.0.1.0/24"
	b.cfg.Neighbors = b.cfg.Neighbors[:1]
	apply("no bfd in the group", "G", func(n *NeighborConfig) { n.BFD = false })
	if _, _, n := state(); n != 0 {
		t.Error("a BFD session is left after the group's change")
	}
	alive("no bfd in the group")
}
