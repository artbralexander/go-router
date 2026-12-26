package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// goodbyeWithin is well below the dead time of the labs (4 s; IS-IS: 5 s, and at least
// 2 s with the hold time of a goodbye).
const goodbyeWithin = 1500 * time.Millisecond

// goodbyeSoon fails when f is not true soon enough; it reports how long it took.
func goodbyeSoon(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	start := time.Now()
	for !f() {
		if time.Since(start) > d {
			t.Fatalf("%s: not within %s", what, d)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("%s: after %s", what, time.Since(start).Round(time.Millisecond))
}

func TestOSPFGoodbye(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"point-to-point", "broadcast", "non-broadcast"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			l := newOSPFLab(t)
			var c1, c2 OSPFConfig
			if network == "non-broadcast" {
				c1.Neighbors, c2.Neighbors = []OSPFNeighborConf{{Address: "10.0.12.2"}}, []OSPFNeighborConf{{Address: "10.0.12.1"}}
			}
			r1 := l.router("r1", "1.1.1.1", c1, labIf{addr: "1.1.1.1/32", loop: true}, labIf{seg: "a", addr: "10.0.12.1/24", net: network})
			all := l.ctx
			var stop context.CancelFunc
			l.ctx, stop = context.WithCancel(all)
			l.router("r2", "2.2.2.2", c2, labIf{addr: "2.2.2.2/32", loop: true}, labIf{seg: "a", addr: "10.0.12.2/24", net: network})
			l.ctx = all
			ospfWantRoute(t, r1, "2.2.2.2/32", 0)
			stop()
			goodbyeSoon(t, goodbyeWithin, "the route is gone", func() bool { _, ok := r1.route("2.2.2.2/32"); return !ok })
		})
	}
}

func TestOSPF6Goodbye(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"point-to-point", "broadcast", "non-broadcast"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			l := newOSPF6Lab(t)
			nbr := func(a string) (o OSPF6IfaceOpts) {
				if network == "non-broadcast" {
					o.Neighbors = []OSPF6NbrConf{{Address: a}}
				}
				return
			}
			r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{addr: "2001:db8::1/128", loop: true},
				labIf6{seg: "a", ll: "fe80::1", net: network, opts: nbr("fe80::2")})
			all := l.ctx
			var stop context.CancelFunc
			l.ctx, stop = context.WithCancel(all)
			l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{addr: "2001:db8::2/128", loop: true},
				labIf6{seg: "a", ll: "fe80::2", net: network, opts: nbr("fe80::1")})
			l.ctx = all
			ospf6WantRoute(t, r1, "2001:db8::2/128", 0)
			stop()
			goodbyeSoon(t, goodbyeWithin, "the route is gone", func() bool { _, ok := r1.route("2001:db8::2/128"); return !ok })
		})
	}
}

func TestISISGoodbye(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"point-to-point", "broadcast"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			n := newISISNet(t)
			mk := func(host, id string) ISISConfig {
				e := fastIf("eth0")
				e.Network = network
				return isisCfg(host, id, "level-1-2", e, ISISIfaceConf{Name: "lo"})
			}
			r1 := n.router(mk("r1", "0000.0000.0001"), isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"lo", "", "1.1.1.1/32"})
			r2 := n.router(mk("r2", "0000.0000.0002"), isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
			ctx, stop := context.WithCancel(n.ctx)
			go r1.s.Run(n.ctx)
			go r2.s.Run(ctx)
			wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
			stop()
			goodbyeSoon(t, goodbyeWithin, "the route is gone", func() bool { _, ok := r1.route("2.2.2.2/32"); return !ok })
			goodbyeSoon(t, 4*time.Second, "the adjacency is gone", func() bool { return len(r1.s.Status().Adjacency) == 0 })
			r1.s.mu.Lock()
			r1.s.eachLevel(func(lv *isisLevel) {
				for id, l := range lv.lsdb {
					if sysOfLSP(id) == (sysID{0, 0, 0, 0, 0, 2}) && l.remaining() > 0 {
						t.Errorf("level %d: LSP %v of the stopped router lives on", lv.n, id)
					}
				}
			})
			r1.s.mu.Unlock()
			// started again, it continues above the sequence numbers of its purges
			again := n.router(mk("r2", "0000.0000.0002"), isisIf{"eth0", "l12", "10.0.12.2/24"}, isisIf{"lo", "", "2.2.2.2/32"})
			go again.s.Run(n.ctx)
			wantRoute(t, r1, "2.2.2.2/32", "10.0.12.2")
			wantRoute(t, again, "1.1.1.1/32", "10.0.12.1")
		})
	}
}

// A planned graceful restart says no goodbye: the neighbor keeps the routes.
func TestIGPGoodbyeNotWithGracefulRestart(t *testing.T) {
	var g igpGR
	if !g.saysGoodbye() {
		t.Error("a plain stop is a goodbye")
	}
	g.stopping = true
	if g.saysGoodbye() {
		t.Error("the instance restarts gracefully")
	}
	// BGP's restart keeps its next hops, which the IGP finds
	grExiting.Store(true)
	defer grExiting.Store(false)
	if new(igpGR).saysGoodbye() {
		t.Error("BGP restarts gracefully over it")
	}
}

func TestNHRPLeave(t *testing.T) {
	a, pf := netip.MustParseAddr, netip.MustParsePrefix
	now := time.Unix(1000, 0)
	nn := &nhrpNet{nodes: map[netip.Addr]*nhrpNode{}}
	add := func(nbma, self string, cfg NHRPConfig, rib map[netip.Prefix][2]any) *nhrpNode {
		n := &nhrpNode{net: nn, nbma: a(nbma), neigh: map[netip.Addr]netip.Addr{}, routes: map[netip.Prefix]netip.Addr{}, rib: rib}
		rib[pf("10.255.0.0/24")] = [2]any{netip.Addr{}, true}
		n.e = newNHRPEngine("Tunnel0", cfg, netip.PrefixFrom(a(self), 24), a(nbma), true, netip.Addr{}, n, now)
		nn.nodes[a(nbma)] = n
		return n
	}
	spoke := NHRPConfig{NetworkID: 1, Auth: "k", Holdtime: 300, Shortcut: true, NHS: []NHRPServer{{"10.255.0.1", "192.0.2.1"}}}
	hub := add("192.0.2.1", "10.255.0.1", NHRPConfig{NetworkID: 1, Auth: "k", Redirect: true}, map[netip.Prefix][2]any{pf("10.2.0.0/24"): {a("10.255.0.3"), true}})
	sa := add("192.0.2.2", "10.255.0.2", spoke, map[netip.Prefix][2]any{pf("10.0.0.0/8"): {a("10.255.0.1"), true}})
	sb := add("192.0.2.3", "10.255.0.3", spoke, map[netip.Prefix][2]any{pf("10.2.0.0/24"): {netip.Addr{}, false}, pf("10.0.0.0/8"): {a("10.255.0.1"), true}})
	for _, n := range []*nhrpNode{hub, sa, sb} {
		n.e.tick(now)
	}
	nn.pump(now)
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	copy(pkt[12:], a("10.1.0.5").AsSlice())
	copy(pkt[16:], a("10.2.0.5").AsSlice())
	hub.e.forwarded(pkt, a("192.0.2.2"), now)
	nn.pump(now)
	if sa.routes[pf("10.2.0.0/24")] != a("10.255.0.3") || !hub.neigh[a("10.255.0.3")].IsValid() {
		t.Fatalf("before: routes %v, the hub's neighbours %v", sa.routes, hub.neigh)
	}
	grExiting.Store(true)
	sb.e.leave()
	grExiting.Store(false)
	if len(nn.queue) != 0 {
		t.Error("a graceful restart purged the mappings")
	}
	sb.e.leave()
	nn.pump(now)
	if len(sa.routes) != 0 || sa.neigh[a("10.255.0.3")].IsValid() || hub.neigh[a("10.255.0.3")].IsValid() {
		t.Errorf("after: routes %v, neighbours %v, the hub's %v", sa.routes, sa.neigh, hub.neigh)
	}
	if !hub.neigh[a("10.255.0.2")].IsValid() || !sa.neigh[a("10.255.0.1")].IsValid() {
		t.Error("another mapping went with it")
	}
}

// A lost StopCCN is sent once more, and a peer that is gone does not hold the stop up.
func TestL2TP3Leave(t *testing.T) {
	n, a, b := l2tpPair(t, 1, nil, nil)
	n.until("up", 15*time.Second, func() bool { return a.up("vc100") && b.up("vc100") })
	n.run(3 * time.Second)
	n.cut = true
	b.e.Leave(n.now)
	n.run(200 * time.Millisecond)
	if b.e.Left() || !a.up("vc100") {
		t.Fatal("the message was not lost")
	}
	n.cut = false
	n.run(l2tpGoodbye - 200*time.Millisecond)
	if st := a.e.States()["vc100"]; st.Up || !strings.Contains(st.Reason, "being shut down") {
		t.Errorf("%+v", st)
	}
	if !b.e.Left() {
		t.Error("the peer confirmed it")
	}
	if len(b.e.peers)+len(b.e.sess) != 0 {
		t.Error("something new was set up")
	}
}
