package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The restarting side of graceful restart (bgp_grrestart.go).

func TestGRRestartCapabilityBits(t *testing.T) {
	o := &bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6, famEVPN},
		GRTime: 120, GRRestarted: true, GRNotify: true, GRFams: map[afiSafi]bool{famIPv4: true, famIPv6: true}}
	got, err := decodeOpen(encodeOpen(o)[bgpHeaderLen:])
	if err != nil || !got.GRSeen || !got.GRRestarted || !got.GRNotify || got.GRTime != 120 {
		t.Fatalf("decoded %+v %v", got, err)
	}
	if !got.GRFams[famIPv4] || !got.GRFams[famIPv6] || got.GRFams[famEVPN] {
		t.Fatalf("forwarding bits %v", got.GRFams)
	}
	if len(got.GRListed) != 3 || !got.GRListed[famEVPN] {
		t.Fatalf("listed families %v", got.GRListed)
	}
	// the flags as RFC 4724 and RFC 8538 place them: R = 0x8000, N = 0x4000, time in 12 bits
	b := encodeOpen(o)
	for i := bgpHeaderLen + 10; i+4 < len(b); i++ {
		if b[i] == 64 && b[i+1] == byte(2+4*3) {
			if b[i+2] != 0xc0 || b[i+3] != 120 {
				t.Fatalf("flags %x %x", b[i+2], b[i+3])
			}
			return
		}
	}
	t.Fatal("capability 64 not found")
}

func TestGRRestartOpenFromState(t *testing.T) {
	c := &Config{BGP: &BGPConfig{GracefulRestart: true, RestartTime: 90}}
	// restarted with kernel routes kept: R and F
	g := newGRRestart(c, true, []grKey{{254, pfx("10.9.0.0/16")}}, nil)
	defer g.stop(false)
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.GracefulRestart, b.cfg.RestartTime = true, 90
	g.join(b)
	o := &bgpOpenMsg{}
	b.grOpen(o, []afiSafi{famIPv4, famIPv6, famEVPN})
	if !o.GRRestarted || !o.GRNotify || o.GRTime != 90 || !o.GRFams[famIPv4] || !o.GRFams[famIPv6] || o.GRFams[famEVPN] {
		t.Fatalf("restarting open %+v", o)
	}
	_ = se
	// VPP: the dataplane restarted with us, so no forwarding bit until converged
	c.VPP = &VPPConfig{}
	g2 := newGRRestart(c, true, []grKey{{254, pfx("10.9.0.0/16")}}, nil)
	defer g2.stop(false)
	if g2.forwarding() {
		t.Fatal("forwarding bit on VPP before convergence")
	}
	// a fresh start: no R bit, no F bit until converged
	c.VPP = nil
	g3 := newGRRestart(c, false, nil, nil)
	defer g3.stop(false)
	b3, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b3.cfg.GracefulRestart = true
	g3.join(b3)
	o = &bgpOpenMsg{}
	b3.grOpen(o, []afiSafi{famIPv4})
	if o.GRRestarted || len(o.GRFams) != 0 {
		t.Fatalf("fresh open %+v", o)
	}
	g3.seal()
	b3.mu.Lock()
	b3.grEndLocked()
	b3.mu.Unlock()
	waitFor(t, 2*time.Second, "converged", func() bool { return g3.status().Converged })
	b3.grOpen(o, []afiSafi{famIPv4})
	if !o.GRFams[famIPv4] {
		t.Fatal("no forwarding bit after convergence")
	}
}

// recordDeletes is a kernel that records the routes the sweep deletes.
type recordDeletes struct {
	mu  sync.Mutex
	del []grKey
}

func (r *recordDeletes) fn(k grKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.del = append(r.del, k)
	return nil
}

func (r *recordDeletes) list() []grKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.del)
}

func TestGRRestartSweepOnlyUnwritten(t *testing.T) {
	k := &recordDeletes{}
	c := &Config{BGP: &BGPConfig{GracefulRestart: true}}
	kept := []grKey{{254, pfx("10.1.0.0/16")}, {254, pfx("10.2.0.0/16")}, {1001, pfx("10.1.0.0/16")}, {254, pfx("2001:db8::/32")}}
	g := newGRRestart(c, true, kept, k.fn)
	defer g.stop(false)
	grNote.Store(g)
	b1, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b2, se2, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b2.peers = map[netip.Addr]*Peer{se2.peer.addr: se2.peer} // somebody to wait for
	b1.cfg.GracefulRestart, b2.cfg.GracefulRestart = true, true
	g.join(b1)
	g.join(b2)
	noteKernelWrite(254, pfx("10.1.0.0/16"))   // learned again: replaced in place
	noteKernelWrite(1001, pfx("10.1.0.0/16"))  // the VRF's copy too
	noteKernelWrite(254, pfx("2001:db8::/32")) // deleted by this process
	b1.mu.Lock()
	b1.grEndLocked()
	b1.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if len(k.list()) != 0 || g.status().Converged {
		t.Fatal("swept before the startup was sealed and every instance done")
	}
	g.seal()
	time.Sleep(50 * time.Millisecond)
	if len(k.list()) != 0 {
		t.Fatal("swept while an instance still waits")
	}
	b2.mu.Lock()
	b2.grEndLocked()
	b2.mu.Unlock()
	waitFor(t, 2*time.Second, "sweep", func() bool { return g.status().Converged })
	if got := k.list(); len(got) != 1 || got[0] != (grKey{254, pfx("10.2.0.0/16")}) {
		t.Fatalf("deleted %v, want only 10.2.0.0/16", got)
	}
	st := g.status()
	if st.Swept != 1 || st.Reason != "End-of-RIB from every neighbor" || grNote.Load() == g {
		t.Fatalf("status %+v", st)
	}
	// writes after the sweep are not tracked any more
	noteKernelWrite(254, pfx("10.3.0.0/16"))
}

func TestGRRestartDefersEndOfRIB(t *testing.T) {
	g := newGRRestart(&Config{BGP: &BGPConfig{GracefulRestart: true}}, true, nil, nil)
	defer g.stop(false)
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.GracefulRestart = true
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer, si.peer.addr: si.peer}
	se.qsig, si.qsig = make(chan struct{}, 1), make(chan struct{}, 1)
	se.grPeer, si.grPeer = true, true
	g.join(b)
	g.seal()
	b.sessionUp(se)
	if !se.eorOwed || len(se.queue) != 0 {
		t.Fatalf("End-of-RIB sent while deferring (owed %v, %d messages)", se.eorOwed, len(se.queue))
	}
	// one neighbor's End-of-RIB is not enough: the other is not even up
	b.handleUpdate(se, &bgpUpdateMsg{})
	b.handleUpdate(se, &bgpUpdateMsg{MPUnreach: &mpUnreach{Fam: famIPv6}})
	if !b.grWait {
		t.Fatal("deferral ended with a neighbor down")
	}
	b.sessionUp(si)
	b.handleUpdate(si, &bgpUpdateMsg{})
	if !b.grWait {
		t.Fatal("deferral ended before every family's End-of-RIB")
	}
	b.handleUpdate(si, &bgpUpdateMsg{MPUnreach: &mpUnreach{Fam: famIPv6}})
	if b.grWait || b.grDefer || se.eorOwed || si.eorOwed {
		t.Fatal("deferral did not end with every End-of-RIB")
	}
	if len(se.queue) != 2 || len(si.queue) != 2 {
		t.Fatalf("End-of-RIB markers queued: %d and %d, want 2 each", len(se.queue), len(si.queue))
	}
	waitFor(t, 2*time.Second, "converged", func() bool { return g.status().Converged })
}

func TestGRRestartNeighborsNotWaitedFor(t *testing.T) {
	g := newGRRestart(&Config{BGP: &BGPConfig{GracefulRestart: true}}, true, nil, nil)
	defer g.stop(false)
	b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.GracefulRestart = true
	si.peer.cfg.Shutdown = true // shut down: never comes up
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer, si.peer.addr: si.peer}
	se.qsig = make(chan struct{}, 1)
	g.join(b)
	// a neighbor without graceful restart: nothing to wait for once it is up
	b.sessionUp(se)
	if b.grWait {
		t.Fatal("waited for a neighbor without graceful restart or one that is shut down")
	}
	if len(se.queue) != 2 {
		t.Fatalf("End-of-RIB not sent: %d", len(se.queue))
	}
}

func TestGRRestartSelectDeferTimer(t *testing.T) {
	k := &recordDeletes{}
	g := newGRRestart(&Config{BGP: &BGPConfig{GracefulRestart: true}}, true, []grKey{{254, pfx("10.7.0.0/16")}}, k.fn)
	defer g.stop(false)
	if g.selDefer != 120*time.Second {
		t.Fatalf("default select-defer-time %v, want the restart time", g.selDefer)
	}
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.GracefulRestart = true
	b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer}
	se.qsig, se.grPeer = make(chan struct{}, 1), true
	g.join(b)
	g.seal()
	b.sessionUp(se) // its End-of-RIB never comes
	g.timer.Reset(30 * time.Millisecond)
	waitFor(t, 2*time.Second, "timer", func() bool { return g.status().Converged })
	b.mu.Lock()
	wait, q := b.grWait, len(se.queue)
	b.mu.Unlock()
	if wait || q != 2 {
		t.Fatalf("after the timer: waiting %v, %d messages", wait, q)
	}
	if st := g.status(); st.Reason != "select-defer-time expired" || len(k.list()) != 1 {
		t.Fatalf("status %+v, deleted %v", st, k.list())
	}
	if d := grSelectDefer(&BGPConfig{RestartTime: 30, SelectDeferTime: 10}); d != 10*time.Second {
		t.Fatalf("select-defer-time %v", d)
	}
}

func TestGRRestartNothingToDo(t *testing.T) {
	if newGRRestart(&Config{}, true, nil, nil) != nil {
		t.Fatal("restart state without BGP")
	}
	g := newGRRestart(&Config{BGP: &BGPConfig{}}, false, nil, nil)
	defer g.stop(false)
	g.seal()
	if st := g.status(); !st.Converged || st.Restarted {
		t.Fatalf("status %+v", st)
	}
	var nilG *grRestart
	nilG.join(nil)
	nilG.seal()
	nilG.stop(false)
	if !nilG.forwarding() || nilG.status() != nil {
		t.Fatal("nil restart state")
	}
}

func TestGRRetainAfterNotification(t *testing.T) {
	s := &session{}
	if !s.grRetain() {
		t.Fatal("TCP loss must keep the routes")
	}
	s.endNotif.Store(notif(4, 0))
	if s.grRetain() {
		t.Fatal("a NOTIFICATION without the N bit ends graceful restart (RFC 4724)")
	}
	s.nBit = true
	if !s.grRetain() {
		t.Fatal("with the N bit a NOTIFICATION keeps the routes (RFC 8538)")
	}
	s.endNotif.Store(notif(6, 9, 2))
	if s.grRetain() {
		t.Fatal("a Hard Reset ends graceful restart")
	}
	// administrative Ceases become Hard Resets with N, others stay as they are
	for sub, hard := range map[uint8]bool{1: true, 2: true, 3: true, 4: true, 7: false, 8: false} {
		n := s.hardReset(notif(6, sub, 0xaa))
		if hard != (n.Subcode == 9) || (hard && (n.Data[0] != 6 || n.Data[1] != sub || n.Data[2] != 0xaa)) {
			t.Errorf("subcode %d -> %+v", sub, n)
		}
	}
	if n := (&session{}).hardReset(notif(6, 2)); n.Subcode != 2 {
		t.Error("hard reset without the N bit")
	}
}

func TestGRHelperRemovesStaleWithoutForwardingBit(t *testing.T) {
	b, se := grBGP(t)
	b.cfg.StalePathTime = 60
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	if len(b.dests) != 1 {
		t.Fatal("route not kept")
	}
	// the peer is back but says it did not keep its forwarding state
	ns := &session{peer: se.peer, families: se.families, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1)}
	b.sessionUp(ns)
	if len(b.dests) != 0 || b.stale[se.peer] != nil {
		t.Fatal("stale routes kept although the forwarding bit was clear")
	}
	// and with the bit they stay until End-of-RIB
	b.addPath(ns, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	ns.grFams = map[afiSafi]bool{famIPv4: true}
	b.sessionDown(ns)
	n2 := &session{peer: se.peer, families: se.families, adjOut: map[nlri]struct{}{}, qsig: make(chan struct{}, 1), grFams: map[afiSafi]bool{famIPv4: true},
		grRecv: &bgpOpenMsg{GRFams: map[afiSafi]bool{famIPv4: true}}}
	b.sessionUp(n2)
	if len(b.dests) != 1 {
		t.Fatal("stale route dropped although the forwarding bit was set")
	}
	b.stale[se.peer].timer.Stop()
}

func TestGRHelperNotificationEndsRestart(t *testing.T) {
	b, se := grBGP(t)
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	se.endNotif.Store(notif(6, 4))
	b.sessionDown(se)
	if len(b.dests) != 0 {
		t.Fatal("routes kept after a NOTIFICATION without the N bit")
	}
}

func TestGRGracefulShutdownSendsNothing(t *testing.T) {
	a, z := net.Pipe()
	defer z.Close()
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.GracefulRestart = true
	se.conn, se.done, se.grPeer = a, make(chan struct{}), true
	b.sessions[se] = struct{}{}
	got := make(chan []byte, 1)
	go func() { d, _ := io.ReadAll(z); got <- d }()
	grExiting.Store(true)
	b.Shutdown()
	grExiting.Store(false)
	if d := <-got; len(d) != 0 {
		t.Fatalf("graceful stop wrote %d bytes (a NOTIFICATION)", len(d))
	}
	// a full stop sends a Cease, a Hard Reset with the N bit
	a2, z2 := net.Pipe()
	defer z2.Close()
	se2 := &session{peer: se.peer, conn: a2, done: make(chan struct{}), grPeer: true, nBit: true}
	b.sessions = map[*session]struct{}{se2: {}}
	go func() { d, _ := io.ReadAll(z2); got <- d }()
	b.Shutdown()
	d := <-got
	if len(d) != bgpHeaderLen+4 || d[18] != bgpNotification || d[19] != 6 || d[20] != 9 || d[21] != 6 || d[22] != 2 {
		t.Fatalf("full stop wrote %x", d)
	}
}

func TestGRKernelRouteMessages(t *testing.T) {
	tables := []uint32{254, 1001}
	for _, c := range []struct {
		r     Route
		table uint32
		ok    bool
	}{
		{Route{Prefix: pfx("10.1.0.0/16"), NextHop: ip("10.0.0.2"), Proto: "bgp"}, 254, true},
		{Route{Prefix: pfx("2001:db8::/32"), NextHop: ip("2001:db8::2"), Proto: "bgp"}, 1001, true},
		{Route{Prefix: pfx("0.0.0.0/0"), NextHop: ip("10.0.0.2"), Proto: "bgp"}, 254, true},
		{Route{Prefix: pfx("10.1.0.0/16"), NextHop: ip("10.0.0.2"), Proto: "static"}, 254, false},
		{Route{Prefix: pfx("10.1.0.0/16"), NextHop: ip("10.0.0.2"), Proto: "bgp"}, 2000, false},
	} {
		m := routeMsg(rtmNewRoute, &c.r, c.table)
		k, ok := parseGRRoute(m, tables)
		if ok != c.ok || (ok && k != (grKey{c.table, c.r.Prefix})) {
			t.Errorf("%v table %d: %v %v", c.r.Prefix, c.table, k, ok)
		}
	}
	// a cloned route (IPv6 cache) is not one of ours
	m := routeMsg(rtmNewRoute, &Route{Prefix: pfx("2001:db8::1/128"), Proto: "bgp"}, 254)
	m[9] |= 0x02 // RTM_F_CLONED (0x200), native endian on little-endian hosts
	m[10] |= 0x02
	if _, ok := parseGRRoute(m, tables); ok {
		t.Error("cloned route accepted")
	}
	d := grDeleteMsg(grKey{1001, pfx("10.1.0.0/16")})
	if d[5] != rtprotBGPNum || d[7] != 0 || d[1] != 16 {
		t.Fatalf("delete message %x", d[:12])
	}
	if k, ok := parseGRRoute(d, tables); !ok || k != (grKey{1001, pfx("10.1.0.0/16")}) {
		t.Fatalf("delete names %v %v", k, ok)
	}
}

func TestGRMarkerFiles(t *testing.T) {
	api := t.TempDir() + "/api.sock"
	if grTakeMarker(api) || grFullStop(api) {
		t.Fatal("marker without a stop")
	}
	if err := grWriteMarker(api); err != nil {
		t.Fatal(err)
	}
	if !grTakeMarker(api) || grTakeMarker(api) {
		t.Fatal("the marker must be read once")
	}
	if err := os.WriteFile(grFullStopPath(api), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !grFullStop(api) || grFullStop(api) {
		t.Fatal("the full-stop request must be read once")
	}
	tc := &Config{VRFs: []VRFConfig{{Name: "a"}, {Name: "b", Table: 50}}}
	tc.numberVRFs(nil)
	if got := grTables(tc); !slices.Equal(got, []uint32{254, 1001, 50}) {
		t.Fatalf("tables %v", got)
	}
}

func TestGRSelectDeferIOS(t *testing.T) {
	txt := "router-id 1.1.1.1\nrouter bgp 65000\n bgp graceful-restart\n bgp graceful-restart select-defer-time 45\n neighbor 10.0.0.2 remote-as 65002\n"
	c, err := parseIOS(txt)
	if err != nil || c.BGP.SelectDeferTime != 45 {
		t.Fatalf("%v %+v", err, c.BGP)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out || c2.BGP.SelectDeferTime != 45 {
		t.Fatalf("round trip %v\n%s", err, out)
	}
	if bgpRestartReason(c.BGP, c2.BGP) != "" {
		t.Fatal("restart reason")
	}
	x := *c.BGP
	x.SelectDeferTime = 90
	if bgpRestartReason(c.BGP, &x) != "" {
		t.Fatal("select-defer-time must not restart BGP")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp graceful-restart select-defer-time 5000\n"); err == nil {
		t.Error("5000 accepted")
	}
	// the VRF instances follow the default instance
	vc := (&Config{BGP: &BGPConfig{ASN: 1, GracefulRestart: true, RestartTime: 30}}).vrfBGPConfig(&VRFConfig{})
	if !vc.GracefulRestart || vc.RestartTime != 30 {
		t.Fatalf("vrf instance %+v", vc)
	}
}

// RFC 4724 4.2: a helper keeps the routes of every family the peer listed, even
// without the forwarding bit in the OPEN before the restart (a peer that just
// booted); the OPEN after the restart decides.
func TestGRHelperKeepsListedFamilies(t *testing.T) {
	b, se := grBGP(t)
	b.cfg.StalePathTime = 60
	o, _ := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 65002, HoldTime: 90, RouterID: ip("2.2.2.2"), Families: []afiSafi{famIPv4}, GRTime: 120})[bgpHeaderLen:])
	se.grFams = o.GRListed
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	if len(b.dests) != 1 {
		t.Fatal("routes of a listed family without the forwarding bit dropped")
	}
	if st := b.RIBStatus(); len(st) != 1 || !st[0].Stale {
		t.Fatalf("status %+v", st)
	}
	b.stale[se.peer].timer.Stop()
}

// An instance without neighbors has nobody to wait for: the sweep does not wait for the
// select-defer timer. With a listen range a neighbor may still come.
func TestGRRestartNoNeighbors(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(b *BGP, p *Peer)
		wait bool
	}{
		{"none", func(b *BGP, p *Peer) {}, false},
		{"shut", func(b *BGP, p *Peer) { p.cfg.Shutdown = true; b.peers[p.addr] = p }, false},
		{"neighbor", func(b *BGP, p *Peer) { b.peers[p.addr] = p }, true},
		{"listen range", func(b *BGP, p *Peer) { b.cfg.ListenRanges = []ListenRange{{}} }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &recordDeletes{}
			g := newGRRestart(&Config{BGP: &BGPConfig{GracefulRestart: true}}, true, []grKey{{254, pfx("10.7.0.0/16")}}, k.fn)
			defer g.stop(false)
			b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
			b.cfg.GracefulRestart = true
			b.peers = map[netip.Addr]*Peer{}
			tc.prep(b, se.peer)
			g.join(b)
			g.seal()
			if tc.wait {
				time.Sleep(50 * time.Millisecond)
				if g.status().Converged || len(k.list()) != 0 {
					t.Fatalf("swept: %+v", g.status())
				}
				return
			}
			waitFor(t, 5*time.Second, "sweep", func() bool { return g.status().Converged && len(k.list()) == 1 })
		})
	}
}

// A full stop closes the sessions long before the instance is cancelled: neither side's
// reconnection may bring one up in between. It would announce the routes again and then
// vanish without a NOTIFICATION, and the neighbor would keep them as stale.
func TestGRFullStopStaysDown(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		GracefulRestart: true, Networks: []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1"}}}, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		GracefulRestart: true,
		Neighbors:       []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Port: pa, LocalAddress: "127.0.0.2"}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	waitFor(t, 15*time.Second, "the route from A", func() bool { return selected(ribB, "10.10.0.0/16") != nil })

	a.Shutdown()
	waitFor(t, 5*time.Second, "B to flush the route", func() bool { return selected(ribB, "10.10.0.0/16") == nil })
	for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if selected(ribB, "10.10.0.0/16") != nil {
			t.Fatal("the stopping router announced its routes again")
		}
	}
}

// failingWrites is a connection the neighbor has closed: writes fail, but what it sent
// before is still there to be read.
type failingWrites struct {
	net.Conn
	failed chan struct{}
	once   sync.Once
}

func (c *failingWrites) Write([]byte) (int, error) {
	c.once.Do(func() { close(c.failed) })
	return 0, syscall.ECONNRESET
}

// A neighbor that stops for good sends a NOTIFICATION and closes. A write of ours that fails
// because of that must not throw the NOTIFICATION away: its routes would be kept as stale.
func TestBGPFailedWriteKeepsNotification(t *testing.T) {
	t.Parallel()
	_, base, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	ours, theirs := net.Pipe()
	defer theirs.Close()
	c := &failingWrites{Conn: ours, failed: make(chan struct{})}
	s := &session{peer: base.peer, conn: c, done: make(chan struct{}), qsig: make(chan struct{}, 1)}
	stopped := make(chan struct{})
	go func() { s.writer(); close(stopped) }()
	s.enqueue(encodeKeepalive())
	<-c.failed
	<-stopped
	go func() { _, _ = theirs.Write(encodeNotification(notif(6, 2))) }()
	_, _, err := s.read(10 * time.Second)
	if rn, ok := err.(*receivedNotification); !ok || rn.n.Code != 6 || rn.n.Subcode != 2 {
		t.Fatalf("the NOTIFICATION is lost: %v", err)
	}
	s.close()
}

// A neighbor that does not read any more, but still sends, is given up at once.
func TestBGPWriteTimeoutCloses(t *testing.T) {
	t.Parallel()
	_, base, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	ours, theirs := net.Pipe()
	defer theirs.Close()
	s := &session{peer: base.peer, conn: ours, done: make(chan struct{}), qsig: make(chan struct{}, 1)}
	s.writeFailed(os.ErrDeadlineExceeded)
	select {
	case <-s.done:
	default:
		t.Fatal("still open")
	}
}

// Both sides connect at once, and the connection that loses is closed in the background. The
// neighbor's KEEPALIVE that is already there must not bring it up meanwhile: its routes
// would be kept as stale when it ends.
func TestBGPCollisionLoserStaysDown(t *testing.T) {
	t.Parallel()
	b, err := newBGP(&BGPConfig{ASN: 65002, HoldTime: 9, GracefulRestart: true,
		Neighbors: []NeighborConfig{{Address: "192.0.2.1", RemoteAS: 65001}}}, ip("2.2.2.2"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b.log = discardLogger()
	p := b.peerMap()[ip("192.0.2.1")]
	mk := func(outbound bool) (*session, net.Conn) {
		ours, theirs := net.Pipe()
		return &session{peer: p, conn: ours, outbound: outbound, remoteID: ip("1.1.1.1"), done: make(chan struct{}), qsig: make(chan struct{}, 1),
			adjOut: map[nlri]struct{}{}, families: map[afiSafi]bool{}}, theirs
	}
	loser, peer := mk(false)
	defer peer.Close()
	p.mu.Lock()
	p.sessions = map[*session]struct{}{loser: {}}
	p.mu.Unlock()
	ended := make(chan error, 1)
	go func() { ended <- loser.run() }()
	must := func(want uint8) {
		t.Helper()
		if typ, _, err := readBGPMessage(peer); err != nil || typ != want {
			t.Fatalf("got message type %d, %v; want %d", typ, err, want)
		}
	}
	must(bgpOpen)
	if _, err := peer.Write(encodeOpen(&bgpOpenMsg{ASN: 65001, HoldTime: 9, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}})); err != nil {
		t.Fatal(err)
	}
	must(bgpKeepalive)
	winner, other := mk(true) // ours: this router has the higher identifier
	defer other.Close()
	if err := p.resolveCollision(winner); err != nil {
		t.Fatal(err)
	}
	// the NOTIFICATION waits for the neighbor to read; its KEEPALIVE comes first
	if _, err := peer.Write(encodeKeepalive()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the NOTIFICATION", func() bool {
		typ, _, err := readBGPMessage(peer)
		return err != nil || typ == bgpNotification
	})
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection that lost is still in use")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if loser.state == "Established" || p.est != nil {
		t.Fatal("the connection that lost came up")
	}
}

// A graceful stop leaves the neighbors the routes that go on forwarding, and takes back
// those whose devices go with the daemon.
func TestGRGracefulStopWithdrawsLayer2(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	fams := []string{"ipv4", "evpn", "vpls"}
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1, GracefulRestart: true, Networks: []string{"10.9.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1", Families: fams}}}, ip("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1, GracefulRestart: true,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, Families: fams}}}, ip("2.2.2.2"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	rd := rdIP(ip("1.1.1.1"), 1)
	attrs := func() *pathAttrs {
		return &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.1"), ExtCommunities: []uint64{routeTarget(65000, 100)}}
	}
	local := func(r *evpnRoute) {
		n, extra := r.nlri()
		a.SetLocal(n, attrs(), extra)
	}
	mac := &evpnRoute{Type: evpnMACIP, RD: rd, MAC: hwaddr("02:00:00:00:00:01"), Labels: []uint32{100}}
	local(mac)
	local(&evpnRoute{Type: evpnIMET, RD: rd, IP: ip("10.0.0.1")})
	local(&evpnRoute{Type: evpnEthAD, RD: rd, ESI: mhTestESI, Labels: []uint32{100}})
	local(&evpnRoute{Type: evpnES, RD: rd, ESI: mhTestESI, IP: ip("10.0.0.1")})
	local(&evpnRoute{Type: evpnIPPrefix, RD: rd, Prefix: pfx("10.8.0.0/16"), Labels: []uint32{5000}})
	vpls, extra := (&vplsRoute{RD: rd, VEID: 1, VBO: 1, VBS: 8, LabelBase: 1000}).nlri()
	a.SetLocal(vpls, attrs(), extra)
	kinds := func() (all, stale string) {
		b.mu.Lock()
		defer b.mu.Unlock()
		var k, st []string
		for n, d := range b.dests {
			for _, p := range d.paths {
				name := n.Fam.String()
				if n.Fam == famEVPN {
					name = strconv.Itoa(int(n.EVPN[0]))
				}
				k = append(k, name)
				if p.stale {
					st = append(st, name)
				}
			}
		}
		slices.Sort(k)
		slices.Sort(st)
		return strings.Join(k, " "), strings.Join(st, " ")
	}
	v4 := famIPv4.String()
	waitFor(t, 10*time.Second, "the routes", func() bool { all, _ := kinds(); return all == "1 2 3 4 5 "+v4+" "+famVPLS.String() })
	grExiting.Store(true)
	defer grExiting.Store(false)
	a.Shutdown()
	local(mac) // EVPN has not stopped yet, and hears the host
	waitFor(t, 5*time.Second, "the end of the session", func() bool { _, stale := kinds(); return stale != "" })
	if all, stale := kinds(); all != "5 "+v4 || stale != all {
		t.Errorf("the neighbor keeps %q, stale %q", all, stale)
	}
}
