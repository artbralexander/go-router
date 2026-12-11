package main

import (
	"net/netip"
	"testing"
	"time"
)

func grBGP(t *testing.T) (*BGP, *session) {
	t.Helper()
	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.StalePathTime = 1
	se.grFams = map[afiSafi]bool{famIPv4: true}
	se.grTime = 5 * time.Second
	b.sessions[se] = struct{}{}
	return b, se
}

func grAttrs() *pathAttrs {
	return &pathAttrs{NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
}

func TestGracefulRestartOpenCapability(t *testing.T) {
	o := &bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6}, GRTime: 120}
	msg := encodeOpen(o)
	got, err := decodeOpen(msg[bgpHeaderLen:])
	if err != nil || !got.GRSeen || got.GRTime != 120 || got.GRRestarted || len(got.GRFams) != 0 {
		t.Fatalf("decoded %+v %v", got, err)
	}
	// a hand-built capability with the restart bit and a forwarding-preserved family
	body := msg[bgpHeaderLen:]
	cap := []byte{64, 6, 0x80 | 0x00, 30, 0, 1, 1, 0x80}
	open := append([]byte(nil), body[:10]...)
	open[9] = byte(2 + len(cap))
	open = append(open, 2, byte(len(cap)))
	open = append(open, cap...)
	got, err = decodeOpen(open)
	if err != nil || !got.GRSeen || !got.GRRestarted || got.GRTime != 30 || !got.GRFams[famIPv4] {
		t.Fatalf("decoded %+v %v", got, err)
	}
	// no capability when GRTime is 0
	if got, _ := decodeOpen(encodeOpen(&bgpOpenMsg{ASN: 65000, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}})[bgpHeaderLen:]); got.GRSeen {
		t.Error("capability advertised without graceful restart")
	}
}

func TestGracefulRestartKeepsStaleThenEndOfRIB(t *testing.T) {
	b, se := grBGP(t)
	b.cfg.StalePathTime = 60
	for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
		b.addPath(se, prefixNLRI(pfx(p)), grAttrs(), nil)
	}
	b.sessionDown(se)
	if len(b.dests) != 3 {
		t.Fatalf("routes dropped on restart: %d", len(b.dests))
	}
	for _, d := range b.dests {
		if d.best == nil || !d.best.stale {
			t.Fatal("route not marked stale")
		}
	}
	if len(b.mrib.All()) != 3 {
		t.Error("stale routes must stay in the main RIB")
	}
	// the peer comes back with a new session and refreshes two of the three routes
	ns := &session{peer: se.peer, local4: se.local4, families: se.families, adjOut: map[nlri]struct{}{}}
	b.sessions[ns] = struct{}{}
	b.handleUpdate(ns, &bgpUpdateMsg{Attrs: grAttrs(), NLRI: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.2.0.0/16")}})
	if d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]; d == nil || d.best.stale || d.best.src != ns || len(d.paths) != 1 {
		t.Fatalf("refreshed route: %+v", d)
	}
	if ns.nrecv != 2 {
		t.Errorf("nrecv = %d", ns.nrecv)
	}
	b.handleUpdate(ns, &bgpUpdateMsg{}) // End-of-RIB
	if len(b.dests) != 2 {
		t.Fatalf("after End-of-RIB: %d routes, want the 2 refreshed ones", len(b.dests))
	}
	if _, ok := b.dests[prefixNLRI(pfx("10.3.0.0/16"))]; ok {
		t.Error("stale route survived End-of-RIB")
	}
	if b.stale[se.peer] != nil {
		t.Error("stale state not cleared")
	}
}

func TestGracefulRestartTimerExpiry(t *testing.T) {
	b, se := grBGP(t)
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	if len(b.dests) != 1 {
		t.Fatal("route dropped")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.mu.Lock()
		n := len(b.dests)
		b.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stale route not flushed after the stale timer")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestGracefulRestartWithoutCapabilityFlushes(t *testing.T) {
	b, se := grBGP(t)
	se.grFams = nil
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	if len(b.dests) != 0 {
		t.Fatal("route kept without the capability")
	}
}

func TestGracefulRestartOnlyForwardedFamilies(t *testing.T) {
	b, se := grBGP(t)
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.addPath(se, nlri{Fam: famIPv6, Prefix: pfx("2001:db8::/32")}, &pathAttrs{NextHop: ip("2001:db8::2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}, nil)
	b.sessionDown(se)
	if len(b.dests) != 1 {
		t.Fatalf("only the IPv4 route should be kept: %d", len(b.dests))
	}
}

func TestGracefulRestartWithdrawOfStaleRoute(t *testing.T) {
	b, se := grBGP(t)
	b.cfg.StalePathTime = 60
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), grAttrs(), nil)
	b.sessionDown(se)
	ns := &session{peer: se.peer, families: se.families, adjOut: map[nlri]struct{}{}}
	b.sessions[ns] = struct{}{}
	b.handleUpdate(ns, &bgpUpdateMsg{Withdrawn: []netip.Prefix{pfx("10.1.0.0/16")}})
	if len(b.dests) != 0 {
		t.Fatal("explicit withdrawal must remove the stale route")
	}
}

func TestGracefulRestartIOSAndValidation(t *testing.T) {
	txt := `router-id 1.1.1.1
router bgp 65000
 bgp graceful-restart
 bgp graceful-restart restart-time 90
 bgp graceful-restart stalepath-time 200
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 graceful-restart-disable
`
	c, err := parseIOS(txt)
	if err != nil {
		t.Fatal(err)
	}
	g := c.BGP
	if !g.GracefulRestart || g.RestartTime != 90 || g.StalePathTime != 200 || !g.Neighbors[0].GracefulRestartDisable {
		t.Fatalf("parsed %+v", g)
	}
	out := renderIOS(c)
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp graceful-restart restart-time 5000\n"); err == nil {
		t.Error("restart-time 5000 accepted")
	}
}
