package main

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBGPGracefulShutdownConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n bgp graceful-shutdown\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.BGP.GracefulShutdown {
		t.Fatal("not set")
	}
	text := renderIOS(c)
	if !strings.Contains(text, "\n bgp graceful-shutdown\n") {
		t.Error(text)
	}
	if back, err := parseIOS(text); err != nil || !reflect.DeepEqual(back.BGP, c.BGP) {
		t.Errorf("round trip %v", err)
	}
	if bgpRestartReason(&BGPConfig{ASN: 1}, &BGPConfig{ASN: 1, GracefulShutdown: true}) != "" {
		t.Error("graceful shutdown restarts BGP")
	}
	vc := VRFConfig{Name: "red", BGP: &VRFBGPConfig{}}
	if !c.vrfBGPConfig(&vc).GracefulShutdown {
		t.Error("VRF instances do not inherit graceful shutdown")
	}
}

func TestBGPGracefulShutdownAttributes(t *testing.T) {
	b, se, si := policyBGP(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{
		"LP":     {{Seq: 10, Action: "permit", Set: RouteMapSet{LocalPref: u32(300)}}},
		"NOCOMM": {{Seq: 10, Action: "permit", Set: RouteMapSet{CommunityNone: true}}},
	}}, NeighborConfig{RouteMapIn: "LP", RouteMapOut: "NOCOMM"})
	b.cfg.GracefulShutdown = true
	in := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.2"), ASPath: []asSegment{{asSequence, []uint32{65002}}}, Communities: []uint32{65002<<16 | 1}}
	b.mu.Lock()
	a, _, ok := b.importPolicy(se, prefixNLRI(pfx("10.1.0.0/16")), in)
	b.mu.Unlock()
	if !ok || !a.HasLocalPref || a.LocalPref != 0 || communitiesString(a.Communities) != "65002:1 graceful-shutdown" {
		t.Fatalf("eBGP route in: %+v %s", a, communitiesString(a.Communities))
	}
	if len(in.Communities) != 1 {
		t.Fatal("received attributes changed in place")
	}
	// iBGP routes in are left alone
	b.mu.Lock()
	ai, _, _ := b.importPolicy(si, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100})
	b.mu.Unlock()
	if ai.LocalPref != 100 || len(ai.Communities) != 0 {
		t.Fatalf("iBGP route in: %+v", ai)
	}
	b.addPath(se, prefixNLRI(pfx("10.1.0.0/16")), in, nil)
	b.addPath(si, prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	b.mu.Lock()
	defer b.mu.Unlock()
	best1 := b.dests[prefixNLRI(pfx("10.1.0.0/16"))].best
	best2 := b.dests[prefixNLRI(pfx("10.2.0.0/16"))].best
	// to iBGP: local preference 0 and the community
	if o := b.exportPolicy(si, best1, b.exportAttrs(si, best1)); o == nil || o.LocalPref != 0 || !containsU32(o.Communities, commGracefulShutdown) {
		t.Fatalf("to iBGP %+v", o)
	}
	// to eBGP: the community, after the outbound route-map removed the others
	if o := b.exportPolicy(se, best2, b.exportAttrs(se, best2)); o == nil || communitiesString(o.Communities) != "graceful-shutdown" || o.HasLocalPref {
		t.Fatalf("to eBGP %+v", o)
	}
	b.cfg.GracefulShutdown = false
	if o := b.exportPolicy(se, best2, b.exportAttrs(se, best2)); o == nil || len(o.Communities) != 0 {
		t.Fatalf("off: %+v", o)
	}
}

// Turning it on and off on a running speaker reaches the neighbor without a reset.
func TestBGPGracefulShutdownLive(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	cfgA := &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1"}}}
	a, err := newBGP(cfgA, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	lp := func() (uint32, bool) {
		for _, r := range b.RIBStatus() {
			if r.Prefix == "10.10.0.0/16" {
				return 0, strings.Contains(r.Comm, "graceful-shutdown")
			}
		}
		return 1, false
	}
	waitFor(t, 10*time.Second, "route from A", func() bool { m, _ := lp(); return m == 0 })
	off := *cfgA // newBGP keeps cfgA itself
	on := off
	on.GracefulShutdown = true
	if err := a.reconfigure(&on, a.pol, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "GRACEFUL_SHUTDOWN at B", func() bool { _, g := lp(); return g })
	// B honours it: local preference 0 (RFC 8326)
	for _, r := range b.RIBStatus() {
		if r.Prefix == "10.10.0.0/16" && r.LocalPref != "0" {
			t.Errorf("B's local preference %q", r.LocalPref)
		}
	}
	if err := a.reconfigure(&off, a.pol, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "community gone at B", func() bool { m, g := lp(); return m == 0 && !g })
	if st := a.NeighborStatus(); len(st) != 1 || st[0].State != "Established" {
		t.Fatalf("session %+v", st)
	}
}
