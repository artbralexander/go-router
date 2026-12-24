package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// A tunnel that goes down for a moment, as when it is moved into a VRF, may not end the
// reader of its NHRP packets.
func TestNHRPReceiveSurvivesALinkFlap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	polls, was := 0, nhrpLinkUp
	nhrpLinkUp = func(string) bool { polls++; return polls%2 == 0 } // still down at first
	defer func() { nhrpLinkUp = was }()
	for _, tc := range []struct {
		name  string
		after error // what ends it
		stop  bool
	}{
		{"the socket is closed", os.ErrClosed, false},
		{"NHRP stops", errors.New("bad file descriptor"), true},
	} {
		calls, got, back := 0, 0, 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			nhrpReceive(ctx, "Tunnel0", func() { back++ }, func() error {
				calls++
				switch calls {
				case 1:
					return syscall.ENETDOWN
				case 2, 3:
					got++
					return nil
				}
				if tc.stop {
					cancel()
				}
				return tc.after
			})
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the reader goes on", tc.name)
		}
		if got != 2 || back != 1 {
			t.Errorf("%s: %d packets read after the flap, want 2; neighbour entries written %d times, want once", tc.name, got, back)
		}
	}
}

// The kernel drops the neighbour entries of a device that goes down.
func TestNHRPWritesLostNeighboursAgain(t *testing.T) {
	a, now := netip.MustParseAddr, time.Unix(1000, 0)
	n := &nhrpNode{net: &nhrpNet{nodes: map[netip.Addr]*nhrpNode{}}, nbma: a("192.0.2.2"), neigh: map[netip.Addr]netip.Addr{}, routes: map[netip.Prefix]netip.Addr{}, rib: map[netip.Prefix][2]any{}}
	n.e = newNHRPEngine("Tunnel0", NHRPConfig{NetworkID: 1, Holdtime: 300, NHS: []NHRPServer{{"10.255.0.1", "192.0.2.1"}}}, netip.MustParsePrefix("10.255.0.2/24"), n.nbma, true, netip.Addr{}, n, now)
	for name, again := range map[string]func(){
		"after a flap":                func() { n.e.rewrite() },
		"when a packet waits for one": func() { n.missing = []netip.Addr{a("10.255.0.1")}; n.e.tick(now) },
	} {
		clear(n.neigh)
		again()
		if n.neigh[a("10.255.0.1")] != a("192.0.2.1") {
			t.Errorf("%s: %v", name, n.neigh)
		}
	}
}
