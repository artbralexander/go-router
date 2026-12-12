package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// A peer that drops every connection before the session establishes is retried
// at the connect-retry interval, not in a tight loop.
func TestBGPRejectedOpenWaitsForConnectRetry(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close()
		}
	}()
	b, err := newBGP(&BGPConfig{ASN: 65000, ConnectRetry: 5, HoldTime: 90, Listen: "127.0.0.1:0",
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65000, Port: ln.Addr().(*net.TCPAddr).Port}}},
		netip.MustParseAddr("1.1.1.1"), newMainRIB(nil))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	ldpWait(t, "first connection", func() bool { return dials.Load() > 0 })
	time.Sleep(time.Second)
	if n := dials.Load(); n > 2 {
		t.Errorf("%d connections in one second", n)
	}
}
