package main

import (
	"context"
	"log/slog"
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
	// Run logs before it calls the neighbor, and a disk with too much to do keeps a write to
	// the test's output for seconds: that is not what is measured here.
	b.log = slog.New(slog.DiscardHandler)
	ended := make(chan error, 1)
	start := time.Now()
	go func() { ended <- b.Run(ctx) }()
	if err := within(8*time.Second, "the first connection", func() bool { return dials.Load() > 0 }); err != nil {
		p := b.peerAt(netip.MustParseAddr("127.0.0.1"))
		p.mu.Lock()
		defer p.mu.Unlock()
		select {
		case e := <-ended:
			t.Fatalf("%v: BGP ended: %v", err, e)
		default:
			t.Fatalf("%v after %v: %s, %q", err, time.Since(start), p.state, p.lastError)
		}
	}
	time.Sleep(time.Second)
	n, most := dials.Load(), 2+int32(time.Since(start)/(3*time.Second)) // an interval is 3.75 s or more
	if n > most {
		t.Errorf("%d connections in %v", n, time.Since(start))
	}
}
