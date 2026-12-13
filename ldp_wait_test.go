package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// noAddrNet is a router whose transport address is not configured until ready is set.
type noAddrNet struct {
	*ldpTestNet
	ready atomic.Bool
}

func (n *noAddrNet) OpenHello(ifname string, local netip.Addr) (ldpHelloConn, error) {
	if !n.ready.Load() {
		return nil, errors.New("bind: cannot assign requested address")
	}
	return n.ldpTestNet.OpenHello(ifname, local)
}

// A missing transport address must not end LDP (which would take the router down).
func TestLDPWaitsForTransportAddress(t *testing.T) {
	t.Parallel()
	if ln, err := net.Listen("tcp4", "127.0.1.9:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	id := netip.MustParseAddr("127.0.1.9")
	n := &noAddrNet{ldpTestNet: &ldpTestNet{bus: newLDPBus(), transport: id, ifaces: map[string]netip.Addr{}, md5: map[netip.Addr]string{}}}
	l := newLDP(&MPLSConfig{}, id, newMainRIB(nil), n, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	ldpWait(t, "the reason is shown", func() bool { return l.Status().Waiting != "" })
	select {
	case err := <-done:
		t.Fatalf("LDP ended: %v", err)
	case <-time.After(700 * time.Millisecond):
	}
	n.ready.Store(true)
	ldpWait(t, "LDP starts once the address exists", func() bool { return l.Status().Waiting == "" })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
