package main

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type sentConn struct{ sent, closed chan struct{} }

func (s *sentConn) Send(netip.Addr, []byte) error {
	select {
	case s.sent <- struct{}{}:
	default:
	}
	return nil
}
func (s *sentConn) Recv([]byte) ([]byte, netip.Addr, error) {
	<-s.closed
	return nil, netip.Addr{}, errors.New("closed")
}
func (s *sentConn) Close() error { close(s.closed); return nil }

// A link-local address cannot be bound while it is tentative, and a port without a
// cable has none. Neither may end the router: the daemon waits.
func TestRAWaitsForTheInterface(t *testing.T) {
	r := &raIface{name: "lan0", ifc: &ifaceInfo{Name: "lan0"}, interval: time.Hour, kick: make(chan struct{}, 1)}
	conn := &sentConn{sent: make(chan struct{}, 1), closed: make(chan struct{})}
	var lookups, opens atomic.Int32
	d := &RADaemon{ifaces: []*raIface{r}, log: discardLogger(), now: time.Now, retry: time.Millisecond,
		resolve: func(string) (*ifaceInfo, error) {
			if lookups.Add(1) < 3 {
				return nil, errors.New("no IPv6 link-local address")
			}
			return &ifaceInfo{Name: "lan0", LL: netip.MustParseAddr("fe80::1")}, nil
		},
		openSock: func(*ifaceInfo) (icmp6Conn, error) {
			if opens.Add(1) < 3 {
				return nil, errors.New("bind: cannot assign requested address")
			}
			return conn, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case <-conn.sent:
	case err := <-done:
		t.Fatalf("Run ended (%v), which stops the router", err)
	case <-time.After(3 * time.Second):
		t.Fatal("never advertised")
	}
	d.Status()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// When the port is made again, the old socket is bound to a device that is gone.
func TestRAFollowsARecreatedInterface(t *testing.T) {
	r := &raIface{name: "lan0", ifc: &ifaceInfo{Name: "lan0", Index: 5, LL: netip.MustParseAddr("fe80::1")}, interval: time.Hour, kick: make(chan struct{}, 1)}
	var index atomic.Int32
	index.Store(5)
	opened := make(chan int, 10)
	d := &RADaemon{ifaces: []*raIface{r}, log: discardLogger(), now: time.Now, retry: time.Millisecond,
		stale: func(i *ifaceInfo) bool { return i.Index != int(index.Load()) },
		resolve: func(string) (*ifaceInfo, error) {
			return &ifaceInfo{Name: "lan0", Index: int(index.Load()), LL: netip.MustParseAddr("fe80::1")}, nil
		},
		openSock: func(i *ifaceInfo) (icmp6Conn, error) {
			opened <- i.Index
			return &sentConn{sent: make(chan struct{}, 1), closed: make(chan struct{})}, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)
	for _, want := range []int{5, 9} {
		index.Store(int32(want))
		select {
		case got := <-opened:
			if got != want {
				t.Fatalf("socket on interface %d, want %d", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no socket on interface %d", want)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if len(opened) > 0 {
		t.Error("the socket is made again although nothing changed")
	}
}
