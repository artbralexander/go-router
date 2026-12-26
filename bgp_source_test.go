package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func bgpState(b *BGP) string {
	for _, n := range b.NeighborStatus() {
		return n.State + " " + n.LastError
	}
	return ""
}

// A peer group with an update-source of one family may hold neighbors of the other: for
// those the address is ignored, and the session comes up from the default source. The
// remote side is passive, so only the outgoing connection can bring the session up.
func TestBGPUpdateSourceOfOtherFamilyConnects(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, local, remote, source string }{
		{"IPv4 neighbor, IPv6 source", "127.0.0.1", "127.0.0.2", "2001:db8::1"},
		{"IPv6 neighbor, IPv4 source", "::1", "::1", "192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", net.JoinHostPort(tc.remote, "0"))
			if err != nil {
				t.Skip(err)
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port
			a, err := newBGP(&BGPConfig{ASN: 65001, Listen: net.JoinHostPort(tc.local, "0"), HoldTime: 9, ConnectRetry: 1,
				PeerGroups: map[string]NeighborConfig{"G": {RemoteAS: 65002, LocalAddress: tc.source, Port: port}},
				Neighbors:  []NeighborConfig{{Address: tc.remote, PeerGroup: "G"}}}, ip("1.1.1.1"), loopRIB())
			if err != nil {
				t.Fatal(err)
			}
			log := &syncBuffer{}
			a.log = slog.New(slog.NewTextHandler(log, nil))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go a.Run(ctx)
			ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
			for range 3 { // three connections: the warning must not be repeated
				conn, err := ln.Accept()
				if err != nil {
					t.Fatalf("the router does not connect: %v (state %s)", err, bgpState(a))
				}
				conn.Close()
			}
			if n := strings.Count(log.String(), "update-source"); n != 1 {
				t.Errorf("%d update-source warnings, want 1:\n%s", n, log)
			}
		})
	}
}

// A neighbor inside a listen range that is configured while its dynamic session exists
// (or that reconnects while a change rebuilds it) replaces the dynamic neighbor.
func TestBGPStaticNeighborReplacesDynamic(t *testing.T) {
	t.Parallel()
	pa := freePort(t, "127.0.0.1")
	group := map[string]NeighborConfig{"G": {RemoteAS: 65002}}
	cfg := func(ns ...NeighborConfig) *BGPConfig {
		return &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
			PeerGroups: group, ListenRanges: []ListenRange{{Prefix: "127.0.0.0/8", PeerGroup: "G"}}, Neighbors: ns}
	}
	a, err := newBGP(cfg(), ip("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:0", HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Port: pa, LocalAddress: "127.0.0.2"}}}, ip("2.2.2.2"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	up := func() bool { return strings.HasPrefix(bgpState(a), "Established") }
	waitFor(t, 10*time.Second, "the dynamic session", up)
	if a.peerAt(ip("127.0.0.2")).dynamic == "" {
		t.Fatal("not a dynamic neighbor")
	}
	if err := a.reconfigure(cfg(NeighborConfig{Address: "127.0.0.2", PeerGroup: "G", Passive: true, Description: "static"}), a.pol, false); err != nil {
		t.Fatalf("configuring the neighbor: %v", err)
	}
	p := a.peerAt(netip.MustParseAddr("127.0.0.2"))
	if p == nil || p.dynamic != "" || p.cfg.Description != "static" {
		t.Fatalf("the dynamic neighbor is still there: %+v", p)
	}
	waitFor(t, 15*time.Second, "the static session", up)
}

// "no neighbor G peer-group" takes the group's lines and what refers to it along.
func TestCLINoPeerGroupRemovesTheGroup(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter bgp 65000\n neighbor G peer-group\n neighbor G remote-as 65001\n neighbor G2 peer-group\n neighbor G2 remote-as 65002\n neighbor 192.0.2.2 peer-group G\n bgp listen range 192.0.2.0/24 peer-group G\n address-family ipv6 unicast\n  neighbor G activate\n  neighbor G2 activate\n")
	e.mustApply(t, "router bgp 65000", "no neighbor G peer-group", "end")
	bg := e.r.config().BGP
	if _, ok := bg.PeerGroups["G"]; ok || len(bg.Neighbors) != 0 || len(bg.ListenRanges) != 0 || len(bg.PeerGroups) != 1 {
		t.Fatalf("groups %v, neighbors %v, ranges %v", bg.PeerGroups, bg.Neighbors, bg.ListenRanges)
	}
}

// A neighbor may call two of our addresses, as an FRR with "neighbor" lines for a loopback
// in a VRF and one in the default table does. Whichever connection comes first, the session
// ends up on the update-source address, and stays there. With no better connection, one to
// another address is a session as before.
func TestBGPSessionMovesToUpdateSource(t *testing.T) {
	t.Parallel()
	port := freePort(t, "0.0.0.0")
	b, err := newBGP(&BGPConfig{ASN: 65001, Listen: "0.0.0.0:" + strconv.Itoa(port), HoldTime: 90, ConnectRetry: 60,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, LocalAddress: "127.0.0.1", Passive: true}}}, ip("1.1.1.1"), loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	b.log = slog.New(slog.NewTextHandler(log, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	p := b.peers[ip("127.0.0.2")]
	on := func(addr string) func() bool {
		return func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.est != nil && p.est.localAddr == ip(addr)
		}
	}
	// call connects to one of the addresses and speaks for the neighbor. The channel gives the
	// NOTIFICATION that ends the connection.
	call := func(to string) <-chan *notifyError {
		t.Helper()
		var c net.Conn
		waitFor(t, 5*time.Second, "a connection to "+to, func() bool {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: time.Second}
			d.SetMultipathTCP(false)
			var err error
			c, err = d.Dial("tcp", net.JoinHostPort(to, strconv.Itoa(port)))
			return err == nil
		})
		t.Cleanup(func() { c.Close() })
		end := make(chan *notifyError, 1)
		go func() {
			defer close(end)
			_, _ = c.Write(encodeOpen(&bgpOpenMsg{ASN: 65002, HoldTime: 90, RouterID: ip("2.2.2.2"), Families: []afiSafi{famIPv4}}))
			for {
				typ, body, err := readBGPMessage(c)
				if err != nil {
					return
				}
				switch typ {
				case bgpOpen:
					_, _ = c.Write(encodeKeepalive())
				case bgpNotification:
					end <- decodeNotification(body)
					return
				}
			}
		}()
		return end
	}
	refused := func(what string, end <-chan *notifyError) {
		t.Helper()
		var n *notifyError
		waitFor(t, 5*time.Second, what+" to end", func() bool {
			select {
			case n = <-end:
				return true
			default:
				return false
			}
		})
		if n == nil || n.Code != 6 || n.Subcode != 7 {
			t.Fatalf("%s: ended with %v, not Cease, Connection Collision Resolution", what, n)
		}
	}
	wrong := call("127.0.0.3")
	waitFor(t, 5*time.Second, "a session to the other address", on("127.0.0.3"))
	right := call("127.0.0.1")
	waitFor(t, 5*time.Second, "the session on the update-source address", on("127.0.0.1"))
	refused("the session to the other address", wrong)
	refused("a later connection to the other address", call("127.0.0.3"))
	select {
	case n := <-right:
		t.Fatalf("the right session ended: %v", n)
	case <-time.After(300 * time.Millisecond):
	}
	if !on("127.0.0.1")() || p.flapCount() != 0 {
		t.Errorf("session on the update-source address: %v, flaps %d", on("127.0.0.1")(), p.flapCount())
	}
	if n := strings.Count(log.String(), "session replaced"); n != 1 {
		t.Errorf("replaced %d times, want once:\n%s", n, log)
	}
}
