package main

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

// ============================================================================
// Sockets of the DHCP server and relay agents. The server port (67, or 547 for
// DHCPv6) is needed by both the server and the relay agent: on a VRF the server
// receives relayed requests and the relay agent the servers' replies, on the
// same address and port. Each socket is opened once and shared; every user
// registers a handler, and each received packet is offered to all of them.
// ============================================================================

// dhcpConn is a UDP socket that reports where each packet was sent to.
type dhcpConn interface {
	recv(buf []byte) (n int, src netip.AddrPort, dst netip.Addr, ifindex int, err error)
	send(b []byte, to netip.AddrPort, ifindex int) error
	Close() error
}

// dhcpPkt is a received packet with its socket.
type dhcpPkt struct {
	b       []byte
	src     netip.AddrPort
	dst     netip.Addr // where it was sent: an address of ours, broadcast or multicast
	ifindex int        // the interface it arrived on
	conn    dhcpConn
	dev     string // the device the socket is bound to ("" for the default VRF)
}

type dhcpHandler func(p dhcpPkt)

type sharedDHCPSock struct {
	conn     dhcpConn
	handlers map[int]dhcpHandler
	next     int
}

var dhcpSocks = struct {
	sync.Mutex
	m map[string]*sharedDHCPSock
}{m: map[string]*sharedDHCPSock{}}

// openDHCPConn opens a socket on port, bound to dev (a port or VRF device; "" for the
// default VRF). Replaced in tests.
var openDHCPConn = listenDHCPConn

// shareDHCPSock registers h on the socket for (v6, dev, port), opening it if needed.
// The returned function removes h, and closes the socket with the last handler.
func shareDHCPSock(v6 bool, dev string, port int, h dhcpHandler) (dhcpConn, func(), error) {
	key := dhcpSockKey(v6, dev, port)
	dhcpSocks.Lock()
	defer dhcpSocks.Unlock()
	s := dhcpSocks.m[key]
	if s == nil {
		conn, err := openDHCPConn(v6, dev, port)
		if err != nil {
			return nil, nil, err
		}
		s = &sharedDHCPSock{conn: conn, handlers: map[int]dhcpHandler{}}
		dhcpSocks.m[key] = s
		go s.read(dev)
	}
	id := s.next
	s.next++
	s.handlers[id] = h
	var once sync.Once
	return s.conn, func() {
		once.Do(func() {
			dhcpSocks.Lock()
			defer dhcpSocks.Unlock()
			delete(s.handlers, id)
			if len(s.handlers) == 0 {
				s.conn.Close()
				if dhcpSocks.m[key] == s {
					delete(dhcpSocks.m, key)
				}
			}
		})
	}, nil
}

func dhcpSockKey(v6 bool, dev string, port int) string {
	fam := "4"
	if v6 {
		fam = "6"
	}
	return fam + "|" + dev + "|" + strconv.Itoa(port)
}

func (s *sharedDHCPSock) read(dev string) {
	buf := make([]byte, 4096)
	for {
		n, src, dst, idx, err := s.conn.recv(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Debug("dhcp socket closed", "dev", dev, "err", err)
			}
			return
		}
		b := append([]byte(nil), buf[:n]...)
		dhcpSocks.Lock()
		hs := make([]dhcpHandler, 0, len(s.handlers))
		for _, h := range s.handlers {
			hs = append(hs, h)
		}
		dhcpSocks.Unlock()
		for _, h := range hs {
			h(dhcpPkt{b: b, src: src, dst: dst, ifindex: idx, conn: s.conn, dev: dev})
		}
	}
}
