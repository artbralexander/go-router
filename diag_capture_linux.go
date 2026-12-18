package main

// The packet sockets of "monitor capture" (diag_capture.go).

import (
	"net"
	"syscall"
	"time"
)

type capSocket struct {
	s     *sockFD
	iface string
	snap  int
	buf   []byte
}

// openCapSource opens a cooked packet socket (no link header, so tunnels look like
// Ethernet ports) for every protocol on one interface, both directions.
func openCapSource(name string, snap int) (capSource, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &capSocket{s: s, iface: name, snap: snap, buf: make([]byte, 65536)}, nil
}

func (c *capSocket) Read() (capFrame, error) {
	for {
		var n int
		var from syscall.Sockaddr
		err := c.s.read(func(fd int) (e error) {
			n, from, e = syscall.Recvfrom(fd, c.buf, syscall.MSG_TRUNC)
			return e
		})
		if err != nil {
			return capFrame{}, err
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok {
			continue
		}
		keep := min(n, c.snap, len(c.buf))
		return capFrame{Time: time.Now(), Iface: c.iface, Out: ll.Pkttype == syscall.PACKET_OUTGOING, Etype: htons(ll.Protocol),
			Hatype: ll.Hatype, Addr: append([]byte(nil), ll.Addr[:min(int(ll.Halen), 8)]...), Data: append([]byte(nil), c.buf[:keep]...), OrigLen: n}, nil
	}
}

func (c *capSocket) Close() error { return c.s.Close() }
