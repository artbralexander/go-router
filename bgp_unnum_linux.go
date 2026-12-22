//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// ndSock is a raw ICMPv6 socket for router discovery on one interface. It is not bound to
// an address: a socket bound to our link-local one would miss advertisements to ff02::1.
// The source goes with each packet instead, and the kernel refuses one that is still
// being checked for duplicates.
type ndSock struct {
	sock *sockFD
	idx  int
}

const (
	solICMPv6    = 58
	icmp6Filter  = 1
	ipv6Pktinfo  = 50
	ipv6RecvHop  = 51
	ipv6HopLimit = 52
)

func openNDSocket(ifname string, index int) (ndConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return nil, fmt.Errorf("icmpv6 socket: %w", err)
	}
	setup := func() error {
		if err := syscall.BindToDevice(fd, ifname); err != nil {
			return err
		}
		// a set bit blocks the type: only solicitations and advertisements pass
		filter := make([]byte, 32)
		for i := 0; i < 8; i++ {
			v := ^uint32(0)
			if i == 133/32 {
				v &^= 1<<(133%32) | 1<<(134%32)
			}
			binary.NativeEndian.PutUint32(filter[4*i:], v)
		}
		if err := setsockoptBytes(fd, solICMPv6, icmp6Filter, filter); err != nil {
			return fmt.Errorf("icmpv6 filter: %w", err)
		}
		for _, o := range [][2]int{{syscall.IPV6_MULTICAST_HOPS, 255}, {syscall.IPV6_UNICAST_HOPS, 255},
			{syscall.IPV6_MULTICAST_IF, index}, {syscall.IPV6_MULTICAST_LOOP, 0}, {ipv6RecvHop, 1}} {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, o[0], o[1]); err != nil {
				return fmt.Errorf("setsockopt %d: %w", o[0], err)
			}
		}
		if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
			&syscall.IPv6Mreq{Multiaddr: allRoutersLL.As16(), Interface: uint32(index)}); err != nil {
			return fmt.Errorf("join ff02::2: %w", err)
		}
		return nil
	}
	if err := setup(); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &ndSock{sock: sock, idx: index}, nil
}

func (s *ndSock) Send(src, dst netip.Addr, pkt []byte) error {
	oob := make([]byte, syscall.CmsgSpace(20))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level, h.Type = syscall.IPPROTO_IPV6, ipv6Pktinfo
	h.SetLen(syscall.CmsgLen(20))
	info := oob[syscall.CmsgLen(0):] // struct in6_pktinfo
	a := src.As16()
	copy(info, a[:])
	binary.NativeEndian.PutUint32(info[16:], uint32(s.idx))
	to := &syscall.SockaddrInet6{Addr: dst.As16(), ZoneId: uint32(s.idx)}
	return s.sock.write(func(fd int) error { return syscall.Sendmsg(fd, pkt, oob, to, 0) })
}

func (s *ndSock) Recv(buf []byte) (n int, src netip.Addr, hops int, err error) {
	oob := make([]byte, 128)
	var on int
	var from syscall.Sockaddr
	for {
		err = s.sock.read(func(fd int) (e error) {
			n, on, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err == syscall.EINTR || err == syscall.ENETDOWN { // the link went down: keep listening
			continue
		}
		break
	}
	if err != nil {
		return 0, netip.Addr{}, -1, err
	}
	hops = -1
	if msgs, e := syscall.ParseSocketControlMessage(oob[:on]); e == nil {
		for _, m := range msgs {
			if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == ipv6HopLimit && len(m.Data) >= 4 {
				hops = int(int32(binary.NativeEndian.Uint32(m.Data)))
			}
		}
	}
	if sa, ok := from.(*syscall.SockaddrInet6); ok {
		src = netip.AddrFrom16(sa.Addr)
	}
	return n, src, hops, nil
}

func (s *ndSock) Close() error { return s.sock.Close() }
