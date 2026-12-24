//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// Sockets of sham links: raw, in the VRF, bound to the local end's address. They stay
// unconnected, because an ICMP error would end the receive loop of a connected one; the
// instance checks the sender. Every packet leaves with TTL 255.

const (
	ip6UnicastHops  = 16
	ip6RecvHopLimit = 51
	ip6HopLimit     = 52
	ip6TClass       = 67
)

type shamConn struct {
	*rawIPConn
	minTTL   func() int
	fromSite func(ifindex int) bool
}

type shamConn6 struct {
	*rawIP6Conn
	minTTL   func() int
	fromSite func(ifindex int) bool
}

func openShamSocket(vrf string, k shamKey, minTTL func() int, fromSite func(ifindex int) bool) (pktConn, error) {
	v6 := k.src.Is6()
	fam := syscall.AF_INET
	var sa syscall.Sockaddr = &syscall.SockaddrInet4{}
	if v6 {
		fam, sa = syscall.AF_INET6, &syscall.SockaddrInet6{Addr: k.src.As16()}
	} else {
		sa = &syscall.SockaddrInet4{Addr: k.src.As4()}
	}
	fd, err := syscall.Socket(fam, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 89)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	fail := func(what string, err error) (pktConn, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := syscall.BindToDevice(fd, vrf); err != nil {
		return fail("bind to vrf "+vrf, err)
	}
	opts := []struct{ lvl, opt, val int }{
		{syscall.IPPROTO_IP, syscall.IP_TTL, shamTTL}, {syscall.IPPROTO_IP, syscall.IP_TOS, 0xc0}, {syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1}}
	if v6 {
		opts = []struct{ lvl, opt, val int }{
			{syscall.IPPROTO_IPV6, ip6Checksum, 12}, {syscall.IPPROTO_IPV6, ip6UnicastHops, shamTTL}, {syscall.IPPROTO_IPV6, ip6TClass, 0xc0},
			{syscall.IPPROTO_IPV6, ip6RecvPktinfo, 1}, {syscall.IPPROTO_IPV6, ip6RecvHopLimit, 1}}
	}
	for _, o := range opts {
		if err := syscall.SetsockoptInt(fd, o.lvl, o.opt, o.val); err != nil {
			return fail(fmt.Sprintf("setsockopt %d", o.opt), err)
		}
	}
	if err := syscall.Bind(fd, sa); err != nil {
		return fail("bind to "+k.src.String(), err)
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	if v6 {
		return &shamConn6{&rawIP6Conn{sock: sock, ll: k.src}, minTTL, fromSite}, nil
	}
	return &shamConn{&rawIPConn{sock: sock}, minTTL, fromSite}, nil
}

// shamRecv receives one packet with its interface index and, for IPv6, destination and hop limit.
func shamRecv(s *sockFD, buf []byte) (n int, from syscall.Sockaddr, ifindex, hops int, dst netip.Addr, err error) {
	oob := make([]byte, 128)
	oobn := 0
	for {
		err = s.read(func(fd int) (e error) {
			n, oobn, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return
	}
	msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		switch {
		case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= 12:
			ifindex = int(*(*int32)(unsafe.Pointer(&m.Data[0])))
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= 20:
			dst = netip.AddrFrom16([16]byte(m.Data[:16]))
			ifindex = int(*(*uint32)(unsafe.Pointer(&m.Data[16])))
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == ip6HopLimit && len(m.Data) >= 4:
			hops = int(*(*int32)(unsafe.Pointer(&m.Data[0])))
		}
	}
	return
}

func (c *shamConn) Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error) {
	for {
		n, _, ifindex, _, _, err := shamRecv(c.sock, buf)
		if err != nil {
			return nil, netip.Addr{}, netip.Addr{}, err
		}
		if n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl || int(buf[8]) < c.minTTL() || c.fromSite(ifindex) {
			continue
		}
		return buf[ihl:n], addr4(buf[12:16]), addr4(buf[16:20]), nil
	}
}

func (c *shamConn6) Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error) {
	for {
		n, from, ifindex, hops, dst, err := shamRecv(c.sock, buf)
		if err != nil {
			return nil, netip.Addr{}, netip.Addr{}, err
		}
		sa, _ := from.(*syscall.SockaddrInet6)
		if sa == nil || hops < c.minTTL() || c.fromSite(ifindex) {
			continue
		}
		return buf[:n], netip.AddrFrom16(sa.Addr), dst, nil
	}
}
