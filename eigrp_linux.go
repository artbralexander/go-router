package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// One raw socket for IP protocol 88 per interface, bound to its device: it receives the
// group and unicast packets that arrive there, also for a member of a VRF.

type linuxEIGRPConn struct {
	c       *net.IPConn
	ifindex int
	group   netip.Addr
}

func openEIGRPSocket(d *dvIface, v6 bool) (eigrpConn, error) {
	network, bind, group := "ip4", "0.0.0.0", eigrpGroup
	if v6 {
		network, bind, group = "ip6", "::", eigrpGroup6
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = eigrpSockopts(int(fd), d, v6) }); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), fmt.Sprintf("%s:%d", network, eigrpProto), bind)
	if err != nil {
		return nil, err
	}
	u := pc.(*net.IPConn)
	_ = u.SetReadBuffer(1 << 20)
	return &linuxEIGRPConn{c: u, ifindex: d.Index, group: group}, nil
}

func eigrpSockopts(f int, d *dvIface, v6 bool) error {
	set := syscall.SetsockoptInt
	if err := syscall.BindToDevice(f, d.Name); err != nil {
		return err
	}
	if v6 {
		_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, 0xc0)
		_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
		if err := set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, d.Index); err != nil {
			return err
		}
		return syscall.SetsockoptIPv6Mreq(f, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
			&syscall.IPv6Mreq{Multiaddr: eigrpGroup6.As16(), Interface: uint32(d.Index)})
	}
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_TOS, 0xc0)
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 2) // as IOS
	m := &syscall.IPMreqn{Ifindex: int32(d.Index)}
	if err := syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, m); err != nil {
		return err
	}
	m.Multiaddr = eigrpGroup.As4()
	return syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, m)
}

func (c *linuxEIGRPConn) Send(src, dst netip.Addr, b []byte) error {
	if !dst.IsValid() {
		dst = c.group
	}
	to := &net.IPAddr{IP: dst.AsSlice()}
	if dst.Is6() {
		to.Zone = fmt.Sprint(c.ifindex)
	}
	_, _, err := c.c.WriteMsgIP(b, pktInfo(src, c.ifindex), to)
	return err
}

func (c *linuxEIGRPConn) Recv(b []byte) (int, netip.Addr, error) {
	n, a, err := c.c.ReadFromIP(b)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	from, _ := netip.AddrFromSlice(a.IP)
	return n, from, nil
}

func (c *linuxEIGRPConn) Close() error { return c.c.Close() }
