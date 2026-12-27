package main

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// One UDP socket per interface, bound to its device: it receives the group and unicast
// packets that arrive there, also for a member of a VRF.

type linuxRIPConn struct {
	c   *net.UDPConn
	ng  bool
	if4 int32
}

func openRIPSocket(d *dvIface, ng bool) (ripConn, error) {
	network, bind := "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), ripPort)
	if ng {
		network, bind = "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), ripngPort)
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = ripSockopts(int(fd), d, ng) })
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, bind.String())
	if err != nil {
		return nil, err
	}
	u := pc.(*net.UDPConn)
	_ = u.SetReadBuffer(1 << 20)
	return &linuxRIPConn{c: u, ng: ng, if4: int32(d.Index)}, nil
}

func ripSockopts(f int, d *dvIface, ng bool) error {
	set := syscall.SetsockoptInt
	if err := set(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	if err := syscall.BindToDevice(f, d.Name); err != nil {
		return err
	}
	if ng {
		_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, 0xc0)
		_ = set(f, syscall.IPPROTO_IPV6, 51, 1) // IPV6_RECVHOPLIMIT
		_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
		// RFC 2080 section 2.4.2: receivers check that updates come from this link
		_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
		if err := set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 255); err != nil {
			return err
		}
		if err := set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, d.Index); err != nil {
			return err
		}
		return syscall.SetsockoptIPv6Mreq(f, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
			&syscall.IPv6Mreq{Multiaddr: ripngGroup.As16(), Interface: uint32(d.Index)})
	}
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_TOS, 0xc0)
	_ = set(f, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	_ = set(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
	m := &syscall.IPMreqn{Ifindex: int32(d.Index)}
	if err := syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, m); err != nil {
		return err
	}
	m.Multiaddr = ripGroup.As4()
	return syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, m)
}

func (c *linuxRIPConn) Send(src netip.Addr, dst netip.AddrPort, b []byte) error {
	var oob []byte
	if src.IsValid() {
		oob = pktInfo(src, int(c.if4))
	}
	_, _, err := c.c.WriteMsgUDPAddrPort(b, oob, dst)
	return err
}

// pktInfo is the control message that sets a packet's source address and interface.
func pktInfo(src netip.Addr, ifindex int) []byte {
	if src.Is4() {
		b := make([]byte, syscall.CmsgSpace(syscall.SizeofInet4Pktinfo))
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = syscall.IPPROTO_IP, syscall.IP_PKTINFO
		h.SetLen(syscall.CmsgLen(syscall.SizeofInet4Pktinfo))
		p := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
		p.Ifindex, p.Spec_dst = int32(ifindex), src.As4()
		return b
	}
	b := make([]byte, syscall.CmsgSpace(syscall.SizeofInet6Pktinfo))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	h.SetLen(syscall.CmsgLen(syscall.SizeofInet6Pktinfo))
	p := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&b[syscall.CmsgLen(0)]))
	p.Addr, p.Ifindex = src.As16(), uint32(ifindex)
	return b
}

func (c *linuxRIPConn) Recv(b []byte) (int, netip.AddrPort, int, error) {
	var oob [128]byte
	n, on, _, from, err := c.c.ReadMsgUDPAddrPort(b, oob[:])
	if err != nil {
		return 0, from, -1, err
	}
	hop := -1
	if c.ng {
		hop = bfdTTL(oob[:on])
	}
	return n, from, hop, nil
}

func (c *linuxRIPConn) Close() error { return c.c.Close() }
