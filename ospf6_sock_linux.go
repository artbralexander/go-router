//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// Raw IPv6 socket for OSPFv3 (protocol 89). The kernel computes and checks
// the pseudo-header checksum (IPV6_CHECKSUM at offset 12), and the packet
// info option gives the destination address of each datagram.

type rawIP6Conn struct {
	sock *sockFD
	ifx  int
	ll   netip.Addr // source address of everything we send
}

const (
	ip6Checksum     = 7
	ip6MulticastIf  = 17
	ip6MulticastHop = 18
	ip6MulticastLp  = 19
	ip6JoinGroup    = 20
	ip6LeaveGroup   = 21
	ip6RecvPktinfo  = 49
)

func openOSPF6Socket(ifc *ifaceInfo) (pktConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 89)
	if err != nil {
		return nil, fmt.Errorf("raw ipv6 socket: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			syscall.Close(fd)
		}
	}()
	if err := syscall.BindToDevice(fd, ifc.Name); err != nil {
		return nil, fmt.Errorf("bind to %s: %w", ifc.Name, err)
	}
	for _, o := range []struct{ lvl, opt, val int }{
		{syscall.IPPROTO_IPV6, ip6Checksum, 12},
		{syscall.IPPROTO_IPV6, ip6MulticastHop, 1},
		{syscall.IPPROTO_IPV6, ip6MulticastLp, 0},
		{syscall.IPPROTO_IPV6, ip6MulticastIf, ifc.Index},
		{syscall.IPPROTO_IPV6, ip6RecvPktinfo, 1},
	} {
		if err := syscall.SetsockoptInt(fd, o.lvl, o.opt, o.val); err != nil {
			return nil, fmt.Errorf("setsockopt %d: %w", o.opt, err)
		}
	}
	if err := ipv6Membership(fd, ip6JoinGroup, ifc, allSPF6Routers); err != nil {
		return nil, err
	}
	ok = true
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &rawIP6Conn{sock: sock, ifx: ifc.Index, ll: ifc.LL}, nil
}

// DisableChecksum turns off the kernel's pseudo-header checksum on send and
// receive. With the authentication trailer (RFC 7166) the checksum field is
// zero and the HMAC protects the packet.
func (c *rawIP6Conn) DisableChecksum() error {
	return c.sock.control(func(fd int) error { return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ip6Checksum, -1) })
}

func ipv6Membership(fd, opt int, ifc *ifaceInfo, group netip.Addr) error {
	b := make([]byte, 20)
	g := group.As16()
	copy(b, g[:])
	*(*uint32)(unsafe.Pointer(&b[16])) = uint32(ifc.Index)
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.IPPROTO_IPV6, uintptr(opt),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if e != 0 {
		return fmt.Errorf("multicast %s: %w", group, e)
	}
	return nil
}

func (c *rawIP6Conn) Join(ifc *ifaceInfo, g netip.Addr) error {
	return c.sock.control(func(fd int) error { return ipv6Membership(fd, ip6JoinGroup, ifc, g) })
}
func (c *rawIP6Conn) Leave(ifc *ifaceInfo, g netip.Addr) error {
	return c.sock.control(func(fd int) error { return ipv6Membership(fd, ip6LeaveGroup, ifc, g) })
}

func (c *rawIP6Conn) Send(dst netip.Addr, pkt []byte) error {
	sa := &syscall.SockaddrInet6{Addr: dst.As16()}
	if dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() {
		sa.ZoneId = uint32(c.ifx)
	}
	if !c.ll.IsValid() {
		return c.sock.sendto(pkt, sa)
	}
	// Pin the source to the link-local address: while it is tentative or when a
	// global address exists the kernel would otherwise pick another one.
	cm := make([]byte, syscall.CmsgSpace(20))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&cm[0]))
	h.Level, h.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	h.SetLen(syscall.CmsgLen(20))
	a := c.ll.As16()
	d := cm[syscall.CmsgLen(0):]
	copy(d, a[:])
	*(*uint32)(unsafe.Pointer(&d[16])) = uint32(c.ifx)
	return c.sock.write(func(fd int) error { return syscall.Sendmsg(fd, pkt, cm, sa, 0) })
}

func (c *rawIP6Conn) Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error) {
	oob := make([]byte, 128)
	for {
		var n, oobn int
		var from syscall.Sockaddr
		err := c.sock.read(func(fd int) (e error) {
			n, oobn, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, netip.Addr{}, netip.Addr{}, err
		}
		sa, _ := from.(*syscall.SockaddrInet6)
		if sa == nil {
			continue
		}
		var dst netip.Addr
		if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= 16 {
					var a [16]byte
					copy(a[:], m.Data[:16])
					dst = netip.AddrFrom16(a)
				}
			}
		}
		return buf[:n], netip.AddrFrom16(sa.Addr), dst, nil
	}
}

func (c *rawIP6Conn) Close() error { return c.sock.Close() }
