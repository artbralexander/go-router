package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"unsafe"
)

// pktinfoConn is a UDP socket that receives each packet's destination address and
// interface (IP_PKTINFO, IPV6_RECVPKTINFO).
type pktinfoConn struct {
	c  *net.UDPConn
	v6 bool
}

// listenDHCPConn opens UDP port on dev ("" for the default VRF), with SO_REUSEADDR so
// that sockets bound to different devices coexist, and broadcasts allowed.
func listenDHCPConn(v6 bool, dev string, port int) (dhcpConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			set := func(level, opt int) {
				if serr == nil {
					serr = syscall.SetsockoptInt(int(fd), level, opt, 1)
				}
			}
			set(syscall.SOL_SOCKET, syscall.SO_REUSEADDR)
			if v6 {
				set(syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO)
			} else {
				set(syscall.SOL_SOCKET, syscall.SO_BROADCAST)
				set(syscall.IPPROTO_IP, syscall.IP_PKTINFO)
			}
			if serr == nil && dev != "" {
				serr = syscall.BindToDevice(int(fd), dev)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	network, addr := "udp4", fmt.Sprintf("0.0.0.0:%d", port)
	if v6 {
		network, addr = "udp6", fmt.Sprintf("[::]:%d", port)
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	if v6 && dev != "" && !isVRFDevice(dev) {
		// a port: receive what clients send to All_DHCP_Relay_Agents_and_Servers
		ifc, err := net.InterfaceByName(dev)
		if err == nil {
			var raw syscall.RawConn
			if raw, err = conn.SyscallConn(); err == nil {
				var join error
				err = raw.Control(func(fd uintptr) {
					join = syscall.SetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
						&syscall.IPv6Mreq{Multiaddr: allDHCPServers.As16(), Interface: uint32(ifc.Index)})
				})
				if err == nil {
					err = join
				}
			}
		}
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("join ff02::1:2 on %s: %w", dev, err)
		}
	}
	return &pktinfoConn{c: conn, v6: v6}, nil
}

func (p *pktinfoConn) recv(buf []byte) (int, netip.AddrPort, netip.Addr, int, error) {
	oob := make([]byte, 128)
	n, oobn, _, src, err := p.c.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, err
	}
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	var dst netip.Addr
	idx := 0
	msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		switch {
		case !p.v6 && m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(syscall.Inet4Pktinfo{})):
			pi := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			dst, idx = netip.AddrFrom4(pi.Addr), int(pi.Ifindex)
		case p.v6 && m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(syscall.Inet6Pktinfo{})):
			pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			dst, idx = netip.AddrFrom16(pi.Addr), int(pi.Ifindex)
		}
	}
	return n, src, dst, idx, nil
}

func (p *pktinfoConn) send(b []byte, to netip.AddrPort, ifindex int) error {
	ua := &net.UDPAddr{IP: to.Addr().AsSlice(), Port: int(to.Port())}
	if p.v6 && ifindex > 0 && (to.Addr().IsLinkLocalUnicast() || to.Addr().IsMulticast()) {
		ua.Zone = strconv.Itoa(ifindex)
	}
	_, err := p.c.WriteToUDP(b, ua)
	return err
}

// sendFrom is send with the IPv6 source address pinned (IPV6_PKTINFO); the kernel
// refuses a tentative address with EINVAL.
func (p *pktinfoConn) sendFrom(b []byte, to netip.AddrPort, ifindex int, src netip.Addr) error {
	if !p.v6 || !src.Is6() {
		return p.send(b, to, ifindex)
	}
	ua := netip.AddrPortFrom(to.Addr(), to.Port())
	if ifindex > 0 && (to.Addr().IsLinkLocalUnicast() || to.Addr().IsMulticast()) {
		ua = netip.AddrPortFrom(to.Addr().WithZone(strconv.Itoa(ifindex)), to.Port())
	}
	cm := make([]byte, syscall.CmsgSpace(syscall.SizeofInet6Pktinfo))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&cm[0]))
	h.Level, h.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	h.SetLen(syscall.CmsgLen(syscall.SizeofInet6Pktinfo))
	pi := (*syscall.Inet6Pktinfo)(unsafe.Pointer(&cm[syscall.CmsgLen(0)]))
	pi.Addr = src.As16()
	_, _, err := p.c.WriteMsgUDPAddrPort(b, cm, ua)
	return err
}

func (p *pktinfoConn) Close() error { return p.c.Close() }
