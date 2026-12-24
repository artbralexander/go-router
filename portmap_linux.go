package main

import (
	"context"
	"net"
	"net/netip"
	"syscall"
)

// openSSDP opens the discovery socket of an inside interface: bound to it, in the UPnP
// group there, and with a hop limit that keeps announcements on the link.
func openSSDP(name string, index int, v6 bool) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, r syscall.RawConn) error {
		var e error
		err := r.Control(func(fd uintptr) {
			s := int(fd)
			set := func(level, opt, v int) {
				if e == nil {
					e = syscall.SetsockoptInt(s, level, opt, v)
				}
			}
			if e = syscall.BindToDevice(s, name); e != nil {
				return
			}
			// another program on the router may discover devices too
			set(syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if v6 {
				set(syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
				set(syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 2)
				set(syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, index)
				if e == nil {
					e = syscall.SetsockoptIPv6Mreq(s, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
						&syscall.IPv6Mreq{Interface: uint32(index), Multiaddr: ssdpGroup6.Addr().As16()})
				}
				return
			}
			set(syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
			set(syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 2)
			req := &syscall.IPMreqn{Ifindex: int32(index)}
			if e == nil {
				e = syscall.SetsockoptIPMreqn(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, req)
			}
			req.Multiaddr = ssdpGroup4.Addr().As4()
			if e == nil {
				e = syscall.SetsockoptIPMreqn(s, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, req)
			}
		})
		if err != nil {
			return err
		}
		return e
	}}
	network, any := "udp4", netip.IPv4Unspecified()
	if v6 {
		network, any = "udp6", netip.IPv6Unspecified()
	}
	return lc.ListenPacket(context.Background(), network, netip.AddrPortFrom(any, ssdpPort).String())
}
