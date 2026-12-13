package main

import (
	"context"
	"net"
	"syscall"
)

func openMDNS(l mdnsLink) (*net.UDPConn, error) {
	name := l.name
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: func(_, _ string, r syscall.RawConn) error {
		var e error
		err := r.Control(func(fd uintptr) {
			s := int(fd)
			if e = syscall.BindToDevice(s, name); e != nil {
				return
			}
			if e = syscall.SetsockoptInt(s, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); e != nil {
				return
			}
			if l.v6 {
				for opt, value := range map[int]int{syscall.IPV6_MULTICAST_LOOP: 0, syscall.IPV6_MULTICAST_HOPS: 255, syscall.IPV6_MULTICAST_IF: i.Index} {
					if e = syscall.SetsockoptInt(s, syscall.IPPROTO_IPV6, opt, value); e != nil {
						return
					}
				}
				req := &syscall.IPv6Mreq{Interface: uint32(i.Index)}
				copy(req.Multiaddr[:], l.addr().IP)
				e = syscall.SetsockoptIPv6Mreq(s, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, req)
				return
			}
			if e = syscall.SetsockoptInt(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0); e != nil {
				return
			}
			if e = syscall.SetsockoptInt(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255); e != nil {
				return
			}
			req := &syscall.IPMreqn{Ifindex: int32(i.Index)}
			if e = syscall.SetsockoptIPMreqn(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, req); e != nil {
				return
			}
			req.Multiaddr = [4]byte{224, 0, 0, 251}
			e = syscall.SetsockoptIPMreqn(s, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, req)
		})
		if err != nil {
			return err
		}
		return e
	}}
	network := "udp4"
	if l.v6 {
		network = "udp6"
	}
	p, err := lc.ListenPacket(context.Background(), network, l.addr().String())
	if err != nil {
		return nil, err
	}
	return p.(*net.UDPConn), nil
}
