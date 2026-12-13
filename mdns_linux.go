package main

import (
	"context"
	"net"
	"syscall"
)

func openMDNS(name string) (*net.UDPConn, error) {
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
	p, err := lc.ListenPacket(context.Background(), "udp4", mdnsAddr.String())
	if err != nil {
		return nil, err
	}
	return p.(*net.UDPConn), nil
}
