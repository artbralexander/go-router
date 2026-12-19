//go:build linux

package main

import (
	"net/netip"
	"syscall"
)

// nhrpSock reads and sends NHRP (GRE protocol 0x2001) on a tunnel device through a
// packet socket: the link-layer address of a GRE device is the NBMA address, so the
// kernel writes the outer header to the address we give and tells us where a packet
// came from. With redirect, a second socket reads the first 96 bytes of the IPv4
// packets arriving through the tunnel.
type nhrpSock struct {
	ctl, data *sockFD
	ifindex   int
}

func openNHRPPacketSock(ifindex int, proto uint16, snap uint32) (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(proto)))
	if err != nil {
		return nil, err
	}
	if snap != 0 {
		// copy only the headers to us
		if err := syscall.AttachLsf(fd, []syscall.SockFilter{{Code: syscall.BPF_RET | syscall.BPF_K, K: snap}}); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifindex}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return newSockFD(fd)
}

func openNHRPIO(_ string, ifindex int, redirect bool) (nhrpIO, error) {
	ctl, err := openNHRPPacketSock(ifindex, nhrpEtherType, 0)
	if err != nil {
		return nil, err
	}
	s := &nhrpSock{ctl: ctl, ifindex: ifindex}
	if redirect {
		if s.data, err = openNHRPPacketSock(ifindex, syscall.ETH_P_IP, 96); err != nil {
			ctl.Close()
			return nil, err
		}
	}
	return s, nil
}

func llFrom(sa syscall.Sockaddr) netip.Addr {
	if ll, ok := sa.(*syscall.SockaddrLinklayer); ok && ll.Halen == 4 {
		a, _ := netip.AddrFromSlice(ll.Addr[:4])
		return a
	}
	return netip.Addr{}
}

func (s *nhrpSock) recv(buf []byte) (int, netip.Addr, error) {
	n, from, err := s.ctl.recvfrom(buf)
	return n, llFrom(from), err
}

func (s *nhrpSock) recvData(buf []byte) (int, netip.Addr, error) {
	for {
		n, from, err := s.data.recvfrom(buf)
		if err != nil {
			return 0, netip.Addr{}, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		return n, llFrom(from), nil
	}
}

func (s *nhrpSock) send(pkt []byte, nbma netip.Addr) error {
	to := &syscall.SockaddrLinklayer{Protocol: htons(nhrpEtherType), Ifindex: s.ifindex, Halen: 4}
	b := nbma.As4()
	copy(to.Addr[:], b[:])
	return s.ctl.sendto(pkt, to)
}

func (s *nhrpSock) Close() error {
	if s.data != nil {
		s.data.Close()
	}
	return s.ctl.Close()
}
