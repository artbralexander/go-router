package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
)

type lldpSock struct {
	sock *sockFD
	ifc  lldpIface
	idx  int
}

func openLLDPConn(ifc lldpIface) (lldpConn, error) {
	idx, err := ifaceIndex(ifc.Name)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(lldpEtherType)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(lldpEtherType), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet bind: %w", err)
	}
	// join the LLDP multicast group on the NIC: struct packet_mreq, type 0 = PACKET_MR_MULTICAST
	mreq := make([]byte, 16)
	binary.NativeEndian.PutUint32(mreq[0:], uint32(idx))
	binary.NativeEndian.PutUint16(mreq[4:], 0)
	binary.NativeEndian.PutUint16(mreq[6:], 6)
	copy(mreq[8:], lldpMulticast)
	const solPacket, packetAddMembership = 263, 1
	_ = syscall.SetsockoptString(fd, solPacket, packetAddMembership, string(mreq)) // best effort
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &lldpSock{sock: sock, ifc: ifc, idx: idx}, nil
}

func (s *lldpSock) Send(pdu []byte) error {
	var a [8]byte
	copy(a[:], lldpMulticast)
	return s.sock.sendto(EncodeLLDPFrame(s.ifc.MAC, pdu), &syscall.SockaddrLinklayer{Ifindex: s.idx, Halen: 6, Addr: a, Protocol: htons(lldpEtherType)})
}

func (s *lldpSock) Recv(buf []byte) (int, error) {
	frame := make([]byte, len(buf)+14)
	for {
		n, from, err := s.sock.recvfrom(frame)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return 0, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if n <= 14 {
			continue
		}
		return copy(buf, frame[14:n]), nil
	}
}

func (s *lldpSock) Close() error { return s.sock.Close() }

func ifaceIndex(name string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return i.Index, nil
}
