package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

type snapPacket struct {
	s     *sockFD
	idx   int
	group mac6
}

// openSNAPConn opens a packet socket for the frames to 01:00:0c:cc:cc:cc.
func openSNAPConn(i snapIface) (snapConn, error) {
	return openGroupConn(i, mac6(snapMulticast), snapFilter())
}

// openGroupConn opens a packet socket on a port for the frames to a group address that a
// filter lets through. It asks for every protocol: only such sockets see a frame before
// the bridge takes it.
func openGroupConn(i snapIface, group mac6, f [][4]uint32) (snapConn, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	fail := func(what string, err error) (snapConn, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	filter := make([]syscall.SockFilter, len(f))
	for n, x := range f {
		filter[n] = syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		return fail("packet socket filter", e)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: i.Index}); err != nil {
		return fail("packet bind", err)
	}
	mreq := make([]byte, 16) // struct packet_mreq, PACKET_MR_MULTICAST
	binary.NativeEndian.PutUint32(mreq, uint32(i.Index))
	binary.NativeEndian.PutUint16(mreq[6:], 6)
	copy(mreq[8:], group[:])
	const packetAddMembership = 1
	if err := syscall.SetsockoptString(fd, syscall.SOL_PACKET, packetAddMembership, string(mreq)); err != nil {
		return fail("multicast membership", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	s.onPort(i.Name)
	return &snapPacket{s, i.Index, group}, nil
}

func (p *snapPacket) Send(f []byte) error {
	var a [8]byte
	copy(a[:], p.group[:])
	return p.s.sendto(f, &syscall.SockaddrLinklayer{Ifindex: p.idx, Halen: 6, Addr: a, Protocol: htons(uint16(len(f) - 14))})
}

func (p *snapPacket) Recv(b []byte) (int, error) {
	n, _, err := p.s.recvfrom(b)
	return n, err
}

func (p *snapPacket) Close() error { return p.s.Close() }
