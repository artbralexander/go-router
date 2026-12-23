package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// sflowSock is a data source's AF_PACKET socket with the sampling filter.
type sflowSock struct {
	s        *sockFD
	buf, oob []byte
}

func sflowOpen(iface string, rate, snap int) (sflowSource, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	// the filter goes on before the socket receives anything: bound with protocol 0
	// it receives nothing until bound again with ETH_P_ALL
	f := sflowFilter(rate, snap)
	filter := make([]syscall.SockFilter, len(f))
	for i, x := range f {
		filter[i] = syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("PACKET_AUXDATA: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &sflowSock{s: s, buf: make([]byte, 512), oob: make([]byte, 128)}, nil
}

func (k *sflowSock) Read() ([]byte, int, error) {
	for {
		var n, oobn int
		err := k.s.read(func(fd int) (e error) {
			n, oobn, _, _, e = syscall.Recvmsg(fd, k.buf, k.oob, 0)
			return e
		})
		if err == syscall.ENETDOWN || err == syscall.EINTR {
			continue // the link went down: reported once, the socket works on when it is up
		}
		if err != nil {
			return nil, 0, err
		}
		orig := n
		if msgs, err := syscall.ParseSocketControlMessage(k.oob[:oobn]); err == nil {
			for _, m := range msgs {
				// struct tpacket_auxdata: tp_status, tp_len, tp_snaplen, ...
				if m.Header.Level == syscall.SOL_PACKET && m.Header.Type == packetAuxdata && len(m.Data) >= 8 {
					orig = int(binary.NativeEndian.Uint32(m.Data[4:8]))
				}
			}
		}
		if n == 0 {
			continue
		}
		return append([]byte(nil), k.buf[:n]...), orig, nil
	}
}

func (k *sflowSock) Close() error { return k.s.Close() }
