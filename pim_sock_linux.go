//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Raw sockets for PIM (protocol 103) and IGMP (protocol 2)
// ---------------------------------------------------------------------------

func openRawProto(proto int, ifc *ifaceInfo, ttl int, groups ...netip.Addr) (pktConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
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
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, 0xc0)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	mreqn := &syscall.IPMreqn{Address: ifc.Addr.As4(), Ifindex: int32(ifc.Index)}
	if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, mreqn); err != nil {
		return nil, fmt.Errorf("multicast if: %w", err)
	}
	c := &rawIPConn{fd: fd}
	for _, g := range groups {
		if err := c.join(ifc, g); err != nil {
			return nil, fmt.Errorf("join %s: %w", g, err)
		}
	}
	ok = true
	return c, nil
}

func openPIMSocket(ifc *ifaceInfo) (pktConn, error) {
	return openRawProto(pimProto, ifc, 1, allPIMRouters)
}

func openIGMPSocket(ifc *ifaceInfo) (pktConn, error) {
	return openRawProto(igmpProto, ifc, 1, allRoutersGroup, igmpV3ReportDest)
}

// openPIMUnicast opens a send-only socket for unicast PIM messages (Register, Register-Stop).
func openPIMUnicast() (pktConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, pimProto)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, 64)
	return &rawIPConn{fd: fd}, nil
}

// ---------------------------------------------------------------------------
// Kernel multicast routing (MRT_*)
// ---------------------------------------------------------------------------

const (
	mrtInit      = 200
	mrtDone      = 201
	mrtAddVIF    = 202
	mrtDelVIF    = 203
	mrtAddMFC    = 204
	mrtDelMFC    = 205
	mrtPIM       = 208
	viffRegister = 0x4
	viffIfindex  = 0x8
	siocGetSGCnt = 0x89E1

	igmpmsgNoCache  = 1
	igmpmsgWrongVIF = 2
	igmpmsgWholePkt = 3
)

type linuxMroute struct {
	fd     int
	events chan mrEvent
	once   sync.Once
	done   chan struct{}
}

func newMrouteDP() (mrouteDP, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, igmpProto)
	if err != nil {
		return nil, fmt.Errorf("mroute socket: %w", err)
	}
	one := 1
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtInit, one); err != nil {
		syscall.Close(fd)
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, errors.New("another process already owns multicast routing")
		}
		return nil, fmt.Errorf("MRT_INIT (kernel without multicast routing?): %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtPIM, one)
	m := &linuxMroute{fd: fd, events: make(chan mrEvent, 1024), done: make(chan struct{})}
	go m.readLoop()
	return m, nil
}

func (m *linuxMroute) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := syscall.Recvfrom(m.fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			select {
			case <-m.done:
			default:
			}
			return
		}
		// a kernel upcall looks like an IP header with protocol 0
		if n < 20 || buf[9] != 0 {
			continue
		}
		e := mrEvent{Vif: int(buf[10])}
		switch buf[8] {
		case igmpmsgNoCache:
			e.Kind = mrNoCache
		case igmpmsgWrongVIF:
			e.Kind = mrWrongVIF
		case igmpmsgWholePkt:
			e.Kind = mrWholePkt
			if n < 40 {
				continue
			}
			e.Pkt = append([]byte(nil), buf[20:n]...)
			e.Src, e.Grp = addr4(buf[32:36]), addr4(buf[36:40])
			select {
			case m.events <- e:
			default:
			}
			continue
		default:
			continue
		}
		e.Src, e.Grp = addr4(buf[12:16]), addr4(buf[16:20])
		select {
		case m.events <- e:
		default:
		}
	}
}

func (m *linuxMroute) Events() <-chan mrEvent { return m.events }

func setsockoptRaw(fd, level, opt int, p unsafe.Pointer, l uintptr) error {
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt), uintptr(p), l, 0)
	if e != 0 {
		return e
	}
	return nil
}

func (m *linuxMroute) AddVIF(vif int, ifc *ifaceInfo, register bool) error {
	// struct vifctl: vifi u16, flags u8, threshold u8, rate_limit u32, lcl (addr or ifindex) u32, rmt u32
	var b [16]byte
	binary.LittleEndian.PutUint16(b[0:], uint16(vif))
	b[3] = 1
	if register {
		b[2] = viffRegister
	} else {
		b[2] = viffIfindex
		binary.LittleEndian.PutUint32(b[8:], uint32(ifc.Index))
	}
	return setsockoptRaw(m.fd, syscall.IPPROTO_IP, mrtAddVIF, unsafe.Pointer(&b[0]), uintptr(len(b)))
}

func (m *linuxMroute) DelVIF(vif int) error {
	var b [16]byte
	binary.LittleEndian.PutUint16(b[0:], uint16(vif))
	return setsockoptRaw(m.fd, syscall.IPPROTO_IP, mrtDelVIF, unsafe.Pointer(&b[0]), uintptr(len(b)))
}

func mfcctl(src, grp netip.Addr, iif int, oifs []int) [60]byte {
	var b [60]byte
	s, g := src.As4(), grp.As4()
	copy(b[0:4], s[:])
	copy(b[4:8], g[:])
	binary.LittleEndian.PutUint16(b[8:], uint16(iif))
	for _, o := range oifs {
		if o >= 0 && o < maxVIFs {
			b[10+o] = 1
		}
	}
	return b
}

func (m *linuxMroute) SetMFC(src, grp netip.Addr, iif int, oifs []int) error {
	b := mfcctl(src, grp, iif, oifs)
	return setsockoptRaw(m.fd, syscall.IPPROTO_IP, mrtAddMFC, unsafe.Pointer(&b[0]), uintptr(len(b)))
}

func (m *linuxMroute) DelMFC(src, grp netip.Addr) error {
	b := mfcctl(src, grp, 0, nil)
	return setsockoptRaw(m.fd, syscall.IPPROTO_IP, mrtDelMFC, unsafe.Pointer(&b[0]), uintptr(len(b)))
}

func (m *linuxMroute) Packets(src, grp netip.Addr) (uint64, error) {
	// struct sioc_sg_req: src, grp (4 each), then three unsigned longs
	var b [32]byte
	s, g := src.As4(), grp.As4()
	copy(b[0:4], s[:])
	copy(b[4:8], g[:])
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(m.fd), siocGetSGCnt, uintptr(unsafe.Pointer(&b[0])))
	if e != 0 {
		return 0, e
	}
	return binary.LittleEndian.Uint64(b[8:]), nil
}

func (m *linuxMroute) Close() error {
	m.once.Do(func() {
		close(m.done)
		_ = syscall.SetsockoptInt(m.fd, syscall.IPPROTO_IP, mrtDone, 1)
		syscall.Close(m.fd)
	})
	return nil
}
