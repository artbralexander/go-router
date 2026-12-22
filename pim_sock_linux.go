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
	for _, g := range groups {
		if err := ipv4Membership(fd, syscall.IP_ADD_MEMBERSHIP, ifc, g); err != nil {
			return nil, fmt.Errorf("join %s: %w", g, err)
		}
	}
	ok = true
	return newRawIPConn(fd)
}

func openPIMSocket(ifc *ifaceInfo) (pktConn, error) {
	return openRawProto(pimProto, ifc, 1, allPIMRouters)
}

func openIGMPSocket(ifc *ifaceInfo) (pktConn, error) {
	return openRawProto(igmpProto, ifc, 1, allRoutersGroup, igmpV3ReportDest)
}

// pimUni sends unicast PIM messages (Register, Register-Stop, Bootstrap).
type pimUni struct{ sock *sockFD }

func (u *pimUni) Close() error { return u.sock.Close() }

// pktinfoFrom is the control message that chooses an IPv4 source address.
func pktinfoFrom(from netip.Addr) []byte {
	var oob []byte
	if from.IsValid() && !from.IsUnspecified() {
		oob = make([]byte, syscall.CmsgSpace(syscall.SizeofInet4Pktinfo))
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
		h.Level, h.Type = syscall.IPPROTO_IP, syscall.IP_PKTINFO
		h.SetLen(syscall.CmsgLen(syscall.SizeofInet4Pktinfo))
		info := (*syscall.Inet4Pktinfo)(unsafe.Pointer(&oob[syscall.CmsgLen(0)]))
		info.Spec_dst = from.As4()
	}
	return oob
}

// SendFrom sends with a chosen source address, given as packet information.
func (u *pimUni) SendFrom(from, to netip.Addr, pkt []byte) error {
	oob := pktinfoFrom(from)
	return u.sock.write(func(fd int) error {
		return syscall.Sendmsg(fd, pkt, oob, &syscall.SockaddrInet4{Addr: to.As4()}, 0)
	})
}

// openPIMUnicast opens a send-only socket for unicast PIM messages in a VRF.
func openPIMUnicast(vrf string) (pimUniConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, pimProto)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, 64)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 0) // nothing is read from it
	if vrf != "" {
		if err := syscall.BindToDevice(fd, vrf); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("bind to %s: %w", vrf, err)
		}
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &pimUni{sock}, nil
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
	mrtTable     = 209
	viffRegister = 0x4
	viffIfindex  = 0x8
	siocGetSGCnt = 0x89E1

	igmpmsgNoCache  = 1
	igmpmsgWrongVIF = 2
	igmpmsgWholePkt = 3
)

type linuxMroute struct {
	table  uint32 // kernel multicast table, 0 is the default one
	vrf    string
	sock   *sockFD
	events chan mrEvent
	once   sync.Once
}

// newMrouteDP takes over a kernel multicast table. In a VRF that is the table with the
// VRF's number: the kernel's rule for VRF devices looks there.
func newMrouteDP(table uint32, vrf string) (mrouteDP, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, igmpProto)
	if err != nil {
		return nil, fmt.Errorf("mroute socket: %w", err)
	}
	one := 1
	if vrf != "" {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtTable, int(table)); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("multicast table %d (kernel without CONFIG_IP_MROUTE_MULTIPLE_TABLES?): %w", table, err)
		}
		if err := syscall.BindToDevice(fd, vrf); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("bind to %s: %w", vrf, err)
		}
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtInit, one); err != nil {
		syscall.Close(fd)
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, errors.New("another process already owns multicast routing")
		}
		return nil, fmt.Errorf("MRT_INIT (kernel without multicast routing?): %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtPIM, one)
	// IGMP reports to groups the router has not joined itself (IGMPv2 sends them to the
	// group) reach this socket only, by their Router Alert option
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_ROUTER_ALERT, one)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_PKTINFO, one)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	m := &linuxMroute{table: table, vrf: vrf, sock: sock, events: make(chan mrEvent, 1024)}
	go m.readLoop()
	return m, nil
}

func (m *linuxMroute) readLoop() {
	buf, oob := make([]byte, 65536), make([]byte, 128)
	for {
		var n, oobn int
		err := m.sock.read(func(fd int) (err error) {
			n, oobn, _, _, err = syscall.Recvmsg(fd, buf, oob, 0)
			return err
		})
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		// a kernel upcall looks like an IP header with protocol 0
		if n < 20 {
			continue
		}
		if buf[9] == igmpProto {
			m.push(mrEvent{Kind: mrIGMP, Ifindex: pktinfoIndex(oob[:oobn]), Pkt: append([]byte(nil), buf[:n]...)})
			continue
		}
		if buf[9] != 0 {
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
			m.push(e)
			continue
		default:
			continue
		}
		e.Src, e.Grp = addr4(buf[12:16]), addr4(buf[16:20])
		m.push(e)
	}
}

// push drops the event when the daemon is behind: the kernel asks again.
func (m *linuxMroute) push(e mrEvent) {
	select {
	case m.events <- e:
	default:
	}
}

// pktinfoIndex reads the receiving interface from an IP_PKTINFO control message.
func pktinfoIndex(oob []byte) int {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, c := range msgs {
		if c.Header.Level == syscall.IPPROTO_IP && c.Header.Type == syscall.IP_PKTINFO && len(c.Data) >= 4 {
			return int(binary.LittleEndian.Uint32(c.Data))
		}
	}
	return 0
}

func (m *linuxMroute) Events() <-chan mrEvent { return m.events }

func (m *linuxMroute) setsockopt(opt int, b []byte) error {
	return m.sock.control(func(fd int) error {
		_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.IPPROTO_IP, uintptr(opt),
			uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
		if e != 0 {
			return e
		}
		return nil
	})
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
	if err := m.setsockopt(mrtAddVIF, b[:]); err != nil || !register || m.vrf == "" {
		return err
	}
	// what the kernel takes out of Registers arrives on this device: it belongs to the VRF
	return enslaveTo(fmt.Sprintf("pimreg%d", m.table), m.vrf)
}

// enslaveTo puts a device into a VRF.
func enslaveTo(dev, vrf string) error {
	idx, err := ifIndex(dev)
	if err != nil {
		return err
	}
	master, err := ifIndex(vrf)
	if err != nil {
		return err
	}
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	return nl.request(syscall.RTM_NEWLINK, 0, setMasterMsg(idx, master))
}

func (m *linuxMroute) DelVIF(vif int) error {
	var b [16]byte
	binary.LittleEndian.PutUint16(b[0:], uint16(vif))
	return m.setsockopt(mrtDelVIF, b[:])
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
	return m.setsockopt(mrtAddMFC, b[:])
}

func (m *linuxMroute) DelMFC(src, grp netip.Addr) error {
	b := mfcctl(src, grp, 0, nil)
	return m.setsockopt(mrtDelMFC, b[:])
}

func (m *linuxMroute) Packets(src, grp netip.Addr) (uint64, error) {
	// struct sioc_sg_req: src, grp (4 each), then three unsigned longs
	var b [32]byte
	s, g := src.As4(), grp.As4()
	copy(b[0:4], s[:])
	copy(b[4:8], g[:])
	err := m.sock.control(func(fd int) error {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocGetSGCnt, uintptr(unsafe.Pointer(&b[0]))); e != 0 {
			return e
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	// pktcnt less wrong_if: a source that only arrives elsewhere must not look alive
	n, wrong := binary.LittleEndian.Uint64(b[8:]), binary.LittleEndian.Uint64(b[24:])
	return n - min(wrong, n), nil
}

func (m *linuxMroute) Close() error {
	m.once.Do(func() {
		_ = m.sock.control(func(fd int) error { return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, mrtDone, 1) })
		m.sock.Close()
	})
	return nil
}

// ---------------------------------------------------------------------------
// Auto-RP (UDP port 496)
// ---------------------------------------------------------------------------

type autoRPSock struct{ sock *sockFD }

func openAutoRPSocket(ifc *ifaceInfo) (autoRPConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fail := func(what string, err error) (autoRPConn, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := syscall.BindToDevice(fd, ifc.Name); err != nil {
		return fail("bind to "+ifc.Name, err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: autoRPPort}); err != nil {
		return fail("bind", err)
	}
	mreqn := &syscall.IPMreqn{Address: ifc.Addr.As4(), Ifindex: int32(ifc.Index)}
	if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, mreqn); err != nil {
		return fail("multicast if", err)
	}
	for _, g := range []netip.Addr{autoRPAnnounce, autoRPDiscovery} {
		if err := ipv4Membership(fd, syscall.IP_ADD_MEMBERSHIP, ifc, g); err != nil {
			return fail("join "+g.String(), err)
		}
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &autoRPSock{sock}, nil
}

func (s *autoRPSock) Close() error { return s.sock.Close() }

func (s *autoRPSock) Send(from, dst netip.Addr, ttl int, pkt []byte) error {
	oob := pktinfoFrom(from)
	return s.sock.write(func(fd int) error {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl)
		return syscall.Sendmsg(fd, pkt, oob, &syscall.SockaddrInet4{Port: autoRPPort, Addr: dst.As4()}, 0)
	})
}

func (s *autoRPSock) Recv(buf []byte) ([]byte, netip.Addr, error) {
	n, from, err := s.sock.recvfrom(buf)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	sa, ok := from.(*syscall.SockaddrInet4)
	if !ok {
		return nil, netip.Addr{}, nil
	}
	return buf[:n], netip.AddrFrom4(sa.Addr), nil
}
