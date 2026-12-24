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

// Sockets of IPv6 multicast routing: PIM (protocol 103) and MLD (ICMPv6) per interface,
// and the kernel's multicast forwarding (MRT6_*).

const (
	ip6HopOpts = 54

	mrt6Init   = 200
	mrt6Done   = 201
	mrt6AddMIF = 202
	mrt6DelMIF = 203
	mrt6AddMFC = 204
	mrt6DelMFC = 205
	mrt6PIM    = 208
	mrt6Table  = 209
)

// icmp6Pass is an ICMPv6 filter that lets only the given types through.
func icmp6Pass(types ...byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = 0xff
	}
	for _, t := range types {
		k := int(t>>5) * 4
		binary.NativeEndian.PutUint32(b[k:], binary.NativeEndian.Uint32(b[k:])&^(1<<(t&31)))
	}
	return b
}

// openRaw6 opens a raw socket on an interface that sends with hop limit 1 from its
// link-local address.
func openRaw6(proto int, ifc *ifaceInfo, setup func(fd int) error, groups ...netip.Addr) (pktConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, fmt.Errorf("raw ipv6 socket: %w", err)
	}
	fail := func(what string, err error) (pktConn, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := syscall.BindToDevice(fd, ifc.Name); err != nil {
		return fail("bind to "+ifc.Name, err)
	}
	for _, o := range [][2]int{{ip6MulticastHop, 1}, {ip6MulticastLp, 0}, {ip6MulticastIf, ifc.Index}, {ip6RecvPktinfo, 1}, {ip6TClass, 0xc0}} {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, o[0], o[1]); err != nil {
			return fail(fmt.Sprintf("setsockopt %d", o[0]), err)
		}
	}
	if setup != nil {
		if err := setup(fd); err != nil {
			return fail("socket options", err)
		}
	}
	for _, g := range groups {
		if err := ipv6Membership(fd, ip6JoinGroup, ifc, g); err != nil {
			return fail("join", err)
		}
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &rawIP6Conn{sock: sock, ifx: ifc.Index, ll: ifc.LL}, nil
}

func openPIM6Socket(ifc *ifaceInfo) (pktConn, error) {
	return openRaw6(pimProto, ifc, nil, allPIMRouters6)
}

// openMLDSocket receives every MLD message on the interface: the kernel hands those with
// the Router Alert option to raw sockets whatever group they are sent to.
func openMLDSocket(ifc *ifaceInfo) (pktConn, error) {
	return openRaw6(syscall.IPPROTO_ICMPV6, ifc, func(fd int) error {
		pass := icmp6Pass(icmp6MLDQuery, icmp6MLDReport, icmp6MLDDone, icmp6MLDReportV2)
		if err := setsockoptBytes(fd, solICMPv6, icmp6Filter, pass); err != nil {
			return err
		}
		return setsockoptBytes(fd, syscall.IPPROTO_IPV6, ip6HopOpts, mldRouterAlertHBH)
	}, allRoutersGroup6, mldV2ReportDest)
}

// pim6Uni sends unicast PIM messages from a chosen address.
type pim6Uni struct{ sock *sockFD }

func (u *pim6Uni) Close() error { return u.sock.Close() }

func (u *pim6Uni) SendFrom(from, to netip.Addr, pkt []byte) error {
	oob := make([]byte, syscall.CmsgSpace(20))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level, h.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	h.SetLen(syscall.CmsgLen(20))
	copy(oob[syscall.CmsgLen(0):], from.AsSlice())
	return u.sock.write(func(fd int) error {
		return syscall.Sendmsg(fd, pkt, oob, &syscall.SockaddrInet6{Addr: to.As16()}, 0)
	})
}

func openPIM6Unicast(vrf string) (pimUniConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, pimProto)
	if err != nil {
		return nil, fmt.Errorf("raw ipv6 socket: %w", err)
	}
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
	return &pim6Uni{sock}, nil
}

// ---- kernel multicast forwarding

type linuxMroute6 struct {
	table  uint32
	vrf    string
	sock   *sockFD
	events chan mrEvent
	once   sync.Once
}

// newMroute6DP takes over a kernel IPv6 multicast table, as newMrouteDP does for IPv4.
func newMroute6DP(table uint32, vrf string) (mrouteDP, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return nil, fmt.Errorf("ipv6 mroute socket: %w", err)
	}
	fail := func(what string, err error) (mrouteDP, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	// only the kernel's own messages are read here
	if err := setsockoptBytes(fd, solICMPv6, icmp6Filter, icmp6Pass()); err != nil {
		return fail("icmpv6 filter", err)
	}
	if vrf != "" {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, mrt6Table, int(table)); err != nil {
			return fail(fmt.Sprintf("ipv6 multicast table %d (kernel without CONFIG_IPV6_MROUTE_MULTIPLE_TABLES?)", table), err)
		}
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, mrt6Init, 1); err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			syscall.Close(fd)
			return nil, errors.New("another process already owns ipv6 multicast routing")
		}
		return fail("MRT6_INIT (kernel without ipv6 multicast routing?)", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, mrt6PIM, 1)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	m := &linuxMroute6{table: table, vrf: vrf, sock: sock, events: make(chan mrEvent, 1024)}
	go m.readLoop()
	return m, nil
}

func (m *linuxMroute6) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := m.sock.recvfrom(buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		if e, ok := parseMRT6Msg(buf[:n]); ok {
			select {
			case m.events <- e:
			default: // the kernel asks again
			}
		}
	}
}

func (m *linuxMroute6) Events() <-chan mrEvent { return m.events }

func (m *linuxMroute6) set(opt int, b []byte) error {
	return m.sock.control(func(fd int) error { return setsockoptBytes(fd, syscall.IPPROTO_IPV6, opt, b) })
}

func (m *linuxMroute6) AddVIF(vif int, ifc *ifaceInfo, register bool) error {
	if ifc.Index > 0xffff && !register {
		return fmt.Errorf("interface index %d is too high for the kernel's IPv6 multicast", ifc.Index)
	}
	if err := m.set(mrt6AddMIF, mif6ctl(vif, ifc.Index, register)); err != nil || !register || m.vrf == "" {
		return err
	}
	return enslaveTo(fmt.Sprintf("pim6reg%d", m.table), m.vrf)
}

func (m *linuxMroute6) DelVIF(vif int) error {
	return m.set(mrt6DelMIF, binary.NativeEndian.AppendUint16(nil, uint16(vif)))
}

func (m *linuxMroute6) SetMFC(src, grp netip.Addr, iif int, oifs []int) error {
	return m.set(mrt6AddMFC, mf6cctl(src, grp, iif, oifs))
}

func (m *linuxMroute6) DelMFC(src, grp netip.Addr) error {
	return m.set(mrt6DelMFC, mf6cctl(src, grp, 0, nil))
}

func (m *linuxMroute6) Packets(src, grp netip.Addr) (uint64, error) {
	var b [80]byte // struct sioc_sg_req6: two sockaddr_in6, then three unsigned longs
	putSockaddr6(b[0:], src)
	putSockaddr6(b[28:], grp)
	err := m.sock.control(func(fd int) error {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocGetSGCnt, uintptr(unsafe.Pointer(&b[0]))); e != 0 {
			return e
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, wrong := binary.NativeEndian.Uint64(b[56:]), binary.NativeEndian.Uint64(b[72:])
	return n - min(wrong, n), nil
}

func (m *linuxMroute6) Close() error {
	m.once.Do(func() {
		_ = m.sock.control(func(fd int) error { return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, mrt6Done, 1) })
		m.sock.Close()
	})
	return nil
}
