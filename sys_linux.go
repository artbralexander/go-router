//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// rtnetlink, written against the raw syscall interface
// ---------------------------------------------------------------------------

const (
	rtprotBGP  = 186
	rtprotISIS = 187
	rtprotOSPF = 188
)

type nlSock struct {
	mu  sync.Mutex
	fd  int
	seq uint32
}

func newNLSock() (*nlSock, error) { return newNLSockProto(syscall.NETLINK_ROUTE) }

// newNLSockProto opens a netlink socket for a protocol (NETLINK_ROUTE, NETLINK_GENERIC).
func newNLSockProto(proto int) (*nlSock, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	return &nlSock{fd: fd}, nil
}

func (s *nlSock) Close() error { return syscall.Close(s.fd) }

func (s *nlSock) send(typ, flags uint16, body []byte) (uint32, error) {
	s.seq++
	hdr := make([]byte, 16)
	binary.NativeEndian.PutUint32(hdr[0:], uint32(16+len(body)))
	binary.NativeEndian.PutUint16(hdr[4:], typ)
	binary.NativeEndian.PutUint16(hdr[6:], flags)
	binary.NativeEndian.PutUint32(hdr[8:], s.seq)
	return s.seq, syscall.Sendto(s.fd, append(hdr, body...), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// recv goes on after a signal: with a receive timeout the kernel does not do so itself
// (signal(7)), and the runtime sends signals to its own threads.
func (s *nlSock) recv(buf []byte) (n int, from syscall.Sockaddr, err error) {
	for {
		if n, from, err = syscall.Recvfrom(s.fd, buf, 0); err != syscall.EINTR {
			return n, from, err
		}
	}
}

// request sends a message and waits for its ACK.
func (s *nlSock) request(typ, flags uint16, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq, err := s.send(typ, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags, body)
	if err != nil {
		return err
	}
	buf := make([]byte, 16384)
	for {
		n, _, err := s.recv(buf)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
				code := int32(binary.NativeEndian.Uint32(m.Data[0:4]))
				if code == 0 {
					return nil
				}
				return syscall.Errno(-code)
			}
		}
	}
}

// query sends a request and returns the payload of its single reply message.
func (s *nlSock) query(typ uint16, body []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq, err := s.send(typ, syscall.NLM_F_REQUEST, body)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := s.recv(buf)
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			if m.Header.Type == syscall.NLMSG_ERROR {
				if len(m.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(m.Data[0:4])); code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
				return nil, fmt.Errorf("netlink: no reply")
			}
			return append([]byte(nil), m.Data...), nil
		}
	}
}

// dump runs a NLM_F_DUMP request and returns every reply message payload.
func (s *nlSock) dump(typ uint16, body []byte) ([]syscall.NetlinkMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq, err := s.send(typ, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, body)
	if err != nil {
		return nil, err
	}
	var out []syscall.NetlinkMessage
	buf := make([]byte, 65536)
	for {
		n, _, err := s.recv(buf)
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return out, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(m.Data[0:4])); code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
				return out, nil
			}
			m.Data = append([]byte(nil), m.Data...)
			out = append(out, m)
		}
	}
}

// ---------------------------------------------------------------- FIB

type netlinkFIB struct {
	nl           *nlSock
	table        uint32 // kernel routing table (main unless a VRF)
	mappedRoutes map[netip.Prefix][]mappedHop
	mapped       map[mappedHop]int // number of routes using each ARP mapping
}

func newFIB() (FIB, error) { return newTableFIB(rtTableMain) }

// newTableFIB programs routes into another kernel table (a VRF's).
func newTableFIB(table uint32) (FIB, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	f := &netlinkFIB{nl: nl, table: table}
	fibOwners.opened(f.kernelTable()) // fibwatch.go
	return f, nil
}

func (f *netlinkFIB) Close() error { return f.nl.Close() }

// kernelTable is the table the FIB writes and the netlink port it writes from.
func (f *netlinkFIB) kernelTable() (table, port uint32) {
	if sa, err := syscall.Getsockname(f.nl.fd); err == nil {
		if nl, ok := sa.(*syscall.SockaddrNetlink); ok {
			port = nl.Pid
		}
	}
	return f.table, port
}

func (f *netlinkFIB) Replace(r *Route) error {
	if grExiting.Load() {
		return nil // a graceful stop leaves the kernel as it is (bgp_grrestart.go)
	}
	r = sixrdLinks.route(r) // sixrd.go
	noteKernelWrite(f.table, r.Prefix)
	if err := f.nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, routeMsg(syscall.RTM_NEWROUTE, r, f.table)); err != nil {
		return err
	}
	if behindLocal(r.Prefix, f.table) && grNote.Load() != nil {
		// a version from before the metric may have left the route without it: a deletion
		// takes the first one of the prefix and protocol, which may also be the new one
		_ = f.nl.request(syscall.RTM_DELROUTE, 0, routeMsg(syscall.RTM_DELROUTE, r, f.table))
		if err := f.nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, routeMsg(syscall.RTM_NEWROUTE, r, f.table)); err != nil {
			return err
		}
	}
	f.trackMapped(r.Prefix, mappedHops(r))
	return nil
}

func (f *netlinkFIB) Delete(r *Route) error {
	if grExiting.Load() && grKeepsProto(r.grProto()) {
		return nil // kept for the next process (bgp_grrestart.go, igp_gr.go)
	}
	noteKernelWrite(f.table, r.Prefix)
	f.trackMapped(r.Prefix, nil)
	return f.nl.request(syscall.RTM_DELROUTE, 0, routeMsg(syscall.RTM_DELROUTE, r, f.table))
}

// Linux needs an IPv6 gateway for IPv6 routes. A mapped address
// cannot answer ND, so mirror the IPv4 neighbor on the same interface.
// The RIB lock serializes route changes and the connected scan.
type mappedHop struct {
	addr  netip.Addr
	index int
}

func mappedHops(r *Route) []mappedHop {
	if r.Proto != "bgp" || !r.Prefix.Addr().Is6() || r.Encap != "" || (!r.NextHop.Is4() && len(r.Alt) == 0) {
		return nil
	}
	var hops []mappedHop
	for _, h := range r.paths() {
		if h.Addr.Is4() && h.Ifindex > 0 && len(h.Labels) == 0 {
			hops = append(hops, mappedHop{h.Addr, h.Ifindex})
		}
	}
	return hops
}

func (f *netlinkFIB) trackMapped(p netip.Prefix, hops []mappedHop) {
	old := f.mappedRoutes[p]
	if len(old) == 0 && len(hops) == 0 {
		return
	}
	if f.mapped == nil {
		f.mapped = make(map[mappedHop]int)
		f.mappedRoutes = make(map[netip.Prefix][]mappedHop)
	}
	refresh := false
	for _, h := range hops {
		f.mapped[h]++
		if f.mapped[h] == 1 {
			refresh = true
		}
	}
	for _, h := range old {
		f.mapped[h]--
		if f.mapped[h] == 0 {
			delete(f.mapped, h)
		}
	}
	if len(hops) > 0 {
		f.mappedRoutes[p] = hops
	} else {
		delete(f.mappedRoutes, p)
	}
	if refresh {
		f.refreshMapped()
	}
}

// Use expiring entries so a stopped daemon cannot strand a permanent
// neighbor. Never replace static entries installed by an operator or EVPN.
func (f *netlinkFIB) refreshMapped() {
	if len(f.mapped) == 0 {
		return
	}
	msgs, err := f.nl.dump(syscall.RTM_GETNEIGH, ndmsgFamily(syscall.AF_UNSPEC, 0, 0, 0))
	if err != nil {
		slog.Warn("mapped gateway neighbor dump failed", "err", err)
		return
	}
	const nudIncomplete, nudFailed = 0x01, 0x20
	arp := make(map[mappedHop][]byte)
	static := make(map[mappedHop]bool)
	for _, m := range msgs {
		d := m.Data
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(d) < 12 || (d[0] != syscall.AF_INET && d[0] != syscall.AF_INET6) {
			continue
		}
		attrs := parseAttrs(d[12:])
		a, ok := netip.AddrFromSlice(attrs[ndaDst])
		if !ok {
			continue
		}
		h := mappedHop{a.Unmap(), int(binary.NativeEndian.Uint32(d[4:8]))}
		if f.mapped[h] == 0 {
			continue
		}
		state := binary.NativeEndian.Uint16(d[8:10])
		if a.Is4In6() {
			static[h] = state&(nudPermanent|nudNoARP) != 0
		} else if a.Is4() && state&(nudIncomplete|nudFailed) == 0 && len(attrs[ndaLLAddr]) == 6 {
			arp[h] = attrs[ndaLLAddr]
		}
	}
	for h := range f.mapped {
		if static[h] {
			continue
		}
		mac := arp[h]
		if mac == nil {
			// An iBGP next hop need not be the TCP peer. Ask the kernel
			// to resolve it even if no IPv4 traffic has used it yet.
			const ntfUse = 1
			body := ndmsgFamily(syscall.AF_INET, h.index, 0, ntfUse)
			body = rtattr(body, ndaDst, h.addr.AsSlice())
			if err := f.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE, body); err != nil {
				slog.Debug("mapped gateway ARP probe failed", "gateway", h.addr, "ifindex", h.index, "err", err)
			}
			continue
		}
		body := ndmsgFamily(syscall.AF_INET6, h.index, nudReachable, 0)
		a := h.addr.As16()
		body = rtattr(body, ndaDst, a[:])
		body = rtattr(body, ndaLLAddr, mac)
		if err := f.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body); err != nil {
			slog.Warn("mapped gateway neighbor update failed", "gateway", h.addr, "ifindex", h.index, "err", err)
		}
	}
}

// mplsAvailable reports whether the kernel can forward MPLS (CONFIG_MPLS_ROUTING).
func mplsAvailable() bool {
	_, err := os.Stat("/proc/sys/net/mpls/platform_labels")
	return err == nil
}

// linuxLFIB programs the label forwarding table.
type linuxLFIB struct{ nl *nlSock }

func newMPLSDataplane() (mplsDataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &linuxLFIB{nl}, nil
}

func (f *linuxLFIB) Replace(label uint32, paths []lfibPath) error {
	return f.nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, lfibMsg(label, paths))
}

func (f *linuxLFIB) Delete(label uint32) error {
	err := f.nl.request(syscall.RTM_DELROUTE, 0, lfibMsg(label, nil))
	if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENODEV) {
		return nil // already gone, for example with its interface
	}
	return err
}

// mplsPopToVRF installs "label -> pop, look up in VRF" (ip -f mpls route add L dev VRF).
func mplsPopToVRF(label uint32, vrfIdx int, add bool) error {
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	typ, flags := uint16(syscall.RTM_NEWROUTE), uint16(syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE)
	if !add {
		typ, flags = syscall.RTM_DELROUTE, 0
	}
	return nl.request(typ, flags, mplsRouteMsg(label, vrfIdx))
}

// ---------------------------------------------------------------------------
// Raw IPv4 socket for OSPF (IP protocol 89), one per interface
// ---------------------------------------------------------------------------

type rawIPConn struct {
	sock *sockFD
	ttl  int // of the last packet received
}

func openOSPFSocket(ifc *ifaceInfo) (pktConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 89)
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
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	mreqn := &syscall.IPMreqn{Address: ifc.Addr.As4(), Ifindex: int32(ifc.Index)}
	if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, mreqn); err != nil {
		return nil, fmt.Errorf("multicast if: %w", err)
	}
	if err := ipv4Membership(fd, syscall.IP_ADD_MEMBERSHIP, ifc, allSPFRouters); err != nil {
		return nil, err
	}
	ok = true
	return newRawIPConn(fd)
}

func newRawIPConn(fd int) (pktConn, error) {
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &rawIPConn{sock: sock}, nil
}

func ipv4Membership(fd, opt int, ifc *ifaceInfo, group netip.Addr) error {
	mreq := &syscall.IPMreqn{Multiaddr: group.As4(), Address: ifc.Addr.As4(), Ifindex: int32(ifc.Index)}
	return syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, opt, mreq)
}

func (c *rawIPConn) Join(ifc *ifaceInfo, group netip.Addr) error {
	return c.sock.control(func(fd int) error { return ipv4Membership(fd, syscall.IP_ADD_MEMBERSHIP, ifc, group) })
}

// LastTTL and SetTTL are for TTL security (ttlConn, ospf2_opts.go).
func (c *rawIPConn) LastTTL() int { return c.ttl }

func (c *rawIPConn) SetTTL(ttl int) error {
	uni, multi := ttl, ttl
	if ttl == 0 {
		uni, multi = -1, 1 // -1: the kernel's default
	}
	return c.sock.control(func(fd int) error {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, uni); err != nil {
			return err
		}
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, multi)
	})
}

func (c *rawIPConn) Leave(ifc *ifaceInfo, group netip.Addr) error {
	return c.sock.control(func(fd int) error { return ipv4Membership(fd, syscall.IP_DROP_MEMBERSHIP, ifc, group) })
}

func (c *rawIPConn) Send(dst netip.Addr, pkt []byte) error {
	return c.sock.sendto(pkt, &syscall.SockaddrInet4{Addr: dst.As4()})
}

// Recv returns the OSPF payload (IP header stripped), source and destination.
func (c *rawIPConn) Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error) {
	for {
		n, _, err := c.sock.recvfrom(buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, netip.Addr{}, netip.Addr{}, err
		}
		if n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl {
			continue
		}
		c.ttl = int(buf[8])
		return buf[ihl:n], addr4(buf[12:16]), addr4(buf[16:20]), nil
	}
}

func (c *rawIPConn) Close() error { return c.sock.Close() }

// ---------------------------------------------------------------------------
// AF_PACKET socket for IS-IS (802.3 + LLC frames)
// ---------------------------------------------------------------------------

type packetConn struct {
	sock *sockFD
	ifc  *ifaceInfo
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openISISSocket(ifc *ifaceInfo) (frameConn, error) {
	const ethPAll = 0x0003
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet bind: %w", err)
	}
	// struct packet_mreq { int ifindex; u16 type; u16 alen; u8 addr[8]; }  type 2 = PACKET_MR_ALLMULTI
	mreq := make([]byte, 16)
	binary.NativeEndian.PutUint32(mreq[0:], uint32(ifc.Index))
	binary.NativeEndian.PutUint16(mreq[4:], 2)
	const solPacket, packetAddMembership = 263, 1
	if err := syscall.SetsockoptString(fd, solPacket, packetAddMembership, string(mreq)); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("allmulti: %w", err)
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	sock.onPort(ifc.Name)
	return &packetConn{sock: sock, ifc: ifc}, nil
}

func (c *packetConn) Send(dst net.HardwareAddr, pdu []byte) error {
	frame := make([]byte, 0, 17+len(pdu))
	frame = append(frame, dst...)
	frame = append(frame, c.ifc.MAC...)
	frame = binary.BigEndian.AppendUint16(frame, isisFrameLen(len(pdu)))
	frame = append(frame, 0xfe, 0xfe, 0x03)
	frame = append(frame, pdu...)
	var a [8]byte
	copy(a[:], dst)
	return c.sock.sendto(frame, &syscall.SockaddrLinklayer{Ifindex: c.ifc.Index, Halen: 6, Addr: a})
}

// Recv returns the IS-IS PDU (after the LLC header) and the source MAC.
func (c *packetConn) Recv(buf []byte) ([]byte, net.HardwareAddr, error) {
	for {
		n, from, err := c.sock.recvfrom(buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, nil, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		pdu := isisFramePDU(buf[:n])
		if pdu == nil {
			continue
		}
		if !dot1xAdmitsFrame(c.ifc.Name, buf[:n]) { // port access control: not in yet
			continue
		}
		src := make(net.HardwareAddr, 6)
		copy(src, buf[6:12])
		return pdu, src, nil
	}
}

func (c *packetConn) Close() error { return c.sock.Close() }

// ---------------------------------------------------------------------------
// Device-bound sockets for DHCP and Router Advertisements
// ---------------------------------------------------------------------------

func listenUDPDevice(ifname string, port int) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); serr != nil {
				return
			}
			serr = syscall.BindToDevice(int(fd), ifname)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
}

type icmp6Sock struct {
	sock *sockFD
	idx  int
}

func openICMPv6Socket(ifc *ifaceInfo) (icmp6Conn, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return nil, fmt.Errorf("icmpv6 socket: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			syscall.Close(fd)
		}
	}()
	if err := syscall.BindToDevice(fd, ifc.Name); err != nil {
		return nil, err
	}
	for opt, v := range map[int]int{syscall.IPV6_MULTICAST_HOPS: 255, syscall.IPV6_UNICAST_HOPS: 255,
		syscall.IPV6_MULTICAST_IF: ifc.Index, syscall.IPV6_MULTICAST_LOOP: 0} {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, opt, v); err != nil {
			return nil, fmt.Errorf("setsockopt %d: %w", opt, err)
		}
	}
	allRouters := netip.MustParseAddr("ff02::2").As16()
	if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
		&syscall.IPv6Mreq{Multiaddr: allRouters, Interface: uint32(ifc.Index)}); err != nil {
		return nil, fmt.Errorf("join ff02::2: %w", err)
	}
	if ifc.LL.IsValid() {
		if err := syscall.Bind(fd, &syscall.SockaddrInet6{Addr: ifc.LL.As16(), ZoneId: uint32(ifc.Index)}); err != nil {
			return nil, fmt.Errorf("bind %s: %w", ifc.LL, err)
		}
	}
	ok = true
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &icmp6Sock{sock: sock, idx: ifc.Index}, nil
}

func (s *icmp6Sock) Send(dst netip.Addr, pkt []byte) error {
	return s.sock.sendto(pkt, &syscall.SockaddrInet6{Addr: dst.As16(), ZoneId: uint32(s.idx)})
}

func (s *icmp6Sock) Recv(buf []byte) ([]byte, netip.Addr, error) {
	for {
		n, from, err := s.sock.recvfrom(buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, netip.Addr{}, err
		}
		var src netip.Addr
		if sa, ok := from.(*syscall.SockaddrInet6); ok {
			src = netip.AddrFrom16(sa.Addr)
		}
		return buf[:n], src, nil
	}
}

func (s *icmp6Sock) Close() error { return s.sock.Close() }

// ---------------------------------------------------------------------------
// Interface addresses (RTM_NEWADDR / RTM_DELADDR)
// ---------------------------------------------------------------------------

func addrMsg(ifindex int, p netip.Prefix, validLft, prefLft uint32) []byte {
	family := uint8(syscall.AF_INET)
	if p.Addr().Is6() {
		family = syscall.AF_INET6
	}
	// struct ifaddrmsg
	body := []byte{family, uint8(p.Bits()), 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(body[4:], uint32(ifindex))
	a := p.Addr().AsSlice()
	body = rtattr(body, syscall.IFA_LOCAL, a)
	body = rtattr(body, syscall.IFA_ADDRESS, a)
	if p.Addr().Is4() && p.Bits() < 31 {
		body = rtattr(body, syscall.IFA_BROADCAST, u32ToAddr(addrToU32(p.Masked().Addr())|^uint32(0)>>p.Bits()).AsSlice())
	}
	if validLft > 0 {
		ci := make([]byte, 16) // struct ifa_cacheinfo
		binary.LittleEndian.PutUint32(ci[0:], prefLft)
		binary.LittleEndian.PutUint32(ci[4:], validLft)
		body = rtattr(body, syscall.IFA_CACHEINFO, ci)
	}
	return body
}

// addrReplace adds (or refreshes) an address; lifetimes of 0 mean forever.
func addrReplace(ifname string, p netip.Prefix, validLft, prefLft uint32) error {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	// Replacing a permanent /128 that is there already makes Linux (seen on 6.6) take the
	// address's own "local" route for its prefix route and delete it, when both are in one
	// table, as in a VRF: the router stops answering for the address. There is nothing to
	// refresh in such an address, so it is only added.
	if p.Addr().Is6() && p.IsSingleIP() && validLft == 0 && prefLft == 0 {
		err := nl.request(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, addrMsg(ifc.Index, p, 0, 0))
		if errors.Is(err, syscall.EEXIST) {
			return nil
		}
		return err
	}
	return nl.request(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, addrMsg(ifc.Index, p, validLft, prefLft))
}

func addrDelete(ifname string, p netip.Prefix) error {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	if ifc.Flags&net.FlagRunning != 0 { // without a carrier the check does not go on
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			b, _ := os.ReadFile("/proc/net/if_inet6")
			if !anycastAtRisk(string(b), ifname, p) {
				break
			}
		}
	}
	return nl.request(syscall.RTM_DELADDR, 0, addrMsg(ifc.Index, p, 0, 0))
}

// localRoutesDelete stops the kernel from answering for addresses of one device; those
// whose route is already gone are skipped.
func localRoutesDelete(ifindex int, addrs []netip.Prefix, tables []uint32) error {
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	var errs []error
	for _, p := range addrs {
		for _, t := range tables {
			err := nl.request(syscall.RTM_DELROUTE, 0, localRouteMsg(p.Addr(), ifindex, t))
			// ENETUNREACH, ENOENT: there is no such table (yet)
			if err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, fmt.Errorf("%s: %w", p.Addr(), err))
			}
		}
	}
	return errors.Join(errs...)
}

func listenUDP6Device(ifname string, port int) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			serr = syscall.BindToDevice(int(fd), ifname)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return lc.ListenPacket(context.Background(), "udp6", fmt.Sprintf("[::]:%d", port))
}

// bindToDevice returns a dialer/listener Control function binding the socket
// to a device (a VRF: its routing table is then used).
func bindToDevice(dev string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = syscall.BindToDevice(int(fd), dev) }); err != nil {
			return err
		}
		return serr
	}
}

// ---------------------------------------------------------------------------
// BGP socket options: TCP MD5, TTL and minimum TTL
// ---------------------------------------------------------------------------

const (
	tcpMD5SigOpt  = 14 // TCP_MD5SIG
	ipMinTTL      = 21 // IP_MINTTL
	ipv6MinHopCnt = 73 // IPV6_MINHOPCOUNT
)

func setsockoptBytes(fd, level, opt int, b []byte) error {
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// applyTTLs sets the outgoing TTL and the incoming minimum TTL on a TCP socket.
func applyTTLs(fd int, v6 bool, ttl, minTTL int) error {
	if v6 {
		if ttl > 0 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl); err != nil {
				return err
			}
		}
		if minTTL > 0 {
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6MinHopCnt, minTTL)
		}
		return nil
	}
	if ttl > 0 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl); err != nil {
			return err
		}
	}
	if minTTL > 0 {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipMinTTL, minTTL)
	}
	return nil
}

// bgpDialControl prepares an outgoing BGP socket: device binding for a VRF, the
// MD5 key for the peer, and the TTL settings, all before connect.
func bgpDialControl(vrf string, peer netip.Addr, password string, ttl, minTTL int, ao ...*TCPAOConfig) func(network, address string, c syscall.RawConn) error {
	var k *TCPAOConfig
	if len(ao) > 0 {
		k = ao[0]
	}
	if k == nil && vrf == "" && password == "" && ttl == 0 && minTTL == 0 {
		return nil
	}
	return func(network, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			v6 := network == "tcp6"
			if vrf != "" {
				if serr = syscall.BindToDevice(f, vrf); serr != nil {
					return
				}
			}
			if password != "" {
				b, err := tcpMD5Sig(peer, password, v6)
				if err != nil {
					serr = err
					return
				}
				if serr = setsockoptBytes(f, syscall.IPPROTO_TCP, tcpMD5SigOpt, b); serr != nil {
					return
				}
			}
			if k != nil {
				if serr = setTCPAO(f, hostPrefix(peer), k, v6, false); serr != nil {
					return
				}
			}
			serr = applyTTLs(f, v6, ttl, minTTL)
		})
		if err != nil {
			return err
		}
		return serr
	}
}

func getsockoptBytes(fd, level, opt int, b []byte) (int, error) {
	n := uint32(len(b))
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt),
		uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

// listenerMD5 installs an MD5 key for a peer on the listening socket; an empty password
// removes it.
func listenerMD5(ln net.Listener, peer netip.Addr, password string) error {
	return listenerKeySetter(ln)(hostPrefix(peer), lnKey{Password: password}, password == "")
}

// connTTLs applies TTL settings to an accepted connection.
func connTTLs(conn net.Conn, ttl, minTTL int) error {
	tc, ok := conn.(*net.TCPConn)
	if !ok || (ttl == 0 && minTTL == 0) {
		return nil
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	v6 := tc.RemoteAddr().(*net.TCPAddr).IP.To4() == nil
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = applyTTLs(int(fd), v6, ttl, minTTL) }); err != nil {
		return err
	}
	return serr
}

// Each UDP 547 socket joins All_DHCP_Relay_Agents_and_Servers on a single
// interface and binds to that device for unicast renewals and replies.
func listenDHCP6Server(info *ifaceInfo) (net.PacketConn, error) {
	conn, err := listenUDP6Device(info.Name, 547)
	if err != nil {
		return nil, err
	}
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err == nil {
		var join error
		err = raw.Control(func(fd uintptr) {
			join = syscall.SetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, &syscall.IPv6Mreq{Multiaddr: allDHCPServers.As16(), Interface: uint32(info.Index)})
		})
		if err == nil {
			err = join
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// isVRFDevice reports whether name is a kernel VRF device. sysfs does not say,
// so the link's kind is read over netlink.
func isVRFDevice(name string) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	data, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return false
	}
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg ||
			int(int32(binary.NativeEndian.Uint32(m.Data[4:]))) != ifc.Index {
			continue
		}
		return linkKind(m.Data[syscall.SizeofIfInfomsg:]) == "vrf"
	}
	return false
}

// kernelIfName is the name of the interface with an index, and kernelIfIndex the index of the one
// with a name. Unlike the net package they do not list the links, for which the kernel would need
// the lock that others hold for long (late.go): they are for callers that hold a lock of a
// protocol.
func kernelIfName(ifindex int) (string, error) {
	var r ifreqIndex
	r.index = int32(ifindex)
	if err := r.ioctl(syscall.SIOCGIFNAME); err != nil {
		return "", err
	}
	n := 0
	for n < len(r.name) && r.name[n] != 0 {
		n++
	}
	return string(r.name[:n]), nil
}

func kernelIfIndex(name string) (int, error) {
	var r ifreqIndex
	if name == "" || len(name) >= len(r.name) {
		return 0, syscall.ENODEV
	}
	copy(r.name[:], name)
	if err := r.ioctl(syscall.SIOCGIFINDEX); err != nil {
		return 0, err
	}
	return int(r.index), nil
}

// ifreqIndex is struct ifreq with an index.
type ifreqIndex struct {
	name  [16]byte
	index int32
	_     [20]byte
}

func (r *ifreqIndex) ioctl(req uintptr) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(r))); e != 0 {
		return e
	}
	return nil
}
