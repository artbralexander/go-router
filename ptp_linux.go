package main

// PTP on Linux: event and general sockets, time stamps of the kernel or the network card
// (SO_TIMESTAMPING), and the card's clock (/dev/ptpN).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const (
	soTimestamping = 37 // the option, and the type of the control message

	tsTXHardware = 1 << 0
	tsTXSoftware = 1 << 1
	tsRXHardware = 1 << 2
	tsRXSoftware = 1 << 3
	tsSoftware   = 1 << 4
	tsRawHW      = 1 << 6
	tsOptID      = 1 << 7
	tsTXSched    = 1 << 8
	tsOptCmsg    = 1 << 10
	tsOptTSOnly  = 1 << 11

	siocSHWTSTAMP = 0x89b0
	siocGHWTSTAMP = 0x89b1

	msgErrQueue = 0x2000
)

// ptpTXWait is how long a sent message's time stamp is waited for.
const ptpTXWait = 50 * time.Millisecond

var ptpGroupMAC = [2][6]byte{{0x01, 0x1b, 0x19, 0, 0, 0}, {0x01, 0x80, 0xc2, 0, 0, 0x0e}}

// ptpSocks are the sockets of one port. The receive functions run in goroutines of their
// own; send is called by one goroutine only.
type ptpSocks struct {
	pl      ptpPortPlan
	idx     int
	mac     []byte
	event   *sockFD
	general *sockFD // nil with ethernet
	hw      bool
	sched   bool // the driver gives no stamps: the kernel's queue does
	txID    uint32
}

func openPTPSocks(pl ptpPortPlan, hw, sched bool) (ptpConn, error) {
	ifc, err := net.InterfaceByName(pl.Iface)
	if err != nil {
		return nil, fmt.Errorf("interface %s does not exist", pl.Iface)
	}
	if ifc.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("interface %s is down", pl.Iface)
	}
	s := &ptpSocks{pl: pl, idx: ifc.Index, mac: ifc.HardwareAddr, hw: hw, sched: sched}
	if pl.Transport == "ethernet" {
		if len(s.mac) != 6 {
			return nil, fmt.Errorf("interface %s has no Ethernet address", pl.Iface)
		}
		s.event, err = s.packetSocket()
		return s.done(err)
	}
	if s.event, err = s.udpSocket(ptpEventPort); err == nil {
		s.general, err = s.udpSocket(ptpGeneralPort)
	}
	return s.done(err)
}

func (s *ptpSocks) done(err error) (ptpConn, error) {
	if err == nil {
		err = s.stamps()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *ptpSocks) Close() {
	for _, f := range []*sockFD{s.event, s.general} {
		if f != nil {
			f.Close()
		}
	}
}

func (s *ptpSocks) index() int { return s.idx }

// stamps turns the time stamps on. The option is cleared first: setting OPT_ID anew starts the
// numbers of the sent messages again at zero.
func (s *ptpSocks) stamps() error {
	f := tsRXSoftware | tsSoftware | tsOptID | tsOptCmsg | tsOptTSOnly
	switch {
	case s.hw:
		f |= tsTXHardware | tsRXHardware | tsRawHW
	case s.sched:
		f |= tsTXSched
	default:
		f |= tsTXSoftware
	}
	s.txID = 0
	return s.event.control(func(fd int) error {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soTimestamping, 0)
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soTimestamping, f); err != nil {
			return fmt.Errorf("time stamps: %w", err)
		}
		return nil
	})
}

func (s *ptpSocks) packetSocket() (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(ptpEtherType)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ptpEtherType), Ifindex: s.idx}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet bind: %w", err)
	}
	for _, mac := range ptpGroupMAC {
		mreq := make([]byte, 16) // struct packet_mreq, PACKET_MR_MULTICAST
		binary.NativeEndian.PutUint32(mreq[0:], uint32(s.idx))
		binary.NativeEndian.PutUint16(mreq[6:], 6)
		copy(mreq[8:], mac[:])
		if err := syscall.SetsockoptString(fd, 263, 1, string(mreq)); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("multicast on %s: %w", s.pl.Iface, err)
		}
	}
	return newSockFD(fd)
}

var (
	ptpGroups4 = []netip.Addr{netip.MustParseAddr("224.0.1.129"), netip.MustParseAddr("224.0.0.107")}
	ptpGroups6 = []netip.Addr{netip.MustParseAddr("ff0e::181"), netip.MustParseAddr("ff02::6b"), netip.MustParseAddr("ff05::181"), netip.MustParseAddr("ff02::181")}
)

func (s *ptpSocks) udpSocket(port int) (*sockFD, error) {
	v6 := s.pl.Transport == "ipv6"
	fam := syscall.AF_INET
	if v6 {
		fam = syscall.AF_INET6
	}
	fd, err := syscall.Socket(fam, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fail := func(what string, err error) (*sockFD, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return fail("reuse", err)
	}
	dev := s.pl.Iface
	local := netip.IPv4Unspecified()
	if v6 {
		local = netip.IPv6Unspecified()
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
			return fail("v6only", err)
		}
	}
	if s.pl.Loopback { // the address is the interface's, the way is that of the routes
		dev = s.pl.VRF
		if local, err = ifaceSourceAddr(s.pl.Iface, v6); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	if dev != "" {
		if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev); err != nil {
			return fail("bind to "+dev, err)
		}
	}
	if err := syscall.Bind(fd, ptpSockaddr(netip.AddrPortFrom(local, uint16(port)), 0)); err != nil {
		return fail(fmt.Sprintf("UDP port %d", port), err)
	}
	const tosEF = 46 << 2 // time stamps are worth more when the messages do not queue
	if v6 {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tosEF)
	} else {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, tosEF)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PRIORITY, 6)
	if s.pl.Cfg.Unicast {
		return newSockFD(fd)
	}
	if v6 {
		for _, g := range ptpGroups6 {
			if err := syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, &syscall.IPv6Mreq{Multiaddr: g.As16(), Interface: uint32(s.idx)}); err != nil {
				return fail("join "+g.String(), err)
			}
		}
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 1)
		err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, s.idx)
	} else {
		for _, g := range ptpGroups4 {
			if err := syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreqn{Multiaddr: g.As4(), Ifindex: int32(s.idx)}); err != nil {
				return fail("join "+g.String(), err)
			}
		}
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
		err = syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Ifindex: int32(s.idx)})
	}
	if err != nil {
		return fail("multicast interface", err)
	}
	return newSockFD(fd)
}

func ptpSockaddr(a netip.AddrPort, zone int) syscall.Sockaddr {
	if a.Addr().Is4() {
		return &syscall.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	x := &syscall.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
	if a.Addr().IsLinkLocalUnicast() || a.Addr().IsLinkLocalMulticast() {
		x.ZoneId = uint32(zone)
	}
	return x
}

// send sends a message; for an event message it waits for its time stamp.
func (s *ptpSocks) send(b []byte, typ uint8, to netip.Addr) (at int64, stamped bool, err error) {
	event := ptpIsEvent(typ)
	peer := typ == ptpPdelayReq || typ == ptpPdelayResp || typ == ptpPdelayRespFU
	sock, dst := s.event, syscall.Sockaddr(nil)
	if s.pl.Transport == "ethernet" {
		mac := ptpGroupMAC[0]
		if peer || s.pl.Cfg.Telecom { // G.8275.1: the address that no bridge forwards
			mac = ptpGroupMAC[1]
		}
		f := append(append(append(make([]byte, 0, len(b)+14), mac[:]...), s.mac...), ptpEtherType>>8, ptpEtherType&0xff)
		b = append(f, b...)
		if len(b) < 60 { // some drivers do not pad
			b = append(b, make([]byte, 60-len(b))...)
		}
		ll := &syscall.SockaddrLinklayer{Protocol: htons(ptpEtherType), Ifindex: s.idx, Halen: 6}
		copy(ll.Addr[:], mac[:])
		dst = ll
	} else {
		port := uint16(ptpEventPort)
		if !event {
			sock, port = s.general, ptpGeneralPort
		}
		v6 := s.pl.Transport == "ipv6"
		if !to.IsValid() {
			g := ptpGroups4
			if v6 {
				g = ptpGroups6
			}
			if to = g[0]; peer {
				to = g[1]
			}
		}
		if v6 && event { // annex D: room for the checksum of a card that writes the time itself
			b = append(b, 0, 0)
		}
		dst = ptpSockaddr(netip.AddrPortFrom(to, port), s.idx)
	}
	if !event {
		err := sock.sendto(b, dst)
		if sock == s.event { // over Ethernet all use one socket: the kernel numbers these too
			if s.txID++; err != nil {
				_ = s.stamps()
			}
		}
		return 0, false, err
	}
	if err := sock.sendto(b, dst); err != nil {
		_ = s.stamps() // whether the kernel counted it is not certain
		return 0, false, err
	}
	id := s.txID
	s.txID++
	at, stamped = s.sentAt(id)
	return at, stamped, nil
}

// sentAt waits for the time stamp of message id in the socket's error queue.
func (s *ptpSocks) sentAt(id uint32) (int64, bool) {
	_ = s.event.f.SetWriteDeadline(time.Now().Add(ptpTXWait))
	defer s.event.f.SetWriteDeadline(time.Time{})
	var data [64]byte
	var oob [512]byte
	for {
		var n int
		// the error queue wakes writers too; the reader belongs to receive
		err := s.event.write(func(fd int) (e error) {
			_, n, _, _, e = syscall.Recvmsg(fd, data[:], oob[:], msgErrQueue)
			return e
		})
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, false
		}
		at, got, ok := ptpStampOf(oob[:n], s.hw)
		if ok && got == id {
			return at, true
		}
	}
}

// ptpStampOf reads the control messages: the time stamp, and for a sent message its number.
func ptpStampOf(oob []byte, hw bool) (at int64, id uint32, ok bool) {
	msgs, _ := syscall.ParseSocketControlMessage(oob)
	for _, m := range msgs {
		switch h := m.Header; {
		case h.Level == syscall.SOL_SOCKET && h.Type == soTimestamping:
			n := len(m.Data) / 6 // three times, each of two longs
			if n < 4 {
				continue
			}
			d := m.Data
			if hw {
				d = d[4*n:] // [0] is the kernel's, [2] the card's
			}
			sec, ns := int64(binary.NativeEndian.Uint32(d)), int64(binary.NativeEndian.Uint32(d[4:]))
			if n == 8 {
				sec, ns = int64(binary.NativeEndian.Uint64(d)), int64(binary.NativeEndian.Uint64(d[8:]))
			}
			at, ok = sec*1e9+ns, sec != 0 || ns != 0
		case (h.Level == syscall.SOL_IP && h.Type == syscall.IP_RECVERR || h.Level == syscall.SOL_IPV6 && h.Type == syscall.IPV6_RECVERR ||
			h.Level == 263 && h.Type == 16) && len(m.Data) >= 16: // struct sock_extended_err; 263, 16: PACKET_TX_TIMESTAMP
			id = binary.NativeEndian.Uint32(m.Data[12:])
		}
	}
	return at, id, ok
}

// receive reads messages until the socket is closed.
func (s *ptpSocks) receive(got func(b []byte, at int64, stamped bool, from netip.Addr)) error {
	errs := make(chan error, 2)
	n := 0
	for _, f := range []*sockFD{s.event, s.general} {
		if f != nil {
			n++
			go func() { errs <- s.readLoop(f, got) }()
		}
	}
	err := <-errs
	s.Close()
	for ; n > 1; n-- {
		<-errs
	}
	return err
}

func (s *ptpSocks) readLoop(f *sockFD, got func(b []byte, at int64, stamped bool, from netip.Addr)) (err error) {
	defer recoverInput("ptp message", &err)
	buf, oob := make([]byte, 2048), make([]byte, 512)
	for {
		var n, on int
		var from syscall.Sockaddr
		err := f.read(func(fd int) (e error) {
			n, on, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENETDOWN) {
			continue
		}
		if err != nil {
			return err
		}
		b := buf[:n]
		var addr netip.Addr
		switch a := from.(type) {
		case *syscall.SockaddrInet4:
			addr = netip.AddrFrom4(a.Addr)
		case *syscall.SockaddrInet6:
			addr = netip.AddrFrom16(a.Addr)
		case *syscall.SockaddrLinklayer:
			if a.Pkttype == syscall.PACKET_OUTGOING || n <= 14 {
				continue
			}
			b = b[14:]
		}
		at, _, ok := ptpStampOf(oob[:on], s.hw)
		got(b, at, ok, addr)
	}
}

// ---------------------------------------------------------------- the network card

// ptpHWInfo asks what a card can do: its clock, "" if it has none that serves PTP.
func ptpHWInfo(iface string) (dev string, why string) {
	b := make([]byte, 44)
	binary.NativeEndian.PutUint32(b, 0x41) // ETHTOOL_GET_TS_INFO
	if err := ethtoolIoctl(iface, b); err != nil {
		return "", "the card has none"
	}
	caps, phc := binary.NativeEndian.Uint32(b[4:]), int32(binary.NativeEndian.Uint32(b[8:]))
	const need = tsTXHardware | tsRXHardware | tsRawHW
	if caps&need != need || phc < 0 {
		return "", "the card has none that PTP can use"
	}
	return fmt.Sprintf("ptp%d", phc), ""
}

type hwtstampConfig struct{ flags, tx, rx int32 }

func hwtstamp(iface string, req uintptr, c *hwtstampConfig) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var ifr struct {
		name [16]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:15], iface)
	ifr.data = unsafe.Pointer(c)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(c)
	if errno != 0 {
		return errno
	}
	return nil
}

// ptpHWOn makes the card stamp PTP messages; restore puts back what was set before.
func ptpHWOn(iface string, l2 bool) (restore func(), err error) {
	var old hwtstampConfig
	had := hwtstamp(iface, siocGHWTSTAMP, &old) == nil
	filters := []int32{12, 6, 1} // PTP v2 events of any kind, over UDP, everything
	if l2 {
		filters = []int32{12, 9, 1}
	}
	for _, f := range filters {
		c := hwtstampConfig{tx: 1, rx: f}
		if err = hwtstamp(iface, siocSHWTSTAMP, &c); err == nil && c.rx != 0 {
			if !had {
				old = hwtstampConfig{}
			}
			return func() { _ = hwtstamp(iface, siocSHWTSTAMP, &old) }, nil
		}
	}
	if err == nil {
		err = errors.New("the card stamps no PTP messages")
	}
	return nil, err
}

// phcClock is the clock of a network card.
type phcClock struct {
	f   *os.File
	max float64
	ext bool // PTP_SYS_OFFSET_EXTENDED works
}

const (
	ptpClockGetCaps      = 0x80503d01
	ptpSysOffset         = 0x43403d05
	ptpSysOffsetExtended = 0xc4c03d09
)

func openPHC(dev string) (ptpPHC, error) {
	f, err := os.OpenFile("/dev/"+dev, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	p := &phcClock{f: f, ext: true}
	b := make([]byte, 80) // struct ptp_clock_caps
	if err := p.ioctl(ptpClockGetCaps, b); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", dev, err)
	}
	if p.max = float64(int32(binary.NativeEndian.Uint32(b))); p.max <= 0 {
		f.Close()
		return nil, fmt.Errorf("the clock %s cannot be adjusted", dev)
	}
	return p, nil
}

func (p *phcClock) ioctl(req uintptr, b []byte) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, p.f.Fd(), req, uintptr(unsafe.Pointer(&b[0])))
	runtime.KeepAlive(b)
	if e != 0 {
		return e
	}
	return nil
}

func (p *phcClock) Close() { p.f.Close() }

func (p *phcClock) adjust(tx *syscall.Timex) error {
	id := ^p.f.Fd()<<3 | 3 // FD_TO_CLOCKID
	_, _, e := syscall.Syscall(clockAdjtimeNR(), id, uintptr(unsafe.Pointer(tx)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// clockAdjtimeNR is the number of clock_adjtime, which package syscall lacks for amd64.
func clockAdjtimeNR() uintptr {
	switch runtime.GOARCH {
	case "amd64":
		return 305
	case "386":
		return 343
	case "arm":
		return 372
	}
	return 266 // arm64, riscv64 and the other new ones
}

func (p *phcClock) Step(d float64) error {
	ns := int64(d)
	sec, frac := ns/1e9, ns%1e9
	if frac < 0 {
		sec, frac = sec-1, frac+1e9
	}
	tx := syscall.Timex{Modes: adjSetOffset | adjNano, Time: syscall.NsecToTimeval(sec * 1e9)}
	setInt(&tx.Time.Usec, frac)
	return p.adjust(&tx)
}

func (p *phcClock) Freq(ppb float64) error {
	tx := syscall.Timex{Modes: adjFrequency}
	setInt(&tx.Freq, int64(ppb*65.536))
	return p.adjust(&tx)
}

func (p *phcClock) Rate() float64 {
	var tx syscall.Timex
	if p.adjust(&tx) != nil {
		return 0
	}
	return float64(tx.Freq) / 65.536
}

func (p *phcClock) MaxPPB() float64 { return p.max }

// Compare reads the card's clock and the system clock at the same moment, as well as the bus
// allows: the shortest of several readings counts.
func (p *phcClock) Compare() (phc, sys int64, err error) {
	const n = 5
	at := func(b []byte, i int) int64 { // struct ptp_clock_time
		return int64(binary.NativeEndian.Uint64(b[i*16:]))*1e9 + int64(binary.NativeEndian.Uint32(b[i*16+8:]))
	}
	best := int64(-1)
	take := func(s1, c, s2 int64) {
		if w := s2 - s1; w >= 0 && (best < 0 || w < best) {
			best, phc, sys = w, c, s1+w/2
		}
	}
	if p.ext {
		b := make([]byte, 16+25*3*16)
		binary.NativeEndian.PutUint32(b, n)
		if err := p.ioctl(ptpSysOffsetExtended, b); err == nil {
			for i := range n {
				take(at(b[16:], 3*i), at(b[16:], 3*i+1), at(b[16:], 3*i+2))
			}
		} else {
			p.ext = false
		}
	}
	if !p.ext {
		b := make([]byte, 16+51*16)
		binary.NativeEndian.PutUint32(b, n)
		if err := p.ioctl(ptpSysOffset, b); err != nil {
			return 0, 0, err
		}
		for i := range n {
			take(at(b[16:], 2*i), at(b[16:], 2*i+1), at(b[16:], 2*i+2))
		}
	}
	if best < 0 {
		return 0, 0, errors.New("the clocks cannot be compared")
	}
	return phc, sys, nil
}
