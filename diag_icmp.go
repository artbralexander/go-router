package main

// ICMP for ping, traceroute and mtr: the socket they share, and the parser that matches
// an answer to the probe it answers. The parser is portable and unit-tested; the
// socket options that need Linux are in diag_linux.go.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// diagSockOpts describes a probe socket.
type diagSockOpts struct {
	V6     bool
	Device string     // SO_BINDTODEVICE: the VRF, or the zone of a link-local destination
	Src    netip.Addr // bound source address (invalid: the kernel chooses)
	TTL    int        // 0: the system default
	TOS    int        // IP TOS / IPv6 traffic class
	DF     bool       // set DF and never fragment (IPv4), never fragment (IPv6)
}

// diagICMPConn is an ICMP socket. ReadFrom returns the ICMP message without the IP header.
type diagICMPConn interface {
	WriteTo(b []byte, dst netip.Addr) error
	ReadFrom(b []byte) (int, netip.Addr, error)
	SetReadDeadline(t time.Time) error
	SetTTL(ttl int) error
	Close() error
}

// openDiagICMP opens a raw ICMP socket; tests replace it.
var openDiagICMP = func(ctx context.Context, o diagSockOpts) (diagICMPConn, error) {
	network, laddr := "ip4:icmp", "0.0.0.0"
	if o.V6 {
		network, laddr = "ip6:ipv6-icmp", "::"
	}
	if o.Src.IsValid() {
		laddr = o.Src.String()
	}
	lc := net.ListenConfig{Control: diagControl(o)}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, diagSocketError(err)
	}
	return &rawICMP{c: pc.(*net.IPConn), v6: o.V6}, nil
}

// diagSocketError words a failure to open a probe socket.
func diagSocketError(err error) error {
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return errors.New("the source address is not an address of this router (in this VRF)")
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return errors.New("no permission to open a raw socket (the daemon needs CAP_NET_RAW)")
	}
	if errors.Is(err, syscall.ENODEV) {
		return errors.New("no such VRF or interface in the kernel")
	}
	return err
}

type rawICMP struct {
	c  *net.IPConn
	v6 bool
}

func (r *rawICMP) WriteTo(b []byte, dst netip.Addr) error {
	_, err := r.c.WriteToIP(b, &net.IPAddr{IP: dst.AsSlice()})
	return err
}

func (r *rawICMP) ReadFrom(b []byte) (int, netip.Addr, error) {
	n, from, err := r.c.ReadFromIP(b)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	a, _ := netip.AddrFromSlice(from.IP)
	return n, a.Unmap(), nil
}

func (r *rawICMP) SetReadDeadline(t time.Time) error { return r.c.SetReadDeadline(t) }
func (r *rawICMP) Close() error                      { return r.c.Close() }

func (r *rawICMP) SetTTL(ttl int) error {
	rc, err := r.c.SyscallConn()
	if err != nil {
		return err
	}
	return diagSetTTL(rc, r.v6, ttl)
}

// ---------------------------------------------------------------- answers

// icmpKind classifies an ICMP message that matters to a probe.
type icmpKind int

const (
	icmpOther icmpKind = iota
	icmpEchoReplyKind
	icmpTimeExceeded
	icmpUnreachable
	icmpTooBig // IPv4 "fragmentation needed" or IPv6 "packet too big"
	icmpQuench
	icmpParamProblem
)

// icmpAnswer is a parsed ICMP message. For an error it describes the probe it quotes.
type icmpAnswer struct {
	Kind icmpKind
	Type uint8
	Code uint8
	// echo reply, or the echo request an error quotes
	ID, Seq uint16
	// the quoted packet of an error
	Proto            uint8 // 1/58 ICMP, 17 UDP, 6 TCP
	OrigDst          netip.Addr
	SrcPort, DstPort uint16
	MTU              uint32
}

// parseICMP parses an ICMP or ICMPv6 message (no IP header).
func parseICMP(b []byte, v6 bool) (icmpAnswer, bool) {
	var a icmpAnswer
	if len(b) < 8 {
		return a, false
	}
	a.Type, a.Code = b[0], b[1]
	if !v6 {
		switch a.Type {
		case 0:
			a.Kind = icmpEchoReplyKind
		case 3:
			a.Kind = icmpUnreachable
			if a.Code == 4 {
				a.Kind = icmpTooBig
				a.MTU = uint32(binary.BigEndian.Uint16(b[6:]))
			}
		case 4:
			a.Kind = icmpQuench
		case 11:
			a.Kind = icmpTimeExceeded
		case 12:
			a.Kind = icmpParamProblem
		default:
			return a, true
		}
	} else {
		switch a.Type {
		case 129:
			a.Kind = icmpEchoReplyKind
		case 1:
			a.Kind = icmpUnreachable
		case 2:
			a.Kind = icmpTooBig
			a.MTU = binary.BigEndian.Uint32(b[4:])
		case 3:
			a.Kind = icmpTimeExceeded
		case 4:
			a.Kind = icmpParamProblem
		default:
			return a, true
		}
	}
	if a.Kind == icmpEchoReplyKind {
		a.ID, a.Seq = binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:])
		return a, true
	}
	// an error quotes the IP header and at least 8 bytes of the probe
	q := b[8:]
	var l4 []byte
	if !v6 {
		if len(q) < 20 || q[0]>>4 != 4 {
			return a, false
		}
		ihl := int(q[0]&0x0f) * 4
		if ihl < 20 || len(q) < ihl+8 {
			return a, false
		}
		a.Proto = q[9]
		a.OrigDst = netip.AddrFrom4([4]byte(q[16:20]))
		l4 = q[ihl:]
	} else {
		if len(q) < 48 || q[0]>>4 != 6 {
			return a, false
		}
		a.Proto = q[6]
		a.OrigDst = netip.AddrFrom16([16]byte(q[24:40]))
		l4 = q[40:]
	}
	switch a.Proto {
	case 1, 58:
		a.ID, a.Seq = binary.BigEndian.Uint16(l4[4:]), binary.BigEndian.Uint16(l4[6:])
	case 6, 17:
		a.SrcPort, a.DstPort = binary.BigEndian.Uint16(l4[0:]), binary.BigEndian.Uint16(l4[2:])
	}
	return a, true
}

// iosCode is the character IOS prints for a ping answer: ! reply, U unreachable,
// M could not fragment, Q source quench, & time exceeded, ? anything else.
func (a icmpAnswer) iosCode() string {
	switch a.Kind {
	case icmpEchoReplyKind:
		return "!"
	case icmpUnreachable:
		return "U"
	case icmpTooBig:
		return "M"
	case icmpQuench:
		return "Q"
	case icmpTimeExceeded:
		return "&"
	}
	return "?"
}

// traceMark is what traceroute prints after an answer that is not a plain one:
// !H host, !N network, !P protocol, !A administratively prohibited, !F fragmentation needed.
func (a icmpAnswer) traceMark(v6 bool) string {
	switch a.Kind {
	case icmpTooBig:
		return "!F"
	case icmpUnreachable:
	default:
		return ""
	}
	if v6 {
		switch a.Code {
		case 0:
			return "!N"
		case 1, 5, 6:
			return "!A"
		case 3:
			return "!H"
		case 4:
			return "" // port unreachable: the destination answered
		}
		return "!" + strconv.Itoa(int(a.Code))
	}
	switch a.Code {
	case 0, 6, 11:
		return "!N"
	case 1, 7, 12:
		return "!H"
	case 2:
		return "!P"
	case 3:
		return "" // port unreachable: the destination answered
	case 9, 10, 13:
		return "!A"
	}
	return "!" + strconv.Itoa(int(a.Code))
}

// icmpEchoPayload is an echo request whose payload repeats the 16-bit pattern.
func icmpEchoPayload(v6 bool, id, seq uint16, n int, pattern uint16) []byte {
	p := make([]byte, max(n, 0))
	for i := range p {
		if i%2 == 0 {
			p[i] = byte(pattern >> 8)
		} else {
			p[i] = byte(pattern)
		}
	}
	return icmpEcho(v6, id, seq, p)
}
