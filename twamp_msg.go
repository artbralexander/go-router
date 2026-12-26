package main

// The formats of TWAMP (RFC 5357, on those of OWAMP, RFC 4656), of STAMP (RFC 8762) and of
// STAMP's optional extensions (RFC 8972), unauthenticated mode. Portable.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"time"
)

const (
	twampPort = 862 // TCP for the control protocol, UDP for test packets (RFC 8545)

	twampModeOpen = 1 // unauthenticated; 2 is authenticated, 4 encrypted

	twampGreetingLen = 64
	twampSetupLen    = 164
	twampStartLen    = 48
	twampRequestLen  = 112
	twampAcceptLen   = 48
	twampShortLen    = 32 // Start-Sessions, Start-Ack, Stop-Sessions
	twampBlock       = 16

	twampCmdRequestOW = 1 // OWAMP's Request-Session: not for a TWAMP server
	twampCmdStart     = 2
	twampCmdStop      = 3
	twampCmdRequest   = 5

	twampOK          = 0
	twampFail        = 1
	twampInternal    = 2
	twampUnsupported = 3
	twampPermanent   = 4
	twampTemporary   = 5

	twampSendMin    = 14 // sequence number, time stamp and error estimate
	twampReflectMin = 41 // the reflector's fields; a STAMP packet is 3 octets longer
	stampLen        = 44
	twampPadMin     = twampReflectMin - twampSendMin
)

func twampAcceptText(v byte) string {
	switch v {
	case twampOK:
		return "accepted"
	case twampFail:
		return "refused"
	case twampInternal:
		return "internal error"
	case twampUnsupported:
		return "not supported"
	case twampPermanent:
		return "refused: permanent resource limit"
	case twampTemporary:
		return "refused: temporary resource limit"
	}
	return fmt.Sprintf("refused (%d)", v)
}

var errTWAMPShort = errors.New("twamp: message too short")

// ---------------------------------------------------------------- control protocol

// twampGreeting is what a server says first. Modes 0: it will not talk.
type twampGreeting struct {
	Modes     uint32
	Challenge [16]byte
	Salt      [16]byte
	Count     uint32
}

func (g twampGreeting) pack() []byte {
	b := make([]byte, twampGreetingLen)
	binary.BigEndian.PutUint32(b[12:], g.Modes)
	copy(b[16:], g.Challenge[:])
	copy(b[32:], g.Salt[:])
	binary.BigEndian.PutUint32(b[48:], g.Count)
	return b
}

func parseTWAMPGreeting(b []byte) (g twampGreeting, err error) {
	if len(b) < twampGreetingLen {
		return g, errTWAMPShort
	}
	g.Modes, g.Count = binary.BigEndian.Uint32(b[12:]), binary.BigEndian.Uint32(b[48:])
	copy(g.Challenge[:], b[16:])
	copy(g.Salt[:], b[32:])
	return g, nil
}

// packTWAMPSetup is the client's Set-Up-Response. Without authentication only the mode
// means something.
func packTWAMPSetup(mode uint32) []byte {
	b := make([]byte, twampSetupLen)
	binary.BigEndian.PutUint32(b, mode)
	return b
}

func parseTWAMPSetup(b []byte) (mode uint32, err error) {
	if len(b) < twampSetupLen {
		return 0, errTWAMPShort
	}
	return binary.BigEndian.Uint32(b), nil
}

func packTWAMPStart(accept byte, start ntpTime) []byte {
	b := make([]byte, twampStartLen)
	b[15] = accept
	binary.BigEndian.PutUint64(b[32:], uint64(start))
	return b
}

func parseTWAMPStart(b []byte) (accept byte, start ntpTime, err error) {
	if len(b) < twampStartLen {
		return 0, 0, errTWAMPShort
	}
	return b[15], ntpTime(binary.BigEndian.Uint64(b[32:])), nil
}

// twampRequest is Request-TW-Session.
type twampRequest struct {
	V6                   bool
	Sender, Receiver     netip.Addr // invalid: those of the control connection
	SendPort, RecvPort   uint16
	Padding              uint32
	Start                ntpTime
	Timeout              time.Duration // reflected for so long after Stop-Sessions
	DSCP                 uint8
	ConfSender, ConfRecv uint8  // must be 0
	Slots, Packets       uint32 // must be 0
}

func putTWAMPAddr(b []byte, a netip.Addr) {
	if a.IsValid() {
		copy(b, a.AsSlice())
	}
}

func getTWAMPAddr(b []byte, v6 bool) netip.Addr {
	var a netip.Addr
	if v6 {
		a = netip.AddrFrom16([16]byte(b[:16]))
	} else {
		a = netip.AddrFrom4([4]byte(b[:4]))
	}
	if a.IsUnspecified() {
		return netip.Addr{}
	}
	return a
}

func (r twampRequest) pack() []byte {
	b := make([]byte, twampRequestLen)
	be := binary.BigEndian
	b[0], b[1], b[2], b[3] = twampCmdRequest, 4, r.ConfSender, r.ConfRecv
	if r.V6 {
		b[1] = 6
	}
	be.PutUint32(b[4:], r.Slots)
	be.PutUint32(b[8:], r.Packets)
	be.PutUint16(b[12:], r.SendPort)
	be.PutUint16(b[14:], r.RecvPort)
	putTWAMPAddr(b[16:32], r.Sender)
	putTWAMPAddr(b[32:48], r.Receiver)
	be.PutUint32(b[64:], r.Padding)
	be.PutUint64(b[68:], uint64(r.Start))
	be.PutUint64(b[76:], uint64(r.Timeout/time.Second)<<32|uint64(r.Timeout%time.Second)<<32/uint64(time.Second))
	be.PutUint32(b[84:], uint32(r.DSCP&0x3f)<<24)
	return b
}

func parseTWAMPRequest(b []byte) (r twampRequest, err error) {
	if len(b) < twampRequestLen {
		return r, errTWAMPShort
	}
	be := binary.BigEndian
	switch b[1] & 0xf {
	case 4:
	case 6:
		r.V6 = true
	default:
		return r, fmt.Errorf("twamp: IP version %d", b[1]&0xf)
	}
	r.ConfSender, r.ConfRecv, r.Slots, r.Packets = b[2], b[3], be.Uint32(b[4:]), be.Uint32(b[8:])
	r.SendPort, r.RecvPort = be.Uint16(b[12:]), be.Uint16(b[14:])
	r.Sender, r.Receiver = getTWAMPAddr(b[16:32], r.V6), getTWAMPAddr(b[32:48], r.V6)
	r.Padding, r.Start = be.Uint32(b[64:]), ntpTime(be.Uint64(b[68:]))
	r.Timeout = time.Duration(min(be.Uint32(b[76:]), 1<<30))*time.Second + time.Duration(uint64(be.Uint32(b[80:]))*uint64(time.Second)>>32)
	// a Type-P descriptor whose first two bits are 00 is a DSCP; others (a PHB
	// identification code) are not supported and mean nothing here
	if t := be.Uint32(b[84:]); t>>30 == 0 {
		r.DSCP = uint8(t >> 24)
	}
	return r, nil
}

type twampAccept struct {
	Accept byte
	Port   uint16
	SID    [16]byte
}

func (a twampAccept) pack() []byte {
	b := make([]byte, twampAcceptLen)
	b[0] = a.Accept
	binary.BigEndian.PutUint16(b[2:], a.Port)
	copy(b[4:], a.SID[:])
	return b
}

func parseTWAMPAccept(b []byte) (a twampAccept, err error) {
	if len(b) < twampAcceptLen {
		return a, errTWAMPShort
	}
	a.Accept, a.Port = b[0], binary.BigEndian.Uint16(b[2:])
	copy(a.SID[:], b[4:])
	return a, nil
}

func packTWAMPStartSessions() []byte {
	b := make([]byte, twampShortLen)
	b[0] = twampCmdStart
	return b
}

func packTWAMPStartAck(accept byte) []byte {
	b := make([]byte, twampShortLen)
	b[0] = accept
	return b
}

func packTWAMPStop(accept byte, sessions uint32) []byte {
	b := make([]byte, twampShortLen)
	b[0], b[1] = twampCmdStop, accept
	binary.BigEndian.PutUint32(b[4:], sessions)
	return b
}

func parseTWAMPStop(b []byte) (accept byte, sessions uint32, err error) {
	if len(b) < twampShortLen || b[0] != twampCmdStop {
		return 0, 0, errTWAMPShort
	}
	return b[1], binary.BigEndian.Uint32(b[4:]), nil
}

// ---------------------------------------------------------------- error estimate

// twampError encodes how wrong a clock may be: S (synchronised), Z (0: NTP's format),
// 6 bits of scale and an 8 bit multiplier that must not be 0.
func twampError(synced bool, est time.Duration) uint16 {
	u := est.Seconds() * math.Exp2(32)
	scale := 0
	for u > 255 && scale < 63 {
		u /= 2
		scale++
	}
	v := uint16(scale)<<8 | uint16(min(max(math.Ceil(u), 1), 255))
	if synced {
		v |= 0x8000
	}
	return v
}

// twampErrorOf reads an error estimate. ptp: the time stamps are in PTP's format.
func twampErrorOf(v uint16) (synced, ptp bool, est time.Duration) {
	s := float64(v&0xff) * math.Exp2(float64(v>>8&0x3f)-32)
	return v&0x8000 != 0, v&0x4000 != 0, time.Duration(min(s, 1e9) * float64(time.Second))
}

// twampTime reads a time stamp in the format its error estimate names.
func twampTime(v uint64, estimate uint16, ref time.Time) time.Time {
	if _, ptp, _ := twampErrorOf(estimate); ptp { // 32 bits of seconds since 1970 (TAI), 32 of nanoseconds
		return time.Unix(int64(v>>32), int64(uint32(v)))
	}
	return fromNTP(ntpTime(v), ref)
}

// ---------------------------------------------------------------- test packets

// packTWAMPTest writes the sender's part into b, which holds the padding.
func packTWAMPTest(b []byte, seq uint32, at ntpTime, estimate, ssid uint16) {
	be := binary.BigEndian
	be.PutUint32(b, seq)
	be.PutUint64(b[4:], uint64(at))
	be.PutUint16(b[12:], estimate)
	be.PutUint16(b[14:], ssid)
}

// twampReflected is a reflected test packet.
type twampReflected struct {
	Seq        uint32 // the reflector's
	Sent       uint64 // T3
	Error      uint16
	SSID       uint16
	Received   uint64 // T2
	SenderSeq  uint32
	SenderSent ntpTime // T1
	SenderErr  uint16
	SenderTTL  uint8
}

func parseTWAMPReflected(b []byte) (r twampReflected, ok bool) {
	if len(b) < twampReflectMin {
		return r, false
	}
	be := binary.BigEndian
	return twampReflected{Seq: be.Uint32(b), Sent: be.Uint64(b[4:]), Error: be.Uint16(b[12:]), SSID: be.Uint16(b[14:]),
		Received: be.Uint64(b[16:]), SenderSeq: be.Uint32(b[24:]), SenderSent: ntpTime(be.Uint64(b[28:])),
		SenderErr: be.Uint16(b[36:]), SenderTTL: b[40]}, true
}

// put writes the reflector's part over the sender's, whose values it must hold already.
func (r twampReflected) put(b []byte) {
	be := binary.BigEndian
	be.PutUint32(b, r.Seq)
	be.PutUint64(b[4:], r.Sent)
	be.PutUint16(b[12:], r.Error)
	be.PutUint16(b[14:], r.SSID)
	be.PutUint64(b[16:], r.Received)
	be.PutUint32(b[24:], r.SenderSeq)
	be.PutUint64(b[28:], uint64(r.SenderSent))
	be.PutUint16(b[36:], r.SenderErr)
	be.PutUint16(b[38:], 0)
	b[40] = r.SenderTTL
}

// twampLooksReflected recognises an answer of another reflector: where a sender has its
// padding, there is a time stamp of within a second of the packet's own. Two reflectors
// that were made to talk to each other stop at once. RFC 8762's sender has zeros there.
func twampLooksReflected(b []byte) bool {
	if len(b) < twampReflectMin {
		return false
	}
	t3, t2 := binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[16:])
	d := int32(t3 - t2)
	return t2 != 0 && d >= -1 && d <= 1
}

// ---------------------------------------------------------------- STAMP extensions

const (
	stampTLVHead = 4

	stampU = 0x80 // not understood
	stampM = 0x40 // malformed
	stampI = 0x20 // integrity check failed

	stampPadding   = 1
	stampLocation  = 2
	stampTimeInfo  = 3
	stampCoS       = 4
	stampDirect    = 5
	stampAccess    = 6
	stampFollowUp  = 7
	stampHMAC      = 8
	stampSyncNTP   = 1 // synchronisation source: NTP
	stampSyncLocal = 5 // free running
	stampByLocal   = 2 // the time stamp was taken in software, "SW Local"
)

// stampInfo is what a reflector knows about a packet when it fills the extensions in.
type stampInfo struct {
	Src, Dst   netip.AddrPort
	TOS        uint8 // of the received packet
	Synced     bool
	Rx, Tx     uint32 // packets of this session, this one included
	LastSeq    uint32
	LastSent   ntpTime // 0: this is the first
	ReplyTOS   uint8   // set by a class of service TLV
	CoS        bool    // there was one
	Extensions int
}

// stampIsBase reports whether the octets that a STAMP sender leaves zero are zero.
func stampIsBase(b []byte) bool {
	if len(b) < stampLen {
		return false
	}
	for _, x := range b[16:stampLen] {
		if x != 0 {
			return false
		}
	}
	return true
}

// stampReflect fills a reflector's answers into the TLVs behind a STAMP packet, in place:
// nothing is ever added, so the answer has the size of the question.
func stampReflect(b []byte, in *stampInfo) {
	if len(b) == 0 || len(b) >= 2 && b[1] == 0 {
		return // nothing, or the zero padding of a TWAMP Light sender: type 0 is reserved
	}
	be := binary.BigEndian
	// an HMAC covers all TLVs before it, and nothing in them counts before it is verified.
	// There is no key here, so every TLV goes back marked and unread.
	hmac := false
	for x := b; len(x) >= stampTLVHead; {
		n := int(be.Uint16(x[2:]))
		hmac = hmac || x[1] == stampHMAC
		if n > len(x)-stampTLVHead {
			break
		}
		x = x[stampTLVHead+n:]
	}
	for len(b) > 0 {
		if len(b) < stampTLVHead { // no room for a header: the flags are all there is
			b[0] |= stampM
			return
		}
		in.Extensions++
		n := int(be.Uint16(b[2:]))
		b[0] = 0
		if n > len(b)-stampTLVHead {
			b[0] = stampM
			if hmac {
				b[0] |= stampI
			}
			return
		}
		v := b[stampTLVHead : stampTLVHead+n]
		if hmac {
			b[0] = stampI
		} else if b[0] = in.fill(b[1], v); b[0]&stampM != 0 {
			return
		}
		b = b[stampTLVHead+n:]
	}
}

// fill answers one TLV and returns its flags.
func (in *stampInfo) fill(typ byte, v []byte) byte {
	be := binary.BigEndian
	size := func(n int) bool { return len(v) == n }
	switch typ {
	case stampPadding:
	case stampLocation:
		if len(v) < 4 {
			return stampM
		}
		be.PutUint16(v, in.Dst.Port())
		be.PutUint16(v[2:], in.Src.Port())
		return in.location(v[4:])
	case stampTimeInfo:
		if len(v) < 4 {
			return stampM
		}
		src := byte(stampSyncLocal)
		if in.Synced {
			src = stampSyncNTP
		}
		v[0], v[1], v[2], v[3] = src, stampByLocal, src, stampByLocal
	case stampCoS:
		if !size(4) {
			return stampM
		}
		// every DSCP is allowed on the way back: RP stays 0
		dscp1 := v[0] >> 2
		x := uint16(dscp1)<<10 | uint16(in.TOS>>2)<<4 | uint16(in.TOS&3)<<2
		be.PutUint16(v, x)
		be.PutUint16(v[2:], 0)
		in.CoS, in.ReplyTOS = true, dscp1<<2
	case stampDirect:
		if !size(12) {
			return stampM
		}
		be.PutUint32(v[4:], in.Rx)
		be.PutUint32(v[8:], in.Tx)
	case stampAccess:
		if !size(4) || v[0]>>4 != 1 && v[0]>>4 != 2 {
			return stampM
		}
	case stampFollowUp:
		clear(v)
		if !size(16) {
			return stampM
		}
		if in.LastSent != 0 {
			be.PutUint32(v, in.LastSeq)
			be.PutUint64(v[4:], uint64(in.LastSent))
			v[12] = stampByLocal
		}
	default:
		return stampU
	}
	return 0
}

// location answers the sub-TLVs of a Location TLV. The MAC address is not reported (a UDP
// socket does not know it): RFC 8972 wants the EUI-64 form with zeros then.
func (in *stampInfo) location(b []byte) byte {
	be := binary.BigEndian
	for len(b) > 0 {
		if len(b) < stampTLVHead {
			return stampM
		}
		n := int(be.Uint16(b[2:]))
		if n > len(b)-stampTLVHead {
			b[0] = stampM
			return stampM
		}
		v := b[stampTLVHead : stampTLVHead+n]
		b[0] = 0
		want := map[byte]int{1: 8, 4: 16, 7: 16}[b[1]]
		switch {
		case want == 0:
			b[0] = stampU
		case n != want:
			b[0] = stampM
			return stampM
		case b[1] == 1:
			b[1] = 3
			clear(v)
		default:
			a := in.Dst.Addr()
			if b[1] == 7 {
				a = in.Src.Addr()
			}
			clear(v)
			copy(v, a.AsSlice())
			if b[1]++; a.Is6() {
				b[1]++
			}
		}
		b = b[stampTLVHead+n:]
	}
	return 0
}

// stampPad is the size of a STAMP packet of at least n octets: what is over the base
// packet goes into a padding TLV, which needs a header.
func stampPad(n int) int {
	switch {
	case n <= stampLen:
		return stampLen
	case n < stampLen+stampTLVHead:
		return stampLen + stampTLVHead
	}
	return n
}
