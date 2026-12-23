package main

// The wire format between an IP SLA sender and a responder: the Cisco Service-Level
// Assurance Protocol of RFC 6812, which Cisco published. A Control-Request to UDP port
// 1167 asks the responder to open a port for a time, and Measurement messages to that
// port come back with the responder's time stamps and sequence number.
//
// The protocol of older IOS releases (control port 1967) was never published, so it is
// not spoken here. All codecs are portable and take data from the network.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	slaControlPort = 1167
	slaVersion     = 2

	slaCmdAuth = 1
	slaCmdUDP  = 2

	slaAuthNone = 0
	slaAuthSHA  = 1 // SHA-256 over secret and message
	slaAuthHMAC = 2 // HMAC-SHA-256

	slaHeaderLen   = 20
	slaAuthLen     = 60
	slaAuthShort   = 12 // without random number and digest (allowed with mode 0)
	slaUDPLen      = 92
	slaControlLen  = slaHeaderLen + slaAuthLen + slaUDPLen
	slaAddrV4      = 2
	slaAddrV6      = 3
	slaMeasureType = 3
	slaMeasureLen  = 60 // without data
	slaMeasureMin  = 124
)

// Status values of RFC 6812, section 3.1.2.
const (
	slaStOK       = 0
	slaStFail     = 1
	slaStAuth     = 2
	slaStFormat   = 3
	slaStPortUsed = 4
)

func slaStatusText(s uint16) string {
	switch s {
	case slaStOK:
		return "success"
	case slaStFail:
		return "the responder refused the request"
	case slaStAuth:
		return "authentication failure"
	case slaStFormat:
		return "the responder did not understand the request"
	case slaStPortUsed:
		return "the port is in use on the responder"
	}
	return fmt.Sprintf("status %d", s)
}

// slaControl is a Control-Request or Control-Response.
type slaControl struct {
	Status     uint16
	Seq        uint32
	Sent       ntpTime
	AuthStatus uint16
	Mode       uint8
	KeyID      uint16
	Random     [16]byte
	Digest     [32]byte
	UDPStatus  uint16
	Session    uint32
	CtlSrc     netip.Addr
	CtlDst     netip.Addr
	Src        netip.Addr
	Dst        netip.Addr
	CtlSrcPort uint16
	SrcPort    uint16
	DstPort    uint16
	Duration   uint32 // milliseconds
}

func slaPutAddr(b []byte, a netip.Addr) {
	if a.IsValid() {
		copy(b, a.Unmap().AsSlice())
	}
}

// pack encodes the message without a digest (sign adds it).
func (m *slaControl) pack() []byte {
	b := make([]byte, slaControlLen)
	be := binary.BigEndian
	b[0] = slaVersion
	be.PutUint16(b[2:], m.Status)
	be.PutUint32(b[4:], m.Seq)
	be.PutUint32(b[8:], slaControlLen)
	be.PutUint64(b[12:], uint64(m.Sent))
	a := b[slaHeaderLen:]
	be.PutUint16(a, slaCmdAuth)
	be.PutUint16(a[2:], m.AuthStatus)
	be.PutUint32(a[4:], slaAuthLen)
	a[8] = m.Mode
	be.PutUint16(a[10:], m.KeyID)
	copy(a[12:28], m.Random[:])
	u := b[slaHeaderLen+slaAuthLen:]
	be.PutUint16(u, slaCmdUDP)
	be.PutUint16(u[2:], m.UDPStatus)
	be.PutUint32(u[4:], slaUDPLen)
	u[8] = slaAddrV4
	if m.Dst.Is6() && !m.Dst.Is4In6() {
		u[8] = slaAddrV6
	}
	u[9] = 1 // the receiver of a request is the responder
	be.PutUint32(u[12:], m.Session)
	slaPutAddr(u[16:32], m.CtlSrc)
	slaPutAddr(u[32:48], m.CtlDst)
	slaPutAddr(u[48:64], m.Src)
	slaPutAddr(u[64:80], m.Dst)
	be.PutUint16(u[80:], m.CtlSrcPort)
	be.PutUint16(u[84:], m.SrcPort)
	be.PutUint16(u[86:], m.DstPort)
	be.PutUint32(u[88:], m.Duration)
	return b
}

const slaDigestAt = slaHeaderLen + 28

// slaDigest computes the digest over a message whose digest field it takes as zero.
func slaDigest(b []byte, mode uint8, secret string) [32]byte {
	var zero [32]byte
	c := append([]byte(nil), b...)
	copy(c[slaDigestAt:slaDigestAt+32], zero[:])
	if mode == slaAuthSHA {
		return sha256.Sum256(append([]byte(secret), c...))
	}
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(c)
	return [32]byte(h.Sum(nil))
}

// slaSign writes the digest into a packed message.
func slaSign(b []byte, mode uint8, secret string) {
	d := slaDigest(b, mode, secret)
	copy(b[slaDigestAt:], d[:])
}

// slaVerify checks the digest of a message as it was received.
func slaVerify(b []byte, m *slaControl, secret string) bool {
	if m.Mode != slaAuthSHA && m.Mode != slaAuthHMAC || len(b) < slaHeaderLen+slaAuthLen {
		return false
	}
	d := slaDigest(b, m.Mode, secret)
	return hmac.Equal(d[:], m.Digest[:])
}

var errSLAFormat = errors.New("bad IP SLA control message")

// parseSLAControl reads a control message. It accepts what RFC 6812 leaves open: an
// authentication section without random number and digest when the mode is "none".
func parseSLAControl(b []byte) (m slaControl, err error) {
	defer recoverInput("ip sla control message", &err)
	be := binary.BigEndian
	if len(b) < slaHeaderLen || b[0] != slaVersion {
		return m, errSLAFormat
	}
	m.Status, m.Seq, m.Sent = be.Uint16(b[2:]), be.Uint32(b[4:]), ntpTime(be.Uint64(b[12:]))
	total := be.Uint32(b[8:])
	if total < slaHeaderLen || uint64(total) > uint64(len(b)) {
		return m, errSLAFormat
	}
	rest := b[slaHeaderLen:total]
	next := func(cmd uint16) ([]byte, error) {
		if len(rest) < 8 || be.Uint16(rest) != cmd {
			return nil, errSLAFormat
		}
		n := be.Uint32(rest[4:])
		if n < 8 || uint64(n) > uint64(len(rest)) {
			return nil, errSLAFormat
		}
		s := rest[:n]
		rest = rest[n:]
		return s, nil
	}
	a, err := next(slaCmdAuth)
	if err != nil {
		return m, err
	}
	if len(a) < slaAuthShort || a[8] > slaAuthHMAC || a[8] != slaAuthNone && len(a) != slaAuthLen {
		return m, errSLAFormat
	}
	m.AuthStatus, m.Mode, m.KeyID = be.Uint16(a[2:]), a[8], be.Uint16(a[10:])
	if len(a) == slaAuthLen {
		copy(m.Random[:], a[12:28])
		copy(m.Digest[:], a[28:60])
	}
	u, err := next(slaCmdUDP)
	if err != nil {
		return m, err
	}
	if len(u) < slaUDPLen || len(rest) != 0 {
		return m, errSLAFormat
	}
	addr := func(at int) netip.Addr {
		if u[8] == slaAddrV4 {
			return netip.AddrFrom4([4]byte(u[at : at+4]))
		}
		return netip.AddrFrom16([16]byte(u[at : at+16]))
	}
	// the text gives the role as 1, the registry of the same document names 2 the responder
	if u[8] != slaAddrV4 && u[8] != slaAddrV6 || u[9] != 1 && u[9] != 2 {
		return m, errSLAFormat
	}
	m.UDPStatus, m.Session = be.Uint16(u[2:]), be.Uint32(u[12:])
	m.CtlSrc, m.CtlDst, m.Src, m.Dst = addr(16), addr(32), addr(48), addr(64)
	m.CtlSrcPort, m.SrcPort, m.DstPort, m.Duration = be.Uint16(u[80:]), be.Uint16(u[84:]), be.Uint16(u[86:]), be.Uint32(u[88:])
	return m, nil
}

// slaMeasure is a Measurement message; the data after it stays as it was sent.
type slaMeasure struct {
	Sent     ntpTime // by the sender
	RespRecv ntpTime
	RespSent ntpTime
	SOffset  int64 // clock offsets, NTP format, signed (slaClockUnknown: not synchronised)
	ROffset  int64
	Seq      uint32
	RespSeq  uint32
}

// slaClockUnknown in a clock offset field says that the clock is not synchronised. RFC
// 6812 has no value for that; the most negative number cannot be an offset. Zero, which
// an implementation that knows nothing of its clock may send, is taken as unknown too.
const slaClockUnknown = int64(-1 << 63)

// slaOffset encodes a clock's estimated error for the offset fields.
func slaOffset(synced bool, est time.Duration) int64 {
	if !synced {
		return slaClockUnknown
	}
	v := int64(est.Seconds() * (1 << 32))
	if v == 0 {
		v = 1
	}
	return v
}

func slaClockKnown(v int64) bool { return v != 0 && v != slaClockUnknown }

// packSLAMeasure writes a measurement message of size bytes (at least the header).
func packSLAMeasure(m slaMeasure, size int) []byte {
	b := make([]byte, max(size, slaMeasureLen))
	binary.BigEndian.PutUint16(b, slaMeasureType)
	m.put(b)
	for i := slaMeasureLen; i < len(b); i++ {
		b[i] = byte(i) // a pattern, so that "verify-data" can see a change
	}
	return b
}

// put writes the fields into a message in place.
func (m slaMeasure) put(b []byte) {
	be := binary.BigEndian
	be.PutUint64(b[4:], uint64(m.Sent))
	be.PutUint64(b[12:], uint64(m.RespRecv))
	be.PutUint64(b[20:], uint64(m.RespSent))
	be.PutUint64(b[28:], 0) // sender receive time: zero on the wire
	be.PutUint64(b[36:], uint64(m.SOffset))
	be.PutUint64(b[44:], uint64(m.ROffset))
	be.PutUint32(b[52:], m.Seq)
	be.PutUint32(b[56:], m.RespSeq)
}

func parseSLAMeasure(b []byte) (m slaMeasure, ok bool) {
	be := binary.BigEndian
	if len(b) < slaMeasureLen || be.Uint16(b) != slaMeasureType {
		return m, false
	}
	m.Sent, m.RespRecv, m.RespSent = ntpTime(be.Uint64(b[4:])), ntpTime(be.Uint64(b[12:])), ntpTime(be.Uint64(b[20:]))
	m.SOffset, m.ROffset = int64(be.Uint64(b[36:])), int64(be.Uint64(b[44:]))
	m.Seq, m.RespSeq = be.Uint32(b[52:]), be.Uint32(b[56:])
	return m, true
}

// slaDataOK reports whether the data of a measurement message is the pattern sent.
func slaDataOK(b []byte) bool {
	for i := slaMeasureLen; i < len(b); i++ {
		if b[i] != byte(i) {
			return false
		}
	}
	return true
}
