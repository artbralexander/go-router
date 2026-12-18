package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// LDP wire format (RFC 5036). A PDU carries one LDP identifier and any number
// of messages, each made of TLVs. Portable, so it is unit-tested everywhere.

const (
	ldpVersion = 1
	ldpPort    = 646
	ldpMaxPDU  = 4096
	// ldpHeaderLen is version, length and the six-octet LDP identifier.
	ldpHeaderLen = 10

	ldpMsgNotification    = 0x0001
	ldpMsgHello           = 0x0100
	ldpMsgInit            = 0x0200
	ldpMsgKeepalive       = 0x0201
	ldpMsgAddress         = 0x0300
	ldpMsgAddressWithdraw = 0x0301
	ldpMsgLabelMapping    = 0x0400
	ldpMsgLabelRequest    = 0x0401
	ldpMsgLabelWithdraw   = 0x0402
	ldpMsgLabelRelease    = 0x0403
	ldpMsgLabelAbort      = 0x0404

	ldpTLVFEC          = 0x0100
	ldpTLVAddressList  = 0x0101
	ldpTLVGenericLabel = 0x0200
	ldpTLVStatus       = 0x0300
	ldpTLVHelloParams  = 0x0400
	ldpTLVTransport    = 0x0401
	ldpTLVConfigSeq    = 0x0402
	ldpTLVSession      = 0x0500
	ldpTLVRequestID    = 0x0600

	ldpFECWildcard = 1
	ldpFECPrefix   = 2

	ldpHelloTargeted = 0x8000
	ldpHelloRequest  = 0x4000

	ldpImplicitNull = 3
	ldpExplicitNull = 0

	// Status codes (the E bit marks a fatal error).
	ldpStatusFatal          = 0x80000000
	ldpStatusBadLDPID       = 0x01
	ldpStatusBadVersion     = 0x02
	ldpStatusBadPDULen      = 0x03
	ldpStatusUnknownMsg     = 0x04
	ldpStatusBadMsgLen      = 0x05
	ldpStatusUnknownTLV     = 0x06
	ldpStatusMalformedTLV   = 0x08
	ldpStatusHoldExpired    = 0x09
	ldpStatusShutdown       = 0x0A
	ldpStatusNoRoute        = 0x0D
	ldpStatusNoHello        = 0x10
	ldpStatusKeepaliveTimer = 0x14
)

func ldpStatusName(code uint32) string {
	names := map[uint32]string{
		ldpStatusBadLDPID: "bad LDP identifier", ldpStatusBadVersion: "bad protocol version",
		ldpStatusBadPDULen: "bad PDU length", ldpStatusUnknownMsg: "unknown message type",
		ldpStatusBadMsgLen: "bad message length", ldpStatusUnknownTLV: "unknown TLV",
		ldpStatusMalformedTLV: "malformed TLV", ldpStatusHoldExpired: "hold timer expired",
		ldpStatusShutdown: "shutdown", ldpStatusNoRoute: "no route", ldpStatusNoHello: "session rejected: no hello",
		ldpStatusKeepaliveTimer: "keepalive timer expired",
	}
	code &= 0x3FFFFFFF
	if n := names[code]; n != "" {
		return n
	}
	return fmt.Sprintf("status 0x%x", code)
}

// ldpID identifies a label space: an LSR ID and a label space number.
type ldpID struct {
	LSR   netip.Addr
	Space uint16
}

func (i ldpID) String() string { return fmt.Sprintf("%s:%d", i.LSR, i.Space) }

type ldpTLV struct {
	Type    uint16 // without the U and F bits
	Unknown bool   // U bit: ignore silently if not understood
	Value   []byte
}

type ldpMsg struct {
	Type    uint16 // without the U bit
	Unknown bool
	ID      uint32
	TLVs    []ldpTLV
}

func (m *ldpMsg) tlv(typ uint16) []byte {
	for _, t := range m.TLVs {
		if t.Type == typ {
			return t.Value
		}
	}
	return nil
}

func ldpAppendMsg(b []byte, m ldpMsg) []byte {
	start := len(b)
	typ := m.Type
	if m.Unknown {
		typ |= 0x8000
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 0) // length, patched below
	b = binary.BigEndian.AppendUint32(b, m.ID)
	for _, t := range m.TLVs {
		tt := t.Type
		if t.Unknown {
			tt |= 0x8000
		}
		b = binary.BigEndian.AppendUint16(b, tt)
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.Value)))
		b = append(b, t.Value...)
	}
	binary.BigEndian.PutUint16(b[start+2:], uint16(len(b)-start-4))
	return b
}

// ldpPDU builds one PDU holding msgs.
func ldpPDU(id ldpID, msgs ...ldpMsg) []byte {
	b := make([]byte, ldpHeaderLen, 128)
	binary.BigEndian.PutUint16(b[0:], ldpVersion)
	a := id.LSR.As4()
	copy(b[4:8], a[:])
	binary.BigEndian.PutUint16(b[8:], id.Space)
	for _, m := range msgs {
		b = ldpAppendMsg(b, m)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-4))
	return b
}

// ldpPDUs packs msgs into as few PDUs of at most max octets as needed.
func ldpPDUs(id ldpID, max int, msgs []ldpMsg) []byte {
	var out, cur []byte
	flush := func() {
		if len(cur) > ldpHeaderLen {
			binary.BigEndian.PutUint16(cur[2:], uint16(len(cur)-4))
			out = append(out, cur...)
		}
		cur = ldpPDU(id)
	}
	flush()
	for _, m := range msgs {
		enc := ldpAppendMsg(nil, m)
		if len(cur)+len(enc) > max && len(cur) > ldpHeaderLen {
			flush()
		}
		cur = append(cur, enc...)
	}
	flush()
	return out
}

var errLDPVersion = errors.New("ldp: unsupported version")

// ldpPDULen returns the total length of the PDU starting with the four octets
// h (version and length).
func ldpPDULen(h []byte) (int, error) {
	if binary.BigEndian.Uint16(h) != ldpVersion {
		return 0, errLDPVersion
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if n < ldpHeaderLen-4 || n > 65535 {
		return 0, fmt.Errorf("ldp: bad PDU length %d", n)
	}
	return n + 4, nil
}

// ldpParsePDU splits a PDU into its identifier and messages. Message and TLV
// values alias b.
func ldpParsePDU(b []byte) (_ ldpID, _ []ldpMsg, err error) {
	defer recoverInput("ldp pdu", &err)
	var id ldpID
	if len(b) < ldpHeaderLen {
		return id, nil, errors.New("ldp: short PDU")
	}
	n, err := ldpPDULen(b)
	if err != nil {
		return id, nil, err
	}
	if n > len(b) {
		return id, nil, errors.New("ldp: truncated PDU")
	}
	id.LSR = netip.AddrFrom4([4]byte(b[4:8]))
	id.Space = binary.BigEndian.Uint16(b[8:])
	var msgs []ldpMsg
	for p := b[ldpHeaderLen:n]; len(p) > 0; {
		if len(p) < 8 {
			return id, msgs, errors.New("ldp: short message header")
		}
		typ := binary.BigEndian.Uint16(p)
		l := int(binary.BigEndian.Uint16(p[2:]))
		if l < 4 || l+4 > len(p) {
			return id, msgs, errors.New("ldp: bad message length")
		}
		m := ldpMsg{Type: typ & 0x7FFF, Unknown: typ&0x8000 != 0, ID: binary.BigEndian.Uint32(p[4:])}
		for t := p[8 : 4+l]; len(t) > 0; {
			if len(t) < 4 {
				return id, msgs, errors.New("ldp: short TLV header")
			}
			tt := binary.BigEndian.Uint16(t)
			tl := int(binary.BigEndian.Uint16(t[2:]))
			if tl+4 > len(t) {
				return id, msgs, errors.New("ldp: bad TLV length")
			}
			m.TLVs = append(m.TLVs, ldpTLV{Type: tt & 0x3FFF, Unknown: tt&0x8000 != 0, Value: t[4 : 4+tl]})
			t = t[4+tl:]
		}
		msgs = append(msgs, m)
		p = p[4+l:]
	}
	return id, msgs, nil
}

// ---------------------------------------------------------------- messages

type ldpHello struct {
	HoldTime  uint16
	Targeted  bool
	Request   bool // ask the receiver to send targeted hellos back
	Transport netip.Addr
}

func (h ldpHello) msg(id uint32) ldpMsg {
	var flags uint16
	if h.Targeted {
		flags |= ldpHelloTargeted
	}
	if h.Request {
		flags |= ldpHelloRequest
	}
	v := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, h.HoldTime), flags)
	m := ldpMsg{Type: ldpMsgHello, ID: id, TLVs: []ldpTLV{{Type: ldpTLVHelloParams, Value: v}}}
	if h.Transport.Is4() {
		m.TLVs = append(m.TLVs, ldpTLV{Type: ldpTLVTransport, Value: h.Transport.AsSlice()})
	}
	return m
}

func ldpParseHello(m *ldpMsg) (_ ldpHello, err error) {
	defer recoverInput("ldp hello", &err)
	v := m.tlv(ldpTLVHelloParams)
	if len(v) < 4 {
		return ldpHello{}, errors.New("ldp: hello without common parameters")
	}
	flags := binary.BigEndian.Uint16(v[2:])
	h := ldpHello{HoldTime: binary.BigEndian.Uint16(v), Targeted: flags&ldpHelloTargeted != 0, Request: flags&ldpHelloRequest != 0}
	if t := m.tlv(ldpTLVTransport); len(t) == 4 {
		h.Transport = netip.AddrFrom4([4]byte(t))
	}
	return h, nil
}

type ldpSessionParams struct {
	Version   uint16
	Keepalive uint16
	Flags     uint8 // A: downstream on demand, D: loop detection
	PVLimit   uint8
	MaxPDU    uint16
	Receiver  ldpID
}

func (s ldpSessionParams) msg(id uint32) ldpMsg {
	v := binary.BigEndian.AppendUint16(nil, s.Version)
	v = binary.BigEndian.AppendUint16(v, s.Keepalive)
	v = append(v, s.Flags, s.PVLimit)
	v = binary.BigEndian.AppendUint16(v, s.MaxPDU)
	a := s.Receiver.LSR.As4()
	v = append(v, a[:]...)
	v = binary.BigEndian.AppendUint16(v, s.Receiver.Space)
	return ldpMsg{Type: ldpMsgInit, ID: id, TLVs: []ldpTLV{{Type: ldpTLVSession, Value: v}}}
}

func ldpParseInit(m *ldpMsg) (_ ldpSessionParams, err error) {
	defer recoverInput("ldp init", &err)
	v := m.tlv(ldpTLVSession)
	if len(v) < 14 {
		return ldpSessionParams{}, errors.New("ldp: initialization without session parameters")
	}
	return ldpSessionParams{
		Version: binary.BigEndian.Uint16(v), Keepalive: binary.BigEndian.Uint16(v[2:]),
		Flags: v[4], PVLimit: v[5], MaxPDU: binary.BigEndian.Uint16(v[6:]),
		Receiver: ldpID{LSR: netip.AddrFrom4([4]byte(v[8:12])), Space: binary.BigEndian.Uint16(v[12:])},
	}, nil
}

// ldpNotification is a Status TLV: code (with the E and F bits), and the
// message it answers.
func ldpNotification(id, code, msgID uint32, msgType uint16) ldpMsg {
	v := binary.BigEndian.AppendUint32(nil, code)
	v = binary.BigEndian.AppendUint32(v, msgID)
	v = binary.BigEndian.AppendUint16(v, msgType)
	return ldpMsg{Type: ldpMsgNotification, ID: id, TLVs: []ldpTLV{{Type: ldpTLVStatus, Value: v}}}
}

func ldpParseStatus(m *ldpMsg) (code uint32, ok bool) {
	v := m.tlv(ldpTLVStatus)
	if len(v) < 10 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

func ldpAddressMsg(typ uint16, id uint32, addrs []netip.Addr) ldpMsg {
	v := []byte{0, 1} // address family IPv4
	for _, a := range addrs {
		if a.Is4() {
			v = append(v, a.AsSlice()...)
		}
	}
	return ldpMsg{Type: typ, ID: id, TLVs: []ldpTLV{{Type: ldpTLVAddressList, Value: v}}}
}

func ldpParseAddresses(m *ldpMsg) (_ []netip.Addr, err error) {
	defer recoverInput("ldp addresses", &err)
	v := m.tlv(ldpTLVAddressList)
	if len(v) < 2 {
		return nil, errors.New("ldp: address message without an address list")
	}
	if binary.BigEndian.Uint16(v) != 1 {
		return nil, nil // another address family: nothing for us
	}
	v = v[2:]
	if len(v)%4 != 0 {
		return nil, errors.New("ldp: bad address list length")
	}
	var out []netip.Addr
	for ; len(v) > 0; v = v[4:] {
		out = append(out, netip.AddrFrom4([4]byte(v[:4])))
	}
	return out, nil
}

// ldpFEC is one forwarding equivalence class element: an IPv4 prefix, the
// wildcard used by withdraws and releases, or a pseudowire (pw_msg.go).
type ldpFEC struct {
	Wildcard bool
	Prefix   netip.Prefix
	PW       *pwFEC
}

func ldpFECValue(fecs []ldpFEC) []byte {
	var v []byte
	for _, f := range fecs {
		if f.Wildcard {
			v = append(v, ldpFECWildcard)
			continue
		}
		if f.PW != nil {
			v = f.PW.append(v)
			continue
		}
		bits := f.Prefix.Bits()
		v = append(v, ldpFECPrefix, 0, 1, byte(bits))
		a := f.Prefix.Masked().Addr().As4()
		v = append(v, a[:(bits+7)/8]...)
	}
	return v
}

// ldpParseFEC decodes the elements of a FEC TLV. Elements of other types or
// address families end the list: their length is unknown.
func ldpParseFEC(v []byte) ([]ldpFEC, error) {
	var out []ldpFEC
	for len(v) > 0 {
		switch v[0] {
		case ldpFECWildcard:
			out = append(out, ldpFEC{Wildcard: true})
			v = v[1:]
		case ldpFECPrefix:
			if len(v) < 4 {
				return out, errors.New("ldp: short prefix FEC")
			}
			fam, bits := binary.BigEndian.Uint16(v[1:]), int(v[3])
			n := (bits + 7) / 8
			if 4+n > len(v) {
				return out, errors.New("ldp: truncated prefix FEC")
			}
			if fam == 1 {
				if bits > 32 {
					return out, errors.New("ldp: bad IPv4 prefix length")
				}
				var a [4]byte
				copy(a[:], v[4:4+n])
				out = append(out, ldpFEC{Prefix: netip.PrefixFrom(netip.AddrFrom4(a), bits).Masked()})
			}
			v = v[4+n:]
		case ldpFECPWid, ldpFECGenPW:
			pw, n, err := parsePWFEC(v)
			if err != nil {
				return out, err
			}
			out = append(out, ldpFEC{PW: pw})
			v = v[n:]
		default:
			return out, nil
		}
	}
	return out, nil
}

// ldpLabelMsg builds a Label Mapping, Withdraw, Release or Request message.
// A label below zero means none.
func ldpLabelMsg(typ uint16, id uint32, fecs []ldpFEC, label int64) ldpMsg {
	m := ldpMsg{Type: typ, ID: id, TLVs: []ldpTLV{{Type: ldpTLVFEC, Value: ldpFECValue(fecs)}}}
	if label >= 0 {
		m.TLVs = append(m.TLVs, ldpTLV{Type: ldpTLVGenericLabel, Value: binary.BigEndian.AppendUint32(nil, uint32(label))})
	}
	return m
}

func ldpParseLabelMsg(m *ldpMsg) (fecs []ldpFEC, label int64, err error) {
	defer recoverInput("ldp label message", &err)
	label = -1
	f := m.tlv(ldpTLVFEC)
	if f == nil {
		return nil, label, errors.New("ldp: message without a FEC TLV")
	}
	if fecs, err = ldpParseFEC(f); err != nil {
		return nil, label, err
	}
	if v := m.tlv(ldpTLVGenericLabel); v != nil {
		if len(v) != 4 {
			return nil, label, errors.New("ldp: bad label TLV")
		}
		label = int64(binary.BigEndian.Uint32(v) & 0xFFFFF)
	}
	return fecs, label, nil
}
