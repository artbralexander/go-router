package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// L2TP control messages: RFC 3931 (version 3) and RFC 2661 (version 2), which differ
// in the header and share the attribute-value pairs (AVPs). Everything decoded here
// comes from the network: a message that is wrong in any way is an error, never a
// guess. The codec is portable and has no state; the reliable delivery is in
// l2tp_chan.go, the version 3 engine in l2tp3.go.
//
//	version 3: flags|version  length  control connection ID (32)  Ns  Nr
//	version 2: flags|version  length  tunnel ID (16)  session ID (16)  Ns  Nr
//
// Over IP (protocol 115) four zero octets, the session ID that marks a control
// message, come first. They belong to the socket (l2tp_linux.go), not to the message.

const (
	l2tpCtlFlags  = 0xc800 // T, L and S: always set in a control message
	l2tpHeaderLen = 12

	l2tpAVPMandatory = 0x8000
	l2tpAVPHidden    = 0x4000
	l2tpAVPReserved  = 0x3c00
	l2tpAVPLenMask   = 0x03ff

	l2tpVendorCisco = 9
)

// message types
const (
	l2tpSCCRQ   = 1
	l2tpSCCRP   = 2
	l2tpSCCCN   = 3
	l2tpStopCCN = 4
	l2tpHello   = 6
	l2tpOCRQ    = 7
	l2tpICRQ    = 10
	l2tpICRP    = 11
	l2tpICCN    = 12
	l2tpCDN     = 14
	l2tpWEN     = 15
	l2tpSLI     = 16
	l2tpACK     = 20 // version 3; version 2 acknowledges with an empty message
)

var l2tpMsgNames = map[uint16]string{l2tpSCCRQ: "SCCRQ", l2tpSCCRP: "SCCRP", l2tpSCCCN: "SCCCN", l2tpStopCCN: "StopCCN",
	l2tpHello: "HELLO", l2tpOCRQ: "OCRQ", l2tpICRQ: "ICRQ", l2tpICRP: "ICRP", l2tpICCN: "ICCN", l2tpCDN: "CDN", l2tpWEN: "WEN", l2tpSLI: "SLI", l2tpACK: "ACK"}

func l2tpMsgName(t uint16) string {
	if n := l2tpMsgNames[t]; n != "" {
		return n
	}
	return fmt.Sprintf("type %d", t)
}

// attribute types (vendor 0)
const (
	avpMessageType    = 0
	avpResultCode     = 1
	avpProtoVersion   = 2
	avpFramingCaps    = 3
	avpTieBreaker     = 5
	avpHostName       = 7
	avpVendorName     = 8
	avpRecvWindow     = 10
	avpSerialNumber   = 15
	avpRandomVector   = 36
	avpMessageDigest  = 59
	avpRouterID       = 60
	avpAssignedCCID   = 61
	avpPWCapabilities = 62
	avpLocalSession   = 63
	avpRemoteSession  = 64
	avpAssignedCookie = 65
	avpRemoteEndID    = 66
	avpPWType         = 68
	avpL2SpecificSub  = 69
	avpDataSequencing = 70
	avpCircuitStatus  = 71
	avpPreferredLang  = 72
	avpAuthNonce      = 73
	avpTxSpeed        = 74
	avpRxSpeed        = 75
	avpInterfaceMTU   = 91 // RFC 4667
)

// l2tpKnownAVPs are the attributes of RFC 3931 (and 4667): one that is not here and
// carries the M bit ends its connection or session (section 5.2).
var l2tpKnownAVPs = map[uint16]bool{avpMessageType: true, avpResultCode: true, avpProtoVersion: true, avpFramingCaps: true, 4: true,
	avpTieBreaker: true, 6: true, avpHostName: true, avpVendorName: true, 9: true, avpRecvWindow: true, 11: true, 12: true, 13: true, 14: true,
	avpSerialNumber: true, 25: true, 34: true, avpRandomVector: true, 58: true, avpMessageDigest: true, avpRouterID: true,
	avpAssignedCCID: true, avpPWCapabilities: true, avpLocalSession: true, avpRemoteSession: true, avpAssignedCookie: true,
	avpRemoteEndID: true, avpPWType: true, avpL2SpecificSub: true, avpDataSequencing: true, avpCircuitStatus: true,
	avpPreferredLang: true, avpAuthNonce: true, avpTxSpeed: true, avpRxSpeed: true, avpInterfaceMTU: true}

// l2tpAVP is one attribute-value pair.
type l2tpAVP struct {
	Vendor, Type uint16
	Mandatory    bool
	Hidden       bool // the value is still obscured (unhide)
	Unknown      bool // reserved bits set: to be treated as not recognized
	Val          []byte
}

// l2tpMsg is a control message. One without AVPs only acknowledges.
type l2tpMsg struct {
	Ver    uint8 // 2 or 3
	ID     uint32
	SID    uint16 // version 2: the session ID of the header
	Ns, Nr uint16
	AVPs   []l2tpAVP
	raw    []byte // as received, for the digest
}

var errL2TPShort = errors.New("l2tp: truncated message")

// l2tpDecode parses a control message. Octets after the length in the header are
// ignored, as a receiver must for a padded datagram.
func l2tpDecode(b []byte) (*l2tpMsg, error) {
	if len(b) < l2tpHeaderLen {
		return nil, errL2TPShort
	}
	flags := binary.BigEndian.Uint16(b)
	ver := uint8(flags & 0xf)
	if flags&l2tpCtlFlags != l2tpCtlFlags {
		return nil, fmt.Errorf("l2tp: not a control message (flags %#04x)", flags)
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < l2tpHeaderLen || n > len(b) {
		return nil, errL2TPShort
	}
	m := &l2tpMsg{Ver: ver, raw: b[:n:n]}
	switch ver {
	case 3:
		m.ID = binary.BigEndian.Uint32(b[4:])
	case 2:
		if flags&0x0200 != 0 {
			return nil, errors.New("l2tp: offset bit in a control message")
		}
		m.ID, m.SID = uint32(binary.BigEndian.Uint16(b[4:])), binary.BigEndian.Uint16(b[6:])
	default:
		return nil, fmt.Errorf("l2tp: version %d", ver)
	}
	m.Ns, m.Nr = binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])
	for p := b[l2tpHeaderLen:n]; len(p) > 0; {
		if len(p) < 6 {
			return nil, errL2TPShort
		}
		h := binary.BigEndian.Uint16(p)
		l := int(h & l2tpAVPLenMask)
		if l < 6 || l > len(p) {
			return nil, fmt.Errorf("l2tp: AVP length %d of %d", l, len(p))
		}
		m.AVPs = append(m.AVPs, l2tpAVP{Mandatory: h&l2tpAVPMandatory != 0, Hidden: h&l2tpAVPHidden != 0, Unknown: h&l2tpAVPReserved != 0,
			Vendor: binary.BigEndian.Uint16(p[2:]), Type: binary.BigEndian.Uint16(p[4:]), Val: p[6:l:l]})
		p = p[l:]
	}
	if len(m.AVPs) > 0 {
		if a := m.AVPs[0]; a.Type != avpMessageType || a.Vendor != 0 || a.Hidden || a.Unknown || len(a.Val) != 2 {
			return nil, errors.New("l2tp: the first AVP is not a message type")
		}
	}
	return m, nil
}

// typ is the message type; 0 for a message without AVPs.
func (m *l2tpMsg) typ() uint16 {
	if len(m.AVPs) == 0 {
		return 0
	}
	return binary.BigEndian.Uint16(m.AVPs[0].Val)
}

// isAck reports a message that takes no sequence number.
func (m *l2tpMsg) isAck() bool { return len(m.AVPs) == 0 || m.Ver == 3 && m.typ() == l2tpACK }

// get returns the first AVP of a type with a readable value.
func (m *l2tpMsg) get(t uint16) ([]byte, bool) {
	for _, a := range m.AVPs {
		if a.Vendor == 0 && a.Type == t && !a.Hidden && !a.Unknown {
			return a.Val, true
		}
	}
	return nil, false
}

func (m *l2tpMsg) u16(t uint16) (uint16, bool) {
	v, ok := m.get(t)
	if !ok || len(v) != 2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(v), true
}

func (m *l2tpMsg) u32(t uint16) (uint32, bool) {
	v, ok := m.get(t)
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

func (m *l2tpMsg) add(t uint16, mandatory bool, val []byte) *l2tpMsg {
	m.AVPs = append(m.AVPs, l2tpAVP{Type: t, Mandatory: mandatory, Val: val})
	return m
}

func (m *l2tpMsg) addU16(t uint16, mandatory bool, v uint16) *l2tpMsg {
	return m.add(t, mandatory, binary.BigEndian.AppendUint16(nil, v))
}

func (m *l2tpMsg) addU32(t uint16, mandatory bool, v uint32) *l2tpMsg {
	return m.add(t, mandatory, binary.BigEndian.AppendUint32(nil, v))
}

// l2tp3Msg starts a version 3 message.
func l2tp3Msg(typ uint16) *l2tpMsg {
	return (&l2tpMsg{Ver: 3}).addU16(avpMessageType, true, typ)
}

// unknownMandatory names the first AVP that must be understood and is not (section
// 5.2). AVPs of Cisco's own are let through: IOS sends some with the M bit next to
// the standard ones that say the same.
func (m *l2tpMsg) unknownMandatory() string {
	for _, a := range m.AVPs {
		known := a.Vendor == 0 && !a.Unknown && (l2tpKnownAVPs[a.Type] || m.Ver == 2 && a.Type <= avpSequencingReq) // RFC 2661 ends there
		if a.Mandatory && !known && a.Vendor != l2tpVendorCisco {
			return fmt.Sprintf("vendor %d attribute %d", a.Vendor, a.Type)
		}
	}
	return ""
}

// encode writes the message as it is; the caller has set Ns and Nr.
func (m *l2tpMsg) encode() []byte {
	b := make([]byte, l2tpHeaderLen, 256)
	binary.BigEndian.PutUint16(b, l2tpCtlFlags|uint16(m.Ver))
	if m.Ver == 2 {
		binary.BigEndian.PutUint16(b[4:], uint16(m.ID))
		binary.BigEndian.PutUint16(b[6:], m.SID)
	} else {
		binary.BigEndian.PutUint32(b[4:], m.ID)
	}
	binary.BigEndian.PutUint16(b[8:], m.Ns)
	binary.BigEndian.PutUint16(b[10:], m.Nr)
	for _, a := range m.AVPs {
		h := uint16(6 + len(a.Val))
		if a.Mandatory {
			h |= l2tpAVPMandatory
		}
		if a.Hidden {
			h |= l2tpAVPHidden
		}
		b = binary.BigEndian.AppendUint16(b, h)
		b = binary.BigEndian.AppendUint16(b, a.Vendor)
		b = binary.BigEndian.AppendUint16(b, a.Type)
		b = append(b, a.Val...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// ---------------------------------------------------------------- hidden AVPs

// l2tpHideKey is what hidden AVPs are obscured with: the shared secret itself in
// version 2, a key derived from it in version 3 (RFC 3931 section 5.3).
func l2tpHideKey(ver uint8, secret string) []byte {
	if ver == 2 {
		return []byte(secret)
	}
	return l2tpDeriveKey(secret, 1)
}

func l2tpDeriveKey(secret string, use byte) []byte {
	h := hmac.New(md5.New, []byte(secret))
	h.Write([]byte{use})
	return h.Sum(nil)
}

// l2tpObscure XORs the hiding key stream over b: decrypt is the reverse direction.
func l2tpObscure(b []byte, typ uint16, key, rv []byte, decrypt bool) []byte {
	out := make([]byte, len(b))
	h := md5.New()
	h.Write([]byte{byte(typ >> 8), byte(typ)})
	h.Write(key)
	h.Write(rv)
	for i := 0; i < len(b); i += 16 {
		ks := h.Sum(nil)
		end := min(i+16, len(b))
		for j := i; j < end; j++ {
			out[j] = b[j] ^ ks[j-i]
		}
		h.Reset()
		h.Write(key)
		if decrypt {
			h.Write(b[i:end])
		} else {
			h.Write(out[i:end])
		}
	}
	return out
}

// l2tpMayHide lists the AVPs worth hiding, of those that may be: what an observer
// could use to inject data into a session.
var l2tpMayHide = map[uint16]bool{avpLocalSession: true, avpRemoteSession: true, avpAssignedCookie: true, avpRemoteEndID: true,
	avpAssignedTunnel: true, avpAssignedSession: true, avpCallingNumber: true}

// hide obscures the sensitive AVPs, with a random vector in front of them.
func (m *l2tpMsg) hide(secret string) {
	key := l2tpHideKey(m.Ver, secret)
	var out []l2tpAVP
	var rv []byte
	for _, a := range m.AVPs {
		if a.Vendor == 0 && l2tpMayHide[a.Type] && !a.Hidden {
			if rv == nil {
				rv = l2tpRandom(16)
				out = append(out, l2tpAVP{Type: avpRandomVector, Mandatory: true, Val: rv})
			}
			sub := binary.BigEndian.AppendUint16(nil, uint16(len(a.Val)))
			sub = append(sub, a.Val...)
			sub = append(sub, l2tpRandom((16-len(sub)%16)%16)...)
			a.Hidden, a.Val = true, l2tpObscure(sub, a.Type, key, rv, false)
		}
		out = append(out, a)
	}
	m.AVPs = out
}

// unhide recovers the hidden AVPs. Without the right secret their length field is
// nonsense, which nearly always shows.
func (m *l2tpMsg) unhide(secret string) error {
	var key, rv []byte
	for i := range m.AVPs {
		a := &m.AVPs[i]
		if a.Vendor == 0 && a.Type == avpRandomVector && !a.Hidden {
			rv = a.Val
		}
		if !a.Hidden {
			continue
		}
		if secret == "" {
			return errors.New("hidden AVPs, and no password to read them with")
		}
		if rv == nil || len(a.Val) < 2 {
			return errors.New("hidden AVP without a random vector")
		}
		if key == nil {
			key = l2tpHideKey(m.Ver, secret)
		}
		sub := l2tpObscure(a.Val, a.Type, key, rv, true)
		n := int(binary.BigEndian.Uint16(sub))
		if n > len(sub)-2 {
			return errors.New("hidden AVP that the password does not open")
		}
		a.Val, a.Hidden = sub[2:2+n], false
	}
	return nil
}

func l2tpRandom(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return b
}

// l2tpRandomID is a random non-zero 32-bit identifier.
func l2tpRandomID() uint32 {
	for {
		if v := binary.BigEndian.Uint32(l2tpRandom(4)); v != 0 {
			return v
		}
	}
}

// ---------------------------------------------------------------- message digest

// L2TPDigest is one "digest [secret PASSWORD] [hash md5|sha]" of an l2tp-class.
type L2TPDigest struct {
	Secret string `json:"secret,omitempty"`
	Hash   string `json:"hash,omitempty"` // "" is md5, or sha
}

func l2tpDigestHash(t byte) (func() hash.Hash, int) {
	switch t {
	case 0:
		return md5.New, md5.Size
	case 1:
		return sha1.New, sha1.Size
	}
	return nil, 0
}

func l2tpMAC(t byte, secret string, nonces, msg []byte) []byte {
	h, _ := l2tpDigestHash(t)
	d := hmac.New(h, l2tpDeriveKey(secret, 2))
	d.Write(nonces)
	d.Write(msg)
	return d.Sum(nil)
}

// encodeSigned encodes the message with a Message Digest AVP for each digest (at
// most two), directly after the message type. nonces is the sender's and then the
// receiver's; none in an SCCRQ (RFC 3931 section 5.4.1).
func (m *l2tpMsg) encodeSigned(digests []L2TPDigest, nonces []byte) []byte {
	if len(digests) == 0 {
		return m.encode()
	}
	if len(m.AVPs) == 0 {
		m = &l2tpMsg{Ver: m.Ver, ID: m.ID, Ns: m.Ns, Nr: m.Nr}
		m.addU16(avpMessageType, true, l2tpACK)
	}
	s := *m
	s.AVPs = append([]l2tpAVP{}, m.AVPs[0])
	var at []int // offset of each digest in the encoded message
	off := l2tpHeaderLen + 8
	for _, d := range digests {
		t := byte(0)
		if d.Hash == "sha" {
			t = 1
		}
		_, n := l2tpDigestHash(t)
		v := make([]byte, 1+n)
		v[0] = t
		s.AVPs = append(s.AVPs, l2tpAVP{Type: avpMessageDigest, Mandatory: true, Val: v})
		at = append(at, off+7)
		off += 6 + len(v)
	}
	s.AVPs = append(s.AVPs, m.AVPs[1:]...)
	b := s.encode()
	macs := make([][]byte, len(digests))
	for i, d := range digests {
		macs[i] = l2tpMAC(b[at[i]-1], d.Secret, nonces, b)
	}
	for i := range macs {
		copy(b[at[i]:], macs[i])
	}
	return b
}

// verifyDigest reports whether one of the message's digests matches one of the
// configured ones. Every comparison takes constant time.
func (m *l2tpMsg) verifyDigest(digests []L2TPDigest, nonces []byte) bool {
	raw := append([]byte(nil), m.raw...)
	type got struct {
		t   byte
		mac []byte
	}
	var have []got
	off := l2tpHeaderLen
	for i, a := range m.AVPs {
		if i > 0 { // the digests directly follow the message type
			if a.Vendor != 0 || a.Type != avpMessageDigest || a.Hidden || len(have) == 2 {
				break
			}
			if len(a.Val) < 1 {
				return false
			}
			if _, n := l2tpDigestHash(a.Val[0]); n != 0 && len(a.Val) != 1+n {
				return false
			}
			have = append(have, got{a.Val[0], append([]byte(nil), a.Val[1:]...)})
			clear(raw[off+7 : off+6+len(a.Val)])
		}
		off += 6 + len(a.Val)
	}
	ok := false
	for _, g := range have {
		if _, n := l2tpDigestHash(g.t); n == 0 {
			continue // a type we do not know: the other digest may do
		}
		for _, d := range digests {
			if hmac.Equal(g.mac, l2tpMAC(g.t, d.Secret, nonces, raw)) {
				ok = true
			}
		}
	}
	return ok
}

// ---------------------------------------------------------------- result codes

var l2tpStopResults = map[uint16]string{1: "general request to clear the control connection", 2: "general error", 3: "control connection already exists",
	4: "not authorized", 5: "protocol version not supported", 6: "being shut down", 7: "finite state machine error or timeout"}

var l2tpCDNResults = map[uint16]string{1: "loss of carrier or circuit disconnect", 2: "general error", 3: "administrative reasons",
	4: "no facilities (temporary)", 5: "no facilities (permanent)", 13: "lost the tie breaker", 14: "pseudowire type not supported",
	15: "sequencing without an L2-specific sublayer", 16: "finite state machine error or timeout",
	23: "interface MTU mismatch", 24: "no such circuit at the peer", 25: "not authorized for the circuit"}

// l2tpResult is the value of a Result Code AVP.
func l2tpResult(code, errCode uint16, text string) []byte {
	b := binary.BigEndian.AppendUint16(nil, code)
	if errCode != 0 || text != "" {
		b = binary.BigEndian.AppendUint16(b, errCode)
		b = append(b, text...)
	}
	return b
}

// result reads the message's Result Code for a log line or a "down" reason. The
// peer's text is cut and cleaned: it goes to terminals.
func (m *l2tpMsg) result() (code uint16, text string) {
	v, ok := m.get(avpResultCode)
	if !ok || len(v) < 2 {
		return 0, "no reason given"
	}
	code = binary.BigEndian.Uint16(v)
	names := l2tpCDNResults
	if m.typ() == l2tpStopCCN {
		names = l2tpStopResults
	}
	if text = names[code]; text == "" {
		text = fmt.Sprintf("result %d", code)
	}
	if len(v) >= 4 {
		if e := binary.BigEndian.Uint16(v[2:]); e != 0 {
			text += fmt.Sprintf(", error %d", e)
		}
		if s := l2tpText(v[4:]); s != "" {
			text += " (" + s + ")"
		}
	}
	return code, text
}

// l2tpText is a name or message of the peer, printable and of limited length.
func l2tpText(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, string(b[:min(len(b), 80)]))
	return strings.TrimSpace(s)
}
