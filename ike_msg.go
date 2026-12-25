package main

// IKEv2 messages (RFC 7296): header, payload chain and the payloads this router uses.
// Portable and free of state; the exchanges are in ike_sa.go, the encryption of the SK
// payload in ike_crypto.go. Everything parsed here comes from the network, most of it
// before the sender is authenticated: every length is checked, counts are bounded, and
// anything malformed is an error, never a guess.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	ikeHeaderLen = 28
	ikeMaxMsg    = 65535 // a UDP datagram, or a reassembled message
	ikeMaxItems  = 64    // payloads in a message, transforms in a proposal, ...

	ikeSAInit      = 34
	ikeAuth        = 35
	ikeCreateChild = 36
	ikeInfo        = 37

	ikeFlagInitiator = 0x08
	ikeFlagVersion   = 0x10
	ikeFlagResponse  = 0x20

	ikePSA      = 33
	ikePKE      = 34
	ikePIDi     = 35
	ikePIDr     = 36
	ikePCert    = 37
	ikePCertReq = 38
	ikePAuth    = 39
	ikePNonce   = 40
	ikePNotify  = 41
	ikePDelete  = 42
	ikePVendor  = 43
	ikePTSi     = 44
	ikePTSr     = 45
	ikePSK      = 46
	ikePCP      = 47
	ikePEAP     = 48
	ikePSKF     = 53 // RFC 7383

	ikeProtoIKE = 1
	ikeProtoESP = 3

	ikeTEncr  = 1
	ikeTPRF   = 2
	ikeTInteg = 3
	ikeTDH    = 4
	ikeTESN   = 5
)

// Notify message types.
const (
	ikeNUnsupportedCritical = 1
	ikeNInvalidIKESPI       = 4
	ikeNInvalidSyntax       = 7
	ikeNInvalidMessageID    = 9
	ikeNInvalidSPI          = 11
	ikeNNoProposal          = 14
	ikeNInvalidKE           = 17
	ikeNAuthFailed          = 24
	ikeNSinglePair          = 34
	ikeNNoAdditionalSAs     = 35
	ikeNTSUnacceptable      = 38
	ikeNTemporaryFailure    = 43
	ikeNChildNotFound       = 44

	ikeNInitialContact = 16384
	ikeNNATSource      = 16388
	ikeNNATDest        = 16389
	ikeNCookie         = 16390
	ikeNTransport      = 16391
	ikeNRekeySA        = 16393
	ikeNNoTFC          = 16394
	ikeNFragSupported  = 16430
	ikeNSigHashes      = 16431
)

var ikeNotifyNames = map[uint16]string{
	ikeNUnsupportedCritical: "UNSUPPORTED_CRITICAL_PAYLOAD", ikeNInvalidIKESPI: "INVALID_IKE_SPI",
	ikeNInvalidSyntax: "INVALID_SYNTAX", ikeNInvalidMessageID: "INVALID_MESSAGE_ID", ikeNInvalidSPI: "INVALID_SPI",
	ikeNNoProposal: "NO_PROPOSAL_CHOSEN", ikeNInvalidKE: "INVALID_KE_PAYLOAD", ikeNAuthFailed: "AUTHENTICATION_FAILED",
	ikeNSinglePair: "SINGLE_PAIR_REQUIRED", ikeNNoAdditionalSAs: "NO_ADDITIONAL_SAS", ikeNTSUnacceptable: "TS_UNACCEPTABLE", ikeNUnacceptable: "UNACCEPTABLE_ADDRESSES", ikeNUnexpectedNAT: "UNEXPECTED_NAT_DETECTED",
	ikeNAddressFailure: "INTERNAL_ADDRESS_FAILURE", ikeNFailedCP: "FAILED_CP_REQUIRED",
	ikeNTemporaryFailure: "TEMPORARY_FAILURE", ikeNChildNotFound: "CHILD_SA_NOT_FOUND",
}

func ikeNotifyName(t uint16) string {
	if s := ikeNotifyNames[t]; s != "" {
		return s
	}
	return fmt.Sprintf("notify %d", t)
}

var ikeExchangeNames = map[uint8]string{ikeSAInit: "IKE_SA_INIT", ikeAuth: "IKE_AUTH", ikeCreateChild: "CREATE_CHILD_SA", ikeInfo: "INFORMATIONAL"}

var errIKESyntax = errors.New("malformed IKE message")

func ikeBad(what string) error { return fmt.Errorf("%w: %s", errIKESyntax, what) }

type ikeSPI [8]byte

func (s ikeSPI) String() string { return fmt.Sprintf("%016X", s[:]) }

type ikeHeader struct {
	SPIi, SPIr ikeSPI
	Next       uint8
	Exchange   uint8
	Flags      uint8
	ID         uint32
}

func (h ikeHeader) response() bool { return h.Flags&ikeFlagResponse != 0 }

// append writes the header for a message of the given total length.
func (h ikeHeader) append(b []byte, length int) []byte {
	b = append(b, h.SPIi[:]...)
	b = append(b, h.SPIr[:]...)
	b = append(b, h.Next, 0x20, h.Exchange, h.Flags)
	b = binary.BigEndian.AppendUint32(b, h.ID)
	return binary.BigEndian.AppendUint32(b, uint32(length))
}

type ikePayload struct {
	Type     uint8
	Critical bool
	Body     []byte
}

// ikeSealed is the encrypted part of a message: an SK payload, or an SKF fragment.
type ikeSealed struct {
	Inner       uint8 // type of the first payload inside
	AAD         []byte
	Body        []byte
	Frag, Total int // 0 for an SK payload
}

type ikeMessage struct {
	ikeHeader
	Payloads []ikePayload
	Sealed   *ikeSealed
	Raw      []byte
}

// parseIKE splits a message into its clear payloads and its encrypted part.
func parseIKE(b []byte) (*ikeMessage, error) {
	if len(b) < ikeHeaderLen || len(b) > ikeMaxMsg {
		return nil, ikeBad("length")
	}
	m := &ikeMessage{Raw: b}
	copy(m.SPIi[:], b[0:8])
	copy(m.SPIr[:], b[8:16])
	m.Next, m.Exchange, m.Flags = b[16], b[18], b[19]
	if b[17]>>4 != 2 {
		return nil, fmt.Errorf("IKE version %d.%d is not supported", b[17]>>4, b[17]&15)
	}
	m.ID = binary.BigEndian.Uint32(b[20:])
	if binary.BigEndian.Uint32(b[24:]) != uint32(len(b)) {
		return nil, ikeBad("length field")
	}
	next, off := m.Next, ikeHeaderLen
	for next != 0 {
		if len(m.Payloads) >= ikeMaxItems {
			return nil, ikeBad("too many payloads")
		}
		if len(b)-off < 4 {
			return nil, ikeBad("payload header")
		}
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		if l < 4 || l > len(b)-off {
			return nil, ikeBad("payload length")
		}
		if next == ikePSK || next == ikePSKF {
			if off+l != len(b) {
				return nil, ikeBad("data after the encrypted payload")
			}
			s := &ikeSealed{Inner: b[off], AAD: b[:off+4], Body: b[off+4:]}
			if next == ikePSKF {
				if len(s.Body) < 4 {
					return nil, ikeBad("fragment header")
				}
				s.Frag, s.Total = int(binary.BigEndian.Uint16(s.Body)), int(binary.BigEndian.Uint16(s.Body[2:]))
				if s.Frag == 0 || s.Frag > s.Total || s.Total > ikeMaxFragments {
					return nil, ikeBad("fragment number")
				}
				s.AAD, s.Body = b[:off+8], b[off+8:]
			}
			m.Sealed = s
			return m, nil
		}
		m.Payloads = append(m.Payloads, ikePayload{Type: next, Critical: b[off+1]&0x80 != 0, Body: b[off+4 : off+l]})
		next, off = b[off], off+l
	}
	if off != len(b) {
		return nil, ikeBad("data after the last payload")
	}
	return m, nil
}

// parseIKEPayloads splits the decrypted content of an SK payload.
func parseIKEPayloads(next uint8, b []byte) ([]ikePayload, error) {
	var out []ikePayload
	for next != 0 {
		if len(out) >= ikeMaxItems {
			return nil, ikeBad("too many payloads")
		}
		if len(b) < 4 {
			return nil, ikeBad("payload header")
		}
		l := int(binary.BigEndian.Uint16(b[2:]))
		if l < 4 || l > len(b) || next == ikePSK || next == ikePSKF {
			return nil, ikeBad("payload length")
		}
		out = append(out, ikePayload{Type: next, Critical: b[1]&0x80 != 0, Body: b[4:l]})
		next, b = b[0], b[l:]
	}
	if len(b) != 0 {
		return nil, ikeBad("data after the last payload")
	}
	return out, nil
}

// encodeIKEPayloads writes a payload chain and returns the type of its first payload.
func encodeIKEPayloads(ps []ikePayload) (uint8, []byte) {
	if len(ps) == 0 {
		return 0, nil
	}
	var b []byte
	for i, p := range ps {
		next := uint8(0)
		if i+1 < len(ps) {
			next = ps[i+1].Type
		}
		b = append(b, next, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(p.Body)))
		b = append(b, p.Body...)
	}
	return ps[0].Type, b
}

// encodeIKEClear builds an unencrypted message (IKE_SA_INIT).
func encodeIKEClear(h ikeHeader, ps []ikePayload) []byte {
	next, body := encodeIKEPayloads(ps)
	h.Next = next
	return append(h.append(nil, ikeHeaderLen+len(body)), body...)
}

func findPayload(ps []ikePayload, typ uint8) []byte {
	for _, p := range ps {
		if p.Type == typ {
			return p.Body
		}
	}
	return nil
}

// onePayload returns the only payload of a type; none or several is an error.
func onePayload(ps []ikePayload, typ uint8, name string) ([]byte, error) {
	var out []byte
	n := 0
	for _, p := range ps {
		if p.Type == typ {
			out = p.Body
			n++
		}
	}
	if n != 1 {
		return nil, ikeBad(fmt.Sprintf("%d %s payloads", n, name))
	}
	return out, nil
}

// unsupportedCritical returns the type of a payload that must be understood and is not.
func unsupportedCritical(ps []ikePayload) (uint8, bool) {
	for _, p := range ps {
		if p.Critical && (p.Type < ikePSA || p.Type > ikePEAP) {
			return p.Type, true
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- SA payload

type ikeTransform struct {
	Type   uint8
	ID     uint16
	KeyLen int // bits, 0: no attribute
	other  bool
}

type ikeProposal struct {
	Num        uint8
	Proto      uint8
	SPI        []byte
	Transforms []ikeTransform
}

func encodeIKESA(props []ikeProposal) []byte {
	var b []byte
	for i, p := range props {
		var ts []byte
		for j, t := range p.Transforms {
			last := uint8(3)
			if j == len(p.Transforms)-1 {
				last = 0
			}
			l := 8
			if t.KeyLen != 0 {
				l = 12
			}
			ts = append(ts, last, 0)
			ts = binary.BigEndian.AppendUint16(ts, uint16(l))
			ts = append(ts, t.Type, 0)
			ts = binary.BigEndian.AppendUint16(ts, t.ID)
			if t.KeyLen != 0 {
				ts = append(ts, 0x80, 14)
				ts = binary.BigEndian.AppendUint16(ts, uint16(t.KeyLen))
			}
		}
		last := uint8(2)
		if i == len(props)-1 {
			last = 0
		}
		b = append(b, last, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(8+len(p.SPI)+len(ts)))
		b = append(b, p.Num, p.Proto, uint8(len(p.SPI)), uint8(len(p.Transforms)))
		b = append(b, p.SPI...)
		b = append(b, ts...)
	}
	return b
}

func parseIKESA(b []byte) ([]ikeProposal, error) {
	var out []ikeProposal
	for more := true; more; {
		if len(out) >= ikeMaxItems {
			return nil, ikeBad("too many proposals")
		}
		if len(b) < 8 {
			return nil, ikeBad("proposal")
		}
		l, spi, n := int(binary.BigEndian.Uint16(b[2:])), int(b[6]), int(b[7])
		if (b[0] != 0 && b[0] != 2) || l < 8+spi || l > len(b) || n > ikeMaxItems*2 {
			return nil, ikeBad("proposal")
		}
		more = b[0] == 2
		p := ikeProposal{Num: b[4], Proto: b[5], SPI: b[8 : 8+spi]}
		ts := b[8+spi : l]
		b = b[l:]
		for i := range n {
			if len(ts) < 8 {
				return nil, ikeBad("transform")
			}
			tl := int(binary.BigEndian.Uint16(ts[2:]))
			if tl < 8 || tl > len(ts) || (ts[0] == 3) != (i < n-1) {
				return nil, ikeBad("transform")
			}
			t := ikeTransform{Type: ts[4], ID: binary.BigEndian.Uint16(ts[6:])}
			for at := ts[8:tl]; len(at) > 0; {
				if len(at) < 4 {
					return nil, ikeBad("transform attribute")
				}
				typ, v := binary.BigEndian.Uint16(at), int(binary.BigEndian.Uint16(at[2:]))
				if typ&0x8000 != 0 {
					if typ&0x7fff == 14 {
						t.KeyLen = v
					} else {
						t.other = true // RFC 7296 3.3.6: a transform with an unknown attribute is not acceptable
					}
					at = at[4:]
					continue
				}
				if len(at) < 4+v {
					return nil, ikeBad("transform attribute")
				}
				t.other = true
				at = at[4+v:]
			}
			p.Transforms = append(p.Transforms, t)
			ts = ts[tl:]
		}
		if len(ts) != 0 {
			return nil, ikeBad("data after the last transform")
		}
		out = append(out, p)
	}
	if len(b) != 0 {
		return nil, ikeBad("data after the last proposal")
	}
	return out, nil
}

// ---------------------------------------------------------------- KE, notify, delete

func encodeIKEKE(group uint16, pub []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, group)
	return append(append(b, 0, 0), pub...)
}

func parseIKEKE(b []byte) (group uint16, pub []byte, err error) {
	if len(b) < 5 {
		return 0, nil, ikeBad("KE payload")
	}
	return binary.BigEndian.Uint16(b), b[4:], nil
}

type ikeNotify struct {
	Proto uint8
	SPI   []byte
	Type  uint16
	Data  []byte
}

func (n ikeNotify) payload() ikePayload {
	b := []byte{n.Proto, uint8(len(n.SPI))}
	b = binary.BigEndian.AppendUint16(b, n.Type)
	b = append(b, n.SPI...)
	return ikePayload{Type: ikePNotify, Body: append(b, n.Data...)}
}

func parseIKENotify(b []byte) (ikeNotify, error) {
	if len(b) < 4 || len(b) < 4+int(b[1]) {
		return ikeNotify{}, ikeBad("notify payload")
	}
	s := int(b[1])
	return ikeNotify{Proto: b[0], Type: binary.BigEndian.Uint16(b[2:]), SPI: b[4 : 4+s], Data: b[4+s:]}, nil
}

type ikeNotifies []ikeNotify

func parseIKENotifies(ps []ikePayload) (ikeNotifies, error) {
	var out ikeNotifies
	for _, p := range ps {
		if p.Type == ikePNotify {
			n, err := parseIKENotify(p.Body)
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
	}
	return out, nil
}

func (ns ikeNotifies) get(typ uint16) (ikeNotify, bool) {
	for _, n := range ns {
		if n.Type == typ {
			return n, true
		}
	}
	return ikeNotify{}, false
}

// failure is the first error notify (types below 16384).
func (ns ikeNotifies) failure() (ikeNotify, bool) {
	for _, n := range ns {
		if n.Type < 16384 {
			return n, true
		}
	}
	return ikeNotify{}, false
}

type ikeDelete struct {
	Proto uint8
	SPIs  []uint32 // ESP
}

func (d ikeDelete) payload() ikePayload {
	size := uint8(4)
	if d.Proto == ikeProtoIKE {
		size = 0
	}
	b := []byte{d.Proto, size}
	b = binary.BigEndian.AppendUint16(b, uint16(len(d.SPIs)))
	for _, s := range d.SPIs {
		b = binary.BigEndian.AppendUint32(b, s)
	}
	return ikePayload{Type: ikePDelete, Body: b}
}

func parseIKEDelete(b []byte) (ikeDelete, error) {
	if len(b) < 4 {
		return ikeDelete{}, ikeBad("delete payload")
	}
	d := ikeDelete{Proto: b[0]}
	size, n := int(b[1]), int(binary.BigEndian.Uint16(b[2:]))
	b = b[4:]
	if len(b) != size*n || d.Proto == ikeProtoIKE && n != 0 || d.Proto == ikeProtoESP && size != 4 {
		return ikeDelete{}, ikeBad("delete payload")
	}
	if d.Proto == ikeProtoESP {
		for ; len(b) > 0; b = b[4:] {
			d.SPIs = append(d.SPIs, binary.BigEndian.Uint32(b))
		}
	}
	return d, nil
}

// ---------------------------------------------------------------- identities

const (
	ikeIDIPv4  = 1
	ikeIDFQDN  = 2
	ikeIDEmail = 3
	ikeIDIPv6  = 5
	ikeIDDN    = 9
	ikeIDKeyID = 11
)

type ikeID struct {
	Type uint8
	Data string // raw bytes
}

func ikeAddrID(a netip.Addr) ikeID {
	a = a.Unmap()
	if a.Is4() {
		return ikeID{ikeIDIPv4, string(a.AsSlice())}
	}
	return ikeID{ikeIDIPv6, string(a.AsSlice())}
}

// body is the ID payload's body, which is also what AUTH signs.
func (id ikeID) body() []byte { return append([]byte{id.Type, 0, 0, 0}, id.Data...) }

func parseIKEID(b []byte) (ikeID, error) {
	if len(b) < 5 {
		return ikeID{}, ikeBad("identification payload")
	}
	id := ikeID{Type: b[0], Data: string(b[4:])}
	if id.Type == ikeIDIPv4 && len(id.Data) != 4 || id.Type == ikeIDIPv6 && len(id.Data) != 16 {
		return ikeID{}, ikeBad("identification payload")
	}
	return id, nil
}

func (id ikeID) String() string {
	switch id.Type {
	case ikeIDIPv4, ikeIDIPv6:
		a, _ := netip.AddrFromSlice([]byte(id.Data))
		return a.String()
	case ikeIDFQDN, ikeIDEmail:
		return ikePrintable(id.Data)
	case ikeIDKeyID:
		return "key-id " + ikePrintable(id.Data)
	case ikeIDDN:
		return "dn " + ikeDNText([]byte(id.Data))
	case 0:
		return ""
	}
	return fmt.Sprintf("type %d", id.Type)
}

// ikePrintable keeps what a peer sent from writing control characters into logs.
func ikePrintable(s string) string {
	b := []byte(s)
	if len(b) > 128 {
		b = b[:128]
	}
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// ---------------------------------------------------------------- traffic selectors

type ikeTS struct {
	Proto        uint8
	PortA, PortB uint16
	From, To     netip.Addr
}

var (
	ikeTSAny4 = ikeTS{PortB: 65535, From: netip.IPv4Unspecified(), To: netip.AddrFrom4([4]byte{255, 255, 255, 255})}
	ikeTSAny6 = ikeTS{PortB: 65535, From: netip.IPv6Unspecified(), To: netip.AddrFrom16([16]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255})}
)

func (t ikeTS) String() string {
	s := t.From.String() + "-" + t.To.String()
	if t == ikeTSAny4 {
		s = "0.0.0.0/0"
	} else if t == ikeTSAny6 {
		s = "::/0"
	}
	if t.Proto != 0 || t.PortA != 0 || t.PortB != 65535 {
		s += fmt.Sprintf(" proto %d port %d-%d", t.Proto, t.PortA, t.PortB)
	}
	return s
}

func encodeIKETS(ts []ikeTS) []byte {
	b := []byte{uint8(len(ts)), 0, 0, 0}
	for _, t := range ts {
		typ, l := uint8(7), 16
		if t.From.Is6() {
			typ, l = 8, 40
		}
		b = append(b, typ, t.Proto)
		b = binary.BigEndian.AppendUint16(b, uint16(l))
		b = binary.BigEndian.AppendUint16(b, t.PortA)
		b = binary.BigEndian.AppendUint16(b, t.PortB)
		b = append(b, t.From.AsSlice()...)
		b = append(b, t.To.AsSlice()...)
	}
	return b
}

// parseIKETS skips selectors of unknown types, as RFC 7296 asks.
func parseIKETS(b []byte) ([]ikeTS, error) {
	if len(b) < 4 {
		return nil, ikeBad("traffic selectors")
	}
	n := int(b[0])
	b = b[4:]
	var out []ikeTS
	for range n {
		if len(b) < 8 {
			return nil, ikeBad("traffic selector")
		}
		l := int(binary.BigEndian.Uint16(b[2:]))
		if l < 8 || l > len(b) {
			return nil, ikeBad("traffic selector")
		}
		size := 0
		switch b[0] {
		case 7:
			size = 4
		case 8:
			size = 16
		}
		if size != 0 {
			if l != 8+2*size {
				return nil, ikeBad("traffic selector")
			}
			from, _ := netip.AddrFromSlice(b[8 : 8+size])
			to, _ := netip.AddrFromSlice(b[8+size : l])
			out = append(out, ikeTS{Proto: b[1], PortA: binary.BigEndian.Uint16(b[4:]), PortB: binary.BigEndian.Uint16(b[6:]), From: from, To: to})
		}
		b = b[l:]
	}
	if len(b) != 0 {
		return nil, ikeBad("data after the last traffic selector")
	}
	return out, nil
}
