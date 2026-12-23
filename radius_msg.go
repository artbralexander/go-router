package main

// RADIUS wire format (RFC 2865 authentication, RFC 2866 accounting, RFC 3579
// Message-Authenticator). Portable and without I/O: aaa_radius.go sends and receives.
//
// The MD5 constructions here (User-Password hiding, the Response and Accounting
// authenticators, HMAC-MD5 for Message-Authenticator) are what the RFCs mandate; they are
// protocol obfuscation and integrity, not a choice of hash. BlastRADIUS (CVE-2024-3596)
// forges a response by an MD5 chosen-prefix collision on the Response Authenticator; the
// mitigation is a Message-Authenticator in every Access-Request (sent first) and required
// in every response to one, which radiusCheckResponse enforces.

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	radAccessRequest      = 1
	radAccessAccept       = 2
	radAccessReject       = 3
	radAccountingRequest  = 4
	radAccountingResponse = 5
	radAccessChallenge    = 11

	radUserName         = 1
	radUserPassword     = 2
	radNASIPAddress     = 4
	radNASPort          = 5
	radServiceType      = 6
	radReplyMessage     = 18
	radClass            = 25
	radVendorSpecific   = 26
	radCallingStation   = 31
	radNASIdentifier    = 32
	radAcctStatusType   = 40
	radAcctSessionID    = 44
	radAcctSessionTime  = 46
	radAcctTermCause    = 49
	radNASPortType      = 61
	radMessageAuth      = 80
	radNASIPv6Address   = 95
	radVendorCisco      = 9
	radCiscoAVPair      = 1
	radServiceLogin     = 1
	radServiceNASPrompt = 7
	radServiceAdmin     = 6
	radPortVirtual      = 5
	radAcctStart        = 1
	radAcctStop         = 2
	radTermUserRequest  = 1
	radTermAdminReset   = 6
	radTermIdleTimeout  = 4
	radTermNASReboot    = 11
	radMaxPacket        = 4096
)

type radiusAttr struct {
	Type  byte
	Value []byte
}

// radiusPacket is one RADIUS message.
type radiusPacket struct {
	Code  byte
	ID    byte
	Auth  [16]byte
	Attrs []radiusAttr
}

func (p *radiusPacket) add(t byte, v []byte) { p.Attrs = append(p.Attrs, radiusAttr{t, v}) }
func (p *radiusPacket) addString(t byte, s string) {
	if s != "" {
		p.add(t, []byte(s))
	}
}
func (p *radiusPacket) addInt(t byte, v uint32) { p.add(t, binary.BigEndian.AppendUint32(nil, v)) }

// get returns the first attribute of a type.
func (p *radiusPacket) get(t byte) ([]byte, bool) {
	for _, a := range p.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// marshal encodes the packet as it stands (authenticator included).
func (p *radiusPacket) marshal() ([]byte, error) {
	b := make([]byte, 20, 64)
	b[0], b[1] = p.Code, p.ID
	copy(b[4:20], p.Auth[:])
	for _, a := range p.Attrs {
		if len(a.Value) > 253 {
			return nil, fmt.Errorf("radius attribute %d is longer than 253 bytes", a.Type)
		}
		b = append(b, a.Type, byte(len(a.Value)+2))
		b = append(b, a.Value...)
	}
	if len(b) > radMaxPacket {
		return nil, errors.New("radius packet too long")
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b, nil
}

// parseRadius decodes a packet; it never panics on hostile input.
func parseRadius(b []byte) (p *radiusPacket, err error) {
	defer recoverInput("radius", &err)
	if len(b) < 20 {
		return nil, errors.New("radius packet shorter than its header")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 20 || n > len(b) || n > radMaxPacket {
		return nil, fmt.Errorf("radius length %d does not fit the %d bytes received", n, len(b))
	}
	p = &radiusPacket{Code: b[0], ID: b[1]}
	copy(p.Auth[:], b[4:20])
	for rest := b[20:n]; len(rest) > 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return nil, errors.New("radius attribute overruns the packet")
		}
		p.Attrs = append(p.Attrs, radiusAttr{rest[0], append([]byte(nil), rest[2:rest[1]]...)})
		rest = rest[rest[1]:]
	}
	return p, nil
}

// radiusHidePassword is User-Password hiding (RFC 2865 section 5.2).
func radiusHidePassword(pass, secret []byte, reqAuth [16]byte) []byte {
	n := (len(pass) + 15) / 16 * 16
	if n == 0 {
		n = 16
	}
	if n > 128 {
		n = 128
	}
	p := make([]byte, n)
	copy(p, pass)
	out := make([]byte, n)
	prev := reqAuth[:]
	for i := 0; i < n; i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = p[i+j] ^ b[j]
		}
		prev = out[i : i+16]
	}
	return out
}

// radiusRevealPassword undoes the hiding (the test servers use it).
func radiusRevealPassword(hidden, secret []byte, reqAuth [16]byte) []byte {
	if len(hidden)%16 != 0 {
		return nil
	}
	out := make([]byte, len(hidden))
	prev := reqAuth[:]
	for i := 0; i < len(hidden); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = hidden[i+j] ^ b[j]
		}
		prev = hidden[i : i+16]
	}
	return []byte(strings.TrimRight(string(out), "\x00"))
}

// radiusSetMessageAuth fills in a Message-Authenticator attribute (which must already be
// present, zeroed) over the encoded packet: HMAC-MD5 keyed with the secret, computed with
// the attribute's value zero (RFC 3579 section 3.2). auth is what the authenticator field
// holds for the computation: the packet's own, or for a response the request's.
func radiusSetMessageAuth(b, secret []byte, auth []byte) error {
	off := radiusAttrOffset(b, radMessageAuth)
	if off < 0 || b[off+1] != 18 {
		return errors.New("no message-authenticator attribute")
	}
	sum := radiusMessageAuth(b, secret, auth, off)
	copy(b[off+2:off+18], sum)
	return nil
}

func radiusMessageAuth(b, secret, auth []byte, off int) []byte {
	c := append([]byte(nil), b...)
	copy(c[4:20], auth)
	clear(c[off+2 : off+18])
	m := hmac.New(md5.New, secret)
	m.Write(c)
	return m.Sum(nil)
}

// radiusAttrOffset finds the first attribute of a type in an encoded packet (-1: none).
func radiusAttrOffset(b []byte, t byte) int {
	if len(b) < 20 {
		return -1
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n > len(b) {
		return -1
	}
	for i := 20; i+2 <= n; {
		if b[i+1] < 2 || i+int(b[i+1]) > n {
			return -1
		}
		if b[i] == t {
			return i
		}
		i += int(b[i+1])
	}
	return -1
}

// radiusAccessRequest encodes an Access-Request with a hidden password and a
// Message-Authenticator as its first attribute.
func radiusAccessRequest(p *radiusPacket, pass string, secret []byte) ([]byte, error) {
	attrs := []radiusAttr{{radMessageAuth, make([]byte, 16)}}
	attrs = append(attrs, p.Attrs...)
	attrs = append(attrs, radiusAttr{radUserPassword, radiusHidePassword([]byte(pass), secret, p.Auth)})
	q := *p
	q.Attrs = attrs
	b, err := q.marshal()
	if err != nil {
		return nil, err
	}
	return b, radiusSetMessageAuth(b, secret, p.Auth[:])
}

// radiusAccountingRequest encodes an Accounting-Request: its authenticator is the MD5 of
// the packet with a zero authenticator, followed by the secret (RFC 2866 section 3).
func radiusAccountingRequest(p *radiusPacket, secret []byte) ([]byte, error) {
	p.Auth = [16]byte{}
	b, err := p.marshal()
	if err != nil {
		return nil, err
	}
	h := md5.New()
	h.Write(b)
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	copy(p.Auth[:], b[4:20])
	return b, nil
}

// radiusResponseAuth is the Response Authenticator a server computes for a reply.
func radiusResponseAuth(resp []byte, reqAuth [16]byte, secret []byte) []byte {
	h := md5.New()
	h.Write(resp[:4])
	h.Write(reqAuth[:])
	h.Write(resp[20:])
	h.Write(secret)
	return h.Sum(nil)
}

var errRadiusForged = errors.New("radius response failed its authenticator check (wrong key?)")

// radiusCheckResponse verifies a response to a request: identifier, Response
// Authenticator, and the Message-Authenticator, which must be present in a response to an
// Access-Request (BlastRADIUS).
func radiusCheckResponse(resp []byte, reqCode, reqID byte, reqAuth [16]byte, secret []byte) (*radiusPacket, error) {
	p, err := parseRadius(resp)
	if err != nil {
		return nil, err
	}
	if p.ID != reqID {
		return nil, fmt.Errorf("radius response has identifier %d, expected %d", p.ID, reqID)
	}
	n := int(binary.BigEndian.Uint16(resp[2:4]))
	resp = resp[:n]
	if !hmac.Equal(radiusResponseAuth(resp, reqAuth, secret), p.Auth[:]) {
		return nil, errRadiusForged
	}
	switch reqCode {
	case radAccessRequest:
		if p.Code != radAccessAccept && p.Code != radAccessReject && p.Code != radAccessChallenge {
			return nil, fmt.Errorf("radius code %d is not an answer to an Access-Request", p.Code)
		}
		off := radiusAttrOffset(resp, radMessageAuth)
		if off < 0 || resp[off+1] != 18 {
			return nil, errors.New("radius response has no Message-Authenticator (required against BlastRADIUS; upgrade the server)")
		}
		if !hmac.Equal(radiusMessageAuth(resp, secret, reqAuth[:], off), resp[off+2:off+18]) {
			return nil, errRadiusForged
		}
	case radAccountingRequest:
		if p.Code != radAccountingResponse {
			return nil, fmt.Errorf("radius code %d is not an Accounting-Response", p.Code)
		}
	}
	return p, nil
}

// radiusPrivilege reads the privilege level a server granted: Cisco-AVPair
// "shell:priv-lvl=N" first, else Service-Type (Administrative 15, NAS Prompt 1).
// ok is false when the reply names none.
func radiusPrivilege(p *radiusPacket) (int, bool) {
	for _, a := range p.Attrs {
		if a.Type != radVendorSpecific || len(a.Value) < 6 || binary.BigEndian.Uint32(a.Value) != radVendorCisco {
			continue
		}
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			if v[0] == radCiscoAVPair {
				if lvl, ok := avPrivLevel(string(v[2:v[1]])); ok {
					return lvl, true
				}
			}
		}
	}
	if v, ok := p.get(radServiceType); ok && len(v) == 4 {
		switch binary.BigEndian.Uint32(v) {
		case radServiceAdmin:
			return privAdmin, true
		case radServiceNASPrompt:
			return 1, true
		}
	}
	return 0, false
}

// radiusView is the parser view a server names in a Cisco-AVPair, "" when none.
func radiusView(p *radiusPacket) string {
	for _, a := range p.Attrs {
		if a.Type != radVendorSpecific || len(a.Value) < 6 || binary.BigEndian.Uint32(a.Value) != radVendorCisco {
			continue
		}
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			if v[0] == radCiscoAVPair {
				if name := avViewName(string(v[2:v[1]])); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

// avPrivLevel reads "shell:priv-lvl=N" or "priv-lvl=N" (TACACS+ arguments use "=" or "*").
func avPrivLevel(s string) (int, bool) {
	s = strings.TrimPrefix(s, "shell:")
	for _, sep := range []string{"=", "*"} {
		if k, v, ok := strings.Cut(s, sep); ok && k == "priv-lvl" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= privAdmin {
				return n, true
			}
		}
	}
	return 0, false
}

// avViewName reads "shell:cli-view-name=X" or "cli-view-name=X", the parser view of a
// login, as avPrivLevel does the level.
func avViewName(s string) string {
	s = strings.TrimPrefix(s, "shell:")
	for _, sep := range []string{"=", "*"} {
		if k, v, ok := strings.Cut(s, sep); ok && k == "cli-view-name" {
			return v
		}
	}
	return ""
}

// radiusCiscoAVPair encodes a Cisco-AVPair vendor attribute value.
func radiusCiscoAVPair(s string) []byte {
	v := binary.BigEndian.AppendUint32(nil, radVendorCisco)
	return append(append(v, radCiscoAVPair, byte(len(s)+2)), s...)
}
