package main

// Wire format of RIP version 1 and 2 (RFC 1058, RFC 2453, with the plain text and keyed
// MD5 authentication of RFC 2453 and RFC 2082/4822) and RIPng (RFC 2080).

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	ripPort     = 520
	ripngPort   = 521
	ripRequest  = 1
	ripResponse = 2
	ripInfinity = 16
	ripMaxRTE   = 25 // route entries in one RIP message

	ripAuthText = 2
	ripAuthMD5  = 3
)

var (
	ripGroup   = netip.AddrFrom4([4]byte{224, 0, 0, 9})
	ripngGroup = netip.MustParseAddr("ff02::9")
	bcast4     = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// ripRTE is one route entry. In a version 1 message Prefix has length 32 and the
// receiver derives the mask (noMask).
type ripRTE struct {
	Prefix  netip.Prefix
	NextHop netip.Addr // invalid: the sender itself
	Metric  uint32
	Tag     uint16
	noMask  bool // no subnet mask in the entry: version 1, or a zero mask in version 2
}

// ripAuth is what a version 2 message said about authentication.
type ripAuth struct {
	Type   int // 0, ripAuthText or ripAuthMD5
	Text   string
	KeyID  int
	Seq    uint32
	signed int // MD5: the bytes the digest covers, trailer header included
	digest []byte
}

type ripMsg struct {
	Cmd     int
	Version int
	Auth    ripAuth
	Routes  []ripRTE
	// WholeTable is the request for everything: one entry of family 0 (RIPng: ::/0)
	// with metric 16.
	WholeTable bool
	Bad        int // entries that were ignored
}

// parseRIP decodes a RIPv1 or RIPv2 message. A bad entry is dropped and counted; the
// others are used (RFC 2453 section 3.9.2).
func parseRIP(b []byte) (m *ripMsg, err error) {
	defer recoverInput("rip message", &err)
	if len(b) < 4 {
		return nil, fmt.Errorf("short message (%d bytes)", len(b))
	}
	m = &ripMsg{Cmd: int(b[0]), Version: int(b[1])}
	if m.Version == 0 {
		return nil, fmt.Errorf("version 0")
	}
	if m.Cmd != ripRequest && m.Cmd != ripResponse {
		return nil, fmt.Errorf("unknown command %d", m.Cmd)
	}
	body := b[4:]
	if m.Version >= 2 && len(body) >= 20 && binary.BigEndian.Uint16(body) == 0xffff {
		switch typ := binary.BigEndian.Uint16(body[2:]); typ {
		case ripAuthText:
			m.Auth = ripAuth{Type: ripAuthText, Text: ripKeyText(body[4:20])}
			body = body[20:]
		case ripAuthMD5:
			// the length covers the header and the entries; the trailer follows
			n, dlen := int(binary.BigEndian.Uint16(body[4:])), int(body[7])
			if n < 24 || n+4+md5.Size > len(b) || dlen != md5.Size && dlen != md5.Size+4 ||
				binary.BigEndian.Uint16(b[n:]) != 0xffff || binary.BigEndian.Uint16(b[n+2:]) != 1 {
				return nil, fmt.Errorf("bad authentication trailer")
			}
			m.Auth = ripAuth{Type: ripAuthMD5, KeyID: int(body[6]), Seq: binary.BigEndian.Uint32(body[8:]),
				signed: n + 4, digest: b[n+4 : n+4+md5.Size]}
			body = b[24:n]
		default:
			return nil, fmt.Errorf("unknown authentication type %d", typ)
		}
	}
	if len(body)%20 != 0 {
		return nil, fmt.Errorf("bad length %d", len(b))
	}
	if m.Cmd == ripRequest && len(body) == 20 && binary.BigEndian.Uint16(body) == 0 && binary.BigEndian.Uint32(body[16:]) == ripInfinity {
		m.WholeTable = true
		return m, nil
	}
	for ; len(body) >= 20; body = body[20:] {
		r, ok := parseRTE4(body[:20], m.Version, m.Cmd == ripRequest)
		if !ok {
			m.Bad++
			continue
		}
		m.Routes = append(m.Routes, r)
	}
	return m, nil
}

func parseRTE4(e []byte, version int, request bool) (ripRTE, bool) {
	var r ripRTE
	if binary.BigEndian.Uint16(e) != 2 {
		return r, false
	}
	a := addr4(e[4:])
	r.Metric = binary.BigEndian.Uint32(e[16:])
	if !request && (r.Metric < 1 || r.Metric > ripInfinity) {
		return r, false
	}
	if a.IsLoopback() || a.As4()[0] >= 224 || a.As4()[0] == 0 && !a.IsUnspecified() {
		return r, false
	}
	mask := binary.BigEndian.Uint32(e[8:])
	if version < 2 || mask == 0 {
		r.Prefix, r.noMask = netip.PrefixFrom(a, 32), true
		if a.IsUnspecified() {
			r.Prefix, r.noMask = netip.PrefixFrom(a, 0), false
		}
	} else {
		bits := maskBits(u32ToAddr(mask))
		if addrToU32(maskOf(bits)) != mask {
			return r, false
		}
		r.Prefix = netip.PrefixFrom(a, bits)
		if r.Prefix != r.Prefix.Masked() || a.IsUnspecified() {
			return r, false
		}
	}
	if version >= 2 {
		r.Tag = binary.BigEndian.Uint16(e[2:])
		if nh := addr4(e[12:]); !nh.IsUnspecified() {
			r.NextHop = nh
		}
	}
	return r, true
}

// ripKeyText is the password in a 16-byte field, without its padding.
func ripKeyText(b []byte) string {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return string(b)
}

// ripKey16 is a key as the messages carry and hash it: 16 bytes, longer ones cut.
func ripKey16(key string) []byte {
	k := make([]byte, 16)
	copy(k, key)
	return k
}

// verify checks the message against a key.
func (a *ripAuth) verify(raw []byte, key string) bool {
	if a.Type == ripAuthText {
		return hmac.Equal(ripKey16(a.Text), ripKey16(key))
	}
	h := md5.New()
	h.Write(raw[:a.signed])
	h.Write(ripKey16(key))
	return hmac.Equal(h.Sum(nil), a.digest)
}

// ripSign is how outgoing messages are authenticated; Type 0 is not at all.
type ripSign struct {
	Type  int
	KeyID int
	Key   string
	Seq   uint32
}

// encodeRIP builds one message of at most ripMaxRTE entries (one fewer when signed).
func encodeRIP(cmd, version int, routes []ripRTE, sign ripSign) []byte {
	b := []byte{byte(cmd), byte(version), 0, 0}
	if version >= 2 && sign.Type != 0 {
		b = binary.BigEndian.AppendUint16(b, 0xffff)
		b = binary.BigEndian.AppendUint16(b, uint16(sign.Type))
		if sign.Type == ripAuthText {
			b = append(b, ripKey16(sign.Key)...)
		} else {
			b = binary.BigEndian.AppendUint16(b, uint16(24+20*len(routes)))
			b = append(b, byte(sign.KeyID), md5.Size)
			b = binary.BigEndian.AppendUint32(b, sign.Seq)
			b = append(b, make([]byte, 8)...)
		}
	}
	for _, r := range routes {
		b = appendRTE4(b, version, r)
	}
	if version >= 2 && sign.Type == ripAuthMD5 {
		b = append(b, 0xff, 0xff, 0, 1)
		h := md5.New()
		h.Write(b)
		h.Write(ripKey16(sign.Key))
		b = h.Sum(b)
	}
	return b
}

func appendRTE4(b []byte, version int, r ripRTE) []byte {
	var tag uint16
	var mask, nh uint32
	if version >= 2 {
		tag, mask = r.Tag, addrToU32(maskOf(r.Prefix.Bits()))
		if r.NextHop.IsValid() {
			nh = addrToU32(r.NextHop)
		}
	}
	b = binary.BigEndian.AppendUint16(b, 2)
	b = binary.BigEndian.AppendUint16(b, tag)
	b = binary.BigEndian.AppendUint32(b, addrToU32(r.Prefix.Addr()))
	b = binary.BigEndian.AppendUint32(b, mask)
	b = binary.BigEndian.AppendUint32(b, nh)
	return binary.BigEndian.AppendUint32(b, r.Metric)
}

// encodeRIPWholeRequest asks a neighbor for its whole table.
func encodeRIPWholeRequest(version int, sign ripSign) []byte {
	e := make([]byte, 20)
	e[19] = ripInfinity
	if version < 2 || sign.Type == 0 {
		return append([]byte{ripRequest, byte(version), 0, 0}, e...)
	}
	// the entry of family 0 goes in where encodeRIP puts the routes
	b := encodeRIP(ripRequest, version, []ripRTE{{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), Metric: ripInfinity}}, sign)
	copy(b[24:44], e)
	if sign.Type == ripAuthMD5 {
		h := md5.New()
		h.Write(b[:48])
		h.Write(ripKey16(sign.Key))
		copy(b[48:], h.Sum(nil))
	}
	return b
}

// ---- RIPng

// parseRIPng decodes a RIPng message. A next hop entry (metric 0xff) applies to the
// routes after it (RFC 2080 section 2.1.1).
func parseRIPng(b []byte) (m *ripMsg, err error) {
	defer recoverInput("ripng message", &err)
	if len(b) < 4 {
		return nil, fmt.Errorf("short message (%d bytes)", len(b))
	}
	m = &ripMsg{Cmd: int(b[0]), Version: int(b[1])}
	if m.Version != 1 {
		return nil, fmt.Errorf("unknown version %d", m.Version)
	}
	if m.Cmd != ripRequest && m.Cmd != ripResponse {
		return nil, fmt.Errorf("unknown command %d", m.Cmd)
	}
	body := b[4:]
	if len(body)%20 != 0 {
		return nil, fmt.Errorf("bad length %d", len(b))
	}
	var nh netip.Addr
	for i := 0; i+20 <= len(body); i += 20 {
		e := body[i : i+20]
		a := netip.AddrFrom16([16]byte(e[:16]))
		bits, metric := int(e[18]), uint32(e[19])
		if metric == 0xff {
			nh = netip.Addr{}
			if a.IsLinkLocalUnicast() { // anything else means the sender
				nh = a
			}
			continue
		}
		if m.Cmd == ripRequest && len(body) == 20 && a.IsUnspecified() && bits == 0 && metric == ripInfinity {
			m.WholeTable = true
			return m, nil
		}
		r := ripRTE{Metric: metric, Tag: binary.BigEndian.Uint16(e[16:]), NextHop: nh}
		if bits > 128 || a.Is4In6() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLoopback() && bits > 0 ||
			m.Cmd == ripResponse && (metric < 1 || metric > ripInfinity) {
			m.Bad++
			continue
		}
		r.Prefix = netip.PrefixFrom(a, bits).Masked() // hosts bits are ignored
		m.Routes = append(m.Routes, r)
	}
	return m, nil
}

// encodeRIPng builds one message. Routes with a next hop must come after those without:
// the entries that set it are added here.
func encodeRIPng(cmd int, routes []ripRTE) []byte {
	b := []byte{byte(cmd), 1, 0, 0}
	var nh netip.Addr
	for _, r := range routes {
		if r.NextHop != nh {
			nh = r.NextHop
			a := netip.IPv6Unspecified().As16()
			if nh.IsValid() {
				a = nh.As16()
			}
			b = append(append(b, a[:]...), 0, 0, 0, 0xff)
		}
		a := r.Prefix.Addr().As16()
		b = append(b, a[:]...)
		b = binary.BigEndian.AppendUint16(b, r.Tag)
		b = append(b, byte(r.Prefix.Bits()), byte(r.Metric))
	}
	return b
}

func encodeRIPngWholeRequest() []byte {
	return encodeRIPng(ripRequest, []ripRTE{{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0), Metric: ripInfinity}})
}

// classfulNet is the class A, B or C network of an address.
func classfulNet(a netip.Addr) netip.Prefix {
	bits := 24
	switch b := a.As4()[0]; {
	case b < 128:
		bits = 8
	case b < 192:
		bits = 16
	}
	return netip.PrefixFrom(a, bits).Masked()
}
