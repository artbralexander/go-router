package main

// Application recognition: reading the first packets of a connection (nbar.go). All of
// it is outside data, sent by whoever can send a packet through the router: every length
// is checked, nothing is kept beyond the limits below, and no function trusts another
// packet of the same connection to be well formed.
//
// What is read, and no more: the server name and ALPN of a TLS ClientHello, also inside
// QUIC Initial packets (RFC 9000, 9001, 9369: their keys follow from the packet itself,
// so anyone on the path can read them), the Host of an HTTP request, and the openings of
// a few protocols that say what they are.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

const (
	nbarMaxHello  = 8192 // bytes of a ClientHello or HTTP request that are looked at
	nbarMaxPieces = 32   // pieces of it that may arrive out of order
	nbarMaxName   = 253
)

// nbarPacket is an IP packet cut down to what recognition needs.
type nbarPacket struct {
	Src, Dst     netip.Addr
	Proto        uint8 // 6 or 17
	SPort, DPort uint16
	Seq          uint32 // TCP
	Payload      []byte
}

var errNbarPacket = errors.New("not a TCP or UDP packet")

// parseNbarPacket reads an IPv4 or IPv6 packet, which may be cut short at its end.
func parseNbarPacket(b []byte) (p nbarPacket, err error) {
	if len(b) < 20 {
		return p, errNbarPacket
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		hl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
		// a later fragment has no ports. Connection tracking puts fragments together before
		// they are copied, so this is not a way around recognition.
		if hl < 20 || len(b) < hl || binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return p, errNbarPacket
		}
		p.Src, p.Dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		p.Proto = b[9]
		// total is 0 in a packet the kernel has merged beyond 64 KB
		if total >= hl && total < len(b) {
			b = b[:total]
		}
		l4 = b[hl:]
	case 6:
		if len(b) < 40 {
			return p, errNbarPacket
		}
		p.Src, p.Dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if n := int(binary.BigEndian.Uint16(b[4:])); n != 0 && 40+n < len(b) {
			b = b[:40+n]
		}
		next := b[6]
		l4 = b[40:]
	headers:
		for range 8 {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(l4) < 8 {
					return p, errNbarPacket
				}
				n := int(l4[1])*8 + 8
				if len(l4) < n {
					return p, errNbarPacket
				}
				next, l4 = l4[0], l4[n:]
			case 44:
				if len(l4) < 8 || binary.BigEndian.Uint16(l4[2:])&0xfff8 != 0 {
					return p, errNbarPacket
				}
				next, l4 = l4[0], l4[8:]
			default:
				break headers
			}
		}
		p.Proto = next
	default:
		return p, errNbarPacket
	}
	switch p.Proto {
	case 6:
		if len(l4) < 20 {
			return p, errNbarPacket
		}
		off := int(l4[12]>>4) * 4
		if off < 20 || off > len(l4) {
			return p, errNbarPacket
		}
		p.Seq = binary.BigEndian.Uint32(l4[4:])
		p.Payload = l4[off:]
	case 17:
		if len(l4) < 8 {
			return p, errNbarPacket
		}
		p.Payload = l4[8:]
		if n := int(binary.BigEndian.Uint16(l4[4:])); n >= 8 && n < len(l4) {
			p.Payload = l4[8:n]
		}
	default:
		return p, errNbarPacket
	}
	p.SPort, p.DPort = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	return p, nil
}

// ---------------------------------------------------------------- putting pieces together

// nbarStream collects the beginning of a byte stream from pieces in any order: TCP
// segments, or the CRYPTO frames of QUIC. Where two pieces overlap the first one stays.
type nbarStream struct {
	buf    []byte
	pieces [][2]int // sorted, not touching: what buf holds
}

// put adds a piece at an offset. It reports false when the piece does not fit the limits.
func (s *nbarStream) put(off int, data []byte) bool {
	end := off + len(data)
	if off < 0 || off >= nbarMaxHello {
		return false
	}
	if end > nbarMaxHello {
		end = nbarMaxHello
		data = data[:end-off]
	}
	if len(data) == 0 {
		return true
	}
	if len(s.pieces) >= nbarMaxPieces {
		return false
	}
	if end > len(s.buf) {
		s.buf = append(s.buf, make([]byte, end-len(s.buf))...)
	}
	at := off
	for _, p := range s.pieces { // fill the gaps only
		if p[0] > at && at < end {
			copy(s.buf[at:min(p[0], end)], data[at-off:])
		}
		at = max(at, p[1])
	}
	if at < end {
		copy(s.buf[at:end], data[at-off:])
	}
	s.pieces = append(s.pieces, [2]int{off, end})
	slices.SortFunc(s.pieces, func(a, b [2]int) int { return a[0] - b[0] })
	out := s.pieces[:1]
	for _, p := range s.pieces[1:] {
		if l := &out[len(out)-1]; p[0] <= l[1] {
			l[1] = max(l[1], p[1])
		} else {
			out = append(out, p)
		}
	}
	s.pieces = out
	return true
}

// head is what is known without a gap from the start on.
func (s *nbarStream) head() []byte {
	if len(s.pieces) == 0 || s.pieces[0][0] != 0 {
		return nil
	}
	return s.buf[:s.pieces[0][1]]
}

// ---------------------------------------------------------------- TLS

type nbarVerdict int

const (
	nbarNo   nbarVerdict = iota // it is something else
	nbarMore                    // so far it fits; more bytes are needed
	nbarYes
)

// nbarHello is what a ClientHello says.
type nbarHello struct {
	Name string
	ALPN []string
	ECH  bool // the real name is encrypted; Name is the provider's public one
}

// parseTLSRecords takes the handshake bytes out of the TLS records at the start of a
// connection.
func parseTLSRecords(b []byte) ([]byte, nbarVerdict) {
	var hs []byte
	for {
		switch {
		case len(b) >= 1 && b[0] != 22, len(b) >= 2 && b[1] != 3, len(b) >= 3 && b[2] > 4:
			if len(hs) > 0 {
				return hs, nbarYes // something follows the hello
			}
			return nil, nbarNo
		case len(b) < 5:
			if len(hs) > 0 {
				return hs, nbarYes
			}
			return nil, nbarMore
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		if n == 0 || n > 16384 {
			return nil, nbarNo
		}
		b = b[5:]
		if n > len(b) {
			return append(hs, b...), nbarYes
		}
		hs, b = append(hs, b[:n]...), b[n:]
	}
}

// parseClientHello reads a ClientHello handshake message (RFC 8446 4.1.2), of which the
// end may be missing: a name that is already there is returned with nbarYes.
func parseClientHello(b []byte) (h nbarHello, v nbarVerdict) {
	if len(b) >= 1 && b[0] != 1 {
		return h, nbarNo
	}
	if len(b) < 4 {
		return h, nbarMore
	}
	size := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if size < 38 {
		return h, nbarNo
	}
	short := nbarMore // what a missing byte means: more to come, or a lie about the length
	if size > nbarMaxHello {
		short = nbarNo
	}
	b = b[4:]
	if len(b) >= size {
		b, short = b[:size], nbarNo
	}
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	if len(b) >= 2 && b[0] != 3 {
		return h, nbarNo
	}
	if !skip(34) || len(b) < 1 || !skip(1+int(b[0])) || // version, random, session ID
		len(b) < 2 || !skip(2+int(binary.BigEndian.Uint16(b))) || // cipher suites
		len(b) < 1 || !skip(1+int(b[0])) || // compression
		!skip(2) { // length of the extensions
		return h, short
	}
	seen := 0
	for ; len(b) >= 4; seen++ {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) {
			b = nil
			break
		}
		x := b[:n]
		b = b[n:]
		switch typ {
		case 0: // server_name: a list, of which only host_name (0) exists
			if len(x) >= 5 && x[2] == 0 {
				if l := int(binary.BigEndian.Uint16(x[3:])); l <= len(x)-5 {
					h.Name = nbarHostName(x[5 : 5+l])
				}
			}
		case 16: // ALPN
			if len(x) > 2 {
				for x = x[2:]; len(x) > 0 && len(h.ALPN) < 8; {
					l := int(x[0])
					if l == 0 || l > len(x)-1 || l > 32 {
						break
					}
					h.ALPN = append(h.ALPN, string(x[1:1+l]))
					x = x[1+l:]
				}
			}
		case 0xfe0d: // encrypted_client_hello, RFC 9849
			h.ECH = true
		}
	}
	if h.Name != "" || short == nbarNo {
		return h, nbarYes
	}
	return h, nbarMore
}

// nbarHostName is a host name in lower case, "" when it is none (an address, or bytes
// that no name has: it is compared, and may be shown to an administrator).
func nbarHostName(b []byte) string {
	if len(b) == 0 || len(b) > nbarMaxName {
		return ""
	}
	dot := false
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_':
		case c == '.':
			dot = true
		default:
			return ""
		}
	}
	s := strings.TrimSuffix(strings.ToLower(string(b)), ".")
	if !dot || s == "" {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

// ---------------------------------------------------------------- QUIC

type quicVersion struct {
	salt    []byte
	prefix  string // of the key labels
	initial byte   // the long header type of an Initial packet
}

var quicVersions = map[uint32]quicVersion{
	1:          {[]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}, "quic ", 0},
	0x6b3343cf: {[]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}, "quicv2 ", 1},
}

// quicKeys are what protects the client's Initial packets.
type quicKeys struct {
	aead cipher.AEAD
	hp   cipher.Block
	iv   []byte
}

// quicExpand is HKDF-Expand-Label (RFC 8446 7.1) with an empty context.
func quicExpand(secret []byte, label string, n int) ([]byte, error) {
	label = "tls13 " + label
	info := append([]byte{byte(n >> 8), byte(n), byte(len(label))}, label...)
	return hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
}

// quicClientKeys derives them from the client's first destination connection ID
// (RFC 9001 5.2).
func quicClientKeys(v quicVersion, dcid []byte) (*quicKeys, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, v.salt)
	if err != nil {
		return nil, err
	}
	client, err := quicExpand(initial, "client in", sha256.Size)
	if err != nil {
		return nil, err
	}
	key, err1 := quicExpand(client, v.prefix+"key", 16)
	iv, err2 := quicExpand(client, v.prefix+"iv", 12)
	hp, err3 := quicExpand(client, v.prefix+"hp", 16)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	k := &quicKeys{iv: iv}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if k.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	k.hp, err = aes.NewCipher(hp)
	return k, err
}

// quicVarint reads a variable-length integer (RFC 9000 16); n is 0 when b is too short.
func quicVarint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

// nbarQUIC is the state of one connection: the keys, and the ClientHello so far.
type nbarQUIC struct {
	keys  *quicKeys
	hello nbarStream
}

// datagram reads the Initial packets of a client's datagram.
func (q *nbarQUIC) datagram(b []byte) (nbarHello, nbarVerdict) {
	found := false
	for range 4 { // packets put together in one datagram
		rest, ok := q.packet(b)
		found = found || ok
		if len(rest) == 0 {
			break
		}
		b = rest
	}
	if !found {
		return nbarHello{}, nbarNo
	}
	h := q.hello.head()
	if len(h) == 0 {
		return nbarHello{}, nbarMore
	}
	return parseClientHello(h)
}

// packet takes one long header packet off a datagram; ok when it is an Initial packet
// that could be read.
func (q *nbarQUIC) packet(b []byte) (rest []byte, ok bool) {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return nil, false
	}
	v, known := quicVersions[binary.BigEndian.Uint32(b[1:])]
	if !known {
		return nil, false
	}
	at := 5
	id := func() []byte {
		if at >= len(b) || b[at] > 20 || at+1+int(b[at]) > len(b) {
			return nil
		}
		x := b[at+1 : at+1+int(b[at])]
		at += 1 + len(x)
		return x
	}
	dcid := id()
	if dcid == nil || id() == nil {
		return nil, false
	}
	typ := b[0] >> 4 & 3
	if typ == (v.initial+3)&3 { // Retry has no length: nothing can follow it
		return nil, false
	}
	if typ == v.initial {
		n, l := quicVarint(b[at:])
		if l == 0 || n > uint64(len(b)-at-l) {
			return nil, false
		}
		at += l + int(n) // the token
	}
	n, l := quicVarint(b[at:])
	if l == 0 || n > uint64(len(b)-at-l) {
		return nil, false
	}
	at += l
	end := at + int(n)
	rest = b[end:]
	if typ != v.initial {
		return rest, false
	}
	// After the server's first answer the client writes to another connection ID but the
	// keys stay; only a Retry changes them. So the keys in hand first, then new ones.
	if q.keys != nil {
		if p := q.keys.open(b[:end], at); p != nil {
			return rest, q.frames(p)
		}
	}
	k, err := quicClientKeys(v, dcid)
	if err != nil {
		return rest, false
	}
	p := k.open(b[:end], at)
	if p == nil {
		return rest, false
	}
	if q.keys != nil {
		q.hello = nbarStream{} // the hello is sent again after a Retry
	}
	q.keys = k
	return rest, q.frames(p)
}

// open removes header protection and decrypts a packet whose packet number starts at pn;
// nil when the keys do not fit. b is not changed.
func (k *quicKeys) open(b []byte, pn int) []byte {
	if len(b) < pn+20 {
		return nil
	}
	var mask [16]byte
	k.hp.Encrypt(mask[:], b[pn+4:pn+20])
	first := b[0] ^ mask[0]&0x0f
	n := int(first&3) + 1
	head := slices.Clone(b[:pn+n])
	head[0] = first
	nonce := slices.Clone(k.iv)
	for i := range n {
		head[pn+i] ^= mask[1+i]
		nonce[len(nonce)-n+i] ^= head[pn+i]
	}
	out, err := k.aead.Open(nil, nonce, b[pn+n:], head)
	if err != nil {
		return nil
	}
	return out
}

// frames collects the CRYPTO frames of a decrypted Initial packet.
func (q *nbarQUIC) frames(b []byte) bool {
	var vals [4]uint64
	read := func(n int) bool {
		for i := range n {
			v, l := quicVarint(b)
			if l == 0 {
				return false
			}
			vals[i&3], b = v, b[l:]
		}
		return true
	}
	for len(b) > 0 {
		typ := b[0]
		b = b[1:]
		switch typ {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK
			if !read(4) || vals[2] > uint64(len(b)) { // largest, delay, ranges, first range
				return true
			}
			n := int(vals[2]) * 2
			if typ == 3 {
				n += 3
			}
			if !read(n) {
				return true
			}
		case 6: // CRYPTO
			if !read(2) || vals[1] > uint64(len(b)) {
				return true
			}
			n := int(vals[1])
			if vals[0] >= nbarMaxHello || !q.hello.put(int(vals[0]), b[:n]) {
				return true
			}
			b = b[n:]
		default: // CONNECTION_CLOSE, or what an Initial packet must not have
			return true
		}
	}
	return true
}

// ---------------------------------------------------------------- the rest

var nbarHTTPMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH ", "PROPFIND ", "CONNECT "}

// parseNbarHTTP recognises an HTTP/1 request and returns its host.
func parseNbarHTTP(b []byte) (host string, v nbarVerdict) {
	fits := false
	for _, m := range nbarHTTPMethods {
		n := min(len(m), len(b))
		fits = fits || n > 0 && string(b[:n]) == m[:n]
	}
	if !fits {
		return "", nbarNo
	}
	line, rest, ok := bytes.Cut(b, []byte("\r\n"))
	if !ok {
		if len(b) >= nbarMaxHello {
			return "", nbarNo
		}
		return "", nbarMore
	}
	if !bytes.Contains(line, []byte(" HTTP/1.")) && !bytes.Contains(line, []byte(" RTSP/")) {
		return "", nbarNo
	}
	for range 100 {
		line, more, ok := bytes.Cut(rest, []byte("\r\n"))
		if !ok {
			if len(b) >= nbarMaxHello {
				return "", nbarYes // a request without a host in what is looked at
			}
			return "", nbarMore
		}
		if len(line) == 0 {
			return "", nbarYes
		}
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			h := bytes.TrimSpace(line[5:])
			if i := bytes.LastIndexByte(h, ':'); i >= 0 && h[0] != '[' {
				h = h[:i]
			}
			return nbarHostName(h), nbarYes
		}
		rest = more
	}
	return "", nbarYes
}

// nbarTCPOpening recognises protocols by the first bytes of either side; "" when they
// say nothing.
func nbarTCPOpening(b []byte, client bool) string {
	has := func(s string) bool { return len(b) >= len(s) && string(b[:len(s)]) == s }
	switch {
	case has("SSH-2.0-"), has("SSH-1."):
		return "ssh"
	case has("\x13BitTorrent protocol"):
		return "bittorrent"
	case client && len(b) >= 24 && string(b[:24]) == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
		return "http"
	case has("RFB 00"):
		return "vnc"
	case client && len(b) >= 7 && b[0] == 3 && b[1] == 0 && b[5] == 0xe0: // TPKT, X.224 connection request
		return "ms-wbt"
	case len(b) >= 8 && b[0] == 0 && (string(b[4:8]) == "\xffSMB" || string(b[4:8]) == "\xfeSMB"):
		return "smb"
	case client && nbarSIP(b):
		return "sip"
	}
	return ""
}

func nbarSIP(b []byte) bool {
	line, _, ok := bytes.Cut(b, []byte("\r\n"))
	return ok && (bytes.HasSuffix(line, []byte(" SIP/2.0")) || bytes.HasPrefix(line, []byte("SIP/2.0 ")))
}

// nbarUDPOpening recognises protocols by one datagram.
func nbarUDPOpening(b []byte) string {
	switch {
	case len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442 && int(binary.BigEndian.Uint16(b[2:]))+20 == len(b):
		return "stun"
	case len(b) >= 20 && string(b[:4]) == "d1:a", len(b) >= 12 && (string(b[:12]) == "d1:ad2:id20:" || string(b[:12]) == "d1:rd2:id20:"):
		return "bittorrent"
	case nbarSIP(b):
		return "sip"
	case len(b) == 148 && string(b[:4]) == "\x01\x00\x00\x00":
		return "wireguard"
	case len(b) >= 13 && b[0] == 22 && b[1] == 0xfe && (b[2] == 0xff || b[2] == 0xfd): // a DTLS handshake
		return "dtls"
	}
	return ""
}
