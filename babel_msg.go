package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Babel messages (RFC 8966), with IPv4 routes over IPv6 next hops (RFC 9229), timestamps
// (RFC 9616) and message authentication (RFC 8967).

const (
	babelPort     = 6696
	babelInfinity = 0xffff

	babelAckReq       = 2
	babelAck          = 3
	babelHello        = 4
	babelIHU          = 5
	babelRouterID     = 6
	babelNextHop      = 7
	babelUpdate       = 8
	babelRouteReq     = 9
	babelSeqnoReq     = 10
	babelMAC          = 16
	babelPC           = 17
	babelChallenge    = 18
	babelChallengeRep = 19

	babelSubTimestamp = 3

	babelHelloUnicast = 0x8000
)

var babelGroup = netip.MustParseAddr("ff02::1:6")

// babelID is a router-id. All zeroes and all ones are not valid.
type babelID [8]byte

func (id babelID) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x", id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7])
}

func (id babelID) valid() bool {
	return id != babelID{} && id != babelID{255, 255, 255, 255, 255, 255, 255, 255}
}

func parseBabelID(s string) (babelID, error) {
	var id babelID
	if len(s) != 23 {
		return id, fmt.Errorf("bad router-id %q: 8 octets, as 02:11:22:33:44:55:66:77", s)
	}
	for i := range id {
		var v byte
		if i > 0 && s[3*i-1] != ':' {
			return id, fmt.Errorf("bad router-id %q", s)
		}
		for _, c := range []byte(s[3*i : 3*i+2]) {
			switch {
			case c >= '0' && c <= '9':
				v = v<<4 | (c - '0')
			case c|0x20 >= 'a' && c|0x20 <= 'f':
				v = v<<4 | (c | 0x20 - 'a' + 10)
			default:
				return id, fmt.Errorf("bad router-id %q", s)
			}
		}
		id[i] = v
	}
	if !id.valid() {
		return id, fmt.Errorf("router-id must not be all zeroes or all ones")
	}
	return id, nil
}

// babelTLV is one message, with what the parser state adds to it (router-id, next hop).
type babelTLV struct {
	Type     byte
	Flags    uint16 // Hello
	Seqno    uint16
	Interval uint16 // centiseconds
	Metric   uint16 // Update; the rxcost of an IHU
	Opaque   uint16
	Hop      byte
	Wildcard bool // Update, Route Request, IHU: address encoding 0
	Prefix   netip.Prefix
	NextHop  netip.Addr // Update
	Addr     netip.Addr // IHU
	ID       babelID
	Stamps   []uint32
	Data     []byte // PC index, nonce
	PC       uint32
}

type babelMsg struct {
	TLVs []babelTLV
	MACs [][]byte
	Body []byte // the packet without its trailer: what a MAC covers
	Bad  int    // TLVs left out because they are malformed
	Odd  []byte // the first of them, for the log
}

func (m *babelMsg) odd(tlv []byte) {
	if m.Bad++; m.Bad == 1 {
		m.Odd = tlv
	}
}

// babelAddr reads an address or prefix of the encoding ae. omitted octets come from dflt.
func babelAddr(ae byte, plen, omitted int, b, dflt []byte) (a netip.Addr, used int, ok bool) {
	size, max := 0, 0
	switch ae {
	case 1, 4:
		size, max = 4, 32
	case 2:
		size, max = 16, 128
	case 3:
		if plen >= 0 || len(b) < 8 {
			return a, 0, false
		}
		var x [16]byte
		x[0], x[1] = 0xfe, 0x80
		copy(x[8:], b)
		return netip.AddrFrom16(x), 8, true
	default:
		return a, 0, false
	}
	if plen < 0 {
		plen = max
	}
	if plen > max {
		return a, 0, false
	}
	n := (plen+7)/8 - omitted
	if n < 0 {
		n = 0
	}
	if omitted > 0 && len(dflt) != size || omitted > size || len(b) < n {
		return a, 0, false
	}
	var x [16]byte
	copy(x[:omitted], dflt)
	copy(x[omitted:], b[:n])
	if size == 4 {
		a = netip.AddrFrom4([4]byte(x[:4]))
	} else {
		a = netip.AddrFrom16(x)
	}
	return a, n, true
}

// babelSubs reads the sub-TLVs behind a TLV's own fields. ok is false when the TLV must be
// ignored: an unknown mandatory sub-TLV, or a malformed list.
func babelSubs(b []byte) (stamps []uint32, ok bool) {
	for len(b) > 0 {
		if b[0] == 0 {
			b = b[1:]
			continue
		}
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return nil, false
		}
		body := b[2 : 2+int(b[1])]
		if b[0]&0x80 != 0 {
			return nil, false // the source prefix of RFC 9079 is one of these
		}
		if b[0] == babelSubTimestamp && stamps == nil {
			for k := 0; k+4 <= len(body) && k < 8; k += 4 {
				stamps = append(stamps, binary.BigEndian.Uint32(body[k:]))
			}
		}
		b = b[2+len(body):]
	}
	return stamps, true
}

// parseBabel reads a packet that came from src.
func parseBabel(b []byte, src netip.Addr) (m *babelMsg, err error) {
	defer recoverInput("babel", &err)
	if len(b) < 4 || b[0] != 42 || b[1] != 2 {
		return nil, errors.New("not a Babel version 2 packet")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if len(b) < 4+n {
		return nil, errors.New("the packet is cut short")
	}
	m = &babelMsg{Body: b[:4+n]}
	for t := b[4+n:]; len(t) > 0; {
		if t[0] == 0 {
			t = t[1:]
			continue
		}
		if len(t) < 2 || len(t) < 2+int(t[1]) {
			break
		}
		if t[0] == babelMAC {
			m.MACs = append(m.MACs, t[2:2+int(t[1])])
		}
		t = t[2+int(t[1]):]
	}
	// the parser state (section 4.5)
	var id babelID
	var hasID bool
	var nh4, nh6 netip.Addr
	if src.Is4() {
		nh4 = src
	} else {
		nh6 = src
	}
	dflt := map[byte][]byte{}

	for b = b[4 : 4+n]; len(b) > 0; {
		if b[0] == 0 {
			b = b[1:]
			continue
		}
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			m.odd(b)
			break
		}
		t, p, all := babelTLV{Type: b[0]}, b[2:2+int(b[1])], b[:2+int(b[1])]
		b = b[2+len(p):]
		u16 := func(at int) uint16 { return binary.BigEndian.Uint16(p[at:]) }
		need := map[byte]int{babelAckReq: 6, babelAck: 2, babelHello: 6, babelIHU: 6, babelRouterID: 10, babelNextHop: 2,
			babelUpdate: 10, babelRouteReq: 2, babelSeqnoReq: 14, babelPC: 4}[t.Type]
		if len(p) < need {
			m.odd(all)
			continue
		}
		subs := p
		bad := false
		switch t.Type {
		case babelAckReq:
			t.Opaque, t.Interval, subs = u16(2), u16(4), p[6:]
		case babelAck:
			t.Opaque, subs = u16(0), p[2:]
		case babelHello:
			t.Flags, t.Seqno, t.Interval, subs = u16(0), u16(2), u16(4), p[6:]
		case babelIHU:
			t.Metric, t.Interval, subs = u16(2), u16(4), p[6:]
			if p[0] == 0 {
				t.Wildcard = true
				break
			}
			a, used, ok := babelAddr(p[0], -1, 0, subs, nil)
			t.Addr, subs, bad = a, subs[used:], !ok || p[0] == 4
		case babelRouterID:
			id, hasID = babelID(p[2:10]), true
			continue
		case babelNextHop:
			if a, _, ok := babelAddr(p[0], -1, 0, p[2:], nil); ok && p[0] != 4 {
				if a.Is4() {
					nh4 = a
				} else {
					nh6 = a
				}
			} else {
				m.odd(all)
			}
			continue
		case babelUpdate:
			ae, flags, plen, omitted := p[0], p[1], int(p[2]), int(p[3])
			t.Interval, t.Seqno, t.Metric = u16(4), u16(6), u16(8)
			subs = p[10:]
			if ae == 0 {
				t.Wildcard, bad = true, t.Metric != babelInfinity || plen != 0 || omitted != 0
				break
			}
			a, used, ok := babelAddr(ae, plen, omitted, subs, dflt[ae])
			if !ok {
				bad = true
				break
			}
			subs = subs[used:]
			t.Prefix = netip.PrefixFrom(a, plen).Masked()
			raw := t.Prefix.Addr().AsSlice()
			if flags&0x80 != 0 {
				dflt[ae] = raw
			}
			if flags&0x40 != 0 {
				id, hasID = babelID{}, true
				if len(raw) == 4 {
					copy(id[4:], raw)
				} else {
					copy(id[:], raw[8:])
				}
			}
			t.NextHop = nh6
			if ae == 1 {
				t.NextHop = nh4
			}
			t.ID = id
			bad = t.Metric != babelInfinity && (!hasID || !id.valid() || !t.NextHop.IsValid()) || t.Interval == 0
		case babelRouteReq, babelSeqnoReq:
			at := 2
			if t.Type == babelSeqnoReq {
				t.Seqno, t.Hop, at = u16(2), p[4], 14
				t.ID = babelID(p[6:14])
			}
			subs = p[at:]
			if p[0] == 0 {
				t.Wildcard, bad = true, p[1] != 0 || t.Type == babelSeqnoReq
				break
			}
			a, used, ok := babelAddr(p[0], int(p[1]), 0, subs, nil)
			if !ok || t.Type == babelSeqnoReq && (t.Hop == 0 || !t.ID.valid()) {
				bad = true
				break
			}
			t.Prefix, subs = netip.PrefixFrom(a, int(p[1])).Masked(), subs[used:]
		case babelPC:
			t.PC, t.Data = binary.BigEndian.Uint32(p), p[4:]
			if bad = len(t.Data) > 32; !bad {
				m.TLVs = append(m.TLVs, t)
				continue
			}
		case babelChallenge, babelChallengeRep:
			t.Data = p
			if bad = len(p) > 192; !bad {
				m.TLVs = append(m.TLVs, t)
				continue
			}
		default:
			continue
		}
		if bad {
			m.odd(all)
			continue
		}
		stamps, ok := babelSubs(subs)
		if !ok {
			continue
		}
		t.Stamps = stamps
		m.TLVs = append(m.TLVs, t)
	}
	return m, nil
}

// ---- writing

// babelPacker puts TLVs into packets of at most max octets.
type babelPacker struct {
	max  int
	out  []babelPacket
	head func(p *babelPacker) // put at the start of every packet

	cur    []byte
	stamp  int // where the Hello's timestamp is, 0: none
	id     babelID
	nh4    netip.Addr
	dflt   map[byte][]byte
	inHead bool
}

type babelPacket struct {
	b     []byte // header and body
	stamp int
}

func (p *babelPacker) begin() {
	p.cur, p.stamp, p.id, p.nh4, p.dflt = append(make([]byte, 0, p.max), 42, 2, 0, 0), 0, babelID{}, netip.Addr{}, map[byte][]byte{}
	if p.head != nil {
		p.inHead = true
		p.head(p)
		p.inHead = false
	}
}

// finish returns the packets written.
func (p *babelPacker) finish() []babelPacket {
	p.close()
	out := p.out
	p.out = nil
	return out
}

func (p *babelPacker) close() {
	if len(p.cur) > 4 {
		binary.BigEndian.PutUint16(p.cur[2:], uint16(len(p.cur)-4))
		p.out = append(p.out, babelPacket{p.cur, p.stamp})
	}
	p.cur = nil
}

// room makes sure that n octets fit and reports whether that took a new packet.
func (p *babelPacker) room(n int) bool {
	if p.cur != nil && (p.inHead || len(p.cur)+n <= p.max) {
		return false
	}
	p.close()
	p.begin()
	return true
}

func (p *babelPacker) tlv(typ byte, body ...[]byte) {
	n := 0
	for _, b := range body {
		n += len(b)
	}
	p.room(n + 2)
	p.cur = append(p.cur, typ, byte(n))
	for _, b := range body {
		p.cur = append(p.cur, b...)
	}
}

func be16s(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

func (p *babelPacker) hello(seqno, interval uint16) {
	p.tlv(babelHello, be16s(0, seqno, interval), []byte{babelSubTimestamp, 4, 0, 0, 0, 0})
	p.stamp = len(p.cur) - 4
}

// ihu; stamps are the neighbor's last transmit timestamp and when it was received.
func (p *babelPacker) ihu(to netip.Addr, rxcost, interval uint16, stamps []uint32) {
	a := to.As16()
	b := append(append([]byte{3, 0}, be16s(rxcost, interval)...), a[8:]...)
	if len(stamps) == 2 {
		b = append(b, babelSubTimestamp, 8)
		b = binary.BigEndian.AppendUint32(b, stamps[0])
		b = binary.BigEndian.AppendUint32(b, stamps[1])
	}
	p.tlv(babelIHU, b)
}

type babelOut struct {
	Prefix   netip.Prefix
	ID       babelID
	Seqno    uint16
	Metric   uint16
	Interval uint16
	NextHop4 netip.Addr // the next hop of an IPv4 prefix; none: IPv6, this packet's source
}

func babelAE(p netip.Prefix) byte {
	if p.Addr().Is4() {
		return 1
	}
	return 2
}

func babelPrefixBytes(p netip.Prefix) []byte { return p.Addr().AsSlice()[:(p.Bits()+7)/8] }

func (p *babelPacker) update(u babelOut) {
	ae := babelAE(u.Prefix)
	finite := u.Metric != babelInfinity
	if ae == 1 && finite && !u.NextHop4.IsValid() {
		ae = 4
	}
	p.room(12 + 8 + 12 + 16) // router-id, next hop, update: all in one packet
	// A retraction needs neither router-id nor next hop, but FRR's babeld throws away one
	// without them and keeps the dead route: any router-id does, the next hop must be ours.
	if finite && p.id != u.ID || !finite && !p.id.valid() && u.ID.valid() {
		p.tlv(babelRouterID, []byte{0, 0}, u.ID[:])
		p.id = u.ID
	}
	if ae == 1 && u.NextHop4.IsValid() && p.nh4 != u.NextHop4 {
		p.tlv(babelNextHop, []byte{1, 0}, u.NextHop4.AsSlice())
		p.nh4 = u.NextHop4
	}
	b := babelPrefixBytes(u.Prefix)
	omit, flags := 0, byte(0)
	if d := p.dflt[ae]; d != nil {
		for omit < len(b) && b[omit] == d[omit] {
			omit++
		}
	}
	if omit < 2 && ae == 2 && len(b) > 2 { // a new default prefix pays off
		omit, flags = 0, 0x80
		p.dflt[ae] = u.Prefix.Addr().AsSlice()
	}
	p.tlv(babelUpdate, []byte{ae, flags, byte(u.Prefix.Bits()), byte(omit)}, be16s(u.Interval, u.Seqno, u.Metric), b[omit:])
}

func (p *babelPacker) routeRequest(pfx netip.Prefix) { // the zero prefix: everything
	if !pfx.IsValid() {
		p.tlv(babelRouteReq, []byte{0, 0})
		return
	}
	p.tlv(babelRouteReq, []byte{babelAE(pfx), byte(pfx.Bits())}, babelPrefixBytes(pfx))
}

func (p *babelPacker) seqnoRequest(pfx netip.Prefix, id babelID, seqno uint16, hops byte) {
	p.tlv(babelSeqnoReq, []byte{babelAE(pfx), byte(pfx.Bits())}, be16s(seqno), []byte{hops, 0}, id[:], babelPrefixBytes(pfx))
}

// ---- authentication (RFC 8967)

const (
	babelHMACSHA256 = "hmac-sha-256"
	babelBLAKE2s    = "blake2s-128"
)

// babelMACOf is the MAC of a packet without its trailer.
func babelMACOf(mode, key string, src, dst netip.AddrPort, body []byte) []byte {
	b := make([]byte, 0, 36+len(body))
	for _, a := range []netip.AddrPort{src, dst} {
		b = binary.BigEndian.AppendUint16(append(b, a.Addr().WithZone("").AsSlice()...), a.Port())
	}
	b = append(b, body...)
	if mode == babelBLAKE2s {
		return blake2s([]byte(key), b, 16)
	}
	h := hmac.New(sha256.New, []byte(key))
	h.Write(b)
	return h.Sum(nil)
}

// seal ends a packet: the timestamp, the packet counter and the MAC.
func (p babelPacket) seal(now uint32, sign *babelSign, src, dst netip.AddrPort) []byte {
	b := p.b
	if p.stamp > 0 {
		binary.BigEndian.PutUint32(b[p.stamp:], now)
	}
	if sign == nil {
		return b
	}
	b = append(b, babelPC, byte(4+len(sign.index)))
	b = append(binary.BigEndian.AppendUint32(b, sign.pc), sign.index...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-4))
	mac := babelMACOf(sign.mode, sign.key, src, dst, b)
	return append(append(b, babelMAC, byte(len(mac))), mac...)
}

type babelSign struct {
	mode, key string
	index     []byte
	pc        uint32
}

// babelSignSize is what seal adds at most.
const babelSignSize = 2 + 4 + 10 + 2 + 32

// verified reports whether one of the packet's MACs is the one that key gives.
func (m *babelMsg) verified(mode, key string, src, dst netip.AddrPort) bool {
	want := babelMACOf(mode, key, src, dst, m.Body)
	for _, g := range m.MACs {
		if hmac.Equal(g, want) {
			return true
		}
	}
	return false
}

func (m *babelMsg) find(typ byte) *babelTLV {
	for i := range m.TLVs {
		if m.TLVs[i].Type == typ {
			return &m.TLVs[i]
		}
	}
	return nil
}
