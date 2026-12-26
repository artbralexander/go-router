package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// EIGRP packets (RFC 7868 section 6): a header of 20 bytes and TLVs. Routes come in the
// classic form (TLV version 1.2, one type per address family) or in the wide one (2.0).

const (
	eigrpProto = 88

	eigrpUpdate   = 1
	eigrpQuery    = 3
	eigrpReply    = 4
	eigrpHello    = 5 // with an acknowledgment number: an ACK
	eigrpSIAQuery = 10
	eigrpSIAReply = 11

	eigrpFlagInit = 1
	eigrpFlagCR   = 2
	eigrpFlagRS   = 4
	eigrpFlagEOT  = 8

	eigrpTLVParam   = 0x0001
	eigrpTLVAuth    = 0x0002
	eigrpTLVSeq     = 0x0003
	eigrpTLVVersion = 0x0004
	eigrpTLVMcast   = 0x0005
	eigrpTLVStub    = 0x0006
	eigrpTLVTerm    = 0x0007

	eigrpAuthMD5 = 2
	eigrpAuthSHA = 3

	eigrpHeaderLen = 20

	eigrpOpaqueActive = 4 // wide route flag: the route is active

	eigrpStubConnected = 1
	eigrpStubStatic    = 2
	eigrpStubSummary   = 4
	eigrpStubRecvOnly  = 8
	eigrpStubRedist    = 16
)

var (
	eigrpGroup  = netip.MustParseAddr("224.0.0.10")
	eigrpGroup6 = netip.MustParseAddr("ff02::a")
)

// eExt is what an external route says about its origin.
type eExt struct {
	RID    uint32 // router that redistributed it
	AS     uint32
	Tag    uint32
	Metric uint32
	Proto  uint8
	Flags  uint8
}

// eRoute is one route TLV.
type eRoute struct {
	Prefix  netip.Prefix
	NextHop netip.Addr // invalid: the sender
	Vec     eVec
	Ext     bool
	X       eExt
	RID     uint32 // wide form: the router the route comes from
	Active  bool   // the sender is still looking for a way
}

// ePacket is a parsed packet.
type ePacket struct {
	Op       uint8
	Flags    uint32
	Seq, Ack uint32
	VRID, AS uint16

	HasParam bool
	K        [6]uint8
	Hold     uint16
	Version  [4]uint8 // software and TLV version
	Stub     uint16
	IsStub   bool
	Term     bool
	TermFor  []netip.Addr
	SeqFor   []netip.Addr
	HasSeq   bool
	McastSeq uint32
	Routes   []eRoute
	Bad      int // route TLVs that say nothing sensible

	Auth eAuth
}

// eAuth is the authentication TLV. It is the first one, as every implementation sends it.
type eAuth struct {
	Type   uint16 // 0: none
	KeyID  uint32
	Seq    uint32
	Digest []byte
}

var protoEIGRP = map[string]uint8{"static": 3, "rip": 4, "ripng": 4, "ospf": 6, "ospf6": 6, "isis": 7, "bgp": 9, "connected": 11}

func eigrpProtoName(p uint8) string {
	return map[uint8]string{1: "IGRP", 2: "EIGRP", 3: "Static", 4: "Rip", 5: "HELLO", 6: "OSPF", 7: "ISIS", 8: "EGP", 9: "BGP", 10: "IDRP", 11: "Connected"}[p]
}

func eigrpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// parseEIGRP decodes a packet; v6 is the family of the instance it came to.
func parseEIGRP(b []byte, v6 bool) (*ePacket, error) {
	if len(b) < eigrpHeaderLen {
		return nil, fmt.Errorf("%d bytes are no EIGRP packet", len(b))
	}
	if b[0] != 2 {
		return nil, fmt.Errorf("header version %d", b[0])
	}
	if eigrpChecksum(b) != 0 {
		return nil, fmt.Errorf("bad checksum")
	}
	be := binary.BigEndian
	p := &ePacket{Op: b[1], Flags: be.Uint32(b[4:]), Seq: be.Uint32(b[8:]), Ack: be.Uint32(b[12:]), VRID: be.Uint16(b[16:]), AS: be.Uint16(b[18:])}
	first := true
	for t := b[eigrpHeaderLen:]; len(t) > 0; first = false {
		if len(t) < 4 {
			return nil, fmt.Errorf("%d bytes after the last TLV", len(t))
		}
		typ, n := be.Uint16(t), int(be.Uint16(t[2:]))
		if n < 4 || n > len(t) {
			return nil, fmt.Errorf("TLV 0x%04x: length %d of %d", typ, n, len(t))
		}
		v := t[4:n]
		t = t[n:]
		if err := p.tlv(typ, v, first, v6); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *ePacket) tlv(typ uint16, v []byte, first, v6 bool) error {
	be := binary.BigEndian
	short := func(n int) error {
		if len(v) < n {
			return fmt.Errorf("TLV 0x%04x: %d bytes, needs %d", typ, len(v), n)
		}
		return nil
	}
	switch typ {
	case eigrpTLVParam:
		if err := short(8); err != nil {
			return err
		}
		p.HasParam, p.Hold = true, be.Uint16(v[6:])
		copy(p.K[:], v)
	case eigrpTLVAuth:
		if !first {
			return fmt.Errorf("the authentication is not the first TLV")
		}
		if err := short(20); err != nil {
			return err
		}
		a := eAuth{Type: be.Uint16(v), KeyID: be.Uint32(v[4:]), Seq: be.Uint32(v[8:]), Digest: v[20:]}
		if n := int(be.Uint16(v[2:])); a.Type == eigrpAuthMD5 && n != 16 || a.Type == eigrpAuthSHA && n != 32 || a.Type == 0 || len(a.Digest) != n {
			return fmt.Errorf("authentication type %d with a digest of %d bytes", a.Type, len(a.Digest))
		}
		p.Auth = a
	case eigrpTLVSeq:
		p.HasSeq, p.SeqFor = true, eigrpAddrs(v)
	case eigrpTLVVersion:
		if err := short(4); err != nil {
			return err
		}
		copy(p.Version[:], v)
	case eigrpTLVMcast:
		if err := short(4); err != nil {
			return err
		}
		p.McastSeq = be.Uint32(v)
	case eigrpTLVStub:
		if err := short(2); err != nil {
			return err
		}
		p.IsStub, p.Stub = true, be.Uint16(v)
	case eigrpTLVTerm:
		p.Term, p.TermFor = true, eigrpAddrs(v)
	case 0x0102, 0x0103, 0x0402, 0x0403, 0x0602, 0x0603:
		rs, ok := eigrpRoutes(typ, v, v6)
		if !ok {
			p.Bad++
		}
		p.Routes = append(p.Routes, rs...)
	}
	return nil
}

func eigrpAddrs(v []byte) (out []netip.Addr) {
	for len(v) > 0 && len(v) > int(v[0]) {
		n := 1 + int(v[0])
		if a, ok := netip.AddrFromSlice(v[1:n]); ok {
			out = append(out, a)
		}
		v = v[n:]
	}
	return out
}

// eigrpRoutes decodes a route TLV, which may name several destinations. TLVs of the other
// address family and topologies other than the base one are skipped.
func eigrpRoutes(typ uint16, v []byte, v6 bool) (out []eRoute, ok bool) {
	be := binary.BigEndian
	r := eRoute{Ext: typ&0xff == 3}
	alen := 4
	if v6 {
		alen = 16
	}
	take := func(n int) []byte {
		if len(v) < n {
			return nil
		}
		b := v[:n]
		v = v[n:]
		return b
	}
	nexthop := func() bool {
		b := take(alen)
		if b == nil {
			return false
		}
		if a, _ := netip.AddrFromSlice(b); !a.IsUnspecified() {
			r.NextHop = a
		}
		return true
	}
	if typ>>8 == 6 { // wide
		h := take(8)
		if h == nil {
			return nil, false
		}
		if afi := be.Uint16(h); v6 != (afi == 2) || afi > 2 || be.Uint16(h[2:]) != 0 {
			return nil, true
		}
		r.RID = be.Uint32(h[4:])
		m := take(24)
		if m == nil {
			return nil, false
		}
		u48 := func(b []byte) uint64 { return uint64(be.Uint16(b))<<32 | uint64(be.Uint32(b[2:])) }
		r.Vec = eVec{Delay: u48(m[8:]), BW: u48(m[14:]), MTU: be.Uint32(m[4:]) >> 8, Hops: m[7], Rel: m[2], Load: m[3]}
		r.Active = be.Uint16(m[22:])&eigrpOpaqueActive != 0
		if r.Vec.BW == eigrpDelayInf {
			r.Vec.Delay = eigrpDelayInf
		}
		attrs := take(2 * int(m[0]))
		if attrs == nil && m[0] != 0 {
			return nil, false
		}
		for len(attrs) >= 2 {
			n := 2 + 2*int(attrs[1])
			if n > len(attrs) {
				return nil, false
			}
			if attrs[0] == 2 && n >= 6 {
				r.X.Tag = be.Uint32(attrs[2:])
			}
			attrs = attrs[n:]
		}
		if !nexthop() {
			return nil, false
		}
		if r.Ext {
			x := take(16)
			if x == nil {
				return nil, false
			}
			r.X = eExt{RID: be.Uint32(x), AS: be.Uint32(x[4:]), Metric: be.Uint32(x[8:]), Proto: x[14], Flags: x[15], Tag: r.X.Tag}
		}
	} else {
		if v6 != (typ>>8 == 4) {
			return nil, true
		}
		if !nexthop() {
			return nil, false
		}
		if r.Ext {
			x := take(20)
			if x == nil {
				return nil, false
			}
			r.X = eExt{RID: be.Uint32(x), AS: be.Uint32(x[4:]), Tag: be.Uint32(x[8:]), Metric: be.Uint32(x[12:]), Proto: x[18], Flags: x[19]}
		}
		m := take(16)
		if m == nil {
			return nil, false
		}
		delay, bw := be.Uint32(m), be.Uint32(m[4:])
		r.Vec = eVec{Delay: uint64(delay) / 256 * eigrpTens, MTU: be.Uint32(m[8:]) >> 8, Hops: m[11], Rel: m[12], Load: m[13], Tag: m[14]}
		r.Active = m[15]&eigrpOpaqueActive != 0
		if delay%256 != 0 {
			r.Vec.Delay += eigrpTens // no router sends this; round up
		}
		r.Vec.BW = 2_560_000_000 / uint64(max(bw, 1))
		if delay == 1<<32-1 || bw == 1<<32-1 {
			r.Vec.Delay = eigrpDelayInf
		}
	}
	if !r.Vec.reachable() {
		r.Vec = eigrpUnreachable
	}
	for len(v) > 0 {
		bitsLen := int(v[0])
		n := (bitsLen + 7) / 8
		if bitsLen > alen*8 {
			return out, false
		}
		// RFC 7868 section 6.8.4 gives IPv6 lengths one more byte when they are a multiple
		// of eight; the address then ends the TLV
		if v6 && bitsLen != 128 && len(v) == 1+bitsLen/8+1 {
			n = bitsLen/8 + 1
		}
		if len(v) < 1+n {
			return out, false
		}
		a := make([]byte, alen)
		copy(a, v[1:1+n])
		v = v[1+n:]
		addr, _ := netip.AddrFromSlice(a)
		if addr.IsMulticast() || addr.IsLoopback() || addr.IsLinkLocalUnicast() && v6 {
			return out, false
		}
		x := r
		x.Prefix = netip.PrefixFrom(addr, bitsLen).Masked()
		out = append(out, x)
	}
	return out, len(out) > 0
}

// ---- encoding

func eigrpTLV(typ uint16, v []byte) []byte {
	b := make([]byte, 4, 4+len(v))
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(4+len(v)))
	return append(b, v...)
}

// encodeERoute is one route as a TLV, in the wide or the classic form.
func encodeERoute(r eRoute, wide bool) []byte {
	be := binary.BigEndian
	v6 := r.Prefix.Addr().Is6()
	alen, fam := 4, uint16(1)
	if v6 {
		alen, fam = 16, 4
	}
	nh := make([]byte, alen)
	if r.NextHop.IsValid() {
		copy(nh, r.NextHop.AsSlice())
	}
	kind := uint16(2)
	if r.Ext {
		kind = 3
	}
	dest := append([]byte{byte(r.Prefix.Bits())}, r.Prefix.Addr().AsSlice()[:(r.Prefix.Bits()+7)/8]...)
	var v []byte
	if wide {
		afi := uint16(1)
		if v6 {
			afi = 2
		}
		v = be.AppendUint16(v, afi)
		v = be.AppendUint16(v, 0)
		v = be.AppendUint32(v, r.RID)
		var attrs []byte
		if r.X.Tag != 0 {
			attrs = be.AppendUint32([]byte{2, 2}, r.X.Tag)
		}
		u48 := func(x uint64) { v = append(be.AppendUint16(v, uint16(x>>32)), be.AppendUint32(nil, uint32(x))...) }
		delay, bw := r.Vec.Delay, r.Vec.BW
		if !r.Vec.reachable() {
			delay, bw = eigrpDelayInf, eigrpDelayInf
		}
		v = append(v, byte(len(attrs)/2), 0, r.Vec.Rel, r.Vec.Load)
		v = be.AppendUint32(v, r.Vec.MTU<<8|uint32(r.Vec.Hops))
		u48(delay)
		u48(bw)
		flags := uint16(0)
		if r.Active {
			flags = eigrpOpaqueActive
		}
		v = be.AppendUint16(v, 0)
		v = be.AppendUint16(v, flags)
		v = append(append(v, attrs...), nh...)
		if r.Ext {
			v = be.AppendUint32(v, r.X.RID)
			v = be.AppendUint32(v, r.X.AS)
			v = be.AppendUint32(v, r.X.Metric)
			v = append(v, 0, 0, r.X.Proto, r.X.Flags)
		}
		return eigrpTLV(0x0600|kind, append(v, dest...))
	}
	v = append(v, nh...)
	if r.Ext {
		for _, x := range []uint32{r.X.RID, r.X.AS, r.X.Tag, r.X.Metric} {
			v = be.AppendUint32(v, x)
		}
		v = append(v, 0, 0, r.X.Proto, r.X.Flags)
	}
	delay, bw := r.Vec.tens()*256, uint64(eigrpClassicBW)/max(r.Vec.BW, 1)*256
	if !r.Vec.reachable() || delay >= 1<<32-1 {
		delay = 1<<32 - 1
	}
	v = be.AppendUint32(v, uint32(delay))
	v = be.AppendUint32(v, uint32(bw))
	v = be.AppendUint32(v, r.Vec.MTU<<8|uint32(r.Vec.Hops))
	flags := byte(0)
	if r.Active {
		flags = eigrpOpaqueActive
	}
	v = append(v, r.Vec.Rel, r.Vec.Load, r.Vec.Tag, flags)
	return eigrpTLV(fam<<8|kind, append(v, dest...))
}

func eigrpParamTLV(k [6]uint8, hold uint16) []byte {
	return eigrpTLV(eigrpTLVParam, binary.BigEndian.AppendUint16(k[:], hold))
}

// eigrpSign is how a packet is authenticated; the zero value is not at all.
type eigrpSign struct {
	Type  uint16
	KeyID uint32
	Key   string
	// All: the MD5 digest of a hello covers all of it. Routers with classic configuration
	// leave the TLVs after the authentication out of it, those with several topologies do not.
	All bool
	Src netip.Addr // SHA-256: the sender's address is part of the key
}

func encodeEIGRP(op uint8, flags, seq, ack uint32, as uint16, tlvs []byte, s eigrpSign) []byte {
	be := binary.BigEndian
	b := make([]byte, eigrpHeaderLen, eigrpHeaderLen+56+len(tlvs))
	b[0], b[1] = 2, op
	be.PutUint32(b[4:], flags)
	be.PutUint32(b[8:], seq)
	be.PutUint32(b[12:], ack)
	be.PutUint16(b[18:], as)
	if s.Type != 0 {
		n := 16
		if s.Type == eigrpAuthSHA {
			n = 32
		}
		v := make([]byte, 20+n)
		be.PutUint16(v, s.Type)
		be.PutUint16(v[2:], uint16(n))
		be.PutUint32(v[4:], s.KeyID)
		b = append(append(b, eigrpTLV(eigrpTLVAuth, v)...), tlvs...)
		copy(b[eigrpHeaderLen+24:], eigrpDigest(b, s, op == eigrpHello && !s.All))
	} else {
		b = append(b, tlvs...)
	}
	be.PutUint16(b[2:], eigrpChecksum(b))
	return b
}

// eigrpDigest computes the digest of a packet whose checksum and digest are zero.
func eigrpDigest(b []byte, s eigrpSign, short bool) []byte {
	const head = eigrpHeaderLen + 24
	if s.Type == eigrpAuthSHA {
		m := hmac.New(sha256.New, []byte("\n"+s.Key+s.Src.WithZone("").String()))
		m.Write(b)
		return m.Sum(nil)
	}
	key := []byte(s.Key)
	if len(key) < 16 {
		key = append(key, make([]byte, 16-len(key))...)
	}
	h := md5.New()
	h.Write(b[:head])
	h.Write(key)
	if !short {
		h.Write(b[head+16:])
	}
	return h.Sum(nil)
}

// verify checks a received packet's digest. Either form of a hello's MD5 digest is good.
func (a *eAuth) verify(raw []byte, s eigrpSign) bool {
	if a.Type != s.Type || len(raw) < eigrpHeaderLen+24+len(a.Digest) {
		return false
	}
	b := bytes.Clone(raw)
	b[2], b[3] = 0, 0
	clear(b[eigrpHeaderLen+24 : eigrpHeaderLen+24+len(a.Digest)])
	return subtle.ConstantTimeCompare(eigrpDigest(b, s, false), a.Digest) == 1 ||
		b[1] == eigrpHello && s.Type == eigrpAuthMD5 && subtle.ConstantTimeCompare(eigrpDigest(b, s, true), a.Digest) == 1
}
