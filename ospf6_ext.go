package main

import (
	"encoding/binary"
	"net/netip"
)

// OSPFv3 Extended LSAs (RFC 8362): the LSAs of RFC 5340 again, made of TLVs that can
// carry more, such as the SIDs of segment routing (sr_ospf6.go). Two ways to use them:
//
//   - sparse mode, the default: the LSAs of RFC 5340 describe the network as always, and
//     extended ones come beside them only for what the others cannot say. Routers that do
//     not know them flood them (the U-bit).
//   - "extended-lsa only": extended LSAs instead of the others, for every router of the
//     network. The SPF code does not notice: it reads view(), where each extended LSA is
//     back in the form of RFC 5340, and what it originates is translated on its way out.

const (
	lsa6RI        = 0xa00c // router information (RFC 7770), area scope
	lsa6ERouter   = 0xa021
	lsa6ENetwork  = 0xa022
	lsa6EInterPfx = 0xa023
	lsa6EInterRtr = 0xa024
	lsa6EExternal = 0xc025
	lsa6ENSSA     = 0xa027
	lsa6ELink     = 0x8028
	lsa6EIntraPfx = 0xa029

	e6RouterLink  = 1
	e6Attached    = 2
	e6InterPfx    = 3
	e6InterRtr    = 4
	e6External    = 5
	e6IntraPfx    = 6
	e6LinkLocal6  = 7
	e6LinkLocal4  = 8
	e6PrefixRange = 9 // RFC 8666

	e6SubFwd6      = 1
	e6SubFwd4      = 2
	e6SubTag       = 3
	e6SubPrefixSID = 4
	e6SubAdjSID    = 5
	e6SubLANAdjSID = 6

	ospf6PfxN  = 0x20 // the prefix names the router (RFC 8362 3.1.1)
	ospf6PfxAC = 0x80 // an anycast locator (RFC 9513 section 6)
)

// lsa6Legacy reports whether t is one of RFC 5340's LSA types that has an extended twin.
func lsa6Legacy(t uint16) bool {
	switch t {
	case lsa6Router, lsa6Network, lsa6InterPfx, lsa6InterRtr, lsa6External, lsa6NSSA, lsa6Link, lsa6IntraPfx:
		return true
	}
	return false
}

func lsa6Extended(t uint16) bool {
	return t&lsa6UBit != 0 && lsa6Legacy(lsa6BaseType(t))
}

func lsa6ExtType(t uint16) uint16  { return t + 0x20 | lsa6UBit }
func lsa6BaseType(t uint16) uint16 { return t&^lsa6UBit - 0x20 }

// e6Subs gives the sub-TLVs of what an LSA lists. pfx also returns prefix options to add.
type e6Subs struct {
	link func(l router6Link) []byte
	rtr  func(rid uint32) []byte // an AS boundary router in another area
	pfx  func(p netip.Prefix) (opts uint8, subs []byte)
}

// extendLSA6 turns the body of an RFC 5340 LSA into its extended twin's. With sparse only
// the items that have sub-TLVs are in it, and ok is false when there is none. v4 is the
// instance's address family.
func extendLSA6(t uint16, b []byte, v4, sparse bool, s e6Subs) (out []byte, ok bool) {
	defer recoverInput("ospfv3 lsa to extend", nil)
	// prefix writes a prefix TLV: metric word, prefix as in RFC 5340, own sub-TLVs
	prefix := func(tlv uint16, metric uint32, raw []byte, more []byte) {
		p, n, valid := parsePrefix6(raw)
		if !valid {
			return
		}
		var subs []byte
		opts := p.Opts
		if s.pfx != nil {
			q := p.Prefix
			if v4 && q.Bits() <= 32 {
				a := q.Addr().As16()
				q = netip.PrefixFrom(netip.AddrFrom4([4]byte(a[:4])), q.Bits())
			}
			var o uint8
			o, subs = s.pfx(q)
			opts |= o
		}
		if sparse && len(subs) == 0 {
			return
		}
		v := binary.BigEndian.AppendUint32(nil, metric)
		v = append(v, raw[0], opts, 0, 0)
		v = append(v, raw[4:n]...)
		out = appendOTLV(out, tlv, append(append(v, more...), subs...))
		ok = true
	}
	switch t {
	case lsa6Router:
		if len(b) < 4 {
			return nil, false
		}
		out, ok = append(out, b[:4]...), !sparse
		_, _, links := decodeRouter6LSA(b)
		for i, l := range links {
			var subs []byte
			if s.link != nil {
				subs = s.link(l)
			}
			if len(subs) > 0 || !sparse {
				out, ok = appendOTLV(out, e6RouterLink, append(append([]byte{}, b[4+16*i:20+16*i]...), subs...)), true
			}
		}
	case lsa6Network:
		if sparse || len(b) < 4 {
			return nil, false
		}
		out, ok = appendOTLV(append(out, b[:4]...), e6Attached, b[4:]), true
	case lsa6InterPfx:
		if len(b) >= 8 {
			prefix(e6InterPfx, binary.BigEndian.Uint32(b)&0xffffff, b[4:], nil)
		}
	case lsa6InterRtr:
		if len(b) < 12 {
			return nil, false
		}
		var subs []byte
		if s.rtr != nil {
			subs = s.rtr(binary.BigEndian.Uint32(b[8:]))
		}
		if len(subs) > 0 || !sparse {
			out, ok = appendOTLV(out, e6InterRtr, append(append([]byte{}, b[:12]...), subs...)), true
		}
	case lsa6External, lsa6NSSA:
		if len(b) < 8 {
			return nil, false
		}
		var more []byte
		off := 8 + (int(b[4])+31)/32*4
		if b[0]&ext6F != 0 && len(b) >= off+16 {
			if v4 {
				more = appendOTLV(more, e6SubFwd4, b[off:off+4])
			} else {
				more = appendOTLV(more, e6SubFwd6, b[off:off+16])
			}
			off += 16
		}
		if b[0]&ext6T != 0 && len(b) >= off+4 {
			more = appendOTLV(more, e6SubTag, b[off:off+4])
		}
		prefix(e6External, binary.BigEndian.Uint32(b)&(ext6E<<24|0xffffff), b[4:], more)
	case lsa6Link:
		if sparse || len(b) < 24 {
			return nil, false
		}
		out, ok = append(out, b[:4]...), true
		if v4 {
			out = appendOTLV(out, e6LinkLocal4, b[4:8])
		} else {
			out = appendOTLV(out, e6LinkLocal6, b[4:20])
		}
		s.pfx = nil
		for x := b[24:]; ; {
			_, n, valid := parsePrefix6(x)
			if !valid {
				break
			}
			prefix(e6IntraPfx, 0, x, nil)
			x = x[n:]
		}
	case lsa6IntraPfx:
		if len(b) < 12 {
			return nil, false
		}
		out, ok = append(out, 0, 0), !sparse
		out = binary.BigEndian.AppendUint16(out, lsa6ExtType(binary.BigEndian.Uint16(b[2:])))
		out = append(out, b[4:12]...)
		x := b[12:]
		for i := int(binary.BigEndian.Uint16(b)); i > 0; i-- {
			p, n, valid := parsePrefix6(x)
			if !valid {
				break
			}
			prefix(e6IntraPfx, uint32(p.Metric), x, nil)
			x = x[n:]
		}
	}
	return out, ok
}

// e6Prefix is a prefix TLV of an extended LSA.
type e6Prefix struct {
	Metric uint32 // with the flags of an external one in the top byte
	Raw    []byte // the prefix as RFC 5340 writes it, its last 16 bits zero
	pfx6
	Subs []otlv
}

func parseE6Prefix(v []byte) (e e6Prefix, ok bool) {
	if len(v) < 8 {
		return e, false
	}
	p, n, ok := parsePrefix6(v[4:])
	if !ok {
		return e, false
	}
	e.Metric, e.pfx6, e.Raw = binary.BigEndian.Uint32(v), p, append([]byte{}, v[4:4+n]...)
	e.Raw[2], e.Raw[3] = 0, 0
	e.Subs, ok = parseOTLVs(v[4+n:])
	return e, ok
}

// e6Body splits the body of an extended LSA into its fixed part and its TLVs. ok is false
// for a malformed one, which counts as not there (RFC 8362 section 5).
func e6Body(t uint16, b []byte) (fixed []byte, tlvs []otlv, ok bool) {
	n := 0
	switch t {
	case lsa6ERouter, lsa6ENetwork, lsa6ELink:
		n = 4
	case lsa6EIntraPfx:
		n = 12
	}
	if len(b) < n {
		return nil, nil, false
	}
	tlvs, ok = parseOTLVs(b[n:])
	return b[:n], tlvs, ok
}

// contractLSA6 is the inverse of extendLSA6: the RFC 5340 form of an extended LSA, or nil.
func contractLSA6(l *lsa6, v4 bool) (out *lsa6) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	fixed, tlvs, ok := e6Body(l.Type, l.body())
	if !ok {
		return nil
	}
	first := func(t uint16, size int) []byte {
		for _, x := range tlvs {
			if x.t == t {
				if len(x.v) < size {
					return nil
				}
				return x.v
			}
		}
		return nil
	}
	b := append([]byte{}, fixed...)
	switch l.Type {
	case lsa6ERouter:
		for _, x := range tlvs {
			if x.t == e6RouterLink {
				if len(x.v) < 16 {
					return nil
				}
				b = append(b, x.v[:16]...)
			}
		}
	case lsa6ENetwork:
		v := first(e6Attached, 4)
		if v == nil {
			return nil
		}
		b = append(b, v...)
	case lsa6EInterPfx:
		e, ok := parseE6Prefix(first(e6InterPfx, 8))
		if !ok {
			return nil
		}
		b = append(binary.BigEndian.AppendUint32(nil, e.Metric&0xffffff), e.Raw...)
	case lsa6EInterRtr:
		v := first(e6InterRtr, 12)
		if v == nil {
			return nil
		}
		b = append(b, v[:12]...)
	case lsa6EExternal, lsa6ENSSA:
		e, ok := parseE6Prefix(first(e6External, 8))
		if !ok {
			return nil
		}
		b = append(binary.BigEndian.AppendUint32(nil, e.Metric&(ext6E<<24|0xffffff)), e.Raw...)
		fwd, size := uint16(e6SubFwd6), 16
		if v4 {
			fwd, size = e6SubFwd4, 4
		}
		var tag []byte
		for _, x := range e.Subs {
			switch {
			case x.t == fwd && b[0]&ext6F == 0:
				if len(x.v) < size {
					return nil
				}
				b[0] |= ext6F
				b = append(append(b, x.v[:size]...), make([]byte, 16-size)...)
			case x.t == e6SubTag && tag == nil:
				if len(x.v) < 4 {
					return nil
				}
				tag = x.v[:4]
			}
		}
		if tag != nil {
			b[0] |= ext6T
			b = append(b, tag...)
		}
	case lsa6ELink:
		t, size := uint16(e6LinkLocal6), 16
		if v4 {
			t, size = e6LinkLocal4, 4
		}
		v := first(t, size)
		if v == nil {
			return nil
		}
		b = append(append(b, v[:size]...), make([]byte, 16-size)...)
		n, at := uint32(0), len(b)
		b = append(b, 0, 0, 0, 0)
		for _, x := range tlvs {
			if x.t != e6IntraPfx {
				continue
			}
			e, ok := parseE6Prefix(x.v)
			if !ok {
				return nil
			}
			b = append(b, e.Raw...)
			n++
		}
		binary.BigEndian.PutUint32(b[at:], n)
	case lsa6EIntraPfx:
		if t := binary.BigEndian.Uint16(b[2:]); lsa6Extended(t) {
			binary.BigEndian.PutUint16(b[2:], lsa6BaseType(t))
		}
		n := uint16(0)
		for _, x := range tlvs {
			if x.t != e6IntraPfx {
				continue
			}
			e, ok := parseE6Prefix(x.v)
			if !ok {
				return nil
			}
			binary.BigEndian.PutUint16(e.Raw[2:], uint16(min(e.Metric&0xffffff, 0xffff)))
			b = append(b, e.Raw...)
			n++
		}
		binary.BigEndian.PutUint16(b, n)
	default:
		return nil
	}
	k := l.lsa6Key
	k.Type = lsa6BaseType(k.Type)
	raw := append(append([]byte{}, l.raw[:20]...), b...)
	binary.BigEndian.PutUint16(raw[2:], k.Type)
	binary.BigEndian.PutUint16(raw[18:], uint16(len(raw)))
	return &lsa6{lsa6Key: k, Seq: l.Seq, Checksum: l.Checksum, baseAge: l.baseAge, at: l.at, raw: raw}
}

// ---------------------------------------------------------------- in the instance

// view is the database as the SPF code and origination read it: with the types and
// bodies of RFC 5340, whatever is on the wire. It must not be changed.
func (o *OSPF6) view() map[lsa6Key]*lsa6 {
	if o.cfg == nil || !o.cfg.ExtendedOnly {
		return o.lsdb
	}
	if o.viewed == nil {
		o.viewed = map[lsa6Key]*lsa6{}
		for _, l := range o.lsdb {
			if !lsa6Extended(l.Type) {
				continue
			}
			if !l.read {
				l.read, l.legacy = true, contractLSA6(l, o.v4)
				if l.legacy == nil {
					o.log.Warn("malformed extended LSA not used", "type", lsa6TypeName(l.Type), "id", l.ID, "adv", u32ToAddr(l.Adv), "seq", l.Seq)
				}
			}
			if l.legacy != nil {
				o.viewed[l.legacy.lsa6Key] = l.legacy
			}
		}
	}
	return o.viewed
}

// viewKey is the key under which view has the LSA with key k; ok is false if it has none.
func (o *OSPF6) viewKey(k lsa6Key) (lsa6Key, bool) {
	if o.cfg == nil || !o.cfg.ExtendedOnly {
		return k, true
	}
	if !lsa6Extended(k.Type) {
		return k, false
	}
	k.Type = lsa6BaseType(k.Type)
	return k, true
}

// wireKey is viewKey's inverse, for an LSA of RFC 5340 that the instance originates.
func (o *OSPF6) wireKey(k lsa6Key) lsa6Key {
	if o.cfg.ExtendedOnly && lsa6Legacy(k.Type) {
		k.Type = lsa6ExtType(k.Type)
	}
	return k
}

// originate sends an LSA of ours, given in the form of RFC 5340. It reports false when a
// rate limit holds it back.
func (o *OSPF6) originate(k lsa6Key, body []byte) bool {
	if lsa6Legacy(k.Type) {
		if o.bases == nil {
			o.bases = map[lsa6Key][]byte{}
		}
		o.bases[k] = body
		if o.cfg.ExtendedOnly {
			body, _ = extendLSA6(k.Type, body, o.v4, false, o.srSubs(k, body))
			k = o.wireKey(k)
		}
	}
	return o.originateWire(k, body)
}

func (o *OSPF6) flush(k lsa6Key) {
	delete(o.bases, k)
	o.flushWire(o.wireKey(k))
}
