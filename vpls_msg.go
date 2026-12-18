package main

// BGP VPLS (AFI 25, SAFI 65) wire format: the RFC 4761 NLRI that carries a
// label block for one VE ID (17 octets), the RFC 6074 auto-discovery NLRI that
// carries only the PE's address (12 octets), the Layer2 Info extended community
// (RFC 4761 section 3.2.4) and the L2VPN Identifier community that carries the
// VPLS-ID (RFC 6074 section 3.2.2).
//
// The key in nlri.EVPN (the field holds any family's opaque key) is the NLRI's
// identity: RD, VE ID and block offset for RFC 4761, RD and PE address for
// RFC 6074. The block size and label base are the route's extra bytes, like
// EVPN labels, so a new block replaces the old one under the same key.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

var famVPLS = afiSafi(25<<8 | 65)

// vplsADCiscoForm sends the auto-discovery NLRI with the one-octet length in bits
// that Cisco IOS XE uses, instead of the two-octet length in bytes of RFC 6074.
var vplsADCiscoForm = true

const (
	vplsLenBlock = 17 // RFC 4761, in bytes
	vplsLenAD    = 12 // RFC 6074, in bytes
	// RFC 4761 and RFC 6074 give the NLRI a two-octet length in bytes. Cisco IOS
	// XE sends the auto-discovery route with a one-octet length in bits (96), as
	// if it were a prefix. Every form is accepted: a two-octet length starts with
	// a zero octet, a one-octet length in bits never does.
	vplsBitsBlock = vplsLenBlock * 8
	vplsBitsAD    = vplsLenAD * 8

	ecLayer2Info  = 0x800a // type 0x80, subtype 0x0a
	ecL2VPNID     = 0x000a // two-octet AS L2VPN Identifier (also 0x010a, 0x020a)
	l2infoVPLS    = 19     // encapsulation type: VPLS
	l2infoFlagCW  = 0x02   // C: the control word is required
	l2infoFlagSeq = 0x01   // S: sequenced delivery
)

var errVPLS = errors.New("malformed vpls nlri")

// vplsRoute is one VPLS NLRI. A zero VEID with a valid PE is an RFC 6074 route.
type vplsRoute struct {
	RD        routeDist
	VEID      uint16
	VBO       uint16 // VE block offset
	VBS       uint16 // VE block size
	LabelBase uint32
	PE        netip.Addr // RFC 6074
}

func (r *vplsRoute) ad() bool { return r.PE.IsValid() }

func (r *vplsRoute) String() string {
	if r.ad() {
		return fmt.Sprintf("RD %s PE %s", r.RD, r.PE)
	}
	return fmt.Sprintf("RD %s VE %d offset %d", r.RD, r.VEID, r.VBO)
}

// covers reports whether a VE ID is inside the route's label block.
func (r *vplsRoute) covers(ve uint16) bool {
	return ve >= r.VBO && uint32(ve) < uint32(r.VBO)+uint32(r.VBS)
}

// labelFor is the label a PE with VE ID ve sends to the route's PE.
func (r *vplsRoute) labelFor(ve uint16) uint32 {
	return r.LabelBase + uint32(ve-r.VBO)
}

// Keys start with a kind octet, since both NLRI kinds have 12 octets of key.
const (
	vplsKeyBlock = 'B'
	vplsKeyAD    = 'A'
)

func (r *vplsRoute) nlri() (nlri, []byte) {
	if r.ad() {
		a := r.PE.As4()
		k := append(append([]byte{vplsKeyAD}, r.RD[:]...), a[:]...)
		return nlri{Fam: famVPLS, EVPN: string(k)}, nil
	}
	k := append([]byte{vplsKeyBlock}, r.RD[:]...)
	k = binary.BigEndian.AppendUint16(k, r.VEID)
	k = binary.BigEndian.AppendUint16(k, r.VBO)
	extra := binary.BigEndian.AppendUint16(nil, r.VBS)
	extra = appendLabel(extra, r.LabelBase<<4|1)
	return nlri{Fam: famVPLS, EVPN: string(k)}, extra
}

// decodeVPLSKey rebuilds a route from its key and extra bytes (the block size
// and label base; without them both are zero).
func decodeVPLSKey(k string, extra []byte) (_ *vplsRoute, err error) {
	defer recoverInput("vpls route", &err)
	b := []byte(k)
	if len(b) != 13 {
		return nil, errVPLS
	}
	r := &vplsRoute{}
	copy(r.RD[:], b[1:9])
	switch b[0] {
	case vplsKeyAD:
		r.PE = netip.AddrFrom4([4]byte(b[9:13]))
	case vplsKeyBlock:
		r.VEID = binary.BigEndian.Uint16(b[9:])
		r.VBO = binary.BigEndian.Uint16(b[11:])
		if len(extra) == 5 {
			r.VBS = binary.BigEndian.Uint16(extra)
			r.LabelBase = readLabel(extra[2:]) >> 4
		}
	default:
		return nil, errVPLS
	}
	return r, nil
}

func appendVPLSNLRI(b []byte, n nlri, extra []byte) []byte {
	k := []byte(n.EVPN)
	if len(k) != 13 {
		return b
	}
	if k[0] == vplsKeyBlock {
		if len(extra) != 5 {
			extra = make([]byte, 5) // a withdrawal: the block is not needed
		}
		b = binary.BigEndian.AppendUint16(b, vplsLenBlock)
		b = append(b, k[1:]...)
		return append(b, extra...)
	}
	if vplsADCiscoForm {
		b = append(b, vplsBitsAD)
	} else {
		b = binary.BigEndian.AppendUint16(b, vplsLenAD)
	}
	return append(b, k[1:]...)
}

func decodeVPLSNLRI(b []byte, extras map[nlri][]byte) ([]nlri, error) {
	var out []nlri
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errVPLS
		}
		var l int
		if b[0] != 0 { // one octet, in bits (Cisco)
			if b[0]%8 != 0 {
				return nil, errVPLS
			}
			l = int(b[0]) / 8
			b = b[1:]
		} else {
			l = int(binary.BigEndian.Uint16(b))
			switch l {
			case vplsBitsBlock:
				l = vplsLenBlock
			case vplsBitsAD:
				l = vplsLenAD
			}
			b = b[2:]
		}
		if len(b) < l {
			return nil, errVPLS
		}
		v := b[:l]
		b = b[l:]
		var r vplsRoute
		copy(r.RD[:], v)
		switch l {
		case vplsLenBlock:
			r.VEID = binary.BigEndian.Uint16(v[8:])
			r.VBO = binary.BigEndian.Uint16(v[10:])
			r.VBS = binary.BigEndian.Uint16(v[12:])
			r.LabelBase = readLabel(v[14:]) >> 4
		case vplsLenAD:
			r.PE = netip.AddrFrom4([4]byte(v[8:12]))
		default:
			return nil, errVPLS
		}
		n, extra := r.nlri()
		if extras != nil {
			extras[n] = extra
		}
		out = append(out, n)
	}
	return out, nil
}

// vplsKeyString shows a VPLS NLRI key.
func vplsKeyString(k string, extra []byte) string {
	r, err := decodeVPLSKey(k, extra)
	if err != nil {
		return fmt.Sprintf("vpls:%x", k)
	}
	return r.String()
}

// layer2Info builds the Layer2 Info extended community of a VPLS label block.
func layer2Info(cw bool, mtu int) uint64 {
	var flags uint64
	if cw {
		flags = l2infoFlagCW
	}
	return uint64(ecLayer2Info)<<48 | l2infoVPLS<<40 | flags<<32 | uint64(uint16(mtu))<<16
}

// parseLayer2Info finds the Layer2 Info community among a route's communities.
func parseLayer2Info(cs []uint64) (encap uint8, cw bool, mtu int, ok bool) {
	for _, c := range cs {
		if uint16(c>>48) == ecLayer2Info {
			return uint8(c >> 40), uint8(c>>32)&l2infoFlagCW != 0, int(uint16(c >> 16)), true
		}
	}
	return 0, false, 0, false
}

// l2vpnIDComm builds the L2VPN Identifier community of a VPLS-ID: the same
// value as a route target, with subtype 0x0a.
func l2vpnIDComm(rt uint64) uint64 { return rt&^(0xff<<48) | 0x0a<<48 }

// l2vpnIDOf finds a route's VPLS-ID, as a route target value.
func l2vpnIDOf(cs []uint64) (uint64, bool) {
	for _, c := range cs {
		switch uint16(c >> 48) {
		case 0x000a, 0x010a, 0x020a:
			return c&^(0xff<<48) | 0x02<<48, true
		}
	}
	return 0, false
}

// vplsAGI encodes a VPLS-ID as the 8-octet AGI of FEC 129 (AGI type 1). Cisco IOS
// XE puts the whole L2VPN-ID extended community there, type octets included
// (000a fdef 0000 012c for 65007:300), not the RD form (0000 ...) that RFC 4762
// section 6.2 suggests; the AGIs of the two ends must be equal, so we do the same.
func vplsAGI(rt uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, l2vpnIDComm(rt))
}
