package main

// NHRP packet codec (RFC 2332, the subset Cisco DMVPN uses, plus Cisco's traffic
// indication), for IPv4 protocol addresses over an IPv4 NBMA (GRE). Portable, so it is
// tested on every platform; decodeNHRP never panics on malformed input.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	nhrpEtherType = 0x2001 // the GRE protocol type of NHRP

	nhrpResolutionRequest   = 1
	nhrpResolutionReply     = 2
	nhrpRegistrationRequest = 3
	nhrpRegistrationReply   = 4
	nhrpPurgeRequest        = 5
	nhrpPurgeReply          = 6
	nhrpErrorIndication     = 7
	nhrpTrafficIndication   = 8 // Cisco: "redirect" from the hub (DMVPN phase 3)

	// flags of resolution requests and replies, and of registrations
	nhrpFlagQ      = 0x8000 // requester is a router (resolution)
	nhrpFlagA      = 0x4000 // authoritative
	nhrpFlagD      = 0x2000 // destination is stable
	nhrpFlagU      = 0x1000 // unique (resolution); registration uses 0x8000
	nhrpFlagUReg   = 0x8000
	nhrpFlagS      = 0x0800 // source is stable
	nhrpFlagNAT    = 0x0002 // Cisco: sender is behind NAT
	nhrpCodeOK     = 0
	nhrpCodeDenied = 4 // administratively prohibited
	nhrpCodeNoBind = 12

	nhrpExtEnd         = 0
	nhrpExtResponder   = 3
	nhrpExtForward     = 4
	nhrpExtReverse     = 5
	nhrpExtAuth        = 7
	nhrpExtVendor      = 8
	nhrpExtNAT         = 9
	nhrpExtCompulsory  = 0x8000
	nhrpAuthPlaintext  = 1
	nhrpAuthMaxSecret  = 8
	nhrpHostPrefix     = 0xff // a CIE prefix length meaning "this address only"
	nhrpFixedLen       = 20
	nhrpMandatoryFixed = 8
)

// nhrpCIE is a client information entry.
type nhrpCIE struct {
	Code      uint8
	PrefixLen uint8 // 0xff: host
	MTU       uint16
	Holdtime  uint16
	NBMA      netip.Addr // client NBMA address (may be invalid)
	Proto     netip.Addr // client protocol address (may be invalid)
	Pref      uint8
}

// nhrpExt is an extension other than authentication and the end marker.
type nhrpExt struct {
	Type       uint16 // without the compulsory bit
	Compulsory bool
	Data       []byte
}

// nhrpPacket is a decoded NHRP packet.
type nhrpPacket struct {
	Type      uint8
	HopCount  uint8
	Flags     uint16
	RequestID uint32 // error and traffic indications: code << 16
	SrcNBMA   netip.Addr
	SrcProto  netip.Addr
	DstProto  netip.Addr
	CIEs      []nhrpCIE
	// Payload is what follows the mandatory part of an error or traffic indication:
	// the packet that caused it.
	Payload []byte
	Auth    []byte // cleartext secret, nil when absent
	HasAuth bool
	Exts    []nhrpExt
}

func nhrpAddr(a netip.Addr) []byte {
	if !a.IsValid() {
		return nil
	}
	b := a.As4()
	return b[:]
}

func addrLen(a netip.Addr) byte {
	if !a.IsValid() {
		return 0
	}
	return 4
}

func encodeCIEs(cies []nhrpCIE) []byte {
	var b []byte
	for _, c := range cies {
		b = append(b, c.Code, c.PrefixLen, 0, 0)
		b = binary.BigEndian.AppendUint16(b, c.MTU)
		b = binary.BigEndian.AppendUint16(b, c.Holdtime)
		b = append(b, addrLen(c.NBMA), 0, addrLen(c.Proto), c.Pref)
		b = append(b, nhrpAddr(c.NBMA)...)
		b = append(b, nhrpAddr(c.Proto)...)
	}
	return b
}

// decodeCIEs reads client information entries: a packet's, or an extension's.
func decodeCIEs(m []byte) ([]nhrpCIE, error) {
	var out []nhrpCIE
	take := func(n int) ([]byte, error) {
		if n > len(m) {
			return nil, errNHRPShort
		}
		v := m[:n]
		m = m[n:]
		return v, nil
	}
	addr := func(n int) (netip.Addr, error) {
		v, err := take(n)
		if err != nil || n == 0 {
			return netip.Addr{}, err
		}
		if n != 4 {
			return netip.Addr{}, fmt.Errorf("nhrp: address length %d", n)
		}
		a, _ := netip.AddrFromSlice(v)
		return a, nil
	}
	for len(m) > 0 {
		hdr, err := take(12)
		if err != nil {
			return nil, err
		}
		c := nhrpCIE{Code: hdr[0], PrefixLen: hdr[1], MTU: binary.BigEndian.Uint16(hdr[4:]), Holdtime: binary.BigEndian.Uint16(hdr[6:]), Pref: hdr[11]}
		if c.NBMA, err = addr(int(hdr[8] & 0x3f)); err != nil {
			return nil, err
		}
		if _, err = take(int(hdr[9] & 0x3f)); err != nil {
			return nil, err
		}
		if c.Proto, err = addr(int(hdr[10])); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// nhrpNextHop is a received packet made ready to be passed on.
func nhrpNextHop(raw []byte, hops uint8) []byte {
	b := append([]byte(nil), raw...)
	if len(b) >= nhrpFixedLen {
		b[9] = hops
		binary.BigEndian.PutUint16(b[12:], 0)
		binary.BigEndian.PutUint16(b[12:], ipChecksum(b[:binary.BigEndian.Uint16(b[10:])]))
	}
	return b
}

// encode builds the packet; the checksum and the lengths are computed here.
func (p *nhrpPacket) encode() []byte {
	b := make([]byte, nhrpFixedLen, 128)
	binary.BigEndian.PutUint16(b[0:], 1)      // afn: IPv4 NBMA
	binary.BigEndian.PutUint16(b[2:], 0x0800) // protocol: IPv4
	b[9] = p.HopCount
	b[16] = 1 // version
	b[17] = p.Type
	b[18] = addrLen(p.SrcNBMA) // type/length, E.164 bit clear
	b[19] = 0
	b = append(b, addrLen(p.SrcProto), addrLen(p.DstProto))
	b = binary.BigEndian.AppendUint16(b, p.Flags)
	b = binary.BigEndian.AppendUint32(b, p.RequestID)
	b = append(b, nhrpAddr(p.SrcNBMA)...)
	b = append(b, nhrpAddr(p.SrcProto)...)
	b = append(b, nhrpAddr(p.DstProto)...)
	b = append(b, encodeCIEs(p.CIEs)...)
	b = append(b, p.Payload...)
	if p.HasAuth || len(p.Exts) > 0 {
		binary.BigEndian.PutUint16(b[14:], uint16(len(b)))
		ext := func(t uint16, data []byte) {
			b = binary.BigEndian.AppendUint16(b, t)
			b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
			b = append(b, data...)
		}
		if p.HasAuth {
			ext(nhrpExtAuth|nhrpExtCompulsory, append(binary.BigEndian.AppendUint32(nil, nhrpAuthPlaintext), p.Auth...))
		}
		for _, e := range p.Exts {
			t := e.Type
			if e.Compulsory {
				t |= nhrpExtCompulsory
			}
			ext(t, e.Data)
		}
		ext(nhrpExtEnd|nhrpExtCompulsory, nil)
	}
	binary.BigEndian.PutUint16(b[10:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[12:], ipChecksum(b))
	return b
}

var errNHRPShort = errors.New("nhrp: truncated packet")

// decodeNHRP parses an NHRP packet as it arrives from the GRE device.
func decodeNHRP(b []byte) (p *nhrpPacket, err error) {
	defer recoverInput("nhrp", &err)
	if len(b) < nhrpFixedLen+nhrpMandatoryFixed {
		return nil, errNHRPShort
	}
	if afn, pro := binary.BigEndian.Uint16(b[0:]), binary.BigEndian.Uint16(b[2:]); afn != 1 || pro != 0x0800 {
		return nil, fmt.Errorf("nhrp: address family %d, protocol %#04x: only IPv4 over IPv4 is supported", afn, pro)
	}
	if b[16] != 1 {
		return nil, fmt.Errorf("nhrp: version %d", b[16])
	}
	size := int(binary.BigEndian.Uint16(b[10:]))
	if size < nhrpFixedLen+nhrpMandatoryFixed || size > len(b) {
		return nil, errNHRPShort
	}
	b = b[:size]
	if ipChecksum(b) != 0 {
		return nil, errors.New("nhrp: bad checksum")
	}
	p = &nhrpPacket{HopCount: b[9], Type: b[17]}
	shtl, sstl := int(b[18]&0x3f), int(b[19]&0x3f)
	extOff := int(binary.BigEndian.Uint16(b[14:]))
	end := len(b)
	if extOff != 0 {
		if extOff < nhrpFixedLen+nhrpMandatoryFixed || extOff > len(b) {
			return nil, errors.New("nhrp: bad extension offset")
		}
		end = extOff
	}
	m := b[nhrpFixedLen:end]
	spl, dpl := int(m[0]), int(m[1])
	p.Flags = binary.BigEndian.Uint16(m[2:])
	p.RequestID = binary.BigEndian.Uint32(m[4:])
	m = m[nhrpMandatoryFixed:]
	take := func(n int) ([]byte, error) {
		if n > len(m) {
			return nil, errNHRPShort
		}
		v := m[:n]
		m = m[n:]
		return v, nil
	}
	addr := func(n int) (netip.Addr, error) {
		v, err := take(n)
		if err != nil || n == 0 {
			return netip.Addr{}, err
		}
		if n != 4 {
			return netip.Addr{}, fmt.Errorf("nhrp: address length %d", n)
		}
		a, _ := netip.AddrFromSlice(v)
		return a, nil
	}
	if p.SrcNBMA, err = addr(shtl); err != nil {
		return nil, err
	}
	if _, err = take(sstl); err != nil {
		return nil, err
	}
	if p.SrcProto, err = addr(spl); err != nil {
		return nil, err
	}
	if p.DstProto, err = addr(dpl); err != nil {
		return nil, err
	}
	switch p.Type {
	case nhrpErrorIndication, nhrpTrafficIndication:
		p.Payload = append([]byte(nil), m...)
	default:
		if p.CIEs, err = decodeCIEs(m); err != nil {
			return nil, err
		}
	}
	if extOff == 0 {
		return p, nil
	}
	e := b[extOff:]
	for len(e) >= 4 {
		t, l := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
		if 4+l > len(e) {
			return nil, errNHRPShort
		}
		data := e[4 : 4+l]
		e = e[4+l:]
		typ := t &^ nhrpExtCompulsory
		switch typ {
		case nhrpExtEnd:
			return p, nil
		case nhrpExtAuth:
			if l < 4 {
				return nil, errors.New("nhrp: short authentication extension")
			}
			p.HasAuth = true
			if binary.BigEndian.Uint32(data) == nhrpAuthPlaintext {
				p.Auth = append([]byte{}, data[4:]...)
			}
		default:
			p.Exts = append(p.Exts, nhrpExt{Type: typ, Compulsory: t&nhrpExtCompulsory != 0, Data: append([]byte(nil), data...)})
		}
	}
	return p, nil
}

// nhrpTypeName names a packet type for logs and statistics.
func nhrpTypeName(t uint8) string {
	switch t {
	case nhrpResolutionRequest:
		return "resolution request"
	case nhrpResolutionReply:
		return "resolution reply"
	case nhrpRegistrationRequest:
		return "registration request"
	case nhrpRegistrationReply:
		return "registration reply"
	case nhrpPurgeRequest:
		return "purge request"
	case nhrpPurgeReply:
		return "purge reply"
	case nhrpErrorIndication:
		return "error indication"
	case nhrpTrafficIndication:
		return "traffic indication"
	}
	return fmt.Sprintf("type %d", t)
}
