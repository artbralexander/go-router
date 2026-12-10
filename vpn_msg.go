package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// BGP/MPLS IP VPN encoding (RFC 4364, RFC 4659, RFC 8277): SAFI 128 NLRI are
// <label stack><route distinguisher><prefix>; the MP_REACH next hop carries an
// all-zero RD in front of the address.

const (
	famVPNv4 = afiSafi(1<<8 | 128)
	famVPNv6 = afiSafi(2<<8 | 128)

	mplsBOS          = 1      // bottom-of-stack bit in a 3-octet BGP label field
	labelWithdraw    = 0x8000 // RFC 8277 "compatibility" value (label field 0x800000)
	labelImplicitNul = 3
)

func isVPN(f afiSafi) bool { return f == famVPNv4 || f == famVPNv6 }

// vpnUnicast maps a VPN family to its unicast counterpart and back.
func vpnUnicast(f afiSafi) afiSafi {
	switch f {
	case famVPNv4:
		return famIPv4
	case famVPNv6:
		return famIPv6
	case famIPv4:
		return famVPNv4
	case famIPv6:
		return famVPNv6
	}
	return 0
}

// mplsLabelField encodes one label as the 3-octet BGP label field.
func mplsLabelField(label uint32, bos bool) []byte {
	v := label << 4
	if bos {
		v |= mplsBOS
	}
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

// labelsFromField decodes a stored label stack (3 octets per label).
func labelsFromField(b []byte) []uint32 {
	var out []uint32
	for ; len(b) >= 3; b = b[3:] {
		out = append(out, readLabel(b)>>4)
	}
	return out
}

func decodeVPNNLRI(fam afiSafi, b []byte, labels map[nlri][]byte) ([]nlri, error) {
	alen := 4
	if fam == famVPNv6 {
		alen = 16
	}
	var out []nlri
	for len(b) > 0 {
		bits := int(b[0])
		b = b[1:]
		// label stack: until the bottom-of-stack bit (a withdrawal may carry 0x800000 or 0)
		var stack []byte
		for {
			if len(b) < 3 || bits < 24 {
				return nil, fmt.Errorf("truncated VPN label")
			}
			f := b[:3]
			stack = append(stack, f...)
			b, bits = b[3:], bits-24
			v := readLabel(f)
			if v&mplsBOS != 0 || v == 0x800000 || v == 0 {
				break
			}
		}
		if bits < 64 || len(b) < 8 {
			return nil, fmt.Errorf("truncated route distinguisher")
		}
		var rd routeDist
		copy(rd[:], b[:8])
		b, bits = b[8:], bits-64
		if bits > alen*8 {
			return nil, fmt.Errorf("VPN prefix length %d", bits)
		}
		nb := (bits + 7) / 8
		if len(b) < nb {
			return nil, fmt.Errorf("truncated VPN prefix")
		}
		var a [16]byte
		copy(a[:], b[:nb])
		b = b[nb:]
		addr := netip.AddrFrom16(a)
		if alen == 4 {
			addr = netip.AddrFrom4([4]byte(a[:4]))
		}
		n := nlri{Fam: fam, RD: rd, Prefix: netip.PrefixFrom(addr, bits).Masked()}
		out = append(out, n)
		if labels != nil {
			labels[n] = stack
		}
	}
	return out, nil
}

// appendVPNNLRI encodes one VPN route; label is the stored label stack (nil
// for a withdrawal, which carries the RFC 8277 compatibility value).
func appendVPNNLRI(b []byte, n nlri, label []byte) []byte {
	if len(label) == 0 {
		label = []byte{0x80, 0, 0}
	}
	b = append(b, byte(len(label)*8+64+n.Prefix.Bits()))
	b = append(b, label...)
	b = append(b, n.RD[:]...)
	a := n.Prefix.Addr().AsSlice()
	return append(b, a[:(n.Prefix.Bits()+7)/8]...)
}

// parseRD parses a route distinguisher: ASN:NN (type 0, or type 2 for a
// 4-octet ASN) or A.B.C.D:NN (type 1).
func parseRD(s string) (routeDist, error) {
	var rd routeDist
	g, n, ok := strings.Cut(s, ":")
	if !ok {
		return rd, fmt.Errorf("bad route distinguisher %q (want ASN:NN or A.B.C.D:NN)", s)
	}
	if a, err := netip.ParseAddr(g); err == nil && a.Is4() {
		v, err := strconv.ParseUint(n, 10, 16)
		if err != nil {
			return rd, fmt.Errorf("bad route distinguisher %q", s)
		}
		return rdIP(a, uint16(v)), nil
	}
	asn, err1 := strconv.ParseUint(g, 10, 32)
	v, err2 := strconv.ParseUint(n, 10, 32)
	if err1 != nil || err2 != nil {
		return rd, fmt.Errorf("bad route distinguisher %q", s)
	}
	if asn > 0xffff {
		if v > 0xffff {
			return rd, fmt.Errorf("route distinguisher %q out of range", s)
		}
		rd[1] = 2
		binary.BigEndian.PutUint32(rd[2:6], uint32(asn))
		binary.BigEndian.PutUint16(rd[6:8], uint16(v))
		return rd, nil
	}
	binary.BigEndian.PutUint16(rd[2:4], uint16(asn))
	binary.BigEndian.PutUint32(rd[4:8], uint32(v))
	return rd, nil
}

// decodeVPNNextHop strips the zero RDs from a VPN MP_REACH next hop (12, 24 or
// 48 octets). IPv4-mapped IPv6 next hops (VPNv6 over IPv4) become IPv4.
func decodeVPNNextHop(nh []byte) (netip.Addr, netip.Addr) {
	var g, ll netip.Addr
	switch len(nh) {
	case 12:
		g = addr4(nh[8:12])
	case 24:
		g = netip.AddrFrom16([16]byte(nh[8:24])).Unmap()
	case 48:
		g = netip.AddrFrom16([16]byte(nh[8:24])).Unmap()
		ll = netip.AddrFrom16([16]byte(nh[32:48]))
	}
	return g, ll
}

// encodeVPNNextHop builds the VPN next hop for family fam.
func encodeVPNNextHop(fam afiSafi, nh, ll netip.Addr) []byte {
	out := make([]byte, 8)
	if fam == famVPNv6 && nh.Is4() {
		nh = netip.AddrFrom16(nh.As16()) // IPv4-mapped IPv6 (RFC 4659 4.3.2)
	}
	out = append(out, nh.AsSlice()...)
	if ll.IsValid() && fam == famVPNv6 {
		out = append(out, make([]byte, 8)...)
		out = append(out, ll.AsSlice()...)
	}
	return out
}
