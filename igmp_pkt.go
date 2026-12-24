package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// IGMP message formats (RFC 3376, RFC 2236) for the router side of IGMPv2/v3.

const (
	igmpQuery    = 0x11
	igmpReportV1 = 0x12
	igmpReportV2 = 0x16
	igmpLeave    = 0x17
	igmpReportV3 = 0x22

	// v3 group record types
	igmpIsInclude = 1
	igmpIsExclude = 2
	igmpToInclude = 3
	igmpToExclude = 4
	igmpAllowNew  = 5
	igmpBlockOld  = 6
	igmpProto     = 2
)

var (
	allHostsGroup    = netip.MustParseAddr("224.0.0.1")
	allRoutersGroup  = netip.MustParseAddr("224.0.0.2")
	igmpV3ReportDest = netip.MustParseAddr("224.0.0.22")
)

var errIGMP = errors.New("bad IGMP message")

type igmpRecord struct {
	Type    byte
	Group   netip.Addr
	Sources []netip.Addr
}

// igmpMsg is a decoded IGMP message. Version is 1, 2 or 3 for queries and reports.
type igmpMsg struct {
	Type    byte
	MaxResp byte // v1/v2: tenths of a second; v3: encoded (see igmpMaxRespTime)
	Group   netip.Addr
	// v3 query fields
	Suppress bool
	QRV      byte
	QQIC     byte
	Sources  []netip.Addr
	V3       bool
	// v3 report
	Records []igmpRecord
}

func igmpWrap(b []byte) []byte {
	binary.BigEndian.PutUint16(b[2:], 0)
	binary.BigEndian.PutUint16(b[2:], ipChecksum(b))
	return b
}

// encodeIGMPQuery builds a general (group invalid/zero) or group-specific query.
// With v3 it carries the robustness variable and query interval.
func encodeIGMPQuery(group netip.Addr, maxRespTenths int, v3 bool, qrv byte, qqic byte, sources []netip.Addr) []byte {
	g := group
	if !g.IsValid() {
		g = netip.IPv4Unspecified()
	}
	x := g.As4()
	b := []byte{igmpQuery, byte(maxRespTenths), 0, 0, x[0], x[1], x[2], x[3]}
	if v3 {
		b[1] = igmpFloatCode(maxRespTenths)
		b = append(b, qrv&15, qqic) // bit 3 is the S flag
		b = binary.BigEndian.AppendUint16(b, uint16(len(sources)))
		for _, s := range sources {
			a := s.As4()
			b = append(b, a[:]...)
		}
	}
	return igmpWrap(b)
}

func encodeIGMPReportV2(group netip.Addr) []byte {
	x := group.As4()
	return igmpWrap([]byte{igmpReportV2, 0, 0, 0, x[0], x[1], x[2], x[3]})
}

func encodeIGMPLeave(group netip.Addr) []byte {
	x := group.As4()
	return igmpWrap([]byte{igmpLeave, 0, 0, 0, x[0], x[1], x[2], x[3]})
}

func encodeIGMPReportV3(recs []igmpRecord) []byte {
	b := []byte{igmpReportV3, 0, 0, 0, 0, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(recs)))
	for _, r := range recs {
		g := r.Group.As4()
		b = append(b, r.Type, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.Sources)))
		b = append(b, g[:]...)
		for _, s := range r.Sources {
			a := s.As4()
			b = append(b, a[:]...)
		}
	}
	return igmpWrap(b)
}

// igmpMaxRespTime decodes a v3 Max Resp Code to tenths of a second.
func igmpMaxRespTime(code byte) int {
	if code < 128 {
		return int(code)
	}
	exp, mant := int(code>>4)&7, int(code&15)
	return (mant | 0x10) << (exp + 3)
}

// igmpFloatCode is the inverse: the Max Resp Code or QQIC for a value, rounded down.
func igmpFloatCode(v int) byte {
	if v < 128 {
		return byte(max(v, 0))
	}
	for exp := 0; exp < 8; exp++ {
		if m := v >> (exp + 3); m < 32 {
			return byte(0x80 | exp<<4 | m&15)
		}
	}
	return 0xff
}

func parseIGMP(b []byte) (_ *igmpMsg, err error) {
	defer recoverInput("igmp packet", &err)
	if len(b) < 8 || ipChecksum(b) != 0 {
		return nil, errIGMP
	}
	m := &igmpMsg{Type: b[0], MaxResp: b[1]}
	switch b[0] {
	case igmpQuery:
		m.Group = addr4(b[4:8])
		if len(b) >= 12 {
			m.V3 = true
			m.Suppress, m.QRV, m.QQIC = b[8]&8 != 0, b[8]&7, b[9]
			n := int(binary.BigEndian.Uint16(b[10:]))
			r := b[12:]
			if len(r) < 4*n {
				return nil, errIGMP
			}
			for i := 0; i < n; i++ {
				m.Sources = append(m.Sources, addr4(r[4*i:]))
			}
		}
	case igmpReportV1, igmpReportV2, igmpLeave:
		m.Group = addr4(b[4:8])
	case igmpReportV3:
		n := int(binary.BigEndian.Uint16(b[6:]))
		r := b[8:]
		for i := 0; i < n; i++ {
			if len(r) < 8 {
				return nil, errIGMP
			}
			rec := igmpRecord{Type: r[0], Group: addr4(r[4:8])}
			ns, aux := int(binary.BigEndian.Uint16(r[2:])), int(r[1])*4
			if len(r) < 8+4*ns+aux {
				return nil, errIGMP
			}
			for j := 0; j < ns; j++ {
				rec.Sources = append(rec.Sources, addr4(r[8+4*j:]))
			}
			r = r[8+4*ns+aux:]
			m.Records = append(m.Records, rec)
		}
	default:
		return nil, errIGMP
	}
	return m, nil
}
