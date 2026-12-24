package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// MLD message formats (RFC 2710, RFC 3810): ICMPv6 with the contents of IGMP. Decoded
// messages use the IGMP types, so that pim_igmp.go serves both protocols: an MLDv1
// report counts as IGMPv2, an MLDv2 one as IGMPv3. The checksum is the kernel's work.

const (
	icmp6MLDQuery    = 130
	icmp6MLDReport   = 131
	icmp6MLDDone     = 132
	icmp6MLDReportV2 = 143
)

var (
	allNodesGroup6    = netip.MustParseAddr("ff02::1")
	allRoutersGroup6  = netip.MustParseAddr("ff02::2")
	mldV2ReportDest   = netip.MustParseAddr("ff02::16")
	allPIMRouters6    = netip.MustParseAddr("ff02::d")
	errMLD            = errors.New("bad MLD message")
	mldRouterAlertHBH = []byte{0, 0, 5, 2, 0, 0, 1, 0} // hop-by-hop options: Router Alert for MLD
)

// mldFloatCode is the Maximum Response Code for a time in milliseconds, rounded down.
func mldFloatCode(ms int) uint16 {
	if ms < 32768 {
		return uint16(max(ms, 0))
	}
	for exp := 0; exp < 8; exp++ {
		if m := ms >> (exp + 3); m < 8192 {
			return uint16(0x8000 | exp<<12 | m&0xfff)
		}
	}
	return 0xffff
}

// encodeMLDQuery builds a general (group invalid) or specific query.
func encodeMLDQuery(group netip.Addr, resp time.Duration, v2 bool, qrv, qqic byte, sources []netip.Addr) []byte {
	b := make([]byte, 24, 28+16*len(sources))
	b[0] = icmp6MLDQuery
	binary.BigEndian.PutUint16(b[4:], mldFloatCode(int(resp/time.Millisecond)))
	if group.IsValid() {
		copy(b[8:], group.AsSlice())
	}
	if v2 {
		b = append(b, qrv&15, qqic)
		b = binary.BigEndian.AppendUint16(b, uint16(len(sources)))
		for _, s := range sources {
			b = append(b, s.AsSlice()...)
		}
	}
	return b
}

// encodeMLDReport builds an MLDv1 report, or a done message.
func encodeMLDReport(typ byte, group netip.Addr) []byte {
	return append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, group.AsSlice()...)
}

func encodeMLDReportV2(recs []igmpRecord) []byte {
	b := binary.BigEndian.AppendUint16([]byte{icmp6MLDReportV2, 0, 0, 0, 0, 0}, uint16(len(recs)))
	for _, r := range recs {
		b = binary.BigEndian.AppendUint16(append(b, r.Type, 0), uint16(len(r.Sources)))
		b = append(b, r.Group.AsSlice()...)
		for _, s := range r.Sources {
			b = append(b, s.AsSlice()...)
		}
	}
	return b
}

func parseMLD(b []byte) (_ *igmpMsg, err error) {
	defer recoverInput("mld packet", &err)
	addr := func(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])) }
	if len(b) < 8 || b[0] != icmp6MLDReportV2 && len(b) < 24 {
		return nil, errMLD
	}
	m := &igmpMsg{}
	switch b[0] {
	case icmp6MLDQuery:
		m.Type, m.Group = igmpQuery, addr(b[8:])
		if len(b) >= 28 {
			m.V3 = true
			m.Suppress, m.QRV, m.QQIC = b[24]&8 != 0, b[24]&7, b[25]
			n, r := int(binary.BigEndian.Uint16(b[26:])), b[28:]
			if len(r) < 16*n {
				return nil, errMLD
			}
			for i := 0; i < n; i++ {
				m.Sources = append(m.Sources, addr(r[16*i:]))
			}
		}
	case icmp6MLDReport:
		m.Type, m.Group = igmpReportV2, addr(b[8:])
	case icmp6MLDDone:
		m.Type, m.Group = igmpLeave, addr(b[8:])
	case icmp6MLDReportV2:
		m.Type = igmpReportV3
		n, r := int(binary.BigEndian.Uint16(b[6:])), b[8:]
		for i := 0; i < n; i++ {
			if len(r) < 20 {
				return nil, errMLD
			}
			rec := igmpRecord{Type: r[0], Group: addr(r[4:])}
			ns, aux := int(binary.BigEndian.Uint16(r[2:])), int(r[1])*4
			if len(r) < 20+16*ns+aux {
				return nil, errMLD
			}
			for j := 0; j < ns; j++ {
				rec.Sources = append(rec.Sources, addr(r[20+16*j:]))
			}
			r = r[20+16*ns+aux:]
			m.Records = append(m.Records, rec)
		}
	default:
		return nil, errMLD
	}
	return m, nil
}
