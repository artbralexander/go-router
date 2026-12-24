package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// IEEE 802.1AB LLDP: frame format and TLV codec. No build tags: tested everywhere.

const (
	lldpEtherType = 0x88cc

	tlvEnd       = 0
	tlvChassisID = 1
	tlvPortID    = 2
	tlvTTL       = 3
	tlvPortDesc  = 4
	tlvSysName   = 5
	tlvSysDesc   = 6
	tlvSysCaps   = 7
	tlvMgmtAddr  = 8

	chassisSubMAC     = 4
	chassisSubNetAddr = 5
	chassisSubLocal   = 7
	portSubIfAlias    = 1
	portSubMAC        = 3
	portSubIfName     = 5
	portSubLocal      = 7

	capOther    = 0x0001
	capRepeater = 0x0002
	capBridge   = 0x0004
	capWLAN     = 0x0008
	capRouter   = 0x0010
	capPhone    = 0x0020
	capDOCSIS   = 0x0040
	capStation  = 0x0080
)

var lldpMulticast = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}

// LLDPDU is one decoded LLDP data unit.
type LLDPDU struct {
	ChassisSub  byte
	ChassisID   []byte
	PortSub     byte
	PortID      []byte
	TTL         uint16
	PortDesc    string
	SysName     string
	SysDesc     string
	Caps        uint16 // system capabilities
	CapsEnabled uint16
	MgmtAddr    netip.Addr
	MED         *LLDPMED // voice.go
}

func lldpTLV(b []byte, typ int, val []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(typ<<9|len(val)&0x1ff))
	return append(b, val...)
}

// Encode builds the LLDPDU (everything after the Ethernet header).
func (d *LLDPDU) Encode() []byte {
	var b []byte
	b = lldpTLV(b, tlvChassisID, append([]byte{d.ChassisSub}, d.ChassisID...))
	b = lldpTLV(b, tlvPortID, append([]byte{d.PortSub}, d.PortID...))
	b = lldpTLV(b, tlvTTL, binary.BigEndian.AppendUint16(nil, d.TTL))
	if d.PortDesc != "" {
		b = lldpTLV(b, tlvPortDesc, []byte(trimTo(d.PortDesc, 255)))
	}
	if d.SysName != "" {
		b = lldpTLV(b, tlvSysName, []byte(trimTo(d.SysName, 255)))
	}
	if d.SysDesc != "" {
		b = lldpTLV(b, tlvSysDesc, []byte(trimTo(d.SysDesc, 255)))
	}
	if d.Caps != 0 {
		v := binary.BigEndian.AppendUint16(nil, d.Caps)
		b = lldpTLV(b, tlvSysCaps, binary.BigEndian.AppendUint16(v, d.CapsEnabled))
	}
	if d.MgmtAddr.IsValid() {
		a := d.MgmtAddr.AsSlice()
		sub := byte(1) // IANA address family: 1 IPv4, 2 IPv6
		if d.MgmtAddr.Is6() {
			sub = 2
		}
		v := []byte{byte(1 + len(a)), sub}
		v = append(v, a...)
		v = append(v, 1, 0, 0, 0, 0, 0) // interface numbering: unknown(1), number 0, no OID
		b = lldpTLV(b, tlvMgmtAddr, v)
	}
	return lldpTLV(d.MED.encode(b), tlvEnd, nil)
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ParseLLDPDU decodes an LLDPDU. The first three TLVs must be chassis ID, port ID and TTL.
func ParseLLDPDU(b []byte) (_ *LLDPDU, err error) {
	defer recoverInput("lldp pdu", &err)
	d := &LLDPDU{}
	seen := 0
	for len(b) >= 2 {
		h := binary.BigEndian.Uint16(b)
		typ, n := int(h>>9), int(h&0x1ff)
		b = b[2:]
		if n > len(b) {
			return nil, fmt.Errorf("lldp: TLV %d longer than the frame", typ)
		}
		v := b[:n]
		b = b[n:]
		if seen < 3 && typ != seen+1 {
			return nil, fmt.Errorf("lldp: mandatory TLV %d missing (got %d)", seen+1, typ)
		}
		switch typ {
		case tlvEnd:
			if seen < 3 {
				return nil, fmt.Errorf("lldp: ends before the mandatory TLVs")
			}
			return d, nil
		case tlvChassisID:
			if n < 2 || n > 256 {
				return nil, fmt.Errorf("lldp: bad chassis ID length %d", n)
			}
			d.ChassisSub, d.ChassisID = v[0], append([]byte(nil), v[1:]...)
		case tlvPortID:
			if n < 2 || n > 256 {
				return nil, fmt.Errorf("lldp: bad port ID length %d", n)
			}
			d.PortSub, d.PortID = v[0], append([]byte(nil), v[1:]...)
		case tlvTTL:
			if n != 2 {
				return nil, fmt.Errorf("lldp: bad TTL length %d", n)
			}
			d.TTL = binary.BigEndian.Uint16(v)
		case tlvPortDesc:
			d.PortDesc = string(v)
		case tlvSysName:
			d.SysName = string(v)
		case tlvSysDesc:
			d.SysDesc = string(v)
		case tlvSysCaps:
			if n == 4 {
				d.Caps, d.CapsEnabled = binary.BigEndian.Uint16(v), binary.BigEndian.Uint16(v[2:])
			}
		case tlvOrg:
			d.MED = parseMED(d.MED, v)
		case tlvMgmtAddr:
			if n >= 2 && int(v[0]) >= 1 && 1+int(v[0]) <= n {
				al := int(v[0]) - 1
				a := v[2 : 2+al]
				if ip, ok := netip.AddrFromSlice(a); ok && !d.MgmtAddr.IsValid() && (al == 4 || al == 16) {
					d.MgmtAddr = ip
				}
			}
		}
		if seen < 3 {
			seen++
		}
	}
	if seen < 3 {
		return nil, fmt.Errorf("lldp: truncated")
	}
	return d, nil // no End TLV: tolerated
}

// EncodeFrame wraps an LLDPDU in an Ethernet frame from src.
func EncodeLLDPFrame(src net.HardwareAddr, pdu []byte) []byte {
	f := make([]byte, 0, 14+len(pdu))
	f = append(f, lldpMulticast...)
	f = append(f, src...)
	f = binary.BigEndian.AppendUint16(f, lldpEtherType)
	return append(f, pdu...)
}

// ChassisString renders a chassis or port ID by its subtype.
func idString(sub byte, id []byte, chassis bool) string {
	switch {
	case (chassis && sub == chassisSubMAC || !chassis && sub == portSubMAC) && len(id) == 6:
		return net.HardwareAddr(id).String()
	case chassis && sub == chassisSubNetAddr && len(id) >= 5:
		if ip, ok := netip.AddrFromSlice(id[1:]); ok {
			return ip.String()
		}
	}
	return string(id)
}

func capNames(caps uint16) []string {
	var out []string
	for _, c := range []struct {
		bit  uint16
		name string
	}{{capOther, "other"}, {capRepeater, "repeater"}, {capBridge, "bridge"}, {capWLAN, "wlan"}, {capRouter, "router"},
		{capPhone, "telephone"}, {capDOCSIS, "docsis"}, {capStation, "station"}} {
		if caps&c.bit != 0 {
			out = append(out, c.name)
		}
	}
	return out
}
