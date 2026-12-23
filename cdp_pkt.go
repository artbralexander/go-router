package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Cisco Discovery Protocol: message codec. No build tags: tested everywhere.

const (
	cdpDeviceID   = 0x0001
	cdpAddresses  = 0x0002
	cdpPortID     = 0x0003
	cdpCaps       = 0x0004
	cdpVersion    = 0x0005
	cdpPlatform   = 0x0006
	cdpVTPDomain  = 0x0009
	cdpNativeVLAN = 0x000a
	cdpDuplex     = 0x000b
	cdpVoiceReply = 0x000e // the VLAN a telephone uses
	cdpVoiceQuery = 0x000f // a telephone asks for it
	cdpPower      = 0x0010
	cdpMgmtAddr   = 0x0016

	cdpCapRouter   = 0x01
	cdpCapTBridge  = 0x02
	cdpCapSRBridge = 0x04
	cdpCapSwitch   = 0x08
	cdpCapHost     = 0x10
	cdpCapIGMP     = 0x20
	cdpCapRepeater = 0x40
	cdpCapPhone    = 0x80

	// voice VLAN values besides VLAN IDs
	cdpVoicePriority = 0    // priority tagged (dot1p)
	cdpVoiceUntagged = 4095 // no tag

	cdpMaxAddrs = 64
)

// CDPMsg is one CDP message.
type CDPMsg struct {
	Version    byte
	TTL        byte
	DeviceID   string
	PortID     string
	Addrs      []netip.Addr
	MgmtAddrs  []netip.Addr
	Caps       uint32
	SoftVer    string
	Platform   string
	VTPDomain  string
	HasNative  bool
	NativeVLAN int
	Duplex     string // half, full or empty
	HasVoice   bool
	VoiceVLAN  int
	VoiceQuery bool
	PowerMW    int // what the neighbor draws, milliwatts
}

func cdpAddrList(l []netip.Addr) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(l)))
	for _, a := range l {
		if a.Is4() {
			b = append(b, 1, 1, 0xcc, 0, 4)
		} else {
			b = append(b, 2, 8, 0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd, 0, 16)
		}
		b = append(b, a.AsSlice()...)
	}
	return b
}

// Encode builds the message with its checksum.
func (m *CDPMsg) Encode() []byte {
	b := []byte{m.Version, m.TTL, 0, 0}
	b = snapTLV(b, cdpDeviceID, []byte(trimTo(m.DeviceID, 255)))
	if len(m.Addrs) > 0 {
		b = snapTLV(b, cdpAddresses, cdpAddrList(m.Addrs))
	}
	b = snapTLV(b, cdpPortID, []byte(trimTo(m.PortID, 255)))
	b = snapTLV(b, cdpCaps, binary.BigEndian.AppendUint32(nil, m.Caps))
	if m.Platform != "" {
		b = snapTLV(b, cdpPlatform, []byte(trimTo(m.Platform, 255)))
	}
	if m.Version >= 2 {
		if m.VTPDomain != "" {
			b = snapTLV(b, cdpVTPDomain, []byte(trimTo(m.VTPDomain, 32)))
		}
		if m.HasNative {
			b = snapTLV(b, cdpNativeVLAN, binary.BigEndian.AppendUint16(nil, uint16(m.NativeVLAN)))
		}
		if m.Duplex != "" {
			b = snapTLV(b, cdpDuplex, []byte{byte(b2i(m.Duplex == "full"))})
		}
		if m.HasVoice {
			b = snapTLV(b, cdpVoiceReply, []byte{1, byte(m.VoiceVLAN >> 8), byte(m.VoiceVLAN)})
		}
		if m.VoiceQuery {
			b = snapTLV(b, cdpVoiceQuery, []byte{1, 0, 0})
		}
		if len(m.MgmtAddrs) > 0 {
			b = snapTLV(b, cdpMgmtAddr, cdpAddrList(m.MgmtAddrs))
		}
	}
	// the version is last and makes the length even: see snapSum
	soft := []byte(trimTo(m.SoftVer, 1000))
	if (len(b)+4+len(soft))%2 == 1 {
		soft = append(soft, '\n')
	}
	b = snapTLV(b, cdpVersion, soft)
	binary.BigEndian.PutUint16(b[2:], snapSum(b, sumInternet))
	return b
}

func parseCDPAddrs(v []byte) ([]netip.Addr, error) {
	bad := fmt.Errorf("cdp: bad address list")
	if len(v) < 4 {
		return nil, bad
	}
	n := binary.BigEndian.Uint32(v)
	v = v[4:]
	var out []netip.Addr
	for ; n > 0 && len(v) > 0; n-- {
		if len(v) < 2 || len(v) < 2+int(v[1])+2 {
			return nil, bad
		}
		pt, proto := v[0], v[2:2+int(v[1])]
		v = v[2+len(proto):]
		al := int(binary.BigEndian.Uint16(v))
		if v = v[2:]; al > len(v) {
			return nil, bad
		}
		a := v[:al]
		v = v[al:]
		v4 := pt == 1 && string(proto) == "\xcc" && al == 4
		v6 := pt == 2 && string(proto) == "\xaa\xaa\x03\x00\x00\x00\x86\xdd" && al == 16
		if ip, ok := netip.AddrFromSlice(a); ok && (v4 || v6) && len(out) < cdpMaxAddrs {
			out = append(out, ip)
		}
	}
	return out, nil
}

// ParseCDP decodes a message. Unknown TLVs, and known ones with an unexpected length, are
// skipped; a message without a device ID or with a wrong checksum is refused.
func ParseCDP(b []byte) (_ *CDPMsg, err error) {
	defer recoverInput("cdp message", &err)
	if len(b) < 4 {
		return nil, fmt.Errorf("cdp: message of %d octets", len(b))
	}
	if b[0] != 1 && b[0] != 2 {
		return nil, fmt.Errorf("cdp: version %d", b[0])
	}
	if !snapSumOK(b, sumInternet, sumCisco, sumLowOctet) {
		return nil, fmt.Errorf("cdp: wrong checksum")
	}
	m := &CDPMsg{Version: b[0], TTL: b[1]}
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return nil, fmt.Errorf("cdp: truncated")
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return nil, fmt.Errorf("cdp: TLV %d has length %d", typ, n)
		}
		v := b[4:n]
		b = b[n:]
		switch typ {
		case cdpDeviceID:
			m.DeviceID = wireText(v)
		case cdpPortID:
			m.PortID = wireText(v)
		case cdpVersion:
			m.SoftVer = wireText(v)
		case cdpPlatform:
			m.Platform = wireText(v)
		case cdpVTPDomain:
			m.VTPDomain = wireText(v)
		case cdpAddresses, cdpMgmtAddr:
			l, err := parseCDPAddrs(v)
			if err != nil {
				return nil, err
			}
			if typ == cdpAddresses {
				m.Addrs = l
			} else {
				m.MgmtAddrs = l
			}
		case cdpCaps:
			if len(v) == 4 {
				m.Caps = binary.BigEndian.Uint32(v)
			}
		case cdpNativeVLAN:
			if len(v) == 2 {
				m.HasNative, m.NativeVLAN = true, int(binary.BigEndian.Uint16(v))
			}
		case cdpDuplex:
			if len(v) == 1 {
				m.Duplex = "half"
				if v[0] != 0 {
					m.Duplex = "full"
				}
			}
		case cdpVoiceReply:
			if len(v) == 3 {
				m.HasVoice, m.VoiceVLAN = true, int(binary.BigEndian.Uint16(v[1:]))
			}
		case cdpVoiceQuery:
			m.VoiceQuery = true
		case cdpPower:
			if len(v) >= 2 {
				m.PowerMW = int(binary.BigEndian.Uint16(v))
			}
		}
	}
	if m.DeviceID == "" {
		return nil, fmt.Errorf("cdp: no device ID")
	}
	return m, nil
}

var cdpCapNames = []struct {
	bit          uint32
	letter, name string
}{{cdpCapRouter, "R", "Router"}, {cdpCapTBridge, "T", "Trans-Bridge"}, {cdpCapSRBridge, "B", "Source-Route-Bridge"},
	{cdpCapSwitch, "S", "Switch"}, {cdpCapHost, "H", "Host"}, {cdpCapIGMP, "I", "IGMP"}, {cdpCapRepeater, "r", "Repeater"}, {cdpCapPhone, "P", "Phone"}}
