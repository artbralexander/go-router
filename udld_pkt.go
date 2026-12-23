package main

import (
	"encoding/binary"
	"fmt"
)

// UniDirectional Link Detection (RFC 5171): message codec. No build tags.

const (
	udldProbe = 1
	udldEcho  = 2
	udldFlush = 3

	udldFlagRT  = 0x01 // recommended timeout
	udldFlagRSY = 0x02 // resynchronize

	udldMaxEcho = 32
)

// UDLDID names a port of a device.
type UDLDID struct {
	Device string `json:"device"`
	Port   string `json:"port"`
}

// UDLDMsg is one UDLD message.
type UDLDMsg struct {
	Op       int
	Flags    byte
	ID       UDLDID
	HasEcho  bool
	Echo     []UDLDID // whom the sender hears on this link
	Interval int      // seconds between its probes
	Timeout  int      // seconds of its detection phase, 0: not told
	Name     string
	Seq      uint32
}

func (m *UDLDMsg) Encode() []byte {
	b := []byte{1<<5 | byte(m.Op), m.Flags, 0, 0}
	b = snapTLV(b, 1, []byte(trimTo(m.ID.Device, 255)))
	b = snapTLV(b, 2, []byte(trimTo(m.ID.Port, 255)))
	if m.HasEcho {
		v := binary.BigEndian.AppendUint32(nil, uint32(len(m.Echo)))
		for _, id := range m.Echo {
			for _, s := range []string{id.Device, id.Port} {
				s = trimTo(s, 255)
				v = binary.BigEndian.AppendUint16(v, uint16(len(s)))
				v = append(v, s...)
			}
		}
		b = snapTLV(b, 3, v)
	}
	b = snapTLV(b, 4, []byte{byte(m.Interval)})
	if m.Timeout > 0 {
		b = snapTLV(b, 5, []byte{byte(m.Timeout)})
	}
	b = snapTLV(b, 6, []byte(trimTo(m.Name, 255)))
	if m.Seq > 0 {
		b = snapTLV(b, 7, binary.BigEndian.AppendUint32(nil, m.Seq))
	}
	binary.BigEndian.PutUint16(b[2:], snapSum(b, sumLowOctet))
	return b
}

func ParseUDLD(b []byte) (_ *UDLDMsg, err error) {
	defer recoverInput("udld message", &err)
	if len(b) < 4 {
		return nil, fmt.Errorf("udld: message of %d octets", len(b))
	}
	if b[0]>>5 != 1 {
		return nil, fmt.Errorf("udld: version %d", b[0]>>5)
	}
	m := &UDLDMsg{Op: int(b[0] & 0x1f), Flags: b[1]}
	if m.Op < udldProbe || m.Op > udldFlush {
		return nil, fmt.Errorf("udld: opcode %d", m.Op)
	}
	if !snapSumOK(b, sumLowOctet, sumCisco) {
		return nil, fmt.Errorf("udld: wrong checksum")
	}
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return nil, fmt.Errorf("udld: truncated")
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return nil, fmt.Errorf("udld: TLV %d has length %d", typ, n)
		}
		v := b[4:n]
		b = b[n:]
		switch typ {
		case 1:
			m.ID.Device = string(v)
		case 2:
			m.ID.Port = string(v)
		case 3:
			if m.Echo, err = parseUDLDEcho(v); err != nil {
				return nil, err
			}
			m.HasEcho = true
		case 4:
			if len(v) == 1 {
				m.Interval = int(v[0])
			}
		case 5:
			if len(v) == 1 {
				m.Timeout = int(v[0])
			}
		case 6:
			m.Name = wireText(v)
		case 7:
			if len(v) == 4 {
				m.Seq = binary.BigEndian.Uint32(v)
			}
		}
	}
	if m.ID.Device == "" || m.ID.Port == "" {
		return nil, fmt.Errorf("udld: no device or port ID")
	}
	return m, nil
}

func parseUDLDEcho(v []byte) ([]UDLDID, error) {
	bad := fmt.Errorf("udld: bad echo list")
	if len(v) < 4 {
		return nil, bad
	}
	n := binary.BigEndian.Uint32(v)
	if v = v[4:]; uint64(n)*6 > uint64(len(v)) {
		return nil, bad
	}
	str := func() (string, bool) {
		if len(v) < 2 {
			return "", false
		}
		l := int(binary.BigEndian.Uint16(v))
		if l == 0 || l > len(v)-2 {
			return "", false
		}
		s := string(v[2 : 2+l])
		v = v[2+l:]
		return s, true
	}
	var out []UDLDID
	for range n {
		d, ok := str()
		p, ok2 := str()
		if !ok || !ok2 {
			return nil, bad
		}
		if len(out) < udldMaxEcho {
			out = append(out, UDLDID{d, p})
		}
	}
	return out, nil
}
