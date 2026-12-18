package main

// NetFlow version 9 (RFC 3954) and IPFIX (RFC 7011) export packets: templates
// and data records, and a decoder that tests and the lab collector use.
// Portable and free of I/O.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// flowRec is one unidirectional flow, ready to be encoded.
type flowRec struct {
	Src, Dst     netip.Addr
	Proto        uint8
	SPort, DPort uint16
	In, Out      uint32 // ifIndex; 0 when unknown
	Bytes, Pkts  uint64
	First, Last  time.Time
	Egress       bool // flowDirection 1: seen by an output monitor
}

// flowTemplate is a record's layout on the wire.
type flowTemplate struct {
	id     uint16
	fields []flowField
}

func newFlowTemplate(id uint16, r FlowRecord) flowTemplate {
	t := flowTemplate{id: id}
	for _, f := range r.fields() {
		t.fields = append(t.fields, flowFields[f])
	}
	return t
}

func (t flowTemplate) recLen() int {
	n := 0
	for _, f := range t.fields {
		n += int(f.length)
	}
	return n
}

// appendTemplate writes one template record (both protocols use this layout).
func (t flowTemplate) appendTemplate(b []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, t.id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(t.fields)))
	for _, f := range t.fields {
		b = binary.BigEndian.AppendUint16(b, f.ie)
		b = binary.BigEndian.AppendUint16(b, f.length)
	}
	return b
}

// appendData writes one data record. boot is the exporter's start, for the
// sys-uptime timestamps.
func (t flowTemplate) appendData(b []byte, r flowRec, boot time.Time) []byte {
	be := binary.BigEndian
	for _, f := range t.fields {
		switch f.ie {
		case 8, 12, 27, 28:
			a := r.Src
			if f.ie == 12 || f.ie == 28 {
				a = r.Dst
			}
			if f.length == 4 {
				x := a.Unmap().As4()
				b = append(b, x[:]...)
			} else {
				x := a.As16()
				b = append(b, x[:]...)
			}
		case 4:
			b = append(b, r.Proto)
		case 7:
			b = be.AppendUint16(b, r.SPort)
		case 11:
			b = be.AppendUint16(b, r.DPort)
		case 10:
			b = be.AppendUint32(b, r.In)
		case 14:
			b = be.AppendUint32(b, r.Out)
		case 61:
			if r.Egress {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		case 1:
			b = be.AppendUint64(b, r.Bytes)
		case 2:
			b = be.AppendUint64(b, r.Pkts)
		case 22, 21:
			ts := r.First
			if f.ie == 21 {
				ts = r.Last
			}
			b = be.AppendUint32(b, uint32(max(ts.Sub(boot).Milliseconds(), 0)))
		case 152, 153:
			ts := r.First
			if f.ie == 153 {
				ts = r.Last
			}
			b = be.AppendUint64(b, uint64(max(ts.UnixMilli(), 0)))
		default:
			b = append(b, make([]byte, f.length)...)
		}
	}
	return b
}

// flowPacket assembles one export packet.
type flowPacket struct {
	ipfix    bool
	domain   uint32 // source ID (v9) or observation domain (IPFIX)
	seq      uint32 // v9: packets sent before; IPFIX: data records sent before
	boot     time.Time
	now      time.Time
	sets     []byte
	records  int // v9 header count: template and data records
	dataRecs int
}

func (p *flowPacket) addTemplates(ts []flowTemplate) {
	if len(ts) == 0 {
		return
	}
	set := make([]byte, 4)
	for _, t := range ts {
		set = t.appendTemplate(set)
		p.records++
	}
	id := uint16(0)
	if p.ipfix {
		id = 2
	}
	binary.BigEndian.PutUint16(set, id)
	binary.BigEndian.PutUint16(set[2:], uint16(len(set)))
	p.sets = append(p.sets, set...)
}

func (p *flowPacket) addData(t flowTemplate, recs []flowRec) {
	if len(recs) == 0 {
		return
	}
	set := make([]byte, 4)
	for _, r := range recs {
		set = t.appendData(set, r, p.boot)
		p.records++
		p.dataRecs++
	}
	for len(set)%4 != 0 {
		set = append(set, 0)
	}
	binary.BigEndian.PutUint16(set, t.id)
	binary.BigEndian.PutUint16(set[2:], uint16(len(set)))
	p.sets = append(p.sets, set...)
}

func (p *flowPacket) bytes() []byte {
	be := binary.BigEndian
	var h []byte
	if p.ipfix {
		h = be.AppendUint16(h, 10)
		h = be.AppendUint16(h, uint16(16+len(p.sets)))
		h = be.AppendUint32(h, uint32(p.now.Unix()))
		h = be.AppendUint32(h, p.seq)
		h = be.AppendUint32(h, p.domain)
	} else {
		h = be.AppendUint16(h, 9)
		h = be.AppendUint16(h, uint16(p.records))
		h = be.AppendUint32(h, uint32(max(p.now.Sub(p.boot).Milliseconds(), 0)))
		h = be.AppendUint32(h, uint32(p.now.Unix()))
		h = be.AppendUint32(h, p.seq)
		h = be.AppendUint32(h, p.domain)
	}
	return append(h, p.sets...)
}

// ---------------------------------------------------------------- decoding

// flowDecoded is a decoded export packet: its header and data records as field
// values by information element.
type flowDecoded struct {
	Version uint16
	Seq     uint32
	Domain  uint32
	Records []map[uint16][]byte
}

// flowCollector decodes packets, remembering templates as a collector does.
type flowCollector struct {
	templates map[uint32][]flowField // domain<<16 | template ID
}

func (c *flowCollector) decode(b []byte) (d flowDecoded, err error) {
	defer recoverInput("flow export packet", &err)
	if c.templates == nil {
		c.templates = map[uint32][]flowField{}
	}
	be := binary.BigEndian
	if len(b) < 16 {
		return d, errors.New("flow: short packet")
	}
	d.Version = be.Uint16(b)
	var body []byte
	switch d.Version {
	case 9:
		if len(b) < 20 {
			return d, errors.New("flow: short v9 header")
		}
		d.Seq, d.Domain, body = be.Uint32(b[12:]), be.Uint32(b[16:]), b[20:]
	case 10:
		n := int(be.Uint16(b[2:]))
		if n < 16 || n > len(b) {
			return d, errors.New("flow: bad IPFIX length")
		}
		d.Seq, d.Domain, body = be.Uint32(b[8:]), be.Uint32(b[12:]), b[16:n]
	default:
		return d, fmt.Errorf("flow: version %d", d.Version)
	}
	for len(body) >= 4 {
		id, n := be.Uint16(body), int(be.Uint16(body[2:]))
		if n < 4 || n > len(body) {
			return d, errors.New("flow: bad set length")
		}
		set := body[4:n]
		body = body[n:]
		switch {
		case id == 0 && d.Version == 9 || id == 2 && d.Version == 10:
			for len(set) >= 4 {
				tid, cnt := be.Uint16(set), int(be.Uint16(set[2:]))
				set = set[4:]
				if len(set) < 4*cnt {
					return d, errors.New("flow: short template")
				}
				var fs []flowField
				for i := 0; i < cnt; i++ {
					ie, l := be.Uint16(set[4*i:]), be.Uint16(set[4*i+2:])
					if ie&0x8000 != 0 || l == 0xffff {
						return d, errors.New("flow: enterprise or variable-length fields are not supported")
					}
					fs = append(fs, flowField{ie: ie, length: l})
				}
				set = set[4*cnt:]
				c.templates[d.Domain<<16|uint32(tid)] = fs
			}
		case id >= 256:
			fs, ok := c.templates[d.Domain<<16|uint32(id)]
			if !ok {
				continue // data before its template: dropped, as collectors do
			}
			rl := 0
			for _, f := range fs {
				rl += int(f.length)
			}
			for rl > 0 && len(set) >= rl {
				rec := map[uint16][]byte{}
				off := 0
				for _, f := range fs {
					rec[f.ie] = set[off : off+int(f.length)]
					off += int(f.length)
				}
				d.Records = append(d.Records, rec)
				set = set[rl:]
			}
		}
	}
	return d, nil
}

// flowRecString formats a decoded record (lab collector and tests).
func flowRecString(r map[uint16][]byte) string {
	be := binary.BigEndian
	addr := func(ie4, ie6 uint16) string {
		if v, ok := r[ie4]; ok && len(v) == 4 {
			return netip.AddrFrom4([4]byte(v)).String()
		}
		if v, ok := r[ie6]; ok && len(v) == 16 {
			return netip.AddrFrom16([16]byte(v)).String()
		}
		return "-"
	}
	num := func(ie uint16) uint64 {
		var n uint64
		for _, c := range r[ie] {
			n = n<<8 | uint64(c)
		}
		return n
	}
	_ = be
	return fmt.Sprintf("src=%s dst=%s proto=%d sport=%d dport=%d in=%d out=%d bytes=%d packets=%d dir=%d",
		addr(8, 27), addr(12, 28), num(4), num(7), num(11), num(10), num(14), num(1), num(2), num(61))
}
