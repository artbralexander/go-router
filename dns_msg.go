package main

// DNS message codec for the forwarder: a whole message parsed into sections, names
// in rdata decompressed (so records can be moved between messages), EDNS(0) taken
// out of the additional section, and messages packed again with name compression
// and truncation to the client's limit.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	dnsTypeNS     = 2
	dnsTypeCNAME  = 5
	dnsTypeSOA    = 6
	dnsTypeMX     = 15
	dnsTypeDNAME  = 39
	dnsTypeDS     = 43
	dnsTypeRRSIG  = 46
	dnsTypeNSEC3  = 50
	dnsTypeTSIG   = 250
	dnsTypeIXFR   = 251
	dnsTypeAXFR   = 252
	dnsTypeANY    = 255
	dnsClassIN    = 1
	dnsClassNONE  = 254
	dnsClassANY   = 255
	rcodeOK       = 0
	rcodeFormErr  = 1
	rcodeNotImp   = 4
	rcodeRefused  = 5
	rcodeNotAuth  = 9
	rcodeBadVers  = 16 // extended: needs EDNS
	dnsOpQuery    = 0
	dnsOpUpdate   = 5
	dnsEDNSSize   = 1232 // what the forwarder advertises and asks upstream with (DNS flag day 2020)
	dnsMaxUDPSize = 4096 // the most it sends a client over UDP

	// header flags (second and third byte as one big-endian word)
	dnsFlagQR = 1 << 15
	dnsFlagAA = 1 << 10
	dnsFlagTC = 1 << 9
	dnsFlagRD = 1 << 8
	dnsFlagRA = 1 << 7
	dnsFlagAD = 1 << 5
	dnsFlagCD = 1 << 4
)

var dnsTypeNames = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
	28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
	50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 99: "SPF", 250: "TSIG", 251: "IXFR",
	252: "AXFR", 255: "ANY", 257: "CAA"}

func dnsTypeString(t uint16) string {
	if s, ok := dnsTypeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var dnsRcodeNames = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
	6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS"}

func dnsRcodeString(r int) string {
	if s, ok := dnsRcodeNames[r]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(r)
}

// dnsRdataLayout describes the rdata of types that may carry compressed names
// (RFC 1035 and RFC 3597 section 4): n a name, s a character string, a digit that
// many fixed bytes. The names are expanded when a message is read.
var dnsRdataLayout = map[uint16]string{
	2: "n", 3: "n", 4: "n", 5: "n", 6: "nn44444", 7: "n", 8: "n", 9: "n", 12: "n", 14: "nn",
	15: "2n", 17: "nn", 18: "2n", 21: "2n", 26: "2nn", 33: "222n", 35: "22sssn", 36: "2n", 39: "n",
}

// dnsRR is one resource record. Name and the names in Data are uncompressed wire
// form, in the case they arrived in.
type dnsRR struct {
	Name  []byte
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

// dnsEDNS is the OPT pseudo-record (RFC 6891).
type dnsEDNS struct {
	Size     uint16
	ExtRcode uint8
	Version  uint8
	DO       bool
	Options  []byte
}

type dnsMsg struct {
	ID       uint16
	Flags    uint16 // QR opcode AA TC RD RA Z AD CD and the low four bits of the rcode
	QName    []byte
	QType    uint16
	QClass   uint16
	HasQ     bool
	Answer   []dnsRR
	Auth     []dnsRR
	Extra    []dnsRR
	EDNS     *dnsEDNS
	tsigSeen bool     // a TSIG record was the last additional record (kept in Extra)
	sec      secState // DNSSEC validation result (dns_dnssec.go)
	ede      uint16   // extended DNS error for the client (RFC 8914), 0: none
	why      string   // why the answer is insecure or bogus
}

func (m *dnsMsg) opcode() int { return int(m.Flags>>11) & 0xf }
func (m *dnsMsg) rcode() int {
	r := int(m.Flags & 0xf)
	if m.EDNS != nil {
		r |= int(m.EDNS.ExtRcode) << 4
	}
	return r
}
func (m *dnsMsg) setRcode(r int) {
	m.Flags = m.Flags&^0xf | uint16(r&0xf)
	if m.EDNS != nil {
		m.EDNS.ExtRcode = uint8(r >> 4)
	}
}
func (m *dnsMsg) flag(f uint16) bool { return m.Flags&f != 0 }
func (m *dnsMsg) setFlag(f uint16, on bool) {
	if on {
		m.Flags |= f
	} else {
		m.Flags &^= f
	}
}

// qkey is the question name for comparisons: lower case, no trailing dot.
func (m *dnsMsg) qkey() string { return nameKey(m.QName) }

// readWireName reads a possibly compressed name at off and returns it in
// uncompressed wire form, and the offset just past it in b.
func readWireName(b []byte, off int) ([]byte, int, error) {
	out := make([]byte, 0, 32)
	end, jumps := -1, 0
	for {
		if off >= len(b) {
			return nil, 0, errors.New("name out of range")
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return append(out, 0), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 64 {
				return nil, 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			jumps++
		case l&0xc0 != 0:
			return nil, 0, errors.New("unsupported label type")
		default:
			if off+1+l > len(b) {
				return nil, 0, errors.New("label out of range")
			}
			out = append(out, b[off:off+1+l]...)
			if len(out)+1 > 255 {
				return nil, 0, errors.New("name too long")
			}
			off += 1 + l
		}
	}
}

// nameKey is a wire name in lower case presentation form without the trailing
// dot ("" for the root). Dots and unusual bytes inside a label are escaped.
func nameKey(w []byte) string { return strings.ToLower(namePresent(w)) }

func namePresent(w []byte) string {
	var sb strings.Builder
	for i := 0; i < len(w) && w[i] != 0; {
		l := int(w[i])
		if i+1+l > len(w) {
			break
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for _, c := range w[i+1 : i+1+l] {
			switch {
			case c == '.' || c == '\\':
				sb.WriteByte('\\')
				sb.WriteByte(c)
			case c < 0x21 || c > 0x7e:
				fmt.Fprintf(&sb, "\\%03d", c)
			default:
				sb.WriteByte(c)
			}
		}
		i += 1 + l
	}
	return sb.String()
}

// nameWire turns a presentation name ("www.example.com", trailing dot optional,
// \. and \DDD escapes) into wire form.
func nameWire(s string) ([]byte, error) {
	s = strings.TrimSuffix(s, ".")
	out := []byte{}
	if s == "" {
		return []byte{0}, nil
	}
	var label []byte
	flush := func() error {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("bad label in %q", s)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
		label = label[:0]
		return nil
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+4 <= len(s) && isDigits(s[i+1:i+4]) {
				v, _ := strconv.Atoi(s[i+1 : i+4])
				if v > 255 {
					return nil, fmt.Errorf("bad escape in %q", s)
				}
				label = append(label, byte(v))
				i += 3
			} else if i+1 < len(s) {
				label = append(label, s[i+1])
				i++
			} else {
				return nil, fmt.Errorf("bad escape in %q", s)
			}
		case c == '.':
			if err := flush(); err != nil {
				return nil, err
			}
		default:
			label = append(label, c)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("name too long: %q", s)
	}
	return out, nil
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func mustNameWire(s string) []byte {
	w, err := nameWire(s)
	if err != nil {
		panic(err)
	}
	return w
}

// nameUnder reports whether name (a key) is zone or below it.
func nameUnder(name, zone string) bool {
	return zone == "" || name == zone || strings.HasSuffix(name, "."+zone)
}

// expandRdata rewrites rdata at b[off:off+n] with its names uncompressed.
func expandRdata(b []byte, off, n int, typ uint16) ([]byte, error) {
	layout, ok := dnsRdataLayout[typ]
	if !ok {
		return append([]byte(nil), b[off:off+n]...), nil
	}
	end := off + n
	out := make([]byte, 0, n+16)
	p := off
	for _, f := range layout {
		switch {
		case f == 'n':
			nm, next, err := readWireName(b[:end], p)
			if err != nil {
				return nil, err
			}
			out = append(out, nm...)
			p = next
		case f == 's':
			if p >= end || p+1+int(b[p]) > end {
				return nil, errors.New("bad character string")
			}
			out = append(out, b[p:p+1+int(b[p])]...)
			p += 1 + int(b[p])
		default:
			k := int(f - '0')
			if p+k > end {
				return nil, errors.New("short rdata")
			}
			out = append(out, b[p:p+k]...)
			p += k
		}
	}
	if p != end {
		return nil, errors.New("rdata length mismatch")
	}
	return out, nil
}

// parseDNSMsg reads a whole message. A message with more than one question, or
// with more than one OPT record, is an error.
func parseDNSMsg(b []byte) (_ *dnsMsg, err error) {
	defer recoverInput("dns message", &err)
	if len(b) < 12 {
		return nil, errors.New("short message")
	}
	m := &dnsMsg{ID: binary.BigEndian.Uint16(b), Flags: binary.BigEndian.Uint16(b[2:])}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	counts := []int{int(binary.BigEndian.Uint16(b[6:])), int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))}
	if qd > 1 {
		return nil, errors.New("more than one question")
	}
	off := 12
	if qd == 1 {
		name, end, err := readWireName(b, off)
		if err != nil {
			return nil, err
		}
		if end+4 > len(b) {
			return nil, errors.New("short question")
		}
		m.QName, m.QType, m.QClass, m.HasQ = name, binary.BigEndian.Uint16(b[end:]), binary.BigEndian.Uint16(b[end+2:]), true
		off = end + 4
	}
	for sec, n := range counts {
		if n > len(b) { // each record takes at least 11 bytes
			return nil, errors.New("record count out of range")
		}
		for i := 0; i < n; i++ {
			name, end, err := readWireName(b, off)
			if err != nil {
				return nil, err
			}
			if end+10 > len(b) {
				return nil, errors.New("short record")
			}
			rr := dnsRR{Name: name, Type: binary.BigEndian.Uint16(b[end:]), Class: binary.BigEndian.Uint16(b[end+2:]),
				TTL: binary.BigEndian.Uint32(b[end+4:])}
			rdlen := int(binary.BigEndian.Uint16(b[end+8:]))
			if end+10+rdlen > len(b) {
				return nil, errors.New("rdata out of range")
			}
			if rr.Data, err = expandRdata(b, end+10, rdlen, rr.Type); err != nil {
				return nil, err
			}
			off = end + 10 + rdlen
			switch sec {
			case 0:
				m.Answer = append(m.Answer, rr)
			case 1:
				m.Auth = append(m.Auth, rr)
			default:
				if rr.Type == dnsTypeOPT {
					if m.EDNS != nil || len(name) != 1 {
						return nil, errors.New("bad OPT record")
					}
					m.EDNS = &dnsEDNS{Size: rr.Class, ExtRcode: uint8(rr.TTL >> 24), Version: uint8(rr.TTL >> 16),
						DO: rr.TTL&0x8000 != 0, Options: rr.Data}
					continue
				}
				if rr.Type == dnsTypeTSIG {
					m.tsigSeen = i == n-1
				}
				m.Extra = append(m.Extra, rr)
			}
		}
	}
	return m, nil
}

// dnsPacker appends names with compression (RFC 1035 4.1.4).
type dnsPacker struct {
	b     []byte
	names map[string]int
}

func (p *dnsPacker) name(w []byte, compress bool) {
	for i := 0; i < len(w) && w[i] != 0; i += 1 + int(w[i]) {
		key := string(w[i:]) // exact bytes: a pointer must not change a name's case
		if compress {
			if at, ok := p.names[key]; ok {
				p.b = binary.BigEndian.AppendUint16(p.b, 0xc000|uint16(at))
				return
			}
		}
		if len(p.b) < 0x3fff {
			if _, ok := p.names[key]; !ok {
				p.names[key] = len(p.b)
			}
		}
		p.b = append(p.b, w[i:i+1+int(w[i])]...)
	}
	p.b = append(p.b, 0)
}

// rdata appends rdata, compressing the names of the RFC 1035 types (the only
// ones a sender may compress).
func (p *dnsPacker) rdata(rr dnsRR) {
	at := len(p.b)
	p.b = append(p.b, 0, 0)
	switch rr.Type {
	case dnsTypeNS, dnsTypeCNAME, dnsTypePTR, dnsTypeSOA, dnsTypeMX:
		d := rr.Data
		for _, f := range dnsRdataLayout[rr.Type] {
			if f == 'n' {
				_, end, err := readWireName(d, 0)
				if err != nil {
					p.b = append(p.b[:at+2], rr.Data...)
					d = nil
					break
				}
				p.name(d[:end], true)
				d = d[end:]
			} else {
				k := int(f - '0')
				if k > len(d) {
					p.b = append(p.b[:at+2], rr.Data...)
					d = nil
					break
				}
				p.b = append(p.b, d[:k]...)
				d = d[k:]
			}
		}
	default:
		p.b = append(p.b, rr.Data...)
	}
	binary.BigEndian.PutUint16(p.b[at:], uint16(len(p.b)-at-2))
}

func (p *dnsPacker) rr(rr dnsRR) {
	p.name(rr.Name, true)
	p.b = binary.BigEndian.AppendUint16(p.b, rr.Type)
	p.b = binary.BigEndian.AppendUint16(p.b, rr.Class)
	p.b = binary.BigEndian.AppendUint32(p.b, rr.TTL)
	p.rdata(rr)
}

// pack encodes the message. With limit > 0 a message that would be longer first
// loses its additional records (EDNS kept), then everything but the question, with
// TC set (RFC 2181 9).
func (m *dnsMsg) pack(limit int) []byte {
	b := m.packSections(m.Answer, m.Auth, m.Extra, false)
	if limit <= 0 || len(b) <= limit {
		return b
	}
	if b = m.packSections(m.Answer, m.Auth, nil, false); len(b) <= limit {
		return b
	}
	return m.packSections(nil, nil, nil, true)
}

func (m *dnsMsg) packSections(an, ns, ar []dnsRR, tc bool) []byte {
	p := &dnsPacker{b: make([]byte, 12, 512), names: map[string]int{}}
	flags := m.Flags
	if tc {
		flags |= dnsFlagTC
	}
	binary.BigEndian.PutUint16(p.b, m.ID)
	binary.BigEndian.PutUint16(p.b[2:], flags)
	if m.HasQ {
		binary.BigEndian.PutUint16(p.b[4:], 1)
		p.name(m.QName, true)
		p.b = binary.BigEndian.AppendUint16(p.b, m.QType)
		p.b = binary.BigEndian.AppendUint16(p.b, m.QClass)
	}
	extra := len(ar)
	for _, rr := range an {
		p.rr(rr)
	}
	for _, rr := range ns {
		p.rr(rr)
	}
	for _, rr := range ar {
		p.rr(rr)
	}
	if e := m.EDNS; e != nil {
		extra++
		p.b = append(p.b, 0)
		p.b = binary.BigEndian.AppendUint16(p.b, dnsTypeOPT)
		p.b = binary.BigEndian.AppendUint16(p.b, e.Size)
		ttl := uint32(e.ExtRcode)<<24 | uint32(e.Version)<<16
		if e.DO {
			ttl |= 0x8000
		}
		p.b = binary.BigEndian.AppendUint32(p.b, ttl)
		p.b = binary.BigEndian.AppendUint16(p.b, uint16(len(e.Options)))
		p.b = append(p.b, e.Options...)
	}
	binary.BigEndian.PutUint16(p.b[6:], uint16(len(an)))
	binary.BigEndian.PutUint16(p.b[8:], uint16(len(ns)))
	binary.BigEndian.PutUint16(p.b[10:], uint16(extra))
	return p.b
}

// clone copies the record slices (records themselves are never modified in place).
func (m *dnsMsg) clone() *dnsMsg {
	c := *m
	c.Answer = append([]dnsRR(nil), m.Answer...)
	c.Auth = append([]dnsRR(nil), m.Auth...)
	c.Extra = append([]dnsRR(nil), m.Extra...)
	if m.EDNS != nil {
		e := *m.EDNS
		c.EDNS = &e
	}
	return &c
}

// rdataString renders rdata for show output.
func (rr dnsRR) rdataString() string {
	d := rr.Data
	name := func(off int) (string, int) {
		w, end, err := readWireName(d, off)
		if err != nil {
			return "?", len(d)
		}
		return namePresent(w) + ".", end
	}
	switch rr.Type {
	case dnsTypeA, dnsTypeAAAA:
		if a, ok := netip.AddrFromSlice(d); ok {
			return a.String()
		}
	case dnsTypeNS, dnsTypeCNAME, dnsTypePTR, dnsTypeDNAME:
		s, _ := name(0)
		return s
	case dnsTypeMX:
		if len(d) > 2 {
			s, _ := name(2)
			return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d), s)
		}
	case dnsTypeSRV:
		if len(d) > 6 {
			s, _ := name(6)
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[4:]), s)
		}
	case dnsTypeTXT:
		var parts []string
		for i := 0; i < len(d); {
			l := int(d[i])
			if i+1+l > len(d) {
				break
			}
			parts = append(parts, strconv.Quote(string(d[i+1:i+1+l])))
			i += 1 + l
		}
		return strings.Join(parts, " ")
	case dnsTypeSOA:
		m, end := name(0)
		r, end2 := name(end)
		if end2+20 <= len(d) {
			return fmt.Sprintf("%s %s %d %d %d %d %d", m, r, binary.BigEndian.Uint32(d[end2:]), binary.BigEndian.Uint32(d[end2+4:]),
				binary.BigEndian.Uint32(d[end2+8:]), binary.BigEndian.Uint32(d[end2+12:]), binary.BigEndian.Uint32(d[end2+16:]))
		}
	}
	return fmt.Sprintf("\\# %d %x", len(d), d)
}
