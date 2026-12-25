package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// PIM version 2 packet formats (RFC 7761) for IPv4. These encoders carry no
// build tags and are unit-tested on every platform.

const (
	pimHello        = 0
	pimRegister     = 1
	pimRegisterStop = 2
	pimJoinPrune    = 3
	pimBootstrap    = 4
	pimAssert       = 5
	pimCandRP       = 8

	pimProto = 103

	pimOptHoldtime   = 1
	pimOptLANDelay   = 2
	pimOptDRPriority = 19
	pimOptGenID      = 20
	pimOptAddrList   = 24
)

var allPIMRouters = netip.MustParseAddr("224.0.0.13")

var errPIMShort = errors.New("short PIM packet")

// pimMessage frames a PIM message with its header and checksum. Register
// messages checksum only the first 8 bytes (RFC 7761 4.9).
func pimMessage(typ byte, body []byte) []byte { return pimMessageFlags(typ, 0, body) }

func pimMessageFlags(typ, flags byte, body []byte) []byte {
	b := make([]byte, 4, 4+len(body))
	b[0], b[1] = 2<<4|typ, flags
	b = append(b, body...)
	n := len(b)
	if typ == pimRegister && n > 8 {
		n = 8
	}
	binary.BigEndian.PutUint16(b[2:], ipChecksum(b[:n]))
	return b
}

// pimParse validates the header and checksum and returns the type and body.
func pimParse(b []byte) (typ byte, body []byte, err error) {
	defer recoverInput("pim packet", &err)
	if len(b) < 4 {
		return 0, nil, errPIMShort
	}
	if b[0]>>4 != 2 {
		return 0, nil, errors.New("not PIM version 2")
	}
	typ = b[0] & 0x0f
	n := len(b)
	if typ == pimRegister && n > 8 {
		n = 8
	}
	if ipChecksum(b[:n]) != 0 {
		return 0, nil, errors.New("PIM checksum")
	}
	return typ, b[4:], nil
}

// ---------------------------------------------------------------- Hello

type pimHelloMsg struct {
	Holdtime   uint16 // seconds; 0xffff = never expire; 0 = neighbor is going down
	DRPriority uint32
	HasDRPrio  bool
	GenID      uint32
	HasGenID   bool
	LANDelay   uint16 // propagation delay (ms), 15 bits
	OverrideMS uint16
	TrackingT  bool
	HasLAN     bool
	Secondary  []netip.Addr
	Bidir      bool // capable of bidirectional PIM (RFC 5015)
}

func appendOpt(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func (h *pimHelloMsg) encode() []byte {
	var b []byte
	b = appendOpt(b, pimOptHoldtime, binary.BigEndian.AppendUint16(nil, h.Holdtime))
	if h.HasLAN {
		v := h.LANDelay & 0x7fff
		if h.TrackingT {
			v |= 0x8000
		}
		b = appendOpt(b, pimOptLANDelay, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, v), h.OverrideMS))
	}
	if h.HasDRPrio {
		b = appendOpt(b, pimOptDRPriority, binary.BigEndian.AppendUint32(nil, h.DRPriority))
	}
	if h.HasGenID {
		b = appendOpt(b, pimOptGenID, binary.BigEndian.AppendUint32(nil, h.GenID))
	}
	if h.Bidir {
		b = appendOpt(b, pimOptBidir, nil)
	}
	if len(h.Secondary) > 0 {
		var v []byte
		for _, a := range h.Secondary {
			v = appendEncUnicast(v, a)
		}
		b = appendOpt(b, pimOptAddrList, v)
	}
	return pimMessage(pimHello, b)
}

func parsePIMHello(body []byte) (_ *pimHelloMsg, err error) {
	defer recoverInput("pim hello", &err)
	h := &pimHelloMsg{}
	for len(body) > 0 {
		if len(body) < 4 {
			return nil, errPIMShort
		}
		t, l := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		if len(body) < 4+l {
			return nil, errPIMShort
		}
		v := body[4 : 4+l]
		body = body[4+l:]
		switch {
		case t == pimOptHoldtime && l == 2:
			h.Holdtime = binary.BigEndian.Uint16(v)
		case t == pimOptDRPriority && l == 4:
			h.DRPriority, h.HasDRPrio = binary.BigEndian.Uint32(v), true
		case t == pimOptGenID && l == 4:
			h.GenID, h.HasGenID = binary.BigEndian.Uint32(v), true
		case t == pimOptLANDelay && l == 4:
			x := binary.BigEndian.Uint16(v)
			h.LANDelay, h.TrackingT, h.HasLAN = x&0x7fff, x&0x8000 != 0, true
			h.OverrideMS = binary.BigEndian.Uint16(v[2:])
		case t == pimOptBidir:
			h.Bidir = true
		case t == pimOptAddrList:
			for len(v) > 0 {
				a, r, err := parseEncUnicast(v)
				if err != nil {
					break
				}
				h.Secondary, v = append(h.Secondary, a), r
			}
		}
	}
	return h, nil
}

// ---------------------------------------------------------------- encoded addresses

// Address family numbers: 1 is IPv4, 2 IPv6; the encoding type is always 0 (native).
func encFamily(a netip.Addr) byte {
	if a.Is6() {
		return 2
	}
	return 1
}

// encAddr reads an address whose family byte is b[0], after skip bytes.
func encAddr(b []byte, skip int) (netip.Addr, []byte, error) {
	if len(b) < skip+4 || b[1] != 0 {
		return netip.Addr{}, nil, errPIMShort
	}
	switch {
	case b[0] == 1:
		return addr4(b[skip:]), b[skip+4:], nil
	case b[0] == 2 && len(b) >= skip+16:
		return netip.AddrFrom16([16]byte(b[skip : skip+16])), b[skip+16:], nil
	}
	return netip.Addr{}, nil, errPIMShort
}

func appendEncUnicast(b []byte, a netip.Addr) []byte {
	return append(append(b, encFamily(a), 0), a.AsSlice()...)
}

func appendEncGroup(b []byte, g netip.Addr, bits int) []byte {
	return append(append(b, encFamily(g), 0, 0, byte(bits)), g.AsSlice()...)
}

// source flags in an encoded source address
const (
	pimSrcS = 0x04 // sparse
	pimSrcW = 0x02 // wildcard: the address is an RP, the entry is (*,G)
	pimSrcR = 0x01 // RP-tree
)

func appendEncSource(b []byte, a netip.Addr, flags byte) []byte {
	return append(append(b, encFamily(a), 0, flags, byte(a.BitLen())), a.AsSlice()...)
}

func parseEncUnicast(b []byte) (netip.Addr, []byte, error) { return encAddr(b, 2) }

func parseEncGroup(b []byte) (netip.Addr, int, []byte, error) {
	a, r, err := encAddr(b, 4)
	if err != nil {
		return a, 0, nil, err
	}
	return a, int(b[3]), r, nil
}

func parseEncSource(b []byte) (netip.Addr, byte, []byte, error) {
	a, r, err := encAddr(b, 4)
	if err != nil {
		return a, 0, nil, err
	}
	return a, b[2], r, nil
}

// ---------------------------------------------------------------- Join/Prune

// pimSrc is one source entry of a Join/Prune group: a plain (S,G) source, the RP
// of a (*,G) entry (Wildcard), or an (S,G,rpt) entry (RPT).
type pimSrc struct {
	Addr     netip.Addr
	Wildcard bool
	RPT      bool
}

type pimJPGroup struct {
	Group  netip.Addr
	Bidir  bool // the B bit (RFC 7761 4.9.1): the group has a bidirectional tree
	Joins  []pimSrc
	Prunes []pimSrc
}

type pimJoinPruneMsg struct {
	Upstream netip.Addr
	Holdtime uint16
	Groups   []pimJPGroup
}

func (s pimSrc) flags() byte {
	f := byte(pimSrcS)
	if s.Wildcard {
		f |= pimSrcW | pimSrcR
	}
	if s.RPT {
		f |= pimSrcR
	}
	return f
}

func (m *pimJoinPruneMsg) encode() []byte {
	b := appendEncUnicast(nil, m.Upstream)
	b = append(b, 0, byte(len(m.Groups)))
	b = binary.BigEndian.AppendUint16(b, m.Holdtime)
	for _, g := range m.Groups {
		b = appendEncRange(b, netip.PrefixFrom(g.Group, g.Group.BitLen()), g.Bidir)
		b = binary.BigEndian.AppendUint16(b, uint16(len(g.Joins)))
		b = binary.BigEndian.AppendUint16(b, uint16(len(g.Prunes)))
		for _, s := range g.Joins {
			b = appendEncSource(b, s.Addr, s.flags())
		}
		for _, s := range g.Prunes {
			b = appendEncSource(b, s.Addr, s.flags())
		}
	}
	return pimMessage(pimJoinPrune, b)
}

func parsePIMJoinPrune(body []byte) (_ *pimJoinPruneMsg, err error) {
	defer recoverInput("pim join/prune", &err)
	up, rest, err := parseEncUnicast(body)
	if err != nil {
		return nil, err
	}
	if len(rest) < 4 {
		return nil, errPIMShort
	}
	m := &pimJoinPruneMsg{Upstream: up, Holdtime: binary.BigEndian.Uint16(rest[2:])}
	n := int(rest[1])
	rest = rest[4:]
	src := func(rest []byte, cnt int) ([]pimSrc, []byte, error) {
		var out []pimSrc
		for i := 0; i < cnt; i++ {
			a, f, r, err := parseEncSource(rest)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, pimSrc{Addr: a, Wildcard: f&pimSrcW != 0, RPT: f&pimSrcR != 0 && f&pimSrcW == 0})
			rest = r
		}
		return out, rest, nil
	}
	for i := 0; i < n; i++ {
		g, _, r, err := parseEncGroup(rest)
		if err != nil {
			return nil, err
		}
		if len(r) < 4 {
			return nil, errPIMShort
		}
		nj, np := int(binary.BigEndian.Uint16(r)), int(binary.BigEndian.Uint16(r[2:]))
		r = r[4:]
		jg := pimJPGroup{Group: g, Bidir: rest[2]&pimEncBidir != 0}
		if jg.Joins, r, err = src(r, nj); err != nil {
			return nil, err
		}
		if jg.Prunes, r, err = src(r, np); err != nil {
			return nil, err
		}
		rest = r
		m.Groups = append(m.Groups, jg)
	}
	return m, nil
}

// ---------------------------------------------------------------- Register

type pimRegisterMsg struct {
	Border, Null bool
	Packet       []byte // the encapsulated data packet (empty for a null register)
}

func (m *pimRegisterMsg) encode() []byte {
	var f byte
	if m.Border {
		f |= 0x80
	}
	if m.Null {
		f |= 0x40
	}
	b := []byte{f, 0, 0, 0}
	return pimMessage(pimRegister, append(b, m.Packet...))
}

func parsePIMRegister(body []byte) (_ *pimRegisterMsg, err error) {
	defer recoverInput("pim register", &err)
	if len(body) < 4 {
		return nil, errPIMShort
	}
	return &pimRegisterMsg{Border: body[0]&0x80 != 0, Null: body[0]&0x40 != 0, Packet: body[4:]}, nil
}

func encodePIMRegisterStop(group, source netip.Addr) []byte {
	b := appendEncGroup(nil, group, group.BitLen())
	return pimMessage(pimRegisterStop, appendEncUnicast(b, source))
}

func parsePIMRegisterStop(body []byte) (group, source netip.Addr, err error) {
	defer recoverInput("pim register-stop", &err)
	g, _, r, err := parseEncGroup(body)
	if err != nil {
		return
	}
	s, _, err := parseEncUnicast(r)
	return g, s, err
}

// holdtime helper: the Join/Prune holdtime for a send period.
func pimHoldFor(period time.Duration) uint16 { return uint16(period.Seconds() * 3.5) }
