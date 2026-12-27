package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Frames of Ethernet OAM with ethertype 0x8902: connectivity fault management (IEEE
// 802.1ag, now in 802.1Q clause 21), performance measurement (ITU-T Y.1731) and ring
// automatic protection switching (ITU-T G.8032). No build tags: tested everywhere.

const (
	ethPCFM = 0x8902

	oamCCM = 1
	oamLBR = 2
	oamLBM = 3
	oamLTR = 4
	oamLTM = 5
	oamAPS = 40 // R-APS
	oamDMR = 46
	oamDMM = 47
	oamSLR = 54
	oamSLM = 55

	oamTLVEnd           = 0
	oamTLVSender        = 1
	oamTLVPortStatus    = 2
	oamTLVData          = 3
	oamTLVIfStatus      = 4
	oamTLVReplyIngress  = 5
	oamTLVReplyEgress   = 6
	oamTLVLTMEgressID   = 7
	oamTLVLTREgressID   = 8
	oamCCMFlagRDI       = 0x80
	oamLTMFlagFDBOnly   = 0x80
	oamLTRFlagForwarded = 0x40
	oamLTRFlagTerminal  = 0x20

	oamRlyHit = 1
	oamRlyFDB = 2

	oamMaxPDU = 9000
)

// oamFixed is the length of the fixed part behind the common header of four octets. It is
// also what the TLV offset field says.
var oamFixed = map[uint8]int{oamCCM: 70, oamLBR: 4, oamLBM: 4, oamLTR: 6, oamLTM: 17, oamAPS: 32, oamDMR: 32, oamDMM: 32, oamSLR: 16, oamSLM: 16}

var oamOpNames = map[uint8]string{oamCCM: "CCM", oamLBR: "LBR", oamLBM: "LBM", oamLTR: "LTR", oamLTM: "LTM", oamAPS: "R-APS", oamDMR: "DMR", oamDMM: "DMM", oamSLR: "SLR", oamSLM: "SLM"}

type oamTLV struct {
	Type uint8
	Val  []byte
}

// oamPDU is a message: the common header, the fixed part of the operation and its TLVs.
type oamPDU struct {
	Level   int
	Version uint8
	Op      uint8
	Flags   uint8
	Body    []byte
	TLVs    []oamTLV
}

func (p *oamPDU) encode() []byte {
	b := make([]byte, 0, 8+len(p.Body))
	b = append(b, uint8(p.Level)<<5|p.Version&0x1f, p.Op, p.Flags, uint8(len(p.Body)))
	b = append(b, p.Body...)
	for _, t := range p.TLVs {
		b = append(b, t.Type)
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.Val)))
		b = append(b, t.Val...)
	}
	return append(b, oamTLVEnd)
}

// parseOAM reads what follows the ethertype. The TLV offset leads to the first TLV, so
// that a later version may have a longer fixed part; the slices point into b.
func parseOAM(b []byte) (*oamPDU, error) {
	if len(b) < 4 {
		return nil, errors.New("shorter than the common header")
	}
	p := &oamPDU{Level: int(b[0] >> 5), Version: b[0] & 0x1f, Op: b[1], Flags: b[2]}
	need, known := oamFixed[p.Op]
	off := int(b[3])
	if known && off < need {
		return nil, fmt.Errorf("%s with a TLV offset of %d, not %d", oamOpNames[p.Op], off, need)
	}
	if len(b) < 4+off {
		return nil, fmt.Errorf("cut off: %d octets, and the first TLV is at %d", len(b), 4+off)
	}
	p.Body = b[4 : 4+off]
	for b = b[4+off:]; len(b) > 0 && b[0] != oamTLVEnd; {
		if len(b) < 3 {
			return nil, errors.New("cut off in a TLV header")
		}
		n := int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+n {
			return nil, fmt.Errorf("TLV %d is longer than the message", b[0])
		}
		p.TLVs = append(p.TLVs, oamTLV{b[0], b[3 : 3+n]})
		b = b[3+n:]
	}
	return p, nil
}

func (p *oamPDU) tlv(typ uint8) []byte {
	for _, t := range p.TLVs {
		if t.Type == typ {
			return t.Val
		}
	}
	return nil
}

func (p *oamPDU) u16(off int) uint16 { return binary.BigEndian.Uint16(p.Body[off:]) }
func (p *oamPDU) u32(off int) uint32 { return binary.BigEndian.Uint32(p.Body[off:]) }

// ---------------------------------------------------------------- frames

type mac6 = [6]byte

func mac6Of(m net.HardwareAddr) (a mac6) { copy(a[:], m); return }
func mac6Text(m mac6) string             { return net.HardwareAddr(m[:]).String() }

// oamGroup is the group address of class 1 (CCM, multicast LBM) or 2 (LTM) of a level.
func oamGroup(level int, ltm bool) mac6 {
	m := mac6{0x01, 0x80, 0xc2, 0x00, 0x00, 0x30 + uint8(level)}
	if ltm {
		m[5] += 8
	}
	return m
}

// oamFrame builds an Ethernet frame; vid 0 is one without a tag.
func oamFrame(dst, src mac6, vid, cos int, pdu []byte) []byte {
	f := make([]byte, 0, max(60, 18+len(pdu)))
	f = append(f, dst[:]...)
	f = append(f, src[:]...)
	if vid != 0 {
		f = append(f, 0x81, 0x00)
		f = binary.BigEndian.AppendUint16(f, uint16(cos)<<13|uint16(vid))
	}
	f = binary.BigEndian.AppendUint16(f, ethPCFM)
	f = append(f, pdu...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

// ---------------------------------------------------------------- continuity check

// ccmPeriods are the intervals by their code in the flags, in milliseconds. 3.3 ms and 10
// ms exist in the standard, but not for this router: see docs/ethernet-oam.md.
var ccmPeriods = [8]time.Duration{0, 10 * time.Millisecond / 3, 10 * time.Millisecond, 100 * time.Millisecond, time.Second, 10 * time.Second, time.Minute, 10 * time.Minute}

type ccmMsg struct {
	RDI    bool
	Period int // code 1-7
	Seq    uint32
	MEPID  int
	MAID   [48]byte
	// status of the sender's port and interface, 0 when the message has no such TLV
	Port, Iface uint8
	Sender      []byte // chassis ID TLV, as received
}

func (m *ccmMsg) pdu(level int) *oamPDU {
	p := &oamPDU{Level: level, Op: oamCCM, Flags: uint8(m.Period), Body: make([]byte, 70)}
	if m.RDI {
		p.Flags |= oamCCMFlagRDI
	}
	binary.BigEndian.PutUint32(p.Body, m.Seq)
	binary.BigEndian.PutUint16(p.Body[4:], uint16(m.MEPID))
	copy(p.Body[6:], m.MAID[:])
	if m.Port != 0 {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVPortStatus, []byte{m.Port}})
	}
	if m.Iface != 0 {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVIfStatus, []byte{m.Iface}})
	}
	if m.Sender != nil {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVSender, m.Sender})
	}
	return p
}

func parseCCM(p *oamPDU) (*ccmMsg, error) {
	if p.Op != oamCCM {
		return nil, errors.New("not a CCM")
	}
	m := &ccmMsg{RDI: p.Flags&oamCCMFlagRDI != 0, Period: int(p.Flags & 7), Seq: p.u32(0), MEPID: int(p.u16(4) & 0x1fff)}
	copy(m.MAID[:], p.Body[6:])
	if m.Period == 0 {
		return nil, errors.New("CCM without an interval")
	}
	if m.MEPID == 0 {
		return nil, errors.New("CCM with MEP ID 0")
	}
	if v := p.tlv(oamTLVPortStatus); len(v) > 0 {
		m.Port = v[0]
	}
	if v := p.tlv(oamTLVIfStatus); len(v) > 0 {
		m.Iface = v[0]
	}
	m.Sender = p.tlv(oamTLVSender)
	return m, nil
}

// maidText is a received maintenance association identifier for people.
func maidText(id [48]byte) string {
	b := id[:]
	name := func(format uint8, v []byte, ma bool) string {
		switch {
		case !ma && format == 3 && len(v) == 8:
			return net.HardwareAddr(v[:6]).String() + fmt.Sprintf(" %d", binary.BigEndian.Uint16(v[6:]))
		case ma && (format == 1 || format == 3) && len(v) == 2:
			return fmt.Sprint(binary.BigEndian.Uint16(v))
		case ma && format == 4 && len(v) == 7:
			return fmt.Sprintf("%x:%x", v[:3], v[3:])
		}
		return wireText(v)
	}
	dom := ""
	if b[0] == 1 {
		b = b[1:]
	} else {
		n := int(b[1])
		if 2+n+2 > len(b) {
			return fmt.Sprintf("%x", id)
		}
		dom = name(b[0], b[2:2+n], false)
		b = b[2+n:]
	}
	n := int(b[1])
	if 2+n > len(b) {
		return fmt.Sprintf("%x", id)
	}
	return dom + "/" + name(b[0], b[2:2+n], true)
}

// senderTLV names this router in a sender ID TLV: chassis ID subtype 7, locally assigned.
func senderTLV(host string) []byte {
	if host == "" {
		return nil
	}
	if len(host) > 64 {
		host = host[:64]
	}
	return append([]byte{uint8(len(host)), 7}, host...)
}

// senderText is the chassis ID of a received sender ID TLV.
func senderText(v []byte) string {
	if len(v) < 2 || v[0] == 0 || len(v) < 2+int(v[0]) {
		return ""
	}
	id := v[2 : 2+int(v[0])]
	if v[1] == 4 && len(id) == 6 { // MAC address
		return net.HardwareAddr(id).String()
	}
	return wireText(id)
}

// ---------------------------------------------------------------- loopback, linktrace

func lbPDU(op uint8, level int, id uint32, data []byte) *oamPDU {
	p := &oamPDU{Level: level, Op: op, Body: binary.BigEndian.AppendUint32(nil, id)}
	if data != nil {
		p.TLVs = []oamTLV{{oamTLVData, data}}
	}
	return p
}

type ltmMsg struct {
	ID             uint32
	TTL            uint8
	Origin, Target mac6
}

func (m *ltmMsg) pdu(level int, egressID [8]byte) *oamPDU {
	b := binary.BigEndian.AppendUint32(nil, m.ID)
	b = append(b, m.TTL)
	b = append(b, m.Origin[:]...)
	b = append(b, m.Target[:]...)
	return &oamPDU{Level: level, Op: oamLTM, Flags: oamLTMFlagFDBOnly, Body: b, TLVs: []oamTLV{{oamTLVLTMEgressID, egressID[:]}}}
}

func parseLTM(p *oamPDU) (*ltmMsg, error) {
	if p.Op != oamLTM {
		return nil, errors.New("not an LTM")
	}
	m := &ltmMsg{ID: p.u32(0), TTL: p.Body[4]}
	copy(m.Origin[:], p.Body[5:])
	copy(m.Target[:], p.Body[11:])
	return m, nil
}

// ltrPort is a reply ingress or egress TLV: what the port did with the frame (1 passed, 2
// down, 3 blocked, 4 not in the VLAN), its address and its name.
type ltrPort struct {
	Action uint8
	MAC    mac6
	Name   string
}

func (t *ltrPort) encode() []byte {
	b := append([]byte{t.Action}, t.MAC[:]...)
	if t.Name != "" { // port ID subtype 5: interface name
		n := t.Name[:min(len(t.Name), 64)]
		b = append(b, uint8(len(n)), 5)
		b = append(b, n...)
	}
	return b
}

func parseLTRPort(v []byte) *ltrPort {
	if len(v) < 7 {
		return nil
	}
	t := &ltrPort{Action: v[0]}
	copy(t.MAC[:], v[1:])
	if len(v) > 9 && len(v) >= 9+int(v[7]) {
		t.Name = wireText(v[9 : 9+int(v[7])])
	}
	return t
}

type ltrMsg struct {
	ID        uint32
	TTL       uint8
	Relay     uint8
	Forwarded bool
	Terminal  bool
	Ingress   *ltrPort
	Egress    *ltrPort
	Sender    []byte
	LastID    [8]byte // egress identifiers: who sent the LTM on, and who sends it on now
	NextID    [8]byte
}

func (m *ltrMsg) pdu(level int) *oamPDU {
	p := &oamPDU{Level: level, Op: oamLTR, Flags: oamLTMFlagFDBOnly, Body: append(binary.BigEndian.AppendUint32(nil, m.ID), m.TTL, m.Relay)}
	if m.Forwarded {
		p.Flags |= oamLTRFlagForwarded
	}
	if m.Terminal {
		p.Flags |= oamLTRFlagTerminal
	}
	p.TLVs = append(p.TLVs, oamTLV{oamTLVLTREgressID, append(append([]byte(nil), m.LastID[:]...), m.NextID[:]...)})
	if m.Ingress != nil {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVReplyIngress, m.Ingress.encode()})
	}
	if m.Egress != nil {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVReplyEgress, m.Egress.encode()})
	}
	if m.Sender != nil {
		p.TLVs = append(p.TLVs, oamTLV{oamTLVSender, m.Sender})
	}
	return p
}

func parseLTR(p *oamPDU) (*ltrMsg, error) {
	if p.Op != oamLTR {
		return nil, errors.New("not an LTR")
	}
	m := &ltrMsg{ID: p.u32(0), TTL: p.Body[4], Relay: p.Body[5], Forwarded: p.Flags&oamLTRFlagForwarded != 0, Terminal: p.Flags&oamLTRFlagTerminal != 0,
		Ingress: parseLTRPort(p.tlv(oamTLVReplyIngress)), Egress: parseLTRPort(p.tlv(oamTLVReplyEgress)), Sender: p.tlv(oamTLVSender)}
	if v := p.tlv(oamTLVLTREgressID); len(v) == 16 {
		copy(m.LastID[:], v)
		copy(m.NextID[:], v[8:])
	}
	return m, nil
}

// ---------------------------------------------------------------- performance measurement

// oamTime is a time stamp of Y.1731: seconds and nanoseconds, 32 bits each.
func putOAMTime(b []byte, t time.Time) {
	binary.BigEndian.PutUint32(b, uint32(t.Unix()))
	binary.BigEndian.PutUint32(b[4:], uint32(t.Nanosecond()))
}

func oamTime(b []byte) time.Time {
	return time.Unix(int64(binary.BigEndian.Uint32(b)), int64(binary.BigEndian.Uint32(b[4:])))
}

// dmPDU is a DMM (tx only) or a DMR. The four stamps are when the request left and
// arrived, and when the reply left and arrived; the last is never on the wire.
func dmmPDU(level int, tx time.Time, data []byte) *oamPDU {
	p := &oamPDU{Level: level, Version: 1, Op: oamDMM, Body: make([]byte, 32)}
	putOAMTime(p.Body, tx)
	if data != nil {
		p.TLVs = []oamTLV{{oamTLVData, data}}
	}
	return p
}

// dmrFor answers a DMM, whose TLVs go back as they came.
func dmrFor(q *oamPDU, rx, tx time.Time) *oamPDU {
	p := &oamPDU{Level: q.Level, Version: q.Version, Op: oamDMR, Flags: q.Flags, Body: make([]byte, 32), TLVs: q.TLVs}
	copy(p.Body, q.Body[:8])
	putOAMTime(p.Body[8:], rx)
	putOAMTime(p.Body[16:], tx)
	return p
}

type slMsg struct {
	Source, Responder int
	Test              uint32
	TxF, TxB          uint32
}

func (m *slMsg) pdu(op uint8, level int, tlvs []oamTLV) *oamPDU {
	b := binary.BigEndian.AppendUint16(nil, uint16(m.Source))
	b = binary.BigEndian.AppendUint16(b, uint16(m.Responder))
	for _, v := range []uint32{m.Test, m.TxF, m.TxB} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return &oamPDU{Level: level, Op: op, Body: b, TLVs: tlvs}
}

func parseSL(p *oamPDU) (*slMsg, error) {
	if p.Op != oamSLM && p.Op != oamSLR {
		return nil, errors.New("not an SLM or SLR")
	}
	return &slMsg{Source: int(p.u16(0) & 0x1fff), Responder: int(p.u16(2) & 0x1fff), Test: p.u32(4), TxF: p.u32(8), TxB: p.u32(12)}, nil
}

// ---------------------------------------------------------------- ring protection

const (
	rapsNR    = 0x0
	rapsMS    = 0x7
	rapsSF    = 0xb
	rapsFS    = 0xd
	rapsEvent = 0xe
)

// rapsMsg is an R-APS message (G.8032 clause 10.3).
type rapsMsg struct {
	Request uint8
	RB, DNF bool
	BPR     int // the ring port that is blocked, 0 or 1
	Node    mac6
}

func rapsGroup(ring int) mac6 { return mac6{0x01, 0x19, 0xa7, 0x00, 0x00, uint8(ring)} }

func (m *rapsMsg) pdu(level int) *oamPDU {
	p := &oamPDU{Level: level, Version: 1, Op: oamAPS, Body: make([]byte, 32)}
	p.Body[0] = m.Request << 4
	p.Body[1] = uint8(b2i(m.RB)<<7|b2i(m.DNF)<<6) | uint8(m.BPR&1)<<5
	copy(p.Body[2:], m.Node[:])
	return p
}

func parseRAPS(p *oamPDU) (*rapsMsg, error) {
	if p.Op != oamAPS {
		return nil, errors.New("not an R-APS message")
	}
	m := &rapsMsg{Request: p.Body[0] >> 4}
	switch m.Request {
	case rapsNR, rapsMS, rapsSF, rapsFS:
		m.RB, m.DNF, m.BPR = p.Body[1]&0x80 != 0, p.Body[1]&0x40 != 0, int(p.Body[1]>>5&1)
	case rapsEvent:
		if p.Body[0] != rapsEvent<<4 || p.Body[1] != 0 {
			return nil, errors.New("reserved event")
		}
	default:
		return nil, fmt.Errorf("reserved request %d", m.Request)
	}
	copy(m.Node[:], p.Body[2:])
	return m, nil
}
