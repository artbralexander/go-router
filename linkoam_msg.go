package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// Link OAM (IEEE 802.3 clause 57, formerly 802.3ah): message codec. No build tags. An
// OAMPDU is a slow protocol frame of subtype 3; it never leaves its link.

const (
	slowEtherType = 0x8809
	slowOAM       = 3 // subtype
	lkMaxPDU      = 1518

	lkCodeInfo     = 0x00
	lkCodeEvent    = 0x01
	lkCodeVarReq   = 0x02
	lkCodeVarResp  = 0x03
	lkCodeLoopback = 0x04
	lkCodeOrg      = 0xfe

	// flags
	lkLinkFault    = 1 << 0
	lkDyingGasp    = 1 << 1
	lkCritical     = 1 << 2
	lkLocalEval    = 1 << 3 // discovery has not completed
	lkLocalStable  = 1 << 4
	lkRemoteEval   = 1 << 5 // what the sender heard of the other end's two
	lkRemoteStable = 1 << 6

	// the state octet of an information TLV
	lkParserLoop    = 1 // frames that are not OAMPDUs go back
	lkParserDiscard = 2
	lkMuxDiscard    = 1 << 2 // nothing but OAMPDUs is sent

	// OAM configuration
	lkCfgActive   = 1 << 0
	lkCfgUnidir   = 1 << 1
	lkCfgLoopback = 1 << 2
	lkCfgEvents   = 1 << 3
	lkCfgVars     = 1 << 4

	lkLoopEnable  = 1
	lkLoopDisable = 2

	lkEvSymbol       = 1
	lkEvFrame        = 2
	lkEvFramePeriod  = 3
	lkEvFrameSeconds = 4
)

var slowGroup = mac6{0x01, 0x80, 0xc2, 0x00, 0x00, 0x02}

// lkInfo is an information TLV: one end's state and abilities.
type lkInfo struct {
	Revision uint16
	State    uint8
	Config   uint8
	MaxPDU   uint16
	OUI      [3]byte
	Vendor   uint32
}

// lkEvent is a link event TLV. Window and threshold are in the event's own unit.
type lkEvent struct {
	Type      uint8
	Stamp     uint16 // 100 ms
	Window    uint64
	Threshold uint64
	Errors    uint64
	Total     uint64 // errors since the port was reset
	Events    uint32
}

// lkPDU is one OAMPDU.
type lkPDU struct {
	Flags         uint16
	Code          uint8
	Local, Remote *lkInfo // information
	Seq           uint16  // event notification
	Events        []lkEvent
	Command       uint8 // loopback control
}

func (i *lkInfo) encode(typ uint8) []byte {
	b := []byte{typ, 16, 1}
	b = binary.BigEndian.AppendUint16(b, i.Revision)
	b = append(b, i.State, i.Config)
	b = binary.BigEndian.AppendUint16(b, i.MaxPDU)
	b = append(b, i.OUI[:]...)
	return binary.BigEndian.AppendUint32(b, i.Vendor)
}

// lkEventLen: octets of window, threshold, errors, total and events per type.
var lkEventLen = map[uint8][5]int{
	lkEvSymbol:       {8, 8, 8, 8, 4},
	lkEvFrame:        {2, 4, 4, 8, 4},
	lkEvFramePeriod:  {4, 4, 4, 8, 4},
	lkEvFrameSeconds: {2, 2, 2, 4, 4},
}

func (e *lkEvent) encode() []byte {
	b := binary.BigEndian.AppendUint16([]byte{e.Type, 0}, e.Stamp)
	for i, v := range []uint64{e.Window, e.Threshold, e.Errors, e.Total, uint64(e.Events)} {
		n := lkEventLen[e.Type][i]
		if n < 8 {
			v = min(v, 1<<(8*n)-1)
		}
		w := binary.BigEndian.AppendUint64(nil, v)
		b = append(b, w[8-n:]...)
	}
	b[1] = uint8(len(b))
	return b
}

func parseLKEvent(v []byte) (e lkEvent, ok bool) {
	l, known := lkEventLen[v[0]]
	if !known || len(v) != 4+l[0]+l[1]+l[2]+l[3]+l[4] {
		return e, false
	}
	e.Type, e.Stamp = v[0], binary.BigEndian.Uint16(v[2:])
	v = v[4:]
	var x [5]uint64
	for i, n := range l {
		for _, c := range v[:n] {
			x[i] = x[i]<<8 | uint64(c)
		}
		v = v[n:]
	}
	e.Window, e.Threshold, e.Errors, e.Total, e.Events = x[0], x[1], x[2], x[3], uint32(x[4])
	return e, true
}

// frame is the whole Ethernet frame, padded to the smallest size.
func (p *lkPDU) frame(src mac6) []byte {
	b := slices.Concat(slowGroup[:], src[:])
	b = binary.BigEndian.AppendUint16(b, slowEtherType)
	b = append(b, slowOAM)
	b = binary.BigEndian.AppendUint16(b, p.Flags)
	b = append(b, p.Code)
	switch p.Code {
	case lkCodeInfo:
		if p.Local != nil {
			b = append(b, p.Local.encode(1)...)
		}
		if p.Remote != nil {
			b = append(b, p.Remote.encode(2)...)
		}
	case lkCodeEvent:
		b = binary.BigEndian.AppendUint16(b, p.Seq)
		for i := range p.Events {
			b = append(b, p.Events[i].encode()...)
		}
	case lkCodeLoopback:
		b = append(b, p.Command)
	}
	return append(b, make([]byte, max(60-len(b), 0))...) // zeros are the end of the TLVs too
}

// parseLinkOAM reads an Ethernet frame; ok is false for one that is no OAMPDU.
func parseLinkOAM(f []byte) (src mac6, p *lkPDU, ok bool, err error) {
	if len(f) < 18 || binary.BigEndian.Uint16(f[12:]) != slowEtherType || f[14] != slowOAM {
		return src, nil, false, nil
	}
	src = mac6(f[6:12])
	p = &lkPDU{Flags: binary.BigEndian.Uint16(f[15:]), Code: f[17]}
	b := f[18:]
	switch p.Code {
	case lkCodeEvent:
		if len(b) < 2 {
			return src, nil, true, errors.New("short event notification")
		}
		p.Seq, b = binary.BigEndian.Uint16(b), b[2:]
	case lkCodeLoopback:
		if len(b) < 1 {
			return src, nil, true, errors.New("short loopback control")
		}
		p.Command = b[0]
		return src, p, true, nil
	case lkCodeInfo:
	default:
		return src, p, true, nil
	}
	for len(b) > 0 && b[0] != 0 {
		if len(b) < 2 || b[1] < 2 || int(b[1]) > len(b) {
			return src, nil, true, fmt.Errorf("TLV %d is cut off", b[0])
		}
		v := b[:b[1]]
		b = b[b[1]:]
		if p.Code == lkCodeEvent {
			if e, ok := parseLKEvent(v); ok {
				p.Events = append(p.Events, e)
			}
			continue
		}
		if v[0] > 2 { // organisation specific
			continue
		}
		if len(v) != 16 {
			return src, nil, true, fmt.Errorf("information TLV of %d octets", len(v))
		}
		i := &lkInfo{Revision: binary.BigEndian.Uint16(v[3:]), State: v[5], Config: v[6], MaxPDU: binary.BigEndian.Uint16(v[7:]) & 0x7ff,
			OUI: [3]byte(v[9:12]), Vendor: binary.BigEndian.Uint32(v[12:])}
		if v[0] == 1 {
			p.Local = i
		} else {
			p.Remote = i
		}
	}
	return src, p, true, nil
}
