package main

// Messages of the Precision Time Protocol (IEEE 1588-2019, clause 13 and annexes C to E):
// codec only, no I/O. A received message is outside data: parsePTP checks every length, and
// what it does not know (TLVs, management) it skips or leaves to the caller to count.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
)

const (
	ptpSync         = 0x0
	ptpDelayReq     = 0x1
	ptpPdelayReq    = 0x2
	ptpPdelayResp   = 0x3
	ptpFollowUp     = 0x8
	ptpDelayResp    = 0x9
	ptpPdelayRespFU = 0xa
	ptpAnnounce     = 0xb
	ptpSignaling    = 0xc
	ptpManagement   = 0xd

	ptpEventPort   = 319
	ptpGeneralPort = 320
	ptpEtherType   = 0x88f7

	ptpHeaderLen = 34
	ptpMaxLen    = 1500
)

// flagField, the first octet in the upper byte (13.3.2.8).
const (
	ptpFlagAlternate     = 0x0100
	ptpFlagTwoStep       = 0x0200
	ptpFlagUnicast       = 0x0400
	ptpFlagLeap61        = 0x0001
	ptpFlagLeap59        = 0x0002
	ptpFlagUTCValid      = 0x0004
	ptpFlagPTPTimescale  = 0x0008
	ptpFlagTimeTraceable = 0x0010
	ptpFlagFreqTraceable = 0x0020
	// what an Announce says about the time
	ptpTimeFlags = ptpFlagLeap61 | ptpFlagLeap59 | ptpFlagUTCValid | ptpFlagPTPTimescale | ptpFlagTimeTraceable | ptpFlagFreqTraceable
)

var ptpTypeNames = map[uint8]string{ptpSync: "Sync", ptpDelayReq: "Delay_Req", ptpPdelayReq: "Pdelay_Req",
	ptpPdelayResp: "Pdelay_Resp", ptpFollowUp: "Follow_Up", ptpDelayResp: "Delay_Resp", ptpPdelayRespFU: "Pdelay_Resp_Follow_Up",
	ptpAnnounce: "Announce", ptpSignaling: "Signaling", ptpManagement: "Management"}

// ptpBodyLen is the length of the fields after the header, without TLVs.
var ptpBodyLen = map[uint8]int{ptpSync: 10, ptpDelayReq: 10, ptpPdelayReq: 20, ptpPdelayResp: 20, ptpFollowUp: 10,
	ptpDelayResp: 20, ptpPdelayRespFU: 20, ptpAnnounce: 30, ptpSignaling: 10, ptpManagement: 14}

// ptpIsEvent: messages that carry their meaning in the moment they pass the wire.
func ptpIsEvent(typ uint8) bool { return typ <= ptpPdelayResp }

type ptpClockID [8]byte

// String is Cisco's and linuxptp's form without the dots: 0x0011223344556677.
func (c ptpClockID) String() string { return "0x" + strings.ToUpper(hex.EncodeToString(c[:])) }

// ptpClockIDFrom makes a clock identity from a MAC address, as linuxptp and Cisco do.
func ptpClockIDFrom(mac net.HardwareAddr) (c ptpClockID, ok bool) {
	if len(mac) != 6 {
		return c, false
	}
	copy(c[:3], mac)
	c[3], c[4] = 0xff, 0xfe
	copy(c[5:], mac[3:])
	return c, true
}

type ptpPortID struct {
	Clock ptpClockID
	Port  uint16
}

func (p ptpPortID) String() string { return fmt.Sprintf("%s-%d", p.Clock, p.Port) }

// compare orders port identities as octet strings (7.5.2.4).
func (p ptpPortID) compare(q ptpPortID) int {
	if c := strings.Compare(string(p.Clock[:]), string(q.Clock[:])); c != 0 {
		return c
	}
	return int(p.Port) - int(q.Port)
}

// ptpQuality is the clockQuality of a grandmaster.
type ptpQuality struct {
	Class    uint8
	Accuracy uint8
	Variance uint16
}

type ptpMsg struct {
	Type       uint8
	SdoID      uint16 // 12 bits: 0 in the profiles we speak, 0x100 for 802.1AS
	Version    uint8
	Minor      uint8
	Domain     uint8
	Flags      uint16
	Correction int64 // in units of 2^-16 ns
	Source     ptpPortID
	Seq        uint16
	Interval   int8 // logMessageInterval

	// Time is the time stamp of every type that has one, in ns since the PTP epoch:
	// origin, precise origin, receive, request receipt or response origin
	Time int64
	Req  ptpPortID // requestingPortIdentity of the answers; targetPortIdentity of Signaling

	// Announce
	UTCOffset    int16
	Priority1    uint8
	Quality      ptpQuality
	Priority2    uint8
	GM           ptpClockID
	StepsRemoved uint16
	TimeSource   uint8

	TLVs int // how many were there; none is acted on
}

var errPTP = errors.New("malformed PTP message")

// ptpMaxSeconds keeps the 48-bit seconds within an int64 of nanoseconds (the year 2255).
const ptpMaxSeconds = 9_000_000_000

func getPTPTime(b []byte) (int64, error) {
	sec := uint64(binary.BigEndian.Uint16(b))<<32 | uint64(binary.BigEndian.Uint32(b[2:]))
	ns := binary.BigEndian.Uint32(b[6:])
	if sec > ptpMaxSeconds || ns >= 1e9 {
		return 0, fmt.Errorf("%w: impossible time stamp", errPTP)
	}
	return int64(sec)*1e9 + int64(ns), nil
}

func appendPTPTime(b []byte, t int64) []byte {
	t = min(max(t, 0), ptpMaxSeconds*1e9)
	sec := uint64(t / 1e9)
	b = binary.BigEndian.AppendUint16(b, uint16(sec>>32))
	b = binary.BigEndian.AppendUint32(b, uint32(sec))
	return binary.BigEndian.AppendUint32(b, uint32(t%1e9))
}

func getPTPPortID(b []byte) (p ptpPortID) {
	copy(p.Clock[:], b)
	p.Port = binary.BigEndian.Uint16(b[8:])
	return p
}

func appendPTPPortID(b []byte, p ptpPortID) []byte {
	return binary.BigEndian.AppendUint16(append(b, p.Clock[:]...), p.Port)
}

// parsePTP decodes a message. Octets after messageLength are allowed: Ethernet and UDP over
// IPv6 pad.
func parsePTP(b []byte) (*ptpMsg, error) {
	if len(b) < ptpHeaderLen {
		return nil, fmt.Errorf("%w: %d octets", errPTP, len(b))
	}
	m := &ptpMsg{Type: b[0] & 0xf, SdoID: uint16(b[0]>>4)<<8 | uint16(b[5]), Version: b[1] & 0xf, Minor: b[1] >> 4}
	if m.Version != 2 {
		return nil, fmt.Errorf("%w: version %d", errPTP, m.Version)
	}
	body, known := ptpBodyLen[m.Type]
	if !known {
		return nil, fmt.Errorf("%w: type %#x", errPTP, m.Type)
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < ptpHeaderLen+body || n > len(b) {
		return nil, fmt.Errorf("%w: length %d in %d octets", errPTP, n, len(b))
	}
	b = b[:n]
	m.Domain = b[4]
	m.Flags = binary.BigEndian.Uint16(b[6:])
	m.Correction = int64(binary.BigEndian.Uint64(b[8:]))
	m.Source = getPTPPortID(b[20:])
	m.Seq = binary.BigEndian.Uint16(b[30:])
	m.Interval = int8(b[33])
	f := b[ptpHeaderLen:]
	var err error
	switch m.Type {
	case ptpSignaling:
		m.Req = getPTPPortID(f)
	case ptpManagement:
		return m, nil // counted, never read
	default:
		if m.Time, err = getPTPTime(f); err != nil {
			return nil, err
		}
	}
	switch m.Type {
	case ptpDelayResp, ptpPdelayResp, ptpPdelayRespFU:
		m.Req = getPTPPortID(f[10:])
	case ptpAnnounce:
		m.UTCOffset = int16(binary.BigEndian.Uint16(f[10:]))
		m.Priority1 = f[13]
		m.Quality = ptpQuality{f[14], f[15], binary.BigEndian.Uint16(f[16:])}
		m.Priority2 = f[18]
		copy(m.GM[:], f[19:])
		m.StepsRemoved = binary.BigEndian.Uint16(f[27:])
		m.TimeSource = f[29]
	}
	for t := f[body:]; len(t) > 0; m.TLVs++ {
		if len(t) < 4 {
			return nil, fmt.Errorf("%w: cut off TLV", errPTP)
		}
		l := int(binary.BigEndian.Uint16(t[2:]))
		if l > len(t)-4 || l%2 != 0 {
			return nil, fmt.Errorf("%w: TLV of %d octets", errPTP, l)
		}
		t = t[4+l:]
	}
	return m, nil
}

// ptpControl is the controlField, which version 1 hardware looked at (13.3.2.13).
func ptpControl(typ uint8) uint8 {
	switch typ {
	case ptpSync:
		return 0
	case ptpDelayReq:
		return 1
	case ptpFollowUp:
		return 2
	case ptpDelayResp:
		return 3
	case ptpManagement:
		return 4
	}
	return 5
}

func (m *ptpMsg) pack() []byte {
	b := make([]byte, 0, ptpHeaderLen+30)
	b = append(b, uint8(m.SdoID>>8)<<4|m.Type, m.Minor<<4|2, 0, 0, m.Domain, uint8(m.SdoID))
	b = binary.BigEndian.AppendUint16(b, m.Flags)
	b = binary.BigEndian.AppendUint64(b, uint64(m.Correction))
	b = append(b, 0, 0, 0, 0)
	b = appendPTPPortID(b, m.Source)
	b = binary.BigEndian.AppendUint16(b, m.Seq)
	b = append(b, ptpControl(m.Type), uint8(m.Interval))
	if m.Type == ptpSignaling {
		b = appendPTPPortID(b, m.Req)
	} else {
		b = appendPTPTime(b, m.Time)
	}
	switch m.Type {
	case ptpDelayResp, ptpPdelayResp, ptpPdelayRespFU:
		b = appendPTPPortID(b, m.Req)
	case ptpPdelayReq:
		b = append(b, make([]byte, 10)...) // as long as its answer
	case ptpAnnounce:
		b = binary.BigEndian.AppendUint16(b, uint16(m.UTCOffset))
		b = append(b, 0, m.Priority1, m.Quality.Class, m.Quality.Accuracy)
		b = binary.BigEndian.AppendUint16(b, m.Quality.Variance)
		b = append(b, m.Priority2)
		b = append(b, m.GM[:]...)
		b = binary.BigEndian.AppendUint16(b, m.StepsRemoved)
		b = append(b, m.TimeSource)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// ptpCorrNS is a correctionField in nanoseconds.
func ptpCorrNS(c int64) float64 { return float64(c) / 65536 }

// ptpCorrection is the reverse; what does not fit becomes the largest value, which says "too
// large to express" (13.3.2.9).
func ptpCorrection(ns float64) int64 {
	if v := math.Round(ns * 65536); math.Abs(v) < math.MaxInt64 {
		return int64(v)
	}
	return math.MaxInt64
}

// ptpAccuracyText is the clockAccuracy of table 5, for show commands.
func ptpAccuracyText(a uint8) string {
	t := []string{"1ps", "2.5ps", "10ps", "25ps", "100ps", "250ps", "1ns", "2.5ns", "10ns", "25ns", "100ns", "250ns", "1us", "2.5us", "10us", "25us", "100us", "250us", "1ms", "2.5ms",
		"10ms", "25ms", "100ms", "250ms", "1s", "10s"}
	switch i := int(a) - 0x17; {
	case i >= 0 && i < len(t):
		return "Within " + t[i]
	case a == 0x31:
		return "Greater than 10s"
	case a == 0xfe:
		return "Unknown"
	}
	return fmt.Sprintf("Reserved (%#x)", a)
}

func ptpTimeSourceText(s uint8) string {
	switch s {
	case 0x10:
		return "Atomic"
	case 0x20:
		return "GNSS"
	case 0x30:
		return "Terrestrial Radio"
	case 0x39:
		return "Serial Time Code"
	case 0x40:
		return "PTP"
	case 0x50:
		return "NTP"
	case 0x60:
		return "Hand Set"
	case 0x90:
		return "Other"
	case 0xa0:
		return "Internal Oscillator"
	}
	return fmt.Sprintf("Unknown (%#x)", s)
}
