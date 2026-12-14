package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// BPDU codec for IEEE 802.1D-2004 (STP and RSTP). A BPDU travels in an 802.3 frame with
// an LLC header (DSAP 0x42, SSAP 0x42, control 0x03) to 01:80:c2:00:00:00.

const (
	bpduConfig = 0x00 // 802.1D configuration BPDU (version 0)
	bpduRST    = 0x02 // rapid spanning tree BPDU (version 2)
	bpduTCN    = 0x80 // topology change notification

	bpduFlagTC        = 0x01
	bpduFlagProposal  = 0x02
	bpduFlagLearning  = 0x10
	bpduFlagForward   = 0x20
	bpduFlagAgreement = 0x40
	bpduFlagTCAck     = 0x80

	bpduRoleUnknown   = 0
	bpduRoleAltBackup = 1
	bpduRoleRoot      = 2
	bpduRoleDesig     = 3
)

var bpduMulticast = []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}

// bridgeID is a priority (2 bytes) followed by a MAC address; the lower one wins.
type bridgeID [8]byte

func makeBridgeID(prio uint16, mac [6]byte) bridgeID {
	var b bridgeID
	binary.BigEndian.PutUint16(b[:2], prio)
	copy(b[2:], mac[:])
	return b
}

func (b bridgeID) Priority() uint16 { return binary.BigEndian.Uint16(b[:2]) }

// String prints the id the way the kernel does in sysfs: 8000.aabbccddeeff.
func (b bridgeID) String() string { return fmt.Sprintf("%04x.%x", b.Priority(), b[2:]) }

// BPDU holds one decoded bridge protocol data unit. Times are in 1/256 second units.
type BPDU struct {
	Type    uint8
	Version uint8
	Flags   uint8
	Root    bridgeID
	Cost    uint32
	Bridge  bridgeID
	Port    uint16
	MsgAge  uint16
	MaxAge  uint16
	Hello   uint16
	Fwd     uint16
}

// Role returns the port role carried in the flags of an RST BPDU.
func (b *BPDU) Role() int { return int(b.Flags>>2) & 3 }

// SetRole stores a role code in the flags.
func (b *BPDU) SetRole(r int) { b.Flags = b.Flags&^0x0c | uint8(r&3)<<2 }

// EncodeBPDU returns the BPDU bytes (without the Ethernet and LLC headers).
func EncodeBPDU(b *BPDU) []byte {
	if b.Type == bpduTCN {
		return []byte{0, 0, 0, bpduTCN}
	}
	n := 35
	if b.Type == bpduRST {
		n = 36
	}
	out := make([]byte, n)
	// protocol id (2) = 0
	out[2] = b.Version
	out[3] = b.Type
	out[4] = b.Flags
	copy(out[5:], b.Root[:])
	binary.BigEndian.PutUint32(out[13:], b.Cost)
	copy(out[17:], b.Bridge[:])
	binary.BigEndian.PutUint16(out[25:], b.Port)
	binary.BigEndian.PutUint16(out[27:], b.MsgAge)
	binary.BigEndian.PutUint16(out[29:], b.MaxAge)
	binary.BigEndian.PutUint16(out[31:], b.Hello)
	binary.BigEndian.PutUint16(out[33:], b.Fwd)
	// out[35] (version 1 length) stays 0 for RST BPDUs
	return out
}

// DecodeBPDU parses BPDU bytes. Unknown versions above 2 are read as version 2, as the
// standard requires.
func DecodeBPDU(raw []byte) (_ *BPDU, err error) {
	defer recoverInput("bpdu", &err)
	if len(raw) < 4 {
		return nil, errors.New("bpdu: too short")
	}
	if raw[0] != 0 || raw[1] != 0 {
		return nil, errors.New("bpdu: unknown protocol id")
	}
	b := &BPDU{Version: raw[2], Type: raw[3]}
	switch b.Type {
	case bpduTCN:
		return b, nil
	case bpduConfig:
		if len(raw) < 35 {
			return nil, errors.New("bpdu: short configuration BPDU")
		}
	case bpduRST:
		if len(raw) < 36 || b.Version < 2 {
			return nil, errors.New("bpdu: bad RST BPDU")
		}
	default:
		return nil, fmt.Errorf("bpdu: unknown type 0x%02x", b.Type)
	}
	b.Flags = raw[4]
	copy(b.Root[:], raw[5:13])
	b.Cost = binary.BigEndian.Uint32(raw[13:])
	copy(b.Bridge[:], raw[17:25])
	b.Port = binary.BigEndian.Uint16(raw[25:])
	b.MsgAge = binary.BigEndian.Uint16(raw[27:])
	b.MaxAge = binary.BigEndian.Uint16(raw[29:])
	b.Hello = binary.BigEndian.Uint16(raw[31:])
	b.Fwd = binary.BigEndian.Uint16(raw[33:])
	return b, nil
}

// EncodeBPDUFrame wraps BPDU bytes in an 802.3 frame with the LLC header.
func EncodeBPDUFrame(src [6]byte, bpdu []byte) []byte {
	f := make([]byte, 0, 17+len(bpdu))
	f = append(f, bpduMulticast...)
	f = append(f, src[:]...)
	f = binary.BigEndian.AppendUint16(f, uint16(3+len(bpdu)))
	f = append(f, 0x42, 0x42, 0x03)
	return append(f, bpdu...)
}

// DecodeBPDUFrame checks an Ethernet frame and returns the BPDU bytes inside it.
func DecodeBPDUFrame(frame []byte) ([]byte, error) {
	if len(frame) < 17 {
		return nil, errors.New("bpdu frame: too short")
	}
	if !bytes.Equal(frame[:6], bpduMulticast) {
		return nil, errors.New("bpdu frame: not addressed to the bridge group")
	}
	n := int(binary.BigEndian.Uint16(frame[12:14]))
	if n > 1500 || n < 3 || 14+n > len(frame) {
		return nil, errors.New("bpdu frame: bad length")
	}
	if frame[14] != 0x42 || frame[15] != 0x42 || frame[16] != 0x03 {
		return nil, errors.New("bpdu frame: not an STP LLC header")
	}
	return frame[17 : 14+n], nil
}
