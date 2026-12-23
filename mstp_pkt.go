package main

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// MST BPDU codec (IEEE 802.1Q-2005 clause 14) and the MST configuration identifier.
//
// An MST BPDU is an RST BPDU (36 bytes, version 3) followed by the version 3 length, the
// configuration identifier, the CIST's internal cost, bridge and hops, and one 16 byte
// message per MST instance. An RSTP bridge reads its first 36 bytes: in them the CIST
// regional root stands where an RST BPDU carries the bridge identifier.

const (
	mstMaxInstances = 64 // MSTI messages that fit in one BPDU

	mstCISTLen    = 102 // an MST BPDU without MSTI messages
	mstiLen       = 16
	mstV3Fixed    = 64   // version 3 length without MSTI messages
	mstFlagMaster = 0x80 // the Master flag of an MSTI message
)

// mstDigestKey is the signature key of 802.1Q-2005 13.7.
var mstDigestKey = []byte{0x13, 0xac, 0x06, 0xa6, 0x2e, 0x47, 0xfd, 0x51, 0xf9, 0x5d, 0x2b, 0xa2, 0x43, 0xcd, 0x03, 0x46}

// mstConfigID identifies a region: bridges with equal identifiers run the same instances.
type mstConfigID struct {
	Selector uint8
	Name     [32]byte
	Revision uint16
	Digest   [16]byte
}

func (id mstConfigID) name() string {
	n := 0
	for n < len(id.Name) && id.Name[n] != 0 {
		n++
	}
	return string(id.Name[:n])
}

// mstVLANMap is the instance of each VLAN; entries 0 and 4095 are always 0.
type mstVLANMap [4096]uint16

// digest is HMAC-MD5 over the table of 4096 two byte instance numbers.
func (m *mstVLANMap) digest() (d [16]byte) {
	buf := make([]byte, 8192)
	for v := 1; v < 4095; v++ {
		binary.BigEndian.PutUint16(buf[2*v:], m[v])
	}
	h := hmac.New(md5.New, mstDigestKey)
	h.Write(buf)
	copy(d[:], h.Sum(nil))
	return d
}

func newMSTConfigID(name string, revision uint16, m *mstVLANMap) mstConfigID {
	id := mstConfigID{Revision: revision, Digest: m.digest()}
	copy(id.Name[:], name)
	return id
}

func (id mstConfigID) nameText() string {
	n, _, _ := strings.Cut(string(id.Name[:]), "\x00")
	return n
}

// mstiMsg is the message of one MST instance.
type mstiMsg struct {
	Flags      uint8 // TC, proposal, role, learning, forwarding, agreement, master
	Root       bridgeID
	Cost       uint32
	BridgePrio uint8 // the upper four bits of the bridge priority
	PortPrio   uint8 // the upper four bits of the port priority
	Hops       uint8
}

// MSTID is the instance number, carried in the regional root's system ID extension.
func (m *mstiMsg) MSTID() int { return int(m.Root.Priority() & 0x0fff) }

func (m *mstiMsg) Role() int { return int(m.Flags>>2) & 3 }

// mstBPDU is a BPDU as the MSTP engine sees it: the common part and, for an MST BPDU,
// what follows. In an MST BPDU BPDU.Bridge holds the CIST regional root.
type mstBPDU struct {
	BPDU
	MST      bool
	ConfigID mstConfigID
	IntCost  uint32
	CISTBr   bridgeID // the bridge that sent it
	Hops     uint8
	MSTIs    []mstiMsg
}

// encodeMSTBPDU returns the bytes of an MST BPDU.
func encodeMSTBPDU(m *mstBPDU) []byte {
	b := m.BPDU
	b.Type, b.Version = bpduRST, 3
	out := EncodeBPDU(&b)
	out = binary.BigEndian.AppendUint16(out, uint16(mstV3Fixed+mstiLen*len(m.MSTIs)))
	out = append(out, m.ConfigID.Selector)
	out = append(out, m.ConfigID.Name[:]...)
	out = binary.BigEndian.AppendUint16(out, m.ConfigID.Revision)
	out = append(out, m.ConfigID.Digest[:]...)
	out = binary.BigEndian.AppendUint32(out, m.IntCost)
	out = append(out, m.CISTBr[:]...)
	out = append(out, m.Hops)
	for _, i := range m.MSTIs {
		out = append(out, i.Flags)
		out = append(out, i.Root[:]...)
		out = binary.BigEndian.AppendUint32(out, i.Cost)
		out = append(out, i.BridgePrio, i.PortPrio, i.Hops)
	}
	return out
}

// decodeMSTBPDU reads any BPDU. As 802.1Q 14.4 says, a version 3 BPDU whose version 1 or
// version 3 length is wrong is read as an RST BPDU.
func decodeMSTBPDU(raw []byte) (_ *mstBPDU, err error) {
	defer recoverInput("mst bpdu", &err)
	b, err := DecodeBPDU(raw)
	if err != nil {
		return nil, err
	}
	m := &mstBPDU{BPDU: *b}
	if b.Type != bpduRST || b.Version < 3 || len(raw) < mstCISTLen || raw[35] != 0 {
		return m, nil
	}
	v3 := int(binary.BigEndian.Uint16(raw[36:]))
	n := (v3 - mstV3Fixed) / mstiLen
	if v3 < mstV3Fixed || (v3-mstV3Fixed)%mstiLen != 0 || n > mstMaxInstances || len(raw) < mstCISTLen+n*mstiLen {
		return m, nil
	}
	m.MST = true
	m.ConfigID.Selector = raw[38]
	copy(m.ConfigID.Name[:], raw[39:71])
	m.ConfigID.Revision = binary.BigEndian.Uint16(raw[71:])
	copy(m.ConfigID.Digest[:], raw[73:89])
	m.IntCost = binary.BigEndian.Uint32(raw[89:])
	copy(m.CISTBr[:], raw[93:101])
	m.Hops = raw[101]
	for i := 0; i < n; i++ {
		r := raw[mstCISTLen+i*mstiLen:]
		x := mstiMsg{Flags: r[0], Cost: binary.BigEndian.Uint32(r[9:]), BridgePrio: r[13], PortPrio: r[14], Hops: r[15]}
		copy(x.Root[:], r[1:9])
		m.MSTIs = append(m.MSTIs, x)
	}
	return m, nil
}

// ---- Rapid PVST+: SSTP frames

// sstpMulticast is where Cisco switches send the BPDUs of each VLAN of a trunk.
var sstpMulticast = []byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd}

// sstpSNAP is the LLC/SNAP header: AA AA 03, OUI 00000C, protocol 010B.
var sstpSNAP = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x0b}

// encodeSSTP builds the 802.3 frame of a VLAN's BPDU: the BPDU, padded to 36 bytes, and the
// originating VLAN TLV. tag is the 802.1Q tag it carries; 0 sends it untagged (native VLAN).
func encodeSSTP(src [6]byte, tag, vlan int, bpdu []byte) []byte {
	body := append([]byte{}, sstpSNAP...)
	body = append(body, bpdu...)
	for len(body) < len(sstpSNAP)+36 {
		body = append(body, 0)
	}
	body = append(body, 0, 0, 0, 2)
	body = binary.BigEndian.AppendUint16(body, uint16(vlan))
	f := append([]byte{}, sstpMulticast...)
	f = append(f, src[:]...)
	if tag != 0 {
		// priority 7, as Cisco switches send their own control frames
		f = append(f, 0x81, 0x00)
		f = binary.BigEndian.AppendUint16(f, uint16(7<<13|tag&0xfff))
	}
	f = binary.BigEndian.AppendUint16(f, uint16(len(body)))
	return append(f, body...)
}

// decodeSSTP reads an SSTP frame. tag is the VLAN of an 802.1Q tag inside the frame (0: none;
// the kernel usually takes the tag off and reports it beside the frame), vlan the
// originating VLAN (0 when the TLV is missing).
func decodeSSTP(frame []byte) (bpdu []byte, tag, vlan int, err error) {
	defer recoverInput("sstp", &err)
	if len(frame) < 14 || string(frame[:6]) != string(sstpMulticast) {
		return nil, 0, 0, errors.New("sstp: not addressed to the SSTP group")
	}
	p := frame[12:]
	if p[0] == 0x81 && p[1] == 0x00 {
		if len(p) < 6 {
			return nil, 0, 0, errors.New("sstp: too short")
		}
		tag = int(binary.BigEndian.Uint16(p[2:]) & 0x0fff)
		p = p[4:]
	}
	n := int(binary.BigEndian.Uint16(p))
	if p = p[2:]; n > 1500 || n > len(p) || n < len(sstpSNAP)+4 {
		return nil, 0, 0, fmt.Errorf("sstp: bad length %d", n)
	}
	if p = p[:n]; string(p[:len(sstpSNAP)]) != string(sstpSNAP) {
		return nil, 0, 0, errors.New("sstp: not an SSTP SNAP header")
	}
	bpdu = p[len(sstpSNAP):]
	for off := 36; off+4 <= len(bpdu); {
		typ, l := binary.BigEndian.Uint16(bpdu[off:]), int(binary.BigEndian.Uint16(bpdu[off+2:]))
		if off+4+l > len(bpdu) {
			break
		}
		if typ == 0 && l == 2 {
			vlan = int(binary.BigEndian.Uint16(bpdu[off+4:]) & 0x0fff)
			break
		}
		off += 4 + l
	}
	return bpdu, tag, vlan, nil
}
