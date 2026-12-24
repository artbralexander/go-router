package main

import (
	"encoding/binary"
	"net"
	"strings"
)

// CDP and UDLD frames: IEEE 802.3 with an LLC/SNAP header (organisation 00000c), sent to
// 01:00:0c:cc:cc:cc. No build tags: tested everywhere.

const (
	snapCDP  = 0x2000
	snapUDLD = 0x0111

	snapHeaderLen = 14 + 8
)

var snapMulticast = net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}

// encodeSNAP builds a frame, padded to the minimum length.
func encodeSNAP(src net.HardwareAddr, pid uint16, payload []byte) []byte {
	f := make([]byte, 0, max(60, snapHeaderLen+len(payload)))
	f = append(f, snapMulticast...)
	f = append(f, src...)
	f = binary.BigEndian.AppendUint16(f, uint16(8+len(payload)))
	f = append(f, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c)
	f = binary.BigEndian.AppendUint16(f, pid)
	f = append(f, payload...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

// parseSNAP returns the protocol and the payload of such a frame, without the padding.
func parseSNAP(f []byte) (pid uint16, payload []byte, ok bool) {
	if len(f) < snapHeaderLen || string(f[:6]) != string(snapMulticast) {
		return 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(f[12:]))
	if n < 8 || n > len(f)-14 || string(f[14:20]) != "\xaa\xaa\x03\x00\x00\x0c" {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(f[20:]), f[snapHeaderLen : 14+n], true
}

// snapFilter is the socket filter (classic BPF) that keeps received frames to
// 01:00:0c:cc:cc:cc and drops everything else, also what this host sends.
func snapFilter() [][4]uint32 {
	const (
		ldAbsW = 0x20
		ldAbsH = 0x28
		jeqK   = 0x15
		retK   = 0x06
		adOff  = 0xfffff000
	)
	return [][4]uint32{
		{ldAbsW, 0, 0, adOff + 4}, // pkttype
		{jeqK, 5, 0, 4},           // PACKET_OUTGOING
		{ldAbsW, 0, 0, 0},
		{jeqK, 0, 3, 0x01000ccc},
		{ldAbsH, 0, 0, 4},
		{jeqK, 0, 1, 0xcccc},
		{retK, 0, 0, 0xffff},
		{retK, 0, 0, 0},
	}
}

// The checksum of CDP and UDLD is the Internet checksum, except for the last octet of a
// message with an odd length: it is the low half of the last word instead of the high
// one. Cisco's CDP also adds that word as a signed number, which makes the sum one less
// when the octet is 0x80 or more. Other implementations calculate the plain Internet
// checksum. What the router sends has an even length in CDP, where all of them agree.
type snapSumKind int

const (
	sumInternet snapSumKind = iota // RFC 1071
	sumLowOctet                    // RFC 5171
	sumCisco                       // CDP on Cisco devices
)

func snapSum(b []byte, kind snapSumKind) uint16 {
	var s uint32
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		v := uint32(b[0])
		switch {
		case kind == sumInternet:
			v <<= 8
		case kind == sumCisco && v >= 0x80:
			v = 0xff00 | v - 1
		}
		s += v
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// snapSumOK checks a message, whose checksum is in octets 2 and 3, against the ways to
// calculate it.
func snapSumOK(b []byte, kinds ...snapSumKind) bool {
	got := binary.BigEndian.Uint16(b[2:])
	c := append([]byte(nil), b...)
	c[2], c[3] = 0, 0
	for _, k := range kinds {
		if snapSum(c, k) == got {
			return true
		}
	}
	return false
}

// snapTLV appends a TLV whose length counts its header.
func snapTLV(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(v)))
	return append(b, v...)
}

// wireText is text from the network as it may be shown: control characters would let a
// neighbor write to the operator's terminal.
func wireText(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r >= 0x20 && r != 0x7f && (r < 0x80 || r >= 0xa0) {
			return r
		}
		return -1
	}, strings.ToValidUTF8(string(b), "?"))
	return strings.TrimRight(s, "\n ")
}
