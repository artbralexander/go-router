package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// runCBPF runs the classic BPF subset the client filter uses.
func runCBPF(t *testing.T, prog [][4]uint32, p []byte) uint32 {
	t.Helper()
	var a, x uint32
	ld := func(off uint32, n int) (uint32, bool) {
		if int(off)+n > len(p) {
			return 0, false
		}
		if n == 1 {
			return uint32(p[off]), true
		}
		return uint32(binary.BigEndian.Uint16(p[off:])), true
	}
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		ok := true
		switch in[0] {
		case 0x30:
			a, ok = ld(in[3], 1)
		case 0x28:
			a, ok = ld(in[3], 2)
		case 0x48:
			a, ok = ld(x+in[3], 2)
		case 0xb1:
			var v uint32
			v, ok = ld(in[3], 1)
			x = 4 * (v & 0xf)
		case 0x15:
			if a == in[3] {
				pc += int(in[1])
			} else {
				pc += int(in[2])
			}
		case 0x45:
			if a&in[3] != 0 {
				pc += int(in[1])
			} else {
				pc += int(in[2])
			}
		case 0x06:
			return in[3]
		default:
			t.Fatalf("opcode %#x", in[0])
		}
		if !ok {
			return 0
		}
	}
	t.Fatal("ran off the end")
	return 0
}

func TestDHCPRawPacketRoundTrip(t *testing.T) {
	payload := []byte("a dhcp message of odd length")
	b := buildUDP4(netip.IPv4Unspecified(), netip.MustParseAddr("255.255.255.255"), 68, 67, payload)
	if b[12] != 0 || b[15] != 0 || b[16] != 255 {
		t.Fatalf("addresses %x", b[12:20])
	}
	src, dst, got, ok := parseUDP4(b, true)
	if !ok || string(got) != string(payload) || src.String() != "0.0.0.0:68" || dst.String() != "255.255.255.255:67" {
		t.Fatalf("%v %v %q %v", src, dst, got, ok)
	}
	// a known header checksum (RFC 1071 example data)
	if c := dhcpCsum(0, []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}); c != ^uint16(0xddf2) {
		t.Errorf("checksum %#x", c)
	}
	// corruptions are refused
	for i, mut := range []func([]byte){
		func(p []byte) { p[25] ^= 1 },                                          // UDP checksum
		func(p []byte) { p[15] ^= 1 },                                          // IP header checksum
		func(p []byte) { p[6] |= 0x20 },                                        // more fragments
		func(p []byte) { p[9] = 6 },                                            // TCP
		func(p []byte) { binary.BigEndian.PutUint16(p[2:], uint16(len(p)+1)) }, // truncated
		func(p []byte) { binary.BigEndian.PutUint16(p[24:], 4) },               // UDP length
		func(p []byte) { p[0] = 0x44 },                                         // header too short
	} {
		p := buildUDP4(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 67, 68, payload)
		mut(p)
		if _, _, _, ok := parseUDP4(p, true); ok {
			t.Errorf("corruption %d accepted", i)
		}
	}
	// no checksum (0) is allowed for UDP over IPv4
	p := buildUDP4(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 67, 68, payload)
	p[26], p[27] = 0, 0
	if _, _, _, ok := parseUDP4(p, true); !ok {
		t.Error("zero UDP checksum refused")
	}
	// a checksum the hardware fills in: accepted when the kernel says so
	p[26], p[27] = 0x12, 0x34
	if _, _, _, ok := parseUDP4(p, true); ok {
		t.Error("bad UDP checksum accepted")
	}
	if _, _, _, ok := parseUDP4(p, false); !ok {
		t.Error("checksum not ready: refused")
	}
	for n := range len(p) {
		parseUDP4(p[:n], true) // truncations must not panic
	}
}

func TestDHCPClientFilter(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("255.255.255.255")
	if runCBPF(t, dhcpClientFilter, buildUDP4(src, dst, 67, 68, []byte("x"))) == 0 {
		t.Error("reply to port 68 dropped")
	}
	if runCBPF(t, dhcpClientFilter, buildUDP4(src, dst, 68, 67, []byte("x"))) != 0 {
		t.Error("request to port 67 passed")
	}
	frag := buildUDP4(src, dst, 67, 68, []byte("x"))
	frag[7] = 8 // offset 64 bytes: a later fragment, its first bytes are no UDP header
	if runCBPF(t, dhcpClientFilter, frag) != 0 {
		t.Error("later fragment passed")
	}
	tcp := buildUDP4(src, dst, 67, 68, []byte("x"))
	tcp[9] = 6
	if runCBPF(t, dhcpClientFilter, tcp) != 0 {
		t.Error("TCP passed")
	}
	opts := buildUDP4(src, dst, 67, 68, []byte("x"))
	opts = append(opts[:20:20], append([]byte{1, 1, 1, 1}, opts[20:]...)...) // 24-byte header
	opts[0] = 0x46
	if runCBPF(t, dhcpClientFilter, opts) == 0 {
		t.Error("header with options: port not found")
	}
}
