package main

import (
	"encoding/binary"
	"net/netip"
)

// ============================================================================
// IPv4/UDP datagrams built and read by hand for the WAN's DHCPv4 client. Before it
// has an address the client must send from 0.0.0.0 (RFC 2131 4.1), and must see the
// server's answer whatever reverse-path filtering thinks of its source: a UDP socket
// gives neither (the kernel picks another interface's address as the source, and drops
// the offer when no route leads back to the server). So the client sends and receives
// through a packet socket, and this is the codec for it. Portable and tested.
// ============================================================================

// dhcpCsum is the Internet checksum (RFC 1071) of b, starting from sum.
func dhcpCsum(sum uint32, b []byte) uint16 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func udpPseudoSum(src, dst netip.Addr, udpLen int) uint32 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	for i := 0; i < 4; i += 2 {
		sum += uint32(s[i])<<8 | uint32(s[i+1])
		sum += uint32(d[i])<<8 | uint32(d[i+1])
	}
	return sum + 17 + uint32(udpLen)
}

// buildUDP4 returns an IPv4 packet (no link-layer header) carrying payload.
func buildUDP4(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	ulen := 8 + len(payload)
	b := make([]byte, 20+ulen)
	b[0], b[1] = 0x45, 0x10 // version 4, 20-byte header; low-delay TOS as DHCP clients use
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8], b[9] = 64, 17 // TTL, UDP
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], dhcpCsum(0, b[:20]))
	u := b[20:]
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(ulen))
	copy(u[8:], payload)
	c := dhcpCsum(udpPseudoSum(src, dst, ulen), u)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	return b
}

// parseUDP4 reads an IPv4 packet: a whole (unfragmented) UDP datagram with good
// checksums, or ok false. Without checkUDP the UDP checksum is not verified: the kernel
// says so for a packet whose checksum it left to the hardware (a veth peer, an
// offloading NIC), where the field holds only a partial sum.
func parseUDP4(b []byte, checkUDP bool) (src, dst netip.AddrPort, payload []byte, ok bool) {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return
	}
	hl := int(b[0]&0x0f) * 4
	tl := int(binary.BigEndian.Uint16(b[2:]))
	if hl < 20 || tl < hl+8 || tl > len(b) || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 || dhcpCsum(0, b[:hl]) != 0 {
		return
	}
	u := b[hl:tl]
	ulen := int(binary.BigEndian.Uint16(u[4:]))
	if ulen < 8 || ulen > len(u) {
		return
	}
	u = u[:ulen]
	sa, da := netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	if checkUDP && binary.BigEndian.Uint16(u[6:]) != 0 && dhcpCsum(udpPseudoSum(sa, da, ulen), u) != 0 {
		return
	}
	return netip.AddrPortFrom(sa, binary.BigEndian.Uint16(u[0:])), netip.AddrPortFrom(da, binary.BigEndian.Uint16(u[2:])), u[8:], true
}

// dhcpClientFilter is a classic BPF program for the client's packet socket (offsets
// from the IP header): first fragments of UDP datagrams to port 68, nothing else.
// Each row is code, jt, jf, k.
var dhcpClientFilter = [][4]uint32{
	{0x30, 0, 0, 9},       // ldb [9]            protocol
	{0x15, 0, 6, 17},      // jeq #17 else drop
	{0x28, 0, 0, 6},       // ldh [6]            flags and fragment offset
	{0x45, 4, 0, 0x1fff},  // jset #0x1fff -> drop (a later fragment)
	{0xb1, 0, 0, 0},       // ldxb 4*([0]&0xf)   header length
	{0x48, 0, 0, 2},       // ldh [x+2]          destination port
	{0x15, 0, 1, 68},      // jeq #68 else drop
	{0x06, 0, 0, 0x40000}, // ret: accept
	{0x06, 0, 0, 0},       // drop
}
