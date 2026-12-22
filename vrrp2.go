package main

// VRRPv2 (RFC 3768) for the IPv4 groups, chosen for the router with "fhrp version
// vrrp v2". The election is that of VRRPv3; what differs is the message (whole
// seconds, no pseudo-header in the checksum, 8 bytes of authentication data that
// RFC 3768 5.3.6 and 5.3.10 leave unused), the skew time (parts of a second, not of
// the interval), and that a message with another interval than the group's own is
// dropped (7.1) instead of followed.

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// advert4v2 is a VRRPv2 advertisement with its IP header.
func advert4v2(src netip.Addr, id, prio int, interval time.Duration, addrs []netip.Addr) []byte {
	b := []byte{0x21, byte(id), byte(prio), byte(len(addrs)), 0, byte(min(interval/time.Second, 255)), 0, 0}
	for _, a := range addrs {
		b = append(b, a.AsSlice()...)
	}
	b = append(b, make([]byte, 8)...)
	binary.BigEndian.PutUint16(b[6:], ipChecksum(b))
	return ip4Packet(src, vrrp4Group, 0, 255, 112, b)
}

// decodeVRRP4v2 parses a VRRPv2 packet (from the IP header) for group id. Only
// authentication type 0 is accepted: RFC 3768 removed the others.
func decodeVRRP4v2(pkt []byte, id int) (a vrrpAdvert, ok bool) {
	src, b, ok := vrrp4Message(pkt)
	if !ok || b[0] != 0x21 || int(b[1]) != id || b[4] != 0 {
		return a, false
	}
	n := int(b[3])
	// the authentication data belongs to the packet, but senders exist that leave it out
	if len(b) < 8+4*n || ipChecksum(b) != 0 {
		return a, false
	}
	a = vrrpAdvert{source: src, priority: int(b[2]), interval: time.Duration(b[5]) * time.Second}
	for i := 0; i < n; i++ {
		a.addrs = append(a.addrs, netip.AddrFrom4([4]byte(b[8+4*i:])))
	}
	return a, a.interval > 0
}
