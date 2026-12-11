package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Socket options for BGP sessions: TCP MD5 signatures (RFC 2385) and the
// generalised TTL security mechanism (RFC 5082). The byte layouts here are
// portable so they are unit-tested everywhere; applying them is Linux-only.

const (
	tcpMD5Len    = 216 // sizeof(struct tcp_md5sig)
	tcpMD5MaxKey = 80
)

// tcpMD5Sig encodes struct tcp_md5sig for the peer address. v6Socket selects the
// AF_INET6 form (an IPv4 peer is then written as an IPv4-mapped address), which a
// dual-stack socket requires.
func tcpMD5Sig(peer netip.Addr, key string, v6Socket bool) ([]byte, error) {
	if len(key) == 0 || len(key) > tcpMD5MaxKey {
		return nil, errors.New("tcp md5 key must be 1-80 bytes")
	}
	b := make([]byte, tcpMD5Len)
	peer = peer.Unmap()
	switch {
	case v6Socket:
		binary.LittleEndian.PutUint16(b[0:], 10) // AF_INET6
		a := netip.AddrFrom16(peer.As16())
		copy(b[8:24], a.AsSlice())
	case peer.Is4():
		binary.LittleEndian.PutUint16(b[0:], 2) // AF_INET
		copy(b[4:8], peer.AsSlice())
	default:
		return nil, errors.New("an IPv6 peer needs an IPv6 socket")
	}
	// tcpm_flags (128), tcpm_prefixlen (129), tcpm_keylen (130), tcpm_ifindex (132), tcpm_key (136)
	binary.LittleEndian.PutUint16(b[130:], uint16(len(key)))
	copy(b[136:], key)
	return b, nil
}

// bgpTTLs returns the outgoing TTL (0: leave the default) and the minimum
// acceptable incoming TTL (0: none) for a neighbor.
func bgpTTLs(n *NeighborConfig) (ttl, minTTL int) {
	switch {
	case n.TTLSecurity > 0:
		return 255, 256 - n.TTLSecurity
	case n.EBGPMultihop > 0:
		return n.EBGPMultihop, 0
	}
	return 0, 0
}
