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
	if len(key) == 0 {
		return nil, errors.New("tcp md5 key must be 1-80 bytes")
	}
	return tcpMD5Prefix(hostPrefix(peer), key, v6Socket)
}

// tcpMD5Prefix is tcpMD5Sig for an address or a range of addresses, which needs the option
// TCP_MD5SIG_EXT. An empty key removes the one the socket has for the same range.
func tcpMD5Prefix(p netip.Prefix, key string, v6Socket bool) ([]byte, error) {
	if len(key) > tcpMD5MaxKey {
		return nil, errors.New("tcp md5 key must be 1-80 bytes")
	}
	b := make([]byte, tcpMD5Len)
	peer := p.Addr()
	switch {
	case !p.IsValid():
		return nil, errors.New("invalid peer address")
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
	if !p.IsSingleIP() {
		b[128], b[129] = 1, byte(p.Bits()) // TCP_MD5SIG_FLAG_PREFIX; of the IPv4 address, if it is one
	}
	binary.LittleEndian.PutUint16(b[130:], uint16(len(key)))
	copy(b[136:], key)
	return b, nil
}

// inetDiagConnReq is an inet_diag_req_v2 for one TCP connection of this host; device is
// the index of the device it is bound to.
func inetDiagConnReq(local, remote netip.AddrPort, device int) []byte {
	b := inetDiagReq(syscall_AF_INET, 6)
	b[2] = 1 << (2 - 1) // INET_DIAG_INFO: the MD5 keys come with it
	la, ra := local.Addr().Unmap(), remote.Addr().Unmap()
	if la.Is6() {
		b[0] = syscall_AF_INET6
	}
	binary.BigEndian.PutUint16(b[8:], local.Port())
	binary.BigEndian.PutUint16(b[10:], remote.Port())
	copy(b[12:28], la.AsSlice())
	copy(b[28:44], ra.AsSlice())
	binary.NativeEndian.PutUint32(b[44:], uint32(device))
	for i := 48; i < 56; i++ {
		b[i] = 0xff // INET_DIAG_NOCOOKIE
	}
	return b
}

// parseDiagMD5 reads the MD5 keys (INET_DIAG_MD5SIG) from an inet_diag_msg.
func parseDiagMD5(b []byte) (keys []string, listening, ok bool) {
	if len(b) < 72 {
		return nil, false, false
	}
	listening = b[1] == 10 // TCP_LISTEN
	for a := b[72:]; len(a) >= 4; {
		n := int(binary.NativeEndian.Uint16(a))
		if n < 4 || n > len(a) {
			return nil, false, false
		}
		if binary.NativeEndian.Uint16(a[2:])&0x3fff == 18 {
			// struct tcp_diag_md5sig: family, prefix length, key length, address, key
			for v := a[4:n]; len(v) >= 100; v = v[100:] {
				keys = append(keys, string(v[20:20+min(int(binary.NativeEndian.Uint16(v[2:])), tcpMD5MaxKey)]))
			}
		}
		a = a[min((n+3)&^3, len(a)):]
	}
	return keys, listening, true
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
