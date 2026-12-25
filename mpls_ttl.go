package main

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// ICMP time exceeded for labelled packets (RFC 3032 section 2.3, RFC 4950). Linux drops
// a labelled packet whose TTL runs out without telling anyone, so traceroute cannot see
// the hop. A packet socket sees the packet anyway: this builds the reply and decides
// where to send it. mpls_ttl_linux.go does the I/O.

const (
	mplsEtherType  = 0x8847
	ttlQuoteLen    = 128 // RFC 4884: the quoted datagram is padded to this before extensions
	ttlReplyPerSec = 50
)

// parseExpired splits a labelled packet into its label stack entries (4 bytes each, as
// received) and the IPv4 packet under them. ok is false when it must not be answered:
// not IPv4, a later fragment, an unusable source, or itself an ICMP error.
func parseExpired(b []byte) (stack, ip []byte, ok bool) {
	n := 0
	for {
		if n+4 > len(b) {
			return nil, nil, false
		}
		bottom := b[n+2]&1 != 0
		n += 4
		if bottom {
			break
		}
	}
	stack, ip = b[:n], b[n:]
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return nil, nil, false
	}
	ihl, total := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:]))
	if ihl < 20 || total < ihl || total > len(ip) {
		return nil, nil, false
	}
	ip = ip[:total] // without Ethernet padding
	src := netip.AddrFrom4([4]byte(ip[12:16]))
	if src.IsUnspecified() || src.IsMulticast() || src.IsLoopback() || src == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil, nil, false
	}
	if binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
		return nil, nil, false
	}
	if ip[9] == 1 && len(ip) > ihl {
		switch ip[ihl] {
		case 3, 4, 5, 11, 12: // never answer an ICMP error with another
			return nil, nil, false
		}
	}
	return stack, ip, true
}

// buildTimeExceeded returns the IPv4 packet telling orig's sender that its TTL ran out
// here, with the label stack the packet arrived with (RFC 4950).
func buildTimeExceeded(src netip.Addr, stack, orig []byte, id uint16) []byte {
	ext := make([]byte, 8+len(stack))
	ext[0] = 0x20 // extension version 2
	binary.BigEndian.PutUint16(ext[4:], uint16(4+len(stack)))
	ext[6], ext[7] = 1, 1 // MPLS label stack, incoming
	copy(ext[8:], stack)
	binary.BigEndian.PutUint16(ext[2:], ipChecksum(ext))

	icmp := make([]byte, 8+ttlQuoteLen, 8+ttlQuoteLen+len(ext))
	icmp[0] = 11              // time exceeded, code 0: TTL in transit
	icmp[5] = ttlQuoteLen / 4 // length of the quoted datagram (RFC 4884)
	copy(icmp[8:], orig)      // truncated or zero padded
	icmp = append(icmp, ext...)
	binary.BigEndian.PutUint16(icmp[2:], ipChecksum(icmp))

	p := make([]byte, 20, 20+len(icmp))
	p[0], p[1] = 0x45, 0xc0
	binary.BigEndian.PutUint16(p[2:], uint16(20+len(icmp)))
	binary.BigEndian.PutUint16(p[4:], id)
	p[8], p[9] = 64, 1
	s, d := src.As4(), [4]byte(orig[12:16])
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], ipChecksum(p[:20]))
	return append(p, icmp...)
}

// ttlRoute says where a reply goes: the way the expired packet was going, so that a core
// router without a route back (a BGP-free core, or a VPN) does not need one.
type ttlRoute struct {
	path   *lfibPath // send to this neighbor, under labels
	labels []byte    // label stack entries; empty sends a plain IP packet
	vrf    string    // path == nil: route the reply in this VRF ("" the default table)
}

// routeTTLReply looks up the labels an expired packet arrived with. lfib answers for
// labels LDP installed and vrfs for this router's VPN labels.
func routeTTLReply(stack []byte, lfib func(uint32) (lfibEntry, bool), vrfs map[uint32]string) (ttlRoute, bool) {
	// explicit null is popped here, and what is under it decides
	for len(stack) >= 4 && binary.BigEndian.Uint32(stack)>>12 == 0 {
		stack = stack[4:]
	}
	if len(stack) < 4 {
		return ttlRoute{}, true
	}
	top := binary.BigEndian.Uint32(stack) >> 12
	if vrf, ok := vrfs[top]; ok {
		return ttlRoute{vrf: vrf}, true
	}
	e, ok := lfib(top)
	if ok && e.VRF != "" {
		return ttlRoute{vrf: e.VRF}, true
	}
	if !ok || len(e.Paths) == 0 {
		return ttlRoute{}, false
	}
	path := e.Paths[0]
	rest := stack[4:]
	if !path.NextHop.IsValid() { // the label ends here: what is under it decides
		return routeTTLReply(rest, lfib, vrfs)
	}
	var out []byte
	for i, l := range path.Out { // swap: fresh TTL, bottom of stack only if nothing follows
		v := l<<12 | 64
		if i == len(path.Out)-1 && len(rest) == 0 {
			v |= 1 << 8
		}
		out = binary.BigEndian.AppendUint32(out, v)
	}
	for i := 0; i+4 <= len(rest); i += 4 {
		v := binary.BigEndian.Uint32(rest[i:])&^0xff | 64
		out = binary.BigEndian.AppendUint32(out, v)
	}
	return ttlRoute{path: &path, labels: out}, true
}

// tokenBucket limits the replies, so that low-TTL floods are not amplified.
type tokenBucket struct {
	rate, have float64
	last       time.Time
}

func (t *tokenBucket) take(now time.Time) bool {
	if t.last.IsZero() {
		t.have = t.rate
	} else {
		t.have = min(t.rate, t.have+now.Sub(t.last).Seconds()*t.rate)
	}
	t.last = now
	if t.have < 1 {
		return false
	}
	t.have--
	return true
}
