package main

// Packet builders and an independent checker for the NAT64 tests. The checker
// recomputes every checksum from scratch, so a translation that adjusts one
// incrementally is compared with the plain definition.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

const (
	pTCP   = 6
	pUDP   = 17
	pICMP  = 1
	pICMP6 = 58
)

func csum(b []byte, seed uint32) uint16 { return ^fold(seed + sum16(b)) }

func pseudo4(src, dst netip.Addr, length int, proto byte) uint32 {
	return addrSum(src, dst) + uint32(length) + uint32(proto)
}

// l4 fills in the checksum of a TCP, UDP or ICMP(v6) message sent from src to dst.
func l4(proto byte, src, dst netip.Addr, m []byte) []byte {
	m = append([]byte(nil), m...)
	at := map[byte]int{pTCP: 16, pUDP: 6, pICMP: 2, pICMP6: 2}[proto]
	m[at], m[at+1] = 0, 0
	var ck uint16
	switch {
	case proto == pICMP:
		ck = csum(m, 0)
	case src.Is4():
		ck = csum(m, pseudo4(src, dst, len(m), proto))
	default:
		ck = csum(m, pseudo6(src, dst, len(m), proto))
	}
	if proto == pUDP && ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(m[at:], ck)
	return m
}

func tcpSeg(sport, dport uint16, flags byte, opts, data []byte) []byte {
	h := make([]byte, 20+len(opts))
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint32(h[4:], 0x01020304)
	binary.BigEndian.PutUint32(h[8:], 0x0a0b0c0d)
	h[12] = byte(len(h)/4) << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:], 65000)
	copy(h[20:], opts)
	return append(h, data...)
}

func udpDgram(sport, dport uint16, data []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(data)))
	return append(h, data...)
}

func icmpMsg(typ, code byte, rest uint32, data []byte) []byte {
	h := make([]byte, 8)
	h[0], h[1] = typ, code
	binary.BigEndian.PutUint32(h[4:], rest)
	return append(h, data...)
}

func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

// mk6 builds an IPv6 packet; ext are extension headers, already chained, whose
// first next-header is nh and whose last one must name proto.
func mk6(src, dst netip.Addr, nh byte, hop, tc byte, body []byte) []byte {
	h := make([]byte, 40)
	h[0], h[1] = 0x60|tc>>4, tc<<4
	binary.BigEndian.PutUint16(h[4:], uint16(len(body)))
	h[6], h[7] = nh, hop
	copy(h[8:], src.AsSlice())
	copy(h[24:], dst.AsSlice())
	return append(h, body...)
}

func mk4(src, dst netip.Addr, proto, ttl, tos byte, id, frag uint16, body []byte) []byte {
	h := make([]byte, 20)
	h[0], h[1] = 0x45, tos
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(body)))
	binary.BigEndian.PutUint16(h[4:], id)
	binary.BigEndian.PutUint16(h[6:], frag)
	h[8], h[9] = ttl, proto
	copy(h[12:], src.AsSlice())
	copy(h[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(h[10:], csum(h, 0))
	return append(h, body...)
}

// tcp6 and friends build whole packets with valid checksums.
func tcp6(src, dst netip.Addr, flags byte, opts []byte, n int) []byte {
	return mk6(src, dst, pTCP, 64, 0, l4(pTCP, src, dst, tcpSeg(40000, 443, flags, opts, payload(n))))
}
func udp6(src, dst netip.Addr, n int) []byte {
	return mk6(src, dst, pUDP, 64, 0, l4(pUDP, src, dst, udpDgram(5353, 53, payload(n))))
}
func ping6(src, dst netip.Addr, typ byte, n int) []byte {
	return mk6(src, dst, pICMP6, 64, 0, l4(pICMP6, src, dst, icmpMsg(typ, 0, 0x12340001, payload(n))))
}
func tcp4(src, dst netip.Addr, flags byte, n int) []byte {
	return mk4(src, dst, pTCP, 64, 0, 7, 0x4000, l4(pTCP, src, dst, tcpSeg(443, 40000, flags, nil, payload(n))))
}
func udp4(src, dst netip.Addr, n int) []byte {
	return mk4(src, dst, pUDP, 64, 0, 7, 0, l4(pUDP, src, dst, udpDgram(53, 5353, payload(n))))
}
func ping4(src, dst netip.Addr, typ byte, n int) []byte {
	return mk4(src, dst, pICMP, 64, 0, 7, 0, l4(pICMP, src, dst, icmpMsg(typ, 0, 0x12340001, payload(n))))
}

// parsed is what checkPacket reads from a packet.
type parsed struct {
	v6       bool
	src, dst netip.Addr
	proto    byte // upper layer, after any fragment header
	ttl, tos byte
	df, mf   bool
	fragOff  int
	fragID   uint32
	frag     bool
	l4       []byte
}

// checkPacket validates lengths and every checksum, and returns the fields.
func checkPacket(t *testing.T, p []byte) parsed {
	t.Helper()
	r, err := checkPkt(p)
	if err != nil {
		t.Fatalf("%v\n% x", err, p)
	}
	return r
}

func checkPkt(p []byte) (parsed, error) {
	var r parsed
	if len(p) < 20 {
		return r, fmt.Errorf("short packet")
	}
	switch p[0] >> 4 {
	case 4:
		if p[0] != 0x45 {
			return r, fmt.Errorf("IPv4 header length %d", p[0]&15)
		}
		if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
			return r, fmt.Errorf("IPv4 total length %d, packet %d", binary.BigEndian.Uint16(p[2:]), len(p))
		}
		if csum(p[:20], 0) != 0 {
			return r, fmt.Errorf("bad IPv4 header checksum")
		}
		fl := binary.BigEndian.Uint16(p[6:])
		r = parsed{src: netip.AddrFrom4([4]byte(p[12:16])), dst: netip.AddrFrom4([4]byte(p[16:20])), proto: p[9], ttl: p[8], tos: p[1],
			df: fl&0x4000 != 0, mf: fl&0x2000 != 0, fragOff: int(fl&0x1fff) * 8, fragID: uint32(binary.BigEndian.Uint16(p[4:])), l4: p[20:]}
		r.frag = r.mf || r.fragOff != 0
	case 6:
		if len(p) < 40 || int(binary.BigEndian.Uint16(p[4:]))+40 != len(p) {
			return r, fmt.Errorf("IPv6 payload length %d, packet %d", binary.BigEndian.Uint16(p[4:]), len(p))
		}
		r = parsed{v6: true, src: netip.AddrFrom16([16]byte(p[8:24])), dst: netip.AddrFrom16([16]byte(p[24:40])), proto: p[6], ttl: p[7],
			tos: p[0]<<4 | p[1]>>4, l4: p[40:]}
		if r.proto == 44 {
			f := p[40:48]
			v := binary.BigEndian.Uint16(f[2:])
			r.proto, r.frag, r.fragOff, r.mf, r.fragID, r.l4 = f[0], true, int(v&0xfff8), v&1 == 1, binary.BigEndian.Uint32(f[4:]), p[48:]
		}
	default:
		return r, fmt.Errorf("IP version %d", p[0]>>4)
	}
	if r.frag {
		return r, nil // the checksum covers the reassembled datagram
	}
	m := r.l4
	if need := map[byte]int{pTCP: 20, pUDP: 8, pICMP: 8, pICMP6: 8}[r.proto]; len(m) < need {
		return r, fmt.Errorf("short upper-layer header (protocol %d, %d bytes)", r.proto, len(m))
	}
	var ok bool
	switch r.proto {
	case pTCP, pUDP:
		if r.proto == pUDP && !r.v6 && binary.BigEndian.Uint16(m[6:]) == 0 {
			return r, nil
		}
		if r.v6 {
			ok = csum(m, pseudo6(r.src, r.dst, len(m), r.proto)) == 0
		} else {
			ok = csum(m, pseudo4(r.src, r.dst, len(m), r.proto)) == 0
		}
		if r.proto == pUDP && binary.BigEndian.Uint16(m[6:]) == 0 {
			return r, fmt.Errorf("IPv6 UDP without a checksum")
		}
	case pICMP:
		ok = !r.v6 && csum(m, 0) == 0
	case pICMP6:
		ok = r.v6 && csum(m, pseudo6(r.src, r.dst, len(m), pICMP6)) == 0
	default:
		ok = true
	}
	if !ok {
		return r, fmt.Errorf("bad protocol %d checksum", r.proto)
	}
	return r, nil
}
