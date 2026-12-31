package main

// The encapsulation of SRv6 policies (srv6_policy.go): H.Encaps.Red of RFC 8986 with a
// segment list, done by a tc program on the egress of the device "srv6pol".
//
// A route that uses a policy points at that device and carries a tunnel key: the policy's
// number and, for a VPN, the service SID. The program looks the number up, chooses one of
// the policy's segment lists by the flow's hash, writes the outer IPv6 header and the
// routing header, with the service SID as the last segment, and lets the packet arrive on
// the device again. From there on it is an ordinary IPv6 packet that this router forwards
// to the first segment: with the equal paths, the fast reroute and the firewall of the
// main table.
//
// Why not the kernel's own encapsulation: a route has one encapsulation per path, so a
// policy that changes would have to be written into every route that uses it, and the
// kernel looks the outer packet of a VRF's route up in the VRF (docs/srv6.md). Here one
// write to a map moves all routes at once.

import (
	"encoding/binary"
	"net/netip"
)

const (
	srv6PolLists = 8  // segment lists of a policy
	srv6PolSegs  = 10 // segments of a list, without the service SID
	srv6PolHdr   = 40 + 8 + 16*srv6PolSegs

	// The value of a policy: the upper bounds of its lists' shares of 0..65535, then the
	// lists: length of the headers, where the service SID goes (0: there is none), and the
	// headers as they are written.
	srv6PolSlot  = 8 + srv6PolHdr
	srv6PolValue = 4*srv6PolLists + srv6PolLists*srv6PolSlot

	srv6PolEntries = 4096
	srv6PolStats   = 24 // packets, octets, dropped

	// SRv6 encapsulation is an IPv6 header and a routing header of type 4 (RFC 8754)
	ipv6RoutingHeader = 43
	srhType           = 4

	bpfRoomFixedGSO  = 1 << 0
	bpfRoomEncapIPv6 = 1 << 2

	// the hop limit on the wire is 64: the packet is forwarded once in this router
	srv6PolHopLimit = 65
)

// srv6Encap is a segment list as the program writes it.
type srv6Encap struct {
	Weight uint32
	Segs   []netip.Addr
}

// srv6PolHeaders builds the outer headers for segs, with the service SID behind them if
// service is set; at is the place of that SID in the frame. The first segment is only the
// destination address: that is what makes it the reduced encapsulation.
func srv6PolHeaders(src netip.Addr, segs []netip.Addr, service bool) (b []byte, at uint32) {
	n := len(segs) + int(b2i(service))
	b = make([]byte, 40, srv6PolHdr)
	b[0], b[7] = 0x60, srv6PolHopLimit
	copy(b[8:], src.AsSlice())
	if len(segs) > 0 {
		copy(b[24:], segs[0].AsSlice())
	} else {
		at = 14 + 24
	}
	if n < 2 {
		return b, at
	}
	b[6] = ipv6RoutingHeader
	// next header, length in 8 octets, type, segments left, last entry, flags, tag
	b = append(b, 0, byte(2*(n-1)), srhType, byte(n-1), byte(n-2), 0, 0, 0)
	if service {
		at = 14 + 48
		b = append(b, make([]byte, 16)...)
	}
	for i := len(segs) - 1; i > 0; i-- {
		b = append(b, segs[i].AsSlice()...)
	}
	return b, at
}

// srv6PolBytes is the map value of a policy.
func srv6PolBytes(src netip.Addr, lists []srv6Encap, service bool) []byte {
	v := make([]byte, srv6PolValue)
	var sum, got uint64
	for _, l := range lists[:min(len(lists), srv6PolLists)] {
		sum += uint64(max(l.Weight, 1))
	}
	for i, l := range lists[:min(len(lists), srv6PolLists)] {
		got += uint64(max(l.Weight, 1))
		binary.NativeEndian.PutUint32(v[4*i:], uint32(got*65536/sum))
		s := v[4*srv6PolLists+i*srv6PolSlot:]
		hdr, at := srv6PolHeaders(src, l.Segs, service)
		binary.NativeEndian.PutUint32(s, uint32(len(hdr)))
		binary.NativeEndian.PutUint32(s[4:], at)
		copy(s[8:], hdr)
	}
	return v
}

// srv6PolKey is the map key and the tunnel ID of a policy: with a service SID or without.
func srv6PolKey(id uint32, service bool) uint32 { return id<<1 | uint32(b2i(service)) }

// srv6PolProgram is the tc program. pol maps the tunnel ID to the policy's value, stats to
// its counters.
func srv6PolProgram(pol, stats int) *bpfAsm {
	const (
		key   = -48 // struct bpf_tunnel_key
		id    = -52
		tmp   = -56
		proto = -60
	)
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 16) // protocol
	a.stx(bpfW, rFP, proto, r1)
	a.jK(bpfJEQ, r1, le16(0x0800), "ip")
	a.jK(bpfJNE, r1, le16(0x86dd), "shot")
	a.label("ip")
	for off := int16(key); off < 0; off += 8 {
		a.st(bpfDW, rFP, off, 0)
	}
	a.movX(r1, r6)
	a.movX(r2, rFP)
	a.addK(r2, key)
	a.movK(r3, tunnelKeyLen)
	a.movK(r4, bpfFTunnelIPv6)
	a.call(fnSkbGetTunnelKey)
	a.jK(bpfJNE, r0, 0, "shot") // not from a route of ours
	a.ldx(bpfW, r1, rFP, key)
	a.stx(bpfW, rFP, id, r1)
	look := func(m int) {
		a.ldMapFD(r1, m)
		a.movX(r2, rFP)
		a.addK(r2, id)
		a.call(fnMapLookup)
	}
	look(pol)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r9, r0)
	a.movX(r1, r6)
	a.call(fnGetHashRecalc)
	a.movX(r7, r0)
	a.movX(r1, r7)
	a.rshK(r1, 16)
	a.andK(r1, 0xffff)
	for i := range srv6PolLists {
		next := a.unique("list")
		a.ldx(bpfW, r2, r9, int16(4*i))
		a.jX(bpfJGE, r1, r2, next)
		a.addK(r9, int32(4*srv6PolLists+i*srv6PolSlot))
		a.ja("chosen")
		a.label(next)
	}
	a.ja("drop")
	a.label("chosen")
	a.ldx(bpfW, r8, r9, 0)
	a.jK(bpfJLT, r8, 40, "drop")
	a.jK(bpfJGT, r8, srv6PolHdr, "drop")
	a.movX(r1, r6)
	a.movX(r2, r8)
	a.movK(r3, bpfAdjRoomMAC)
	a.movK(r4, bpfRoomFixedGSO|bpfRoomEncapIPv6)
	a.call(fnSkbAdjustRoom)
	a.jK(bpfJNE, r0, 0, "drop")
	store := func(at int32, from bpfReg, fromOff, n int32) {
		a.movX(r1, r6)
		if at >= 0 {
			a.movK(r2, at)
		}
		a.movX(r3, from)
		a.addK(r3, fromOff)
		if n > 0 {
			a.movK(r4, n)
		}
		a.movK(r5, 0)
		a.call(fnSkbStoreBytes)
		a.jK(bpfJNE, r0, 0, "drop")
	}
	a.movX(r4, r8)
	store(14, r9, 8, 0)
	// version, and the flow label for the equal paths of the routers on the way
	a.andK(r7, 0xfffff)
	a.orK(r7, 0x60000000)
	a.be(r7, 32)
	a.stx(bpfW, rFP, tmp, r7)
	store(14, rFP, tmp, 4)
	a.ldx(bpfW, r1, r6, 0) // the length on the wire is set by segmentation offload again
	a.subK(r1, 14+40)
	a.be(r1, 16)
	a.stx(bpfH, rFP, tmp, r1)
	store(14+4, rFP, tmp, 2)
	// what is inside: in the routing header, or in the IPv6 header without one
	a.movK(r1, 4)
	a.ldx(bpfW, r2, rFP, proto)
	a.jK(bpfJEQ, r2, le16(0x0800), "inner")
	a.movK(r1, 41)
	a.label("inner")
	a.stx(bpfB, rFP, tmp, r1)
	a.movK(r2, 14+40)
	a.jK(bpfJNE, r8, 40, "next")
	a.movK(r2, 14+6)
	a.label("next")
	store(-1, rFP, tmp, 1)
	a.ldx(bpfW, r2, r9, 4)
	a.jK(bpfJEQ, r2, 0, "bare")
	store(-1, rFP, key+28, 16) // local_ipv6: where the route sends its packets
	a.label("bare")
	a.st(bpfH, rFP, tmp, le16(0x86dd))
	store(12, rFP, tmp, 2)
	a.movK(r1, 0)
	a.stx(bpfW, r6, 8, r1) // a mark belongs to the packet inside
	look(stats)
	a.jK(bpfJEQ, r0, 0, "send")
	a.movK(r1, 1)
	a.xadd(r0, 0, r1)
	a.ldx(bpfW, r1, r6, 0)
	a.subK(r1, 14)
	a.xadd(r0, 8, r1)
	a.label("send")
	a.ldx(bpfW, r1, r6, 40) // ifindex
	a.movK(r2, bpfFIngress)
	a.call(fnRedirect)
	a.exit()
	a.label("drop")
	look(stats)
	a.jK(bpfJEQ, r0, 0, "shot")
	a.movK(r1, 1)
	a.xadd(r0, 16, r1)
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

const srv6PolicyDevice = "srv6pol"

// srv6PolicyDP is the device of the policies in the kernel (srv6_policy_linux.go).
type srv6PolicyDP interface {
	Device(mtu int) (ifindex int, err error)
	RemoveDevice() error
	Put(id uint32, val []byte) error
	Del(id uint32) error
	Stats(id uint32) [3]uint64 // packets, octets, dropped
	// Source is the source address of the kernel's End.B6.Encaps; an invalid one takes back
	// what was set.
	Source(a netip.Addr) error
	Close() error
}
