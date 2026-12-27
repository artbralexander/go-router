package main

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// The classifier behind selective multicast (tc egress, bgpr_ev_mcast), on two kinds of
// devices of a VNI:
//
//   - The VXLAN device. The lists of receivers are the kernel's (its multicast entries,
//     "bridge mdb"), but it cannot hold an empty list: this program drops a group that
//     nobody wants. It drops IGMP and MLD when no VTEP needs to see them. And it floods,
//     when it has to: a frame that gets the broadcast address goes past the kernel's lists,
//     once to every VTEP. IP multicast to the broadcast address of the link is as good for
//     hosts (RFC 1122 section 3.2.1.3 lets them take it), and the filters of multihomed
//     segments treat both alike.
//   - The ports of Ethernet segments. The bridge gives them every group, because the report
//     may have been heard by another VTEP, and this program lets through what is wanted.
//
// Anything selective is done only while the daemon lives and its lease runs: the decision is
// a tail call into a program array that only this process holds (see evpn_lease.go). When
// that fails, the frame is flooded.
//
// Maps (hash):
//
//	ports   ifindex -> mcPortValue
//	groups  ifindex, group, source or zeros (IPv4 as ::ffff:a.b.c.d) -> mcGroup...

const (
	mcProgName = "bgpr_ev_mcast"
	mcTCPrio   = 10

	mcFSelective = 1
	mcFQuiet4    = 2
	mcFQuiet6    = 4
	mcFRest4     = 8 // groups without an entry pass
	mcFRest6     = 16
	mcFHosts     = 32 // a segment's port: flooding is to let it pass

	mcPortDrops  = 8 // counters
	mcPortFloods = 16
	mcPortSent   = 24
	mcPortLen    = 32
	mcGroupLen   = 36

	mcGroupDrop  = 0
	mcGroupPass  = 1
	mcGroupFlood = 2 // its list of receivers is being changed

	mcSlotPass = 0
	mcSlotDrop = 1
)

func mcPortValue(flags uint32) []byte {
	return append(binary.NativeEndian.AppendUint32(nil, flags), make([]byte, mcPortLen-4)...)
}

func mcGroupKey(ifindex int, k mcKey) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(ifindex))
	g := k.Grp.As16()
	b = append(b, g[:]...)
	var s [16]byte
	if k.Src.IsValid() {
		s = k.Src.As16()
	}
	return append(b, s[:]...)
}

// mcVerdict is one of the programs behind the gate.
func mcVerdict(v int32) *bpfAsm {
	a := newBPFAsm()
	a.movK(r0, v)
	a.exit()
	return a
}

func mcProgram(ports, groups, lease, progs int) *bpfAsm {
	a := newBPFAsm()
	const (
		key = -40  // of groups
		grp = -36  // group in it
		src = -20  // source in it
		buf = -88  // 40 octets of headers
		slt = -96  // the gate's slot
		zro = -100 // the lease's key
	)
	lookup := func(fd int, at int32) {
		a.ldMapFD(r1, fd)
		a.movX(r2, rFP)
		a.addK(r2, at)
		a.call(fnMapLookup)
	}
	load := func(off, n int32) {
		a.movX(r1, r6)
		a.movK(r2, off)
		a.movX(r3, rFP)
		a.addK(r3, buf)
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "pass")
	}
	count := func(at int16) {
		a.movK(r1, 1)
		a.xadd(r9, at, r1)
	}
	a.movX(r6, r1)
	a.ldx(bpfW, r7, r6, skbIfindex)
	a.stx(bpfW, rFP, key, r7)
	lookup(ports, key)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r9, r0)
	a.ldx(bpfW, r7, r9, 0) // flags
	load(0, 14)
	a.ldx(bpfB, r1, rFP, buf)
	a.jK(bpfJSET, r1, 1, "group")
	a.ja("pass")
	a.label("group")
	a.ldx(bpfW, r2, rFP, buf)
	a.ldx(bpfH, r3, rFP, buf+4)
	a.movK(r4, -1)
	a.rshK(r4, 32)
	a.jX(bpfJNE, r2, r4, "typ")
	a.jK(bpfJEQ, r3, 0xffff, "pass") // broadcast
	a.label("typ")
	a.ldx(bpfH, r1, rFP, buf+12)
	a.be(r1, 16)
	a.jK(bpfJEQ, r1, 0x0800, "v4")
	a.jK(bpfJEQ, r1, 0x86dd, "v6")
	a.ja("pass")

	a.label("v4")
	load(14, 20)
	a.ldx(bpfB, r1, rFP, buf+9)
	a.jK(bpfJNE, r1, 2, "data4")
	a.jK(bpfJSET, r7, mcFQuiet4, "report")
	a.label("data4")
	a.ldx(bpfW, r2, rFP, buf+16)
	a.movX(r1, r2)
	a.be(r1, 32)
	a.movX(r3, r1)
	a.rshK(r3, 28)
	a.jK(bpfJNE, r3, 14, "pass")
	a.rshK(r1, 8)
	a.jK(bpfJEQ, r1, 0xe00000, "pass") // 224.0.0.0/24
	mapped := func(at int16, from int16) {
		a.st(bpfW, rFP, at, 0)
		a.st(bpfW, rFP, at+4, 0)
		a.st(bpfH, rFP, at+8, 0)
		a.st(bpfH, rFP, at+10, -1)
		a.ldx(bpfW, r2, rFP, from)
		a.stx(bpfW, rFP, at+12, r2)
	}
	mapped(grp, buf+16)
	mapped(src, buf+12)
	a.movK(r8, mcFRest4)
	a.ja("lookup")

	a.label("v6")
	load(14, 40)
	a.ldx(bpfB, r1, rFP, buf+24)
	a.jK(bpfJNE, r1, 0xff, "pass")
	for i := int16(0); i < 16; i += 4 {
		a.ldx(bpfW, r2, rFP, buf+24+i)
		a.stx(bpfW, rFP, grp+i, r2)
		a.ldx(bpfW, r2, rFP, buf+8+i)
		a.stx(bpfW, rFP, src+i, r2)
	}
	a.ldx(bpfB, r1, rFP, buf+6)
	a.jK(bpfJNE, r1, 0, "data6") // MLD has a router alert option
	load(54, 9)
	a.ldx(bpfB, r1, rFP, buf)
	a.jK(bpfJNE, r1, 58, "data6")
	a.ldx(bpfB, r1, rFP, buf+1)
	a.jK(bpfJNE, r1, 0, "data6")
	a.ldx(bpfB, r1, rFP, buf+8)
	a.jK(bpfJEQ, r1, icmp6MLDReportV2, "mld")
	a.jK(bpfJLT, r1, icmp6MLDQuery, "data6")
	a.jK(bpfJGT, r1, icmp6MLDDone, "data6")
	a.label("mld")
	a.jK(bpfJSET, r7, mcFQuiet6, "report")
	a.label("data6")
	a.ldx(bpfB, r1, rFP, grp+1)
	a.andK(r1, 15)
	a.jK(bpfJEQ, r1, 2, "pass") // link-local
	a.movK(r8, mcFRest6)

	a.label("lookup") // r8: the flag for groups without an entry
	a.jK(bpfJSET, r7, mcFSelective, "find")
	a.ja("flood")
	a.label("find")
	lookup(groups, key)
	a.jK(bpfJNE, r0, 0, "found")
	for i := int16(0); i < 16; i += 4 {
		a.st(bpfW, rFP, src+i, 0)
	}
	lookup(groups, key)
	a.jK(bpfJNE, r0, 0, "found")
	a.andX(r8, r7)
	a.jK(bpfJNE, r8, 0, "send")
	a.ja("drop")
	a.label("found")
	a.ldx(bpfW, r1, r0, 0)
	a.jK(bpfJEQ, r1, mcGroupDrop, "drop")
	a.jK(bpfJEQ, r1, mcGroupFlood, "flood")
	a.label("send")
	count(mcPortSent)
	a.st(bpfW, rFP, slt, mcSlotPass)
	a.ja("gate")

	a.label("report")
	a.jK(bpfJSET, r7, mcFSelective, "drop")
	a.ja("pass")
	a.label("drop")
	count(mcPortDrops)
	a.st(bpfW, rFP, slt, mcSlotDrop)

	a.label("gate")
	a.st(bpfW, rFP, zro, 0)
	lookup(lease, zro)
	a.jK(bpfJEQ, r0, 0, "flood")
	a.ldx(bpfDW, r8, r0, 0)
	a.call(fnKtimeGetNS)
	a.jX(bpfJGE, r0, r8, "flood")
	a.movX(r1, r6)
	a.ldMapFD(r2, progs)
	a.ldx(bpfW, r3, rFP, slt)
	a.call(fnTailCall) // returns only when the array is empty

	a.label("flood")
	count(mcPortFloods)
	a.jK(bpfJSET, r7, mcFHosts, "pass")
	a.st(bpfW, rFP, buf, -1)
	a.st(bpfH, rFP, buf+4, -1)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, buf)
	a.movK(r4, 6)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// mcFlagsOf is the program's view of a VNI's state, for its VXLAN device.
func (st *mcState) mcFlagsOf() (f uint32) {
	if !st.Selective {
		return 0
	}
	f = mcFSelective
	for fam, bits := range [2][2]uint32{{mcFQuiet4, mcFRest4}, {mcFQuiet6, mcFRest6}} {
		if st.Quiet[fam] {
			f |= bits[0]
		}
		if len(st.Rest[fam]) > 0 {
			f |= bits[1]
		}
	}
	return f
}

// ---------------------------------------------------------------- frames

// mcFilter is the socket filter of the listeners: IGMP, PIM over IPv4, and over IPv6 PIM and
// whatever has hop-by-hop options.
func mcFilter() [][4]uint32 {
	const ldh, ldb, jeq, ret = 0x28, 0x30, 0x15, 0x06
	return [][4]uint32{
		{ldh, 0, 0, 12},
		{jeq, 0, 3, 0x0800},
		{ldb, 0, 0, 23},
		{jeq, 5, 0, 2},
		{jeq, 4, 3, 103},
		{jeq, 0, 2, 0x86dd},
		{ldb, 0, 0, 20},
		{jeq, 1, 0, 0},
		{jeq, 0, 1, 103},
		{ret, 0, 0, 0xffff},
		{ret, 0, 0, 0},
	}
}

// mcParseFrame reads a membership message or a PIM hello.
func mcParseFrame(b []byte) (h mcHeard, ok bool) {
	if len(b) < 14 {
		return h, false
	}
	typ, p := binary.BigEndian.Uint16(b[12:]), b[14:]
	switch typ {
	case 0x0800:
		if len(p) < 20 || p[0]>>4 != 4 {
			return h, false
		}
		ihl, n := int(p[0]&15)*4, int(binary.BigEndian.Uint16(p[2:]))
		if ihl < 20 || n < ihl || n > len(p) || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
			return h, false
		}
		h.Src = addr4(p[12:16])
		return h, h.read(p[9], p[ihl:n])
	case 0x86dd:
		if len(p) < 40 || p[0]>>4 != 6 {
			return h, false
		}
		n := 40 + int(binary.BigEndian.Uint16(p[4:]))
		if n > len(p) {
			return h, false
		}
		h.V6, h.Src = true, netip.AddrFrom16([16]byte(p[8:24]))
		next, hops, body := p[6], p[7], p[40:n]
		if next == 0 {
			if len(body) < 8 || len(body) < 8+8*int(body[1]) {
				return h, false
			}
			next, body = body[0], body[8+8*int(body[1]):]
		}
		if hops != 1 || !h.Src.IsLinkLocalUnicast() && !h.Src.IsUnspecified() {
			return h, false
		}
		dst := netip.AddrFrom16([16]byte(p[24:40]))
		if next == 58 && ^fold(pseudo6(h.Src, dst, len(body), 58)+sum16(body)) != 0 {
			return h, false
		}
		return h, h.read(next, body)
	}
	return h, false
}

func (h *mcHeard) read(proto byte, b []byte) bool {
	var err error
	switch {
	case proto == 103:
		h.PIM = len(b) >= 4 && b[0] == 0x20 // a hello
		return h.PIM
	case proto == 2 && !h.V6:
		h.Msg, err = parseIGMP(b)
	case proto == 58 && h.V6:
		h.Msg, err = parseMLD(b)
	default:
		return false
	}
	return err == nil
}

// mcFrame is a membership message as this router sends it: without an address in IPv4
// (RFC 4541 section 2.1.1), so that it is never elected querier, and from the link-local
// address that goes with the MAC in IPv6, because hosts take no other.
func mcFrame(mac net.HardwareAddr, dst netip.Addr, body []byte) []byte {
	var b []byte
	if dst.Is4() {
		g := dst.As4()
		b = append(b, 1, 0, 0x5e, g[1]&127, g[2], g[3])
		b = append(append(b, mac[:6]...), 0x08, 0x00)
		ip := make([]byte, 24, 24+len(body))
		ip[0], ip[1], ip[8], ip[9] = 0x46, 0xc0, 1, 2
		binary.BigEndian.PutUint16(ip[2:], uint16(24+len(body)))
		copy(ip[16:], g[:])
		copy(ip[20:], []byte{0x94, 4, 0, 0}) // router alert
		binary.BigEndian.PutUint16(ip[10:], ipChecksum(ip))
		return append(b, append(ip, body...)...)
	}
	g := dst.As16()
	b = append(b, 0x33, 0x33, g[12], g[13], g[14], g[15])
	b = append(append(b, mac[:6]...), 0x86, 0xdd)
	src := netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 8: mac[0] ^ 2, 9: mac[1], 10: mac[2], 11: 0xff, 12: 0xfe, 13: mac[3], 14: mac[4], 15: mac[5]})
	s := src.As16()
	x := make([]byte, 40)
	x[0], x[7] = 0x60, 1
	binary.BigEndian.PutUint16(x[4:], uint16(8+len(body)))
	copy(x[8:], s[:])
	copy(x[24:], g[:])
	b = append(b, x...)
	b = append(b, 58)
	b = append(b, mldRouterAlertHBH[1:]...)
	body = append([]byte(nil), body...)
	body[2], body[3] = 0, 0
	binary.BigEndian.PutUint16(body[2:], ^fold(pseudo6(src, dst, len(body), 58)+sum16(body)))
	return append(b, body...)
}
