package main

// The NAT64 kernel fast path: a tc program on the egress of the NAT64 device.
// The kernel routes both families into that device, so the program sees every
// packet before the TUN reader does. It translates the common case itself,
// unfragmented TCP, UDP and ICMP echo of a host that already has a binding, with
// bpf_skb_change_proto, and hands the packet back to the device's own ingress, so
// it never leaves the kernel. Everything else (first packets, TCP SYNs, whose MSS
// the translator lowers, ICMP errors, fragments, extension headers, IPv4 options,
// prefixes other than /96) continues to the TUN device and the translator in
// nat64_xlat.go, which also creates the bindings the program reads.
//
// Maps, written by user space (bpf_linux.go):
//   map6  hash  IPv6 host (16 bytes)        -> { IPv4 (4), pad (4), last use (8, ktime ns) }
//   map4  hash  IPv4 internal/static (4)    -> { IPv6 (16), last use (8) }
//   stats array [0] IPv6->IPv4, [1] IPv4->IPv6: packets translated here
// map4 also holds every static address, so a packet to one from the inside
// (hairpinning) is left to the translator, which drops it as it does.

import (
	"encoding/binary"
	"net/netip"
)

const (
	nat64Map6Value = 16
	nat64Map4Value = 24
	nat64MapSize   = 1<<16 + 4096 // the internal range, plus static mappings
)

// nat64ProgSpec is what a program is generated for.
type nat64ProgSpec struct {
	l3      int16 // offset of the IP header: 0 on the TUN device, 14 under BPF_PROG_TEST_RUN
	prefix  netip.Prefix
	ifindex int32 // where translated packets are injected
	map6    int
	map4    int
	stats   int
	// clat makes it the customer side of 464XLAT (clat.go), which keeps no bindings:
	// an IPv4 host is an address under this /96 prefix, or with a /128 the one address
	// clat4. prefix is then the provider's, and map6 and map4 are not used.
	clat  netip.Prefix
	clat4 netip.Addr
	// mapd makes it a MAP-T customer (map_run.go): only the ports of its set, and no
	// traffic for customers with rules of their own.
	mapd *mapDomain
	mtu4 int32 // clat: longer IPv4 packets are left to the translator, which answers or fragments
}

const (
	skbLen     = 0
	skbGSOSize = 176 // in struct __sk_buff
)

// stack layout, below the frame pointer
const (
	sBuf = -64  // 48 bytes read from the packet
	sOut = -112 // the new IP header, up to 40 bytes
	sPS  = -160 // pseudo-header and type words for ICMP checksums
	sTW  = -168 // 8 bytes: an ICMP type word
	sKey = -176 // 8 bytes: map keys, a loaded byte
)

// le32 is the value a 32-bit load of these 4 network-order bytes yields.
func le32(b []byte) int32 { return int32(binary.LittleEndian.Uint32(b)) }

func jmp32K(a *bpfAsm, op uint8, dst bpfReg, imm int32, to string) {
	a.emit(bpfInsn{op: 0x06 | op | bpfK, dst: dst, imm: imm, jump: to}) // BPF_JMP32
}

// nat64Program generates the fast path. Only /96 prefixes, and as the clat's provider
// prefix /64, are translated in the kernel; for others it leaves every packet to the translator.
func nat64Program(s nat64ProgSpec) *bpfAsm {
	a := newBPFAsm()
	clat := s.clat.IsValid()
	wide := clat && s.prefix.Bits() == 64 // the address is in bytes 9-12 (RFC 6052)
	if s.prefix.Bits() != 96 && !wide || clat && s.clat.Bits() != 96 && s.clat.Bits() != 128 {
		a.movK(r0, tcActOK)
		a.exit()
		return a
	}
	l3 := int32(s.l3)
	fp := func(reg bpfReg, off int32) { a.movX(reg, rFP); a.addK(reg, off) }
	load := func(off, n int32, to int32) { // skb_load_bytes(ctx, off, fp+to, n); pass on error
		a.movX(r1, r6)
		a.movK(r2, off)
		fp(r3, to)
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "pass")
	}
	fold := func() { // r0: 32-bit sum -> its complement, 16 bits
		for range 2 {
			a.movX(r1, r0)
			a.rshK(r1, 16)
			a.andK(r0, 0xffff)
			a.addX(r0, r1)
		}
		a.xorK(r0, 0xffff)
	}
	csumDiff := func(from, fromLen, to, toLen int32) { // r0 = csum_diff(fp+from, fromLen, fp+to, toLen, 0)
		if fromLen == 0 {
			a.movK(r1, 0)
		} else {
			fp(r1, from)
		}
		a.movK(r2, fromLen)
		fp(r3, to)
		a.movK(r4, toLen)
		a.movK(r5, 0)
		a.call(fnCsumDiff)
	}
	// l4csum applies the difference in r0 to the TCP or UDP (r7) checksum at
	// header offset at; dropping on error, the packet being half translated.
	l4csum := func(at int32) {
		udp := a.unique("udp")
		do := a.unique("do")
		a.movX(r4, r0)
		a.movX(r1, r6)
		a.movK(r3, 0)
		a.jK(bpfJNE, r7, 6, udp)
		a.movK(r2, at+16)
		a.movK(r5, bpfFPseudoHdr)
		a.ja(do)
		a.label(udp)
		a.movK(r2, at+6)
		a.movK(r5, bpfFPseudoHdr|bpfFMangled0)
		a.label(do)
		a.call(fnL4CsumReplace)
		a.jK(bpfJNE, r0, 0, "drop")
	}
	// remote checks the IPv4 peer in r8, as nat64Snap.remoteTo4/remoteTo6 do;
	// anything doubtful is left to the translator.
	unicast := func() { // the IPv4 address in r1
		a.andK(r1, 0xff)
		a.jK(bpfJEQ, r1, 0, "pass")
		a.jK(bpfJEQ, r1, 127, "pass")
		a.jK(bpfJGE, r1, 224, "pass")
	}
	remote := func() {
		a.movX(r1, r8)
		unicast()
		var nets []netip.Prefix
		if !clat {
			nets = append(nets, nat64Range)
		}
		if s.prefix == nat64WKP {
			nets = append(nets, nonGlobal4...)
		}
		if s.mapd != nil {
			for _, r := range s.mapd.fwd {
				nets = append(nets, r.V4)
			}
		}
		for _, p := range nets {
			mask := make([]byte, 4)
			for i := 0; i < p.Bits(); i++ {
				mask[i/8] |= 0x80 >> (i % 8)
			}
			a.movX(r1, r8)
			a.and32K(r1, le32(mask))
			jmp32K(a, bpfJEQ, r1, le32(p.Masked().Addr().AsSlice()), "pass")
		}
		if clat {
			return
		}
		a.stx(bpfW, rFP, sKey, r8)
		a.ldMapFD(r1, s.map4)
		fp(r2, sKey)
		a.call(fnMapLookup)
		a.jK(bpfJNE, r0, 0, "pass")
	}
	count := func(idx int32) {
		a.st(bpfW, rFP, sKey, idx)
		a.ldMapFD(r1, s.stats)
		fp(r2, sKey)
		a.call(fnMapLookup)
		skip := a.unique("nocount")
		a.jK(bpfJEQ, r0, 0, skip)
		a.movK(r1, 1)
		a.xadd(r0, 0, r1)
		a.label(skip)
	}
	inject := func() {
		if clat { // the marks of policy routing and multi-WAN were for the packet before
			a.st(bpfW, r6, 8, 0)
		}
		a.movK(r1, s.ifindex)
		a.movK(r2, bpfFIngress)
		a.call(fnRedirect)
		a.exit()
	}
	zero := func(at int32, n int) {
		for i := 0; i < n; i += 8 {
			a.st(bpfDW, rFP, int16(at)+int16(i), 0)
		}
	}
	pfx := s.prefix.Addr().AsSlice()
	var own []byte
	if clat {
		own = s.clat.Addr().AsSlice()
	}
	under := func(at int16, want []byte) { // the bytes at fp+at start with want
		for i := 0; i < len(want); i += 4 {
			a.ldx(bpfW, r1, rFP, at+int16(i))
			jmp32K(a, bpfJNE, r1, le32(want[i:i+4]), "pass")
		}
	}

	// portset leaves a packet to the translator, which drops it, unless its port at
	// fp+port, or echo identifier at fp+id, is one of the customer's
	portset := func(port, id int16, icmp int32) {
		if s.mapd == nil || s.mapd.rule.PSIDLen == 0 {
			return
		}
		r := &s.mapd.rule
		echo, have := a.unique("id"), a.unique("have")
		a.jK(bpfJEQ, r7, icmp, echo)
		a.ldx(bpfH, r1, rFP, port)
		a.ja(have)
		a.label(echo)
		a.ldx(bpfH, r1, rFP, id)
		a.label(have)
		a.be(r1, 16)
		if r.Offset > 0 {
			a.jK(bpfJLT, r1, 1<<(16-r.Offset), "pass")
		}
		a.rshK(r1, int32(16-r.Offset-r.PSIDLen))
		a.andK(r1, 1<<r.PSIDLen-1)
		a.jK(bpfJNE, r1, int32(s.mapd.psid), "pass")
	}

	a.movX(r6, r1)
	load(l3, 28, sBuf)
	a.ldx(bpfB, r1, rFP, sBuf)
	a.rshK(r1, 4)
	a.jK(bpfJEQ, r1, 4, "v4")
	a.jK(bpfJNE, r1, 6, "pass")

	// ---- IPv6 -> IPv4
	load(l3, 48, sBuf)
	a.ldx(bpfH, r1, rFP, sBuf+4) // payload length: no extension headers or trailing bytes
	a.be(r1, 16)
	a.addK(r1, 40+l3)
	a.ldx(bpfW, r2, r6, skbLen)
	a.jX(bpfJNE, r1, r2, "pass")
	if clat {
		under(sBuf+8, pfx[:s.prefix.Bits()/8])
		under(sBuf+24, own[:s.clat.Bits()/8])
		if s.clat.Bits() == 96 {
			a.ldx(bpfW, r1, rFP, sBuf+36)
			unicast()
		}
		a.ldx(bpfW, r8, rFP, sBuf+20)
		if wide {
			a.movX(r1, r8)
			a.rshK(r1, 8)
			a.jK(bpfJNE, r1, 0, "pass")
			a.ldx(bpfW, r1, rFP, sBuf+16)
			a.jK(bpfJSET, r1, 0xff, "pass")
			a.rshK(r1, 8)
			a.lshK(r8, 24)
			a.orX(r8, r1)
		}
	} else {
		under(sBuf+24, pfx[:12])
		a.ldx(bpfW, r8, rFP, sBuf+36)
	}
	remote()
	a.ldx(bpfB, r7, rFP, sBuf+6)
	a.jK(bpfJEQ, r7, 17, "v6ok")
	a.jK(bpfJEQ, r7, 6, "v6tcp")
	a.jK(bpfJNE, r7, 58, "pass")
	a.ldx(bpfB, r1, rFP, sBuf+40)
	a.jK(bpfJEQ, r1, 128, "v6ok")
	a.jK(bpfJEQ, r1, 129, "v6ok")
	a.ja("pass")
	a.label("v6tcp")
	load(l3+40+13, 1, sKey)
	a.ldx(bpfB, r1, rFP, sKey)
	a.jK(bpfJSET, r1, 0x02, "pass") // SYN: the translator lowers the MSS
	a.label("v6ok")
	portset(sBuf+42, sBuf+44, 58)
	if !clat {
		a.ldMapFD(r1, s.map6)
		fp(r2, sBuf+8)
		a.call(fnMapLookup)
		a.jK(bpfJEQ, r0, 0, "pass")
		a.movX(r9, r0)
		a.call(fnKtimeGetNS)
		a.stx(bpfDW, r9, 8, r0)
	}
	// IPv4 header
	zero(sOut, 24)
	a.st(bpfB, rFP, sOut, 0x45)
	a.ldx(bpfB, r1, rFP, sBuf)
	a.lshK(r1, 4)
	a.ldx(bpfB, r2, rFP, sBuf+1)
	a.rshK(r2, 4)
	a.orX(r1, r2)
	a.stx(bpfB, rFP, sOut+1, r1)
	a.ldx(bpfH, r1, rFP, sBuf+4)
	a.be(r1, 16)
	a.addK(r1, 20)
	nodf := a.unique("nodf")
	a.jK(bpfJLE, r1, 1260, nodf)
	a.st(bpfH, rFP, sOut+6, 0x0040) // DF
	a.label(nodf)
	a.be(r1, 16)
	a.stx(bpfH, rFP, sOut+2, r1)
	a.call(fnPrandomU32)
	a.stx(bpfH, rFP, sOut+4, r0)
	a.ldx(bpfB, r1, rFP, sBuf+7)
	a.stx(bpfB, rFP, sOut+8, r1)
	a.movX(r1, r7)
	notICMP := a.unique("noticmp")
	a.jK(bpfJNE, r1, 58, notICMP)
	a.movK(r1, 1)
	a.label(notICMP)
	a.stx(bpfB, rFP, sOut+9, r1)
	switch {
	case clat && s.clat.Bits() == 128:
		a.stx(bpfW, rFP, sOut+12, r8)
		a.st(bpfW, rFP, sOut+16, le32(s.clat4.AsSlice()))
	case clat:
		a.stx(bpfW, rFP, sOut+12, r8)
		a.ldx(bpfW, r1, rFP, sBuf+36)
		a.stx(bpfW, rFP, sOut+16, r1)
	default:
		a.ldx(bpfW, r1, r9, 0)
		a.stx(bpfW, rFP, sOut+12, r1)
		a.stx(bpfW, rFP, sOut+16, r8)
	}
	csumDiff(0, 0, sOut, 20)
	fold()
	a.stx(bpfH, rFP, sOut+10, r0)
	a.movX(r1, r6)
	a.movK(r2, 0x0008) // htons(ETH_P_IP)
	a.movK(r3, 0)
	a.call(fnSkbChangeProt)
	a.jK(bpfJNE, r0, 0, "pass") // unchanged on failure (a GSO type it cannot convert)
	a.jK(bpfJEQ, r7, 58, "v6icmp")
	csumDiff(sBuf+8, 32, sOut+12, 8)
	l4csum(l3 + 20)
	a.ja("store4")
	a.label("v6icmp")
	for i := int16(0); i < 32; i += 8 {
		a.ldx(bpfDW, r1, rFP, sBuf+8+i)
		a.stx(bpfDW, rFP, sPS+i, r1)
	}
	a.ldx(bpfH, r1, rFP, sBuf+4) // the upper-layer length, as a 32-bit network-order word
	a.lshK(r1, 16)
	a.stx(bpfW, rFP, sPS+32, r1)
	a.st(bpfW, rFP, sPS+36, 58<<24)
	a.ldx(bpfH, r1, rFP, sBuf+40) // type and code
	a.stx(bpfW, rFP, sPS+40, r1)
	a.ldx(bpfB, r1, rFP, sBuf+40)
	echo := a.unique("echo")
	set := a.unique("set")
	a.jK(bpfJEQ, r1, 128, echo)
	a.movK(r1, 0)
	a.ja(set)
	a.label(echo)
	a.movK(r1, 8)
	a.label(set)
	a.stx(bpfW, rFP, sTW, r1) // new type, code 0
	a.movX(r1, r6)
	a.movK(r2, l3+20)
	fp(r3, sTW)
	a.movK(r4, 2)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	csumDiff(sPS, 44, sTW, 4)
	a.movX(r4, r0)
	a.movX(r1, r6)
	a.movK(r2, l3+22)
	a.movK(r3, 0)
	a.movK(r5, 0)
	a.call(fnL4CsumReplace)
	a.jK(bpfJNE, r0, 0, "drop")
	a.label("store4")
	a.movX(r1, r6)
	a.movK(r2, l3)
	fp(r3, sOut)
	a.movK(r4, 20)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	count(0)
	inject()

	// ---- IPv4 -> IPv6
	a.label("v4")
	a.ldx(bpfB, r1, rFP, sBuf)
	a.jK(bpfJNE, r1, 0x45, "pass") // options
	a.ldx(bpfH, r1, rFP, sBuf+6)
	a.and32K(r1, 0xff3f) // MF and the fragment offset
	a.jK(bpfJNE, r1, 0, "pass")
	a.ldx(bpfH, r1, rFP, sBuf+2)
	a.be(r1, 16)
	a.addK(r1, l3)
	a.ldx(bpfW, r2, r6, skbLen)
	a.jX(bpfJNE, r1, r2, "pass")
	if clat {
		// a packet the kernel merged is cut up again after the translation, into
		// segments whose size it lowers with the header's growth
		a.ldx(bpfW, r2, r6, skbGSOSize)
		merged := a.unique("merged")
		fits := a.unique("fits")
		a.jK(bpfJNE, r2, 0, merged)
		a.jK(bpfJGT, r1, s.mtu4+l3, "pass")
		a.ja(fits)
		a.label(merged)
		a.jK(bpfJGT, r2, s.mtu4-20, "pass")
		a.label(fits)
		a.ldx(bpfW, r1, rFP, sBuf+12)
		if s.clat.Bits() == 128 {
			jmp32K(a, bpfJNE, r1, le32(s.clat4.AsSlice()), "pass")
		} else {
			unicast()
		}
		a.ldx(bpfW, r8, rFP, sBuf+16)
	} else {
		a.ldx(bpfW, r8, rFP, sBuf+12)
	}
	remote()
	a.ldx(bpfB, r7, rFP, sBuf+9)
	if clat {
		a.jK(bpfJEQ, r7, 6, "v4tcp")
	} else {
		a.jK(bpfJEQ, r7, 6, "v4ok")
	}
	a.jK(bpfJNE, r7, 17, "v4icmp?")
	a.ldx(bpfH, r1, rFP, sBuf+26)
	a.jK(bpfJEQ, r1, 0, "pass") // no UDP checksum: the translator computes one
	a.ja("v4ok")
	a.label("v4icmp?")
	a.jK(bpfJNE, r7, 1, "pass")
	a.ldx(bpfB, r1, rFP, sBuf+20)
	a.jK(bpfJEQ, r1, 8, "v4ok")
	a.jK(bpfJEQ, r1, 0, "v4ok")
	a.ja("pass")
	if clat {
		a.label("v4tcp")
		load(l3+20+13, 1, sKey)
		a.ldx(bpfB, r1, rFP, sKey)
		a.jK(bpfJSET, r1, 0x02, "pass") // SYN: the translator lowers the MSS
	}
	a.label("v4ok")
	portset(sBuf+20, sBuf+24, 1)
	if !clat {
		a.ldMapFD(r1, s.map4)
		fp(r2, sBuf+16)
		a.call(fnMapLookup)
		a.jK(bpfJEQ, r0, 0, "pass")
		a.movX(r9, r0)
		a.call(fnKtimeGetNS)
		a.stx(bpfDW, r9, 16, r0)
	}
	// IPv6 header
	zero(sOut, 40)
	a.ldx(bpfB, r1, rFP, sBuf+1)
	a.movX(r2, r1)
	a.rshK(r1, 4)
	a.orK(r1, 0x60)
	a.stx(bpfB, rFP, sOut, r1)
	a.lshK(r2, 4)
	a.stx(bpfB, rFP, sOut+1, r2)
	a.ldx(bpfH, r1, rFP, sBuf+2)
	a.be(r1, 16)
	a.subK(r1, 20)
	a.be(r1, 16)
	a.stx(bpfH, rFP, sOut+4, r1)
	a.movX(r1, r7)
	toICMP6 := a.unique("toicmp6")
	nh := a.unique("nh")
	a.jK(bpfJEQ, r1, 1, toICMP6)
	a.ja(nh)
	a.label(toICMP6)
	a.movK(r1, 58)
	a.label(nh)
	a.stx(bpfB, rFP, sOut+6, r1)
	a.ldx(bpfB, r1, rFP, sBuf+8)
	a.stx(bpfB, rFP, sOut+7, r1)
	put6 := func(at int16, b []byte) {
		for i := 0; i < len(b); i += 4 {
			a.st(bpfW, rFP, at+int16(i), le32(b[i:i+4]))
		}
	}
	if clat {
		put6(sOut+8, own[:s.clat.Bits()/8])
		if s.clat.Bits() == 96 {
			a.ldx(bpfW, r1, rFP, sBuf+12)
			a.stx(bpfW, rFP, sOut+20, r1)
		}
		put6(sOut+24, pfx[:s.prefix.Bits()/8])
		if wide {
			a.movX(r1, r8)
			a.lshK(r1, 8)
			a.stx(bpfW, rFP, sOut+32, r1)
			a.rshK(r8, 24)
		}
		a.stx(bpfW, rFP, sOut+36, r8)
	} else {
		put6(sOut+8, pfx[:12])
		a.stx(bpfW, rFP, sOut+20, r8)
		a.ldx(bpfDW, r1, r9, 0)
		a.stx(bpfDW, rFP, sOut+24, r1)
		a.ldx(bpfDW, r1, r9, 8)
		a.stx(bpfDW, rFP, sOut+32, r1)
	}
	a.movX(r1, r6)
	a.movK(r2, int32(htons16(0x86dd)))
	a.movK(r3, 0)
	a.call(fnSkbChangeProt)
	a.jK(bpfJNE, r0, 0, "pass")
	a.jK(bpfJEQ, r7, 1, "v4icmp")
	csumDiff(sBuf+12, 8, sOut+8, 32)
	l4csum(l3 + 40)
	a.ja("store6")
	a.label("v4icmp")
	a.ldx(bpfH, r1, rFP, sBuf+20) // old type and code
	a.stx(bpfW, rFP, sTW, r1)
	for i := int16(0); i < 32; i += 8 {
		a.ldx(bpfDW, r1, rFP, sOut+8+i)
		a.stx(bpfDW, rFP, sPS+i, r1)
	}
	a.ldx(bpfH, r1, rFP, sBuf+2)
	a.be(r1, 16)
	a.subK(r1, 20)
	a.be(r1, 32)
	a.stx(bpfW, rFP, sPS+32, r1)
	a.st(bpfW, rFP, sPS+36, 58<<24)
	a.ldx(bpfB, r1, rFP, sBuf+20)
	req := a.unique("req")
	put := a.unique("put")
	a.jK(bpfJEQ, r1, 8, req)
	a.movK(r1, 129)
	a.ja(put)
	a.label(req)
	a.movK(r1, 128)
	a.label(put)
	a.stx(bpfW, rFP, sPS+40, r1)
	a.movX(r1, r6)
	a.movK(r2, l3+40)
	fp(r3, sPS+40)
	a.movK(r4, 2)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	csumDiff(sTW, 4, sPS, 44)
	a.movX(r4, r0)
	a.movX(r1, r6)
	a.movK(r2, l3+42)
	a.movK(r3, 0)
	a.movK(r5, 0)
	a.call(fnL4CsumReplace)
	a.jK(bpfJNE, r0, 0, "drop")
	a.label("store6")
	a.movX(r1, r6)
	a.movK(r2, l3)
	fp(r3, sOut)
	a.movK(r4, 40)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	count(1)
	inject()

	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActOK)
	a.exit()
	return a
}

func htons16(v uint16) uint16 { return v<<8 | v>>8 }
