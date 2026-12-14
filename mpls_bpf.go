package main

// The experimental eBPF MPLS fast path: one program, generated for XDP or for a tc
// ingress classifier, that forwards the labelled packets it can forward exactly as
// the kernel's MPLS code would, and hands every other packet to that code
// unchanged. See docs/mpls-ebpf.md.
//
// The program decides before it writes: it parses the packet, looks the label up,
// picks a path, asks the kernel's FIB for the next hop's MAC address
// (bpf_fib_lookup) and checks the egress device, all without touching the packet.
// Only when every check has passed does it rewrite the packet and redirect it. Any
// failure before that point returns XDP_PASS (tc: TC_ACT_UNSPEC) with the packet
// as it arrived, so the kernel's own MPLS forwarding, which always holds the same
// label table, handles it. The only failures after the first write are bounds
// checks the verifier insists on and that cannot fail; they drop and are counted
// as errors.
//
// Operations, per path of a label:
//   swap   replace the top label by one to three labels (TTL - 1, traffic class
//          kept, bottom of stack copied to the lowest new label)
//   pop    penultimate hop popping: remove the top label; if it was the bottom of
//          the stack, the IPv4 or IPv6 payload's TTL is set as the kernel does
//          (net.mpls.ip_ttl_propagate) and the Ethernet type changed
//   vrf    a VPN label: pop, then look the IP destination up in the VRF's table
//
// Packets handed to the kernel ("punted"): reserved labels (0-15, including
// explicit null, router alert and the entropy label indicator), labels with no
// entry, TTL 1 or 0 (the kernel drops them and the router's responder sends ICMP
// time exceeded), malformed or truncated stacks, VLAN tags, multicast MPLS,
// unresolved neighbours, next hops the FIB does not reach directly through the
// path's interface, packets larger than the egress MTU, egress devices that are
// down or cannot take redirected frames, and on tc: GSO packets and every pop
// (bpf_skb_adjust_room only accepts IP packets, so a tc program cannot shorten an
// MPLS packet).
//
// Maps (created by mpls_bpf_linux.go):
//   lfib    hash        label (u32) -> entry, mplsEntrySize bytes:
//             0 op (1 ip, 3 vrf)  1 paths  2,3 pad  4 counter slot (u32)
//             8 VRF device ifindex (u32)  12 pad
//             16 + 32*i path i: 0 ifindex  4 next hop (IPv4, network order)
//                8 labels out (0 = pop, 1-3 = swap)  12 labels (u32 each, label<<12)
//   stats   per-CPU array of mplsStat counters
//   lcnt    per-CPU array, by slot: {packets, bytes, punted}
//   egress  hash        ifindex (u32) -> {flags (u32), slot (u32)}: bit 0 any
//                       redirect (tc, generic XDP), bit 1 native XDP redirect
//   ecnt    per-CPU array, by egress slot: packets redirected to the device

const (
	fnSkbPullData   = 39
	fnSkbChangeHead = 43
	fnXDPAdjustHead = 44
	fnFibLookup     = 69

	bpfFibDirect = 1
	bpfFibOutput = 2

	fibNoNeigh    = 7
	fibFragNeeded = 8

	xdpRedirect = 4
	tcActUnspec = -1

	mplsMaxPaths   = 8
	mplsMaxOut     = 3
	mplsPathSize   = 32
	mplsEntrySize  = 16 + mplsMaxPaths*mplsPathSize
	mplsLCntSize   = 24
	mplsEgressBits = 2

	mplsOpIP  = 1
	mplsOpVRF = 3

	mplsEgressAny    = 1 // tc and generic XDP: the kernel transmits through the stack
	mplsEgressNative = 2 // native XDP: the device takes frames from ndo_xdp_xmit

	mplsProgName    = "bgpr_mpls"
	mplsEgressSlots = 1024
)

// mplsProgKey names a generated program: one per hook and TTL setting.
type mplsProgKey struct {
	hook string // tc, xdp-native, xdp-generic
	ttl  bool
}

// mplsStat indexes the stats map.
const (
	mplsStatSwap = iota
	mplsStatPop
	mplsStatVRF
	mplsStatBytes
	mplsStatPuntReserved
	mplsStatPuntTTL
	mplsStatPuntNoEntry
	mplsStatPuntMalformed
	mplsStatPuntNoNeigh
	mplsStatPuntFIB
	mplsStatPuntMTU
	mplsStatPuntEgress
	mplsStatPuntUnsupported
	mplsStatPuntTCPop
	mplsStatPuntGSO
	mplsStatPuntVLAN
	mplsStatPuntMulticast
	mplsStatPuntAdjust
	mplsStatError
	mplsStatCount
)

var mplsStatNames = [mplsStatCount]string{
	"forwarded_swap", "forwarded_pop", "forwarded_vrf", "forwarded_bytes",
	"punt_reserved_label", "punt_ttl_expiring", "punt_no_entry", "punt_malformed",
	"punt_no_neighbor", "punt_fib_mismatch", "punt_mtu", "punt_egress_unavailable",
	"punt_unsupported", "punt_tc_cannot_pop", "punt_gso", "punt_vlan", "punt_multicast",
	"punt_head_adjust_failed", "errors",
}

// mplsProgSpec is what a program is generated for.
type mplsProgSpec struct {
	tc           bool  // a tc classifier; otherwise XDP
	egressBit    int32 // the egress flag this attachment needs
	propagateTTL bool  // net.mpls.ip_ttl_propagate
	lfib, stats  int
	lcnt         int
	egress, ecnt int
}

// stack layout, below the frame pointer
const (
	mFib   = -64 // struct bpf_fib_lookup, 64 bytes
	mKey   = -68
	mLSE   = -72 // the top label stack entry, host order
	mSlot  = -76
	mLen   = -80 // frame length
	mPath  = -88 // pointer to the chosen path
	mKind  = -92 // pop: 0 MPLS payload, 4 IPv4, 6 IPv6; swap: labels out
	mESlot = -96

	fibFamily = mFib + 0
	fibL4     = mFib + 1
	fibTotLen = mFib + 6
	fibIf     = mFib + 8
	fibTOS    = mFib + 12
	fibSrc    = mFib + 16
	fibDst    = mFib + 32
	fibSMAC   = mFib + 52
	fibDMAC   = mFib + 58
)

func alu32K(a *bpfAsm, op uint8, dst bpfReg, imm int32) {
	a.emit(bpfInsn{op: bpfALU | op | bpfK, dst: dst, imm: imm})
}

func alu32X(a *bpfAsm, op uint8, dst, src bpfReg) {
	a.emit(bpfInsn{op: bpfALU | op | bpfX, dst: dst, src: src})
}

// mplsProgram generates the fast path.
func mplsProgram(s mplsProgSpec) *bpfAsm {
	a := newBPFAsm()
	offData, offEnd := int16(0), int16(4)
	pass, drop := int32(xdpPass), int32(xdpDrop)
	if s.tc {
		offData, offEnd = 76, 80
		pass, drop = tcActUnspec, tcActShot
	}
	ret := func(v int32) { a.movK(r0, v); a.exit() }
	reload := func() {
		a.ldx(bpfW, r7, r6, offData)
		a.ldx(bpfW, r8, r6, offEnd)
	}
	// need jumps to fail unless n bytes of packet are there. It uses r0, which
	// holds nothing at the places it is called.
	need := func(n int32, fail string) {
		a.movX(r0, r7)
		a.addK(r0, n)
		a.jX(bpfJGT, r0, r8, fail)
	}
	lookup := func(fd int, keyFromStack int16) {
		a.ldMapFD(r1, fd)
		a.movX(r2, rFP)
		a.addK(r2, int32(keyFromStack))
		a.call(fnMapLookup)
	}
	stat := func(i int) {
		a.st(bpfW, rFP, mKey, int32(i))
		lookup(s.stats, mKey)
		skip := a.unique("stat")
		a.jK(bpfJEQ, r0, 0, skip)
		a.movK(r1, 1)
		a.xadd(r0, 0, r1)
		a.label(skip)
	}
	// the IPv4 or IPv6 TTL after a pop; ttlReg holds the old one, the result
	// goes to r4
	newTTL := func(ttlReg bpfReg) {
		if s.propagateTTL {
			a.ldx(bpfW, r4, rFP, mLSE)
			a.andK(r4, 0xff)
			a.subK(r4, 1)
			return
		}
		zero := a.unique("ttl0")
		a.movK(r4, 0)
		a.jK(bpfJEQ, ttlReg, 0, zero)
		a.movX(r4, ttlReg)
		a.subK(r4, 1)
		a.label(zero)
	}
	// writeEth writes the MAC addresses from the FIB result and an Ethernet type
	// (as the little-endian load of its two network-order bytes) at r7.
	writeEth := func(etype int32) {
		a.ldx(bpfH, r2, rFP, fibDMAC)
		a.stx(bpfH, r7, 0, r2)
		a.ldx(bpfW, r2, rFP, fibDMAC+2)
		a.stx(bpfW, r7, 2, r2)
		a.ldx(bpfW, r2, rFP, fibSMAC)
		a.stx(bpfW, r7, 6, r2)
		a.ldx(bpfH, r2, rFP, fibSMAC+4)
		a.stx(bpfH, r7, 10, r2)
		a.st(bpfH, r7, 12, etype)
	}
	// rewriteIP sets the TTL of the IP packet at r7+off after a pop.
	rewriteIP := func(v6 bool, off int16) {
		if v6 {
			a.ldx(bpfB, r5, r7, off+7)
			newTTL(r5)
			a.stx(bpfB, r7, off+7, r4)
			return
		}
		a.ldx(bpfB, r5, r7, off+8) // old TTL
		newTTL(r5)
		// RFC 1624: HC' = ~(~HC + ~m + m'), m the 16-bit word holding the TTL
		a.ldx(bpfH, r1, r7, off+10)
		a.be(r1, 16)
		a.xorK(r1, 0xffff)
		a.movX(r2, r5)
		a.lshK(r2, 8)
		a.xorK(r2, 0xffff)
		a.addX(r1, r2)
		a.movX(r2, r4)
		a.lshK(r2, 8)
		a.addX(r1, r2)
		for range 2 {
			a.movX(r2, r1)
			a.rshK(r2, 16)
			a.andK(r1, 0xffff)
			a.addX(r1, r2)
		}
		a.xorK(r1, 0xffff)
		a.be(r1, 16)
		a.stx(bpfH, r7, off+10, r1)
		a.stx(bpfB, r7, off+8, r4)
	}
	clearFib := func() {
		for off := int16(mFib); off < mFib+64; off += 8 {
			a.st(bpfDW, rFP, off, 0)
		}
	}
	// fibNextHop asks the FIB for the path's next hop through the path's
	// interface, then checks that it is reached directly through that interface.
	fibNextHop := func(totLen func()) {
		clearFib()
		a.st(bpfB, rFP, fibFamily, 2) // AF_INET
		a.ldx(bpfDW, r1, rFP, mPath)
		a.ldx(bpfW, r3, r1, 0)
		a.stx(bpfW, rFP, fibIf, r3)
		a.ldx(bpfW, r3, r1, 4)
		a.stx(bpfW, rFP, fibDst, r3)
		totLen() // into r3
		a.stx(bpfH, rFP, fibTotLen, r3)
		a.movX(r1, r6)
		a.movX(r2, rFP)
		a.addK(r2, mFib)
		a.movK(r3, 64)
		a.movK(r4, bpfFibDirect|bpfFibOutput)
		a.call(fnFibLookup)
		a.jK(bpfJEQ, r0, fibNoNeigh, "lp_noneigh")
		a.jK(bpfJEQ, r0, fibFragNeeded, "lp_mtu")
		a.jK(bpfJNE, r0, 0, "lp_fib")
		a.ldx(bpfDW, r1, rFP, mPath)
		a.ldx(bpfW, r2, r1, 0)
		a.ldx(bpfW, r3, rFP, fibIf)
		a.jX(bpfJNE, r2, r3, "lp_fib")
		a.ldx(bpfW, r2, r1, 4)
		a.ldx(bpfW, r3, rFP, fibDst)
		a.jX(bpfJNE, r2, r3, "lp_fib")
	}
	// egressOK checks the device the FIB chose and keeps its counter slot.
	egressOK := func() {
		a.ldx(bpfW, r2, rFP, fibIf)
		a.stx(bpfW, rFP, mKey, r2)
		lookup(s.egress, mKey)
		a.jK(bpfJEQ, r0, 0, "lp_egress")
		a.ldx(bpfW, r2, r0, 0)
		a.andK(r2, s.egressBit)
		a.jK(bpfJEQ, r2, 0, "lp_egress")
		a.ldx(bpfW, r2, r0, 4)
		a.stx(bpfW, rFP, mESlot, r2)
	}
	// forwarded counts and redirects; the packet is already rewritten.
	forwarded := func(st int) {
		a.ldx(bpfW, r2, rFP, mSlot)
		a.stx(bpfW, rFP, mKey, r2)
		lookup(s.lcnt, mKey)
		skip := a.unique("fc")
		a.jK(bpfJEQ, r0, 0, skip)
		a.movK(r1, 1)
		a.xadd(r0, 0, r1)
		a.ldx(bpfW, r1, rFP, mLen)
		a.xadd(r0, 8, r1)
		a.label(skip)
		a.ldx(bpfW, r2, rFP, mESlot)
		a.stx(bpfW, rFP, mKey, r2)
		lookup(s.ecnt, mKey)
		skip = a.unique("ec")
		a.jK(bpfJEQ, r0, 0, skip)
		a.movK(r1, 1)
		a.xadd(r0, 0, r1)
		a.label(skip)
		stat(st)
		a.st(bpfW, rFP, mKey, mplsStatBytes)
		lookup(s.stats, mKey)
		skip = a.unique("by")
		a.jK(bpfJEQ, r0, 0, skip)
		a.ldx(bpfW, r1, rFP, mLen)
		a.xadd(r0, 0, r1)
		a.label(skip)
		a.ldx(bpfW, r1, rFP, fibIf)
		a.movK(r2, 0)
		a.call(fnRedirect)
		a.exit()
	}
	// adjust grows (n < 0 bytes in XDP terms) or shrinks the head; on failure the
	// packet is unchanged and is punted.
	adjust := func(n int32) {
		a.movX(r1, r6)
		if s.tc {
			a.movK(r2, -n) // only growth: tc cannot shrink an MPLS packet
			a.movK(r3, 0)
			a.call(fnSkbChangeHead)
		} else {
			a.movK(r2, n)
			a.call(fnXDPAdjustHead)
		}
		a.jK(bpfJNE, r0, 0, "lp_adjust")
		reload()
	}

	// ------------------------------------------------------------ parse
	a.movX(r6, r1)
	if s.tc {
		// bring the headers into the linear, writable part of the buffer
		a.ldx(bpfW, r2, r6, 0) // skb->len
		a.jK(bpfJLE, r2, 64, "pull")
		a.movK(r2, 64)
		a.label("pull")
		a.movX(r1, r6)
		a.call(fnSkbPullData)
	}
	reload()
	need(18, "out")
	a.ldx(bpfH, r2, r7, 12)
	a.jK(bpfJEQ, r2, 0x4788, "mpls") // 0x8847
	a.jK(bpfJEQ, r2, 0x4888, "p_mcast")
	a.jK(bpfJEQ, r2, 0x0081, "p_vlan")
	a.jK(bpfJEQ, r2, 0xa888, "p_vlan")
	a.label("out")
	ret(pass)

	a.label("mpls")
	if s.tc {
		a.ldx(bpfW, r2, r6, 176) // gso_size
		a.jK(bpfJNE, r2, 0, "p_gso")
	}
	a.ldx(bpfW, r2, r7, 14)
	a.be(r2, 32)
	a.stx(bpfW, rFP, mLSE, r2)
	a.movX(r3, r2)
	a.rshK(r3, 12)
	a.jK(bpfJLT, r3, 16, "p_reserved")
	a.stx(bpfW, rFP, mKey, r3)
	lookup(s.lfib, mKey)
	a.jK(bpfJEQ, r0, 0, "p_noentry")
	a.movX(r9, r0)
	a.ldx(bpfW, r2, r9, 4)
	a.stx(bpfW, rFP, mSlot, r2)
	a.ldx(bpfW, r2, rFP, mLSE)
	a.andK(r2, 0xff)
	a.jK(bpfJLE, r2, 1, "lp_ttl")
	if s.tc {
		a.ldx(bpfW, r2, r6, 0)
	} else {
		a.movX(r2, r8)
		a.subX(r2, r7)
	}
	a.stx(bpfW, rFP, mLen, r2)

	// ------------------------------------------------------------ ECMP
	a.ldx(bpfB, r2, r9, 1)
	a.jK(bpfJEQ, r2, 0, "lp_unsupported")
	a.movK(r3, 0)
	a.jK(bpfJEQ, r2, 1, "path")
	// hash the labels (up to four, as the kernel does) and the addresses and
	// protocol of the payload
	a.movK(r4, 0)
	mix := func(src bpfReg) {
		alu32X(a, bpfXOR, r4, src)
		alu32K(a, bpfMUL, r4, -1640531535) // 0x9e3779b1
	}
	for i := int32(0); i < 4; i++ {
		need(18+4*i, "hashed")
		a.ldx(bpfW, r5, r7, int16(14+4*i))
		a.be(r5, 32)
		a.movX(r1, r5)
		a.rshK(r1, 12)
		mix(r1)
		next := a.unique("nextlabel")
		a.movX(r1, r5)
		a.andK(r1, 0x100)
		a.jK(bpfJEQ, r1, 0, next)
		ip := int16(18 + 4*i)
		need(int32(ip)+20, "hashed")
		a.ldx(bpfB, r1, r7, ip)
		a.rshK(r1, 4)
		v6 := a.unique("hash6")
		a.jK(bpfJEQ, r1, 6, v6)
		a.jK(bpfJNE, r1, 4, "hashed")
		for _, off := range []int16{12, 16} {
			a.ldx(bpfW, r1, r7, ip+off)
			mix(r1)
		}
		a.ldx(bpfB, r1, r7, ip+9)
		mix(r1)
		a.ja("hashed")
		a.label(v6)
		need(int32(ip)+40, "hashed")
		for off := int16(8); off < 40; off += 4 {
			a.ldx(bpfW, r1, r7, ip+off)
			mix(r1)
		}
		a.ldx(bpfB, r1, r7, ip+6)
		mix(r1)
		a.ja("hashed")
		a.label(next)
	}
	a.label("hashed")
	a.movX(r1, r4)
	a.rshK(r1, 16)
	a.alu64X(bpfXOR, r4, r1)
	a.andK(r4, 0xffff)
	a.alu64X(bpfMUL, r4, r2)
	a.rshK(r4, 16)
	a.movX(r3, r4)
	a.label("path")
	a.andK(r3, mplsMaxPaths-1)
	a.lshK(r3, 5)
	a.movX(r1, r9)
	a.addK(r1, 16)
	a.addX(r1, r3)
	a.stx(bpfDW, rFP, mPath, r1)
	a.ldx(bpfB, r2, r9, 0)
	a.jK(bpfJEQ, r2, mplsOpVRF, "vrf")
	a.jK(bpfJNE, r2, mplsOpIP, "lp_unsupported")
	a.ldx(bpfB, r2, r1, 8)
	a.jK(bpfJEQ, r2, 0, "pop")
	a.jK(bpfJGT, r2, mplsMaxOut, "lp_unsupported")

	// ------------------------------------------------------------ swap
	a.stx(bpfW, rFP, mKind, r2)
	fibNextHop(func() { // the frame without its Ethernet header, plus the extra labels
		a.ldx(bpfW, r3, rFP, mLen)
		a.subK(r3, 14+4)
		a.ldx(bpfW, r4, rFP, mKind)
		a.lshK(r4, 2)
		a.addX(r3, r4)
	})
	egressOK()
	a.ldx(bpfW, r2, rFP, mKind)
	a.jK(bpfJEQ, r2, 2, "swap2")
	a.jK(bpfJEQ, r2, 3, "swap3")
	for n := int32(1); n <= mplsMaxOut; n++ {
		if n > 1 {
			a.label("swap" + string(rune('0'+n)))
			adjust(-4 * (n - 1))
		}
		need(14+4*n, "err")
		writeEth(0x4788)
		a.ldx(bpfW, r3, rFP, mLSE)
		a.movX(r4, r3)
		a.andK(r4, 0xe00) // traffic class
		a.movX(r5, r3)
		a.andK(r5, 0xff)
		a.subK(r5, 1)
		a.orX(r4, r5) // TTL - 1
		a.andK(r3, 0x100)
		a.ldx(bpfDW, r1, rFP, mPath)
		for i := int32(0); i < n; i++ {
			a.ldx(bpfW, r5, r1, int16(12+4*i))
			a.orX(r5, r4)
			if i == n-1 {
				a.orX(r5, r3)
			}
			a.be(r5, 32)
			a.stx(bpfW, r7, int16(14+4*i), r5)
		}
		forwarded(mplsStatSwap)
	}

	// ------------------------------------------------------------ pop
	a.label("pop")
	if s.tc {
		a.ja("lp_tcpop")
	} else {
		a.st(bpfW, rFP, mKind, 0)
		a.ldx(bpfW, r2, rFP, mLSE)
		a.andK(r2, 0x100)
		a.jK(bpfJEQ, r2, 0, "popfib")
		need(19, "lp_malformed")
		a.ldx(bpfB, r2, r7, 18)
		a.rshK(r2, 4)
		a.jK(bpfJEQ, r2, 6, "pop6")
		a.jK(bpfJNE, r2, 4, "lp_unsupported")
		need(18+20, "lp_malformed")
		a.st(bpfW, rFP, mKind, 4)
		a.ja("popfib")
		a.label("pop6")
		need(18+40, "lp_malformed")
		a.st(bpfW, rFP, mKind, 6)
		a.label("popfib")
		fibNextHop(func() {
			a.ldx(bpfW, r3, rFP, mLen)
			a.subK(r3, 18)
		})
		egressOK()
		adjust(4)
		a.ldx(bpfW, r2, rFP, mKind)
		a.jK(bpfJEQ, r2, 4, "popw4")
		a.jK(bpfJEQ, r2, 6, "popw6")
		need(14, "err")
		writeEth(0x4788)
		forwarded(mplsStatPop)
		a.label("popw4")
		need(14+20, "err")
		writeEth(0x0008)
		rewriteIP(false, 14)
		forwarded(mplsStatPop)
		a.label("popw6")
		need(14+40, "err")
		writeEth(0xdd86)
		rewriteIP(true, 14)
		forwarded(mplsStatPop)
	}

	// ------------------------------------------------------------ VPN label
	a.label("vrf")
	if s.tc {
		a.ja("lp_tcpop")
	} else {
		a.ldx(bpfW, r2, rFP, mLSE)
		a.andK(r2, 0x100)
		a.jK(bpfJEQ, r2, 0, "lp_unsupported")
		need(19, "lp_malformed")
		clearFib()
		a.ldx(bpfW, r2, r9, 8)
		a.stx(bpfW, rFP, fibIf, r2)
		a.ldx(bpfW, r2, rFP, mLen)
		a.subK(r2, 18)
		a.stx(bpfH, rFP, fibTotLen, r2)
		a.ldx(bpfB, r2, r7, 18)
		a.rshK(r2, 4)
		a.jK(bpfJEQ, r2, 6, "vrf6")
		a.jK(bpfJNE, r2, 4, "lp_unsupported")
		need(18+20, "lp_malformed")
		a.st(bpfW, rFP, mKind, 4)
		a.st(bpfB, rFP, fibFamily, 2)
		a.ldx(bpfB, r2, r7, 18+1)
		a.stx(bpfB, rFP, fibTOS, r2)
		a.ldx(bpfB, r2, r7, 18+9)
		a.stx(bpfB, rFP, fibL4, r2)
		a.ldx(bpfW, r2, r7, 18+12)
		a.stx(bpfW, rFP, fibSrc, r2)
		a.ldx(bpfW, r2, r7, 18+16)
		a.stx(bpfW, rFP, fibDst, r2)
		a.ja("vrffib")
		a.label("vrf6")
		need(18+40, "lp_malformed")
		a.st(bpfW, rFP, mKind, 6)
		a.st(bpfB, rFP, fibFamily, 10)
		a.ldx(bpfW, r2, r7, 18)
		a.stx(bpfW, rFP, fibTOS, r2) // flowinfo; the kernel masks the version out
		a.ldx(bpfB, r2, r7, 18+6)
		a.stx(bpfB, rFP, fibL4, r2)
		for i := int16(0); i < 8; i++ {
			a.ldx(bpfW, r2, r7, 18+8+4*i)
			a.stx(bpfW, rFP, fibSrc+4*i, r2)
		}
		a.label("vrffib")
		a.movX(r1, r6)
		a.movX(r2, rFP)
		a.addK(r2, mFib)
		a.movK(r3, 64)
		a.movK(r4, bpfFibDirect) // the table of the VRF device in fibIf
		a.call(fnFibLookup)
		a.jK(bpfJEQ, r0, fibNoNeigh, "lp_noneigh")
		a.jK(bpfJEQ, r0, fibFragNeeded, "lp_mtu")
		a.jK(bpfJNE, r0, 0, "lp_fib")
		egressOK()
		adjust(4)
		a.ldx(bpfW, r2, rFP, mKind)
		a.jK(bpfJEQ, r2, 6, "vrfw6")
		need(14+20, "err")
		writeEth(0x0008)
		rewriteIP(false, 14)
		forwarded(mplsStatVRF)
		a.label("vrfw6")
		need(14+40, "err")
		writeEth(0xdd86)
		rewriteIP(true, 14)
		forwarded(mplsStatVRF)
	}

	// ------------------------------------------------------------ to the kernel
	punt := func(name string, st int) {
		a.label(name)
		stat(st)
		ret(pass)
	}
	punt("p_mcast", mplsStatPuntMulticast)
	punt("p_vlan", mplsStatPuntVLAN)
	punt("p_reserved", mplsStatPuntReserved)
	punt("p_noentry", mplsStatPuntNoEntry)
	if s.tc {
		punt("p_gso", mplsStatPuntGSO)
	}
	// with a label: its punted counter too
	for _, p := range []struct {
		name string
		st   int
	}{{"lp_ttl", mplsStatPuntTTL}, {"lp_unsupported", mplsStatPuntUnsupported}, {"lp_malformed", mplsStatPuntMalformed},
		{"lp_noneigh", mplsStatPuntNoNeigh}, {"lp_mtu", mplsStatPuntMTU}, {"lp_fib", mplsStatPuntFIB},
		{"lp_egress", mplsStatPuntEgress}, {"lp_adjust", mplsStatPuntAdjust}, {"lp_tcpop", mplsStatPuntTCPop}} {
		a.label(p.name)
		a.ldx(bpfW, r2, rFP, mSlot)
		a.stx(bpfW, rFP, mKey, r2)
		lookup(s.lcnt, mKey)
		skip := a.unique("pc")
		a.jK(bpfJEQ, r0, 0, skip)
		a.movK(r1, 1)
		a.xadd(r0, 16, r1)
		a.label(skip)
		stat(p.st)
		ret(pass)
	}
	a.label("err")
	stat(mplsStatError)
	ret(drop)
	a.prune()
	return a
}
