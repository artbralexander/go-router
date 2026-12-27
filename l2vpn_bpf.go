package main

import (
	"encoding/binary"
	"net/netip"
)

// The pseudowire dataplane in eBPF. Linux's MPLS code only carries IP: it cannot
// put an Ethernet frame under labels or take one out. Two small programs do that,
// and the kernel does everything else (bridging, MAC learning, flooding, VLANs):
//
//   - Encapsulation, tc ingress on the outer end of a pseudowire's veth pair
//     (bgpr_pw_enc): a frame the bridge (or the cross-connect) sends into the
//     pseudowire gets an Ethernet header, the transport labels, the pseudowire
//     label and the control word, and is redirected out of the core interface.
//   - Decapsulation, XDP on each "mpls ip" interface (bgpr_pw_dec): a labelled
//     frame whose bottom label is a pseudowire's (under an optional explicit null;
//     PHP removes the transport label before it gets here) loses its header,
//     labels and control word and is redirected into the pseudowire's veth. Every
//     other frame passes to the kernel unchanged.
//   - Cross-connect (bgpr_pw_xc), tc ingress on the attachment circuit and on the
//     inner end of a point-to-point pseudowire's veth: redirects every frame to
//     the other side, so a port-mode pseudowire carries all frames, including the
//     link-local ones a bridge would keep.
//
// Maps (all hash maps):
//
//	tx  ifindex of the outer veth end -> pwTxValue (encapsulation)
//	rx  pseudowire label -> pwRxValue (decapsulation)
//	xc  ifindex -> ifindex to redirect to
//	rx2 two labels, of an EVPN instance's floods and of an Ethernet segment
//	    (evpn_mpls_bpf.go) -> pwRxValue
//
// The generator is portable; bpf_interp_test.go runs the programs.

const (
	pwEncName = "bgpr_pw_enc"
	pwDecName = "bgpr_pw_dec"
	pwXCName  = "bgpr_pw_xc"
	// pwDecTCName decapsulates on tc ingress, on core interfaces with VLAN
	// subinterfaces (see pwDecTCProgram)
	pwDecTCName = "bgpr_pw_dtc"

	fnSkbChangeTail = 38

	// pwDecTCChunks bounds the frames pwDecTCProgram moves: 37 chunks of 256
	// bytes, a 9216-byte jumbo frame and its headers
	pwDecTCChunks = 37
	pwDecTCChunk  = 256

	fnSkbVlanPop = 19

	// pwTxValue layout
	pwTxOutIf    = 0
	pwTxNextHop  = 4
	pwTxNLabels  = 8
	pwTxFlags    = 12
	pwTxLSE      = 16 // 3 label stack entries, network order, TTL and S bit set
	pwTxPushTCI  = 28 // VLAN TCI to push (tagged mode), network order
	pwTxPackets  = 32
	pwTxBytes    = 40
	pwTxNoNeigh  = 48
	pwTxDropped  = 56
	pwTxValueLen = 96 // the end is for SIDs (evpn_srv6_bpf.go)

	// pwRxValue layout
	pwRxIfindex  = 0
	pwRxFlags    = 4
	pwRxPackets  = 8
	pwRxBytes    = 16
	pwRxDropped  = 24
	pwRxValueLen = 32

	pwFlagCW   = 1 // a control word follows the labels
	pwFlagIP   = 4 // rx: an IP packet, for a VRF's multicast (mvpn_bpf.go); the sender's number is in the bits from pwSenderShift
	pwFlagVLAN = 2 // tx: push the VLAN tag in pwTxPushTCI; rx: pop the frame's outer VLAN tag

	pwSenderShift = 8

	pwMaxLabels = 3

	// stack slots
	pwKey   = -8
	pwAccel = -12 // an accelerated VLAN tag was moved out of the skb
	pwTCI   = -16
	pwProto = -20
	pwKey2  = -336 // two labels
	pwFib   = -96  // struct bpf_fib_lookup (64 bytes)

	afInet = 2
)

// pwTxValue is the encapsulation of one pseudowire.
type pwTxValue struct {
	OutIf   uint32
	NextHop netip.Addr
	Labels  []uint32 // transport labels then the pseudowire label, outermost first
	CW      bool
	PushTCI uint16 // 0: none
	TTL     uint8
	// SID: to this SID instead of labels, from Src, by one of OutIfs (evpn_srv6_bpf.go)
	SID, Src netip.Addr
	OutIfs   []uint32
}

func (v *pwTxValue) bytes() []byte {
	b := make([]byte, pwTxValueLen)
	binary.NativeEndian.PutUint32(b[pwTxOutIf:], v.OutIf)
	if v.NextHop.Is4() {
		a := v.NextHop.As4()
		copy(b[pwTxNextHop:], a[:])
	}
	binary.NativeEndian.PutUint32(b[pwTxNLabels:], uint32(len(v.Labels)))
	var flags uint32
	if v.CW {
		flags |= pwFlagCW
	}
	if v.PushTCI != 0 {
		flags |= pwFlagVLAN
		binary.BigEndian.PutUint16(b[pwTxPushTCI:], v.PushTCI)
	}
	binary.NativeEndian.PutUint32(b[pwTxFlags:], flags)
	ttl := uint32(v.TTL)
	if ttl == 0 {
		ttl = 255
	}
	for i, l := range v.Labels {
		lse := l<<12 | ttl
		if i == len(v.Labels)-1 {
			lse |= 0x100 // bottom of stack
		}
		binary.BigEndian.PutUint32(b[pwTxLSE+4*i:], lse)
	}
	if v.SID.IsValid() {
		v.srv6Bytes(b)
	}
	return b
}

// pwRxValue is the decapsulation of one pseudowire label.
type pwRxValue struct {
	Ifindex uint32 // the outer veth end
	CW      bool
	PopVLAN bool
	// IP: the label is for multicast packets of a VRF, which get an Ethernet header that
	// names the PE the label was given to (mvpn_bpf.go)
	IP     bool
	Sender uint32 // 24 bits
}

func (v *pwRxValue) bytes() []byte {
	b := make([]byte, pwRxValueLen)
	binary.NativeEndian.PutUint32(b[pwRxIfindex:], v.Ifindex)
	var flags uint32
	if v.CW {
		flags |= pwFlagCW
	}
	if v.PopVLAN {
		flags |= pwFlagVLAN
	}
	if v.IP {
		flags |= pwFlagIP | v.Sender<<pwSenderShift
	}
	binary.NativeEndian.PutUint32(b[pwRxFlags:], flags)
	return b
}

// pwCounters reads the counters of a map value.
func pwTxCounters(b []byte) (packets, bytes, noNeigh, dropped uint64) {
	if len(b) < pwTxValueLen {
		return
	}
	return binary.NativeEndian.Uint64(b[pwTxPackets:]), binary.NativeEndian.Uint64(b[pwTxBytes:]),
		binary.NativeEndian.Uint64(b[pwTxNoNeigh:]), binary.NativeEndian.Uint64(b[pwTxDropped:])
}

func pwRxCounters(b []byte) (packets, bytes, dropped uint64) {
	if len(b) < pwRxValueLen {
		return
	}
	return binary.NativeEndian.Uint64(b[pwRxPackets:]), binary.NativeEndian.Uint64(b[pwRxBytes:]), binary.NativeEndian.Uint64(b[pwRxDropped:])
}

// le16 is the value a 16-bit load returns for two network-order octets.
func le16(v uint16) int32 { return int32(v>>8 | v<<8&0xff00) }

// pwEncProgram generates the encapsulation program (tc).
func pwEncProgram(txMap int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40) // ifindex
	a.stx(bpfW, rFP, pwKey, r1)
	a.ldMapFD(r1, txMap)
	a.movX(r2, rFP)
	a.addK(r2, pwKey)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	a.movK(r0, tcActShot) // not a pseudowire device
	a.exit()
	a.label("found")
	pwEncRest(a, pwMaxLabels, true)
	return a
}

// pwEncRest encapsulates and sends: r6 is the packet's context and r0 its pwTxValue.
// push: the value may ask for a VLAN tag.
func pwEncRest(a *bpfAsm, maxLabels int, push bool) {
	const offData, offEnd = 76, 80
	count := func(off int16) {
		a.movK(r1, 1)
		a.xadd(r9, off, r1)
	}
	drop := func() { a.movK(r0, tcActShot); a.exit() }
	pushes := []bool{false, true}
	if !push {
		pushes = pushes[:1]
	}

	a.movX(r9, r0)
	a.ldx(bpfW, r1, r6, 176) // gso_size: GRO should be off on the attachment circuits
	a.jK(bpfJEQ, r1, 0, "notgso")
	a.label("dropother")
	count(pwTxDropped)
	drop()
	a.label("notgso")
	// a VLAN tag the device took out of the frame (rx offload) goes back in
	a.st(bpfW, rFP, pwAccel, 0)
	a.ldx(bpfW, r1, r6, 20) // vlan_present
	a.jK(bpfJEQ, r1, 0, "novlan")
	a.ldx(bpfW, r1, r6, 24) // vlan_tci, host order
	a.stx(bpfW, rFP, pwTCI, r1)
	a.ldx(bpfW, r1, r6, 28) // vlan_proto, network order
	a.stx(bpfW, rFP, pwProto, r1)
	a.st(bpfW, rFP, pwAccel, 1)
	a.movX(r1, r6)
	a.call(fnSkbVlanPop)
	a.label("novlan")

	// dispatch to a block with constant offsets
	a.ldx(bpfW, r2, r9, pwTxNLabels)
	a.ldx(bpfW, r3, r9, pwTxFlags)
	a.ldx(bpfW, r4, rFP, pwAccel)
	for nl := 1; nl <= maxLabels; nl++ {
		for _, cw := range []bool{false, true} {
			for _, push := range pushes {
				for _, accel := range []bool{false, true} {
					name := pwBlockName("enc", nl, cw, push, accel)
					next := a.unique("try")
					a.jK(bpfJNE, r2, int32(nl), next)
					a.movX(r5, r3)
					a.andK(r5, pwFlagCW)
					a.jK(bpfJNE, r5, b2i(cw)*pwFlagCW, next)
					a.movX(r5, r3)
					a.andK(r5, pwFlagVLAN)
					a.jK(bpfJNE, r5, b2i(push)*pwFlagVLAN, next)
					a.jK(bpfJEQ, r4, b2i(accel), name)
					a.label(next)
				}
			}
		}
	}
	a.ja("dropother") // more labels than we support: userspace never writes that

	for nl := 1; nl <= maxLabels; nl++ {
		for _, cw := range []bool{false, true} {
			for _, push := range pushes {
				for _, accel := range []bool{false, true} {
					a.label(pwBlockName("enc", nl, cw, push, accel))
					tags := b2i(push) + b2i(accel)
					h := 14 + 4*nl + 4*int(b2i(cw)) + 4*int(tags)
					a.movX(r1, r6)
					a.movK(r2, int32(h))
					a.movK(r3, 0)
					a.call(fnSkbChangeHead)
					a.jK(bpfJNE, r0, 0, "dropother")
					a.ldx(bpfW, r7, r6, offData)
					a.ldx(bpfW, r8, r6, offEnd)
					a.movX(r0, r7)
					a.addK(r0, int32(h+14))
					a.jX(bpfJGT, r0, r8, "dropother")
					H := int16(h)
					s := H - int16(4*tags) // where the inner frame starts now
					if tags > 0 {
						a.ldx(bpfDW, r1, r7, H)
						a.ldx(bpfW, r2, r7, H+8)
						a.stx(bpfDW, r7, s, r1)
						a.stx(bpfW, r7, s+8, r2)
						at := s + 12
						if push {
							a.st(bpfH, r7, at, le16(0x8100))
							a.ldx(bpfH, r1, r9, pwTxPushTCI)
							a.stx(bpfH, r7, at+2, r1)
							at += 4
						}
						if accel {
							a.ldx(bpfW, r1, rFP, pwProto)
							a.stx(bpfH, r7, at, r1)
							a.ldx(bpfW, r1, rFP, pwTCI)
							a.be(r1, 16)
							a.stx(bpfH, r7, at+2, r1)
						}
					}
					for i := 0; i < nl; i++ {
						a.ldx(bpfW, r1, r9, int16(pwTxLSE+4*i))
						a.stx(bpfW, r7, int16(14+4*i), r1)
					}
					if cw {
						a.st(bpfW, r7, int16(14+4*nl), 0)
					}
					a.ja("tail")
				}
			}
		}
	}

	// tail: the next hop's MAC addresses, the Ethernet header, counters, redirect
	a.label("tail")
	for off := int16(pwFib); off < pwFib+64; off += 8 {
		a.st(bpfDW, rFP, off, 0)
	}
	a.st(bpfB, rFP, pwFib+0, afInet)
	a.ldx(bpfW, r1, r6, 0) // skb->len
	a.subK(r1, 14)
	a.stx(bpfH, rFP, pwFib+6, r1) // tot_len: the MTU check
	a.ldx(bpfW, r1, r9, pwTxOutIf)
	a.stx(bpfW, rFP, pwFib+8, r1)
	a.ldx(bpfW, r1, r9, pwTxNextHop)
	a.stx(bpfW, rFP, pwFib+32, r1)
	a.movX(r1, r6)
	a.movX(r2, rFP)
	a.addK(r2, pwFib)
	a.movK(r3, 64)
	a.movK(r4, bpfFibDirect|bpfFibOutput)
	a.call(fnFibLookup)
	a.jK(bpfJEQ, r0, 0, "fibok")
	a.jK(bpfJNE, r0, fibNoNeigh, "dropother") // too big for the core link, or no route
	count(pwTxNoNeigh)
	drop()
	a.label("fibok")
	a.ldx(bpfW, r1, rFP, pwFib+8)
	a.ldx(bpfW, r2, r9, pwTxOutIf)
	a.jX(bpfJNE, r1, r2, "dropother") // the next hop moved: userspace updates the entry
	a.ldx(bpfW, r7, r6, offData)
	a.ldx(bpfW, r8, r6, offEnd)
	a.movX(r0, r7)
	a.addK(r0, 14)
	a.jX(bpfJGT, r0, r8, "dropother")
	a.ldx(bpfH, r1, rFP, pwFib+58) // dmac
	a.stx(bpfH, r7, 0, r1)
	a.ldx(bpfW, r1, rFP, pwFib+60)
	a.stx(bpfW, r7, 2, r1)
	a.ldx(bpfW, r1, rFP, pwFib+52) // smac
	a.stx(bpfW, r7, 6, r1)
	a.ldx(bpfH, r1, rFP, pwFib+56)
	a.stx(bpfH, r7, 10, r1)
	a.st(bpfH, r7, 12, le16(0x8847))
	count(pwTxPackets)
	a.ldx(bpfW, r1, r6, 0)
	a.xadd(r9, pwTxBytes, r1)
	a.ldx(bpfW, r1, r9, pwTxOutIf)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
}

// pwDecProgram generates the decapsulation program (XDP).
func pwDecProgram(rxMap, rx2Map int) *bpfAsm {
	a := newBPFAsm()
	pass := func() { a.movK(r0, xdpPass); a.exit() }
	need := func(n int32, fail string) {
		a.movX(r0, r7)
		a.addK(r0, n)
		a.jX(bpfJGT, r0, r8, fail)
	}
	a.movX(r6, r1)
	a.ldx(bpfW, r7, r6, 0)
	a.ldx(bpfW, r8, r6, 4)
	need(18, "pass")
	a.ldx(bpfH, r1, r7, 12)
	a.jK(bpfJNE, r1, le16(0x8847), "pass")
	a.ldx(bpfW, r1, r7, 14)
	a.be(r1, 32)
	a.movX(r2, r1)
	a.rshK(r2, 12)
	a.movK(r5, 18) // where the payload starts
	a.jK(bpfJNE, r2, 0, "top")
	// explicit null on top (the previous hop did not pop): the pseudowire label is next
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJNE, r3, 0, "pass") // explicit null alone: IP for the kernel
	need(22, "pass")
	a.ldx(bpfW, r1, r7, 18)
	a.be(r1, 32)
	a.movX(r2, r1)
	a.rshK(r2, 12)
	a.movK(r5, 22)
	a.label("top")
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJEQ, r3, 0, "two") // not bottom of stack: perhaps a segment's label is under it
	a.jK(bpfJLT, r2, 16, "pass")
	a.stx(bpfW, rFP, pwKey, r2)
	a.stx(bpfW, rFP, pwTCI, r5) // the header length, kept across the call
	a.ldMapFD(r1, rxMap)
	a.movX(r2, rFP)
	a.addK(r2, pwKey)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	pass()
	a.label("two") // EVPN: the flood label over an Ethernet segment's
	a.stx(bpfW, rFP, pwKey2, r2)
	for _, hdr := range []int32{18, 22} {
		next := a.unique("two")
		a.jK(bpfJNE, r5, hdr, next)
		need(hdr+4, "pass")
		a.ldx(bpfW, r1, r7, int16(hdr))
		a.movK(r5, hdr+4)
		a.ja("second")
		a.label(next)
	}
	pass()
	a.label("second")
	a.be(r1, 32)
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJEQ, r3, 0, "pass")
	a.rshK(r1, 12)
	a.stx(bpfW, rFP, pwKey2+4, r1)
	a.stx(bpfW, rFP, pwTCI, r5)
	a.ldMapFD(r1, rx2Map)
	a.movX(r2, rFP)
	a.addK(r2, pwKey2)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	pass()
	a.label("found")
	a.movX(r9, r0)
	a.ldx(bpfW, r5, rFP, pwTCI)
	a.ldx(bpfW, r3, r9, pwRxFlags)
	a.movX(r4, r3)
	a.andK(r4, pwFlagIP)
	a.jK(bpfJNE, r4, 0, "ip")
	for _, hdr := range []int{18, 22, 26} {
		for _, cw := range []bool{false, true} {
			for _, pop := range []bool{false, true} {
				next := a.unique("try")
				a.jK(bpfJNE, r5, int32(hdr), next)
				a.movX(r4, r3)
				a.andK(r4, pwFlagCW)
				a.jK(bpfJNE, r4, b2i(cw)*pwFlagCW, next)
				a.movX(r4, r3)
				a.andK(r4, pwFlagVLAN)
				a.jK(bpfJEQ, r4, b2i(pop)*pwFlagVLAN, pwDecBlock(hdr, cw, pop))
				a.label(next)
			}
		}
	}
	a.ja("drop")
	for _, hdr := range []int{18, 22, 26} {
		for _, cw := range []bool{false, true} {
			for _, pop := range []bool{false, true} {
				a.label(pwDecBlock(hdr, cw, pop))
				off := int16(hdr)
				if cw {
					need(int32(off)+4, "drop")
					a.ldx(bpfB, r1, r7, off)
					a.andK(r1, 0xf0)
					a.jK(bpfJNE, r1, 0, "drop") // not a control word (0000 first nibble)
					off += 4
				}
				need(int32(off)+14, "drop")
				if pop {
					tagged := a.unique("tagged")
					untagged := a.unique("untagged")
					a.ldx(bpfH, r1, r7, off+12)
					a.jK(bpfJEQ, r1, le16(0x8100), tagged)
					a.jK(bpfJEQ, r1, le16(0x88a8), tagged)
					a.movK(r5, int32(off))
					a.ja(untagged)
					a.label(tagged)
					need(int32(off)+18, "drop") // the MACs move over the tag: 16 bytes are written
					a.ldx(bpfDW, r1, r7, off)
					a.ldx(bpfW, r2, r7, off+8)
					a.stx(bpfDW, r7, off+4, r1)
					a.stx(bpfW, r7, off+12, r2)
					a.movK(r5, int32(off)+4)
					a.label(untagged)
				} else {
					a.movK(r5, int32(off))
				}
				a.ja("out")
			}
		}
	}
	// ip: a header is written over the labels, in front of the packet
	a.label("ip")
	for _, hdr := range []int32{18, 22} {
		next := a.unique("ip")
		a.jK(bpfJNE, r5, hdr, next)
		need(hdr+20, "drop")
		a.ldx(bpfB, r1, r7, int16(hdr))
		mvEtherType(a, "drop")
		at := int16(hdr - 14)
		a.rshK(r3, pwSenderShift)
		a.be(r3, 32)
		a.st(bpfW, r7, at, mvDstMACLow)
		a.st(bpfH, r7, at+4, 0)
		a.st(bpfH, r7, at+6, mvSrcMACLow)
		a.stx(bpfW, r7, at+8, r3)
		a.stx(bpfH, r7, at+12, r2)
		a.movK(r5, hdr-14)
		a.ja("out")
		a.label(next)
	}
	a.ja("drop")
	// out: r5 is what goes; count, strip and redirect
	a.label("out")
	a.movK(r1, 1)
	a.xadd(r9, pwRxPackets, r1)
	a.movX(r1, r8)
	a.subX(r1, r7)
	a.subX(r1, r5)
	a.xadd(r9, pwRxBytes, r1)
	a.movX(r1, r6)
	a.movX(r2, r5)
	a.call(fnXDPAdjustHead)
	a.jK(bpfJNE, r0, 0, "drop")
	a.ldx(bpfW, r1, r9, pwRxIfindex)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	a.label("drop")
	a.movK(r1, 1)
	a.xadd(r9, pwRxDropped, r1)
	a.movK(r0, xdpDrop)
	a.exit()
	a.label("pass")
	pass()
	return a
}

// pwDecTCProgram generates the decapsulation program for tc ingress, with the
// semantics of pwDecProgram. Generic XDP runs before VLAN demultiplexing and cannot
// see a tag the NIC moved into the skb's metadata: on a core interface that has
// VLAN subinterfaces it would take a frame of a subinterface as its own, and the
// stale tag would travel on with the inner frame. On tc ingress the tag is
// visible: a tagged frame is left to the VLAN device (whose own program sees it
// after demultiplexing).
//
// Frames that are not ours get TC_ACT_UNSPEC, so that later classifiers (the
// MPLS fast path) still see them. bpf_skb_adjust_room only works on IP packets,
// so the header is removed by moving the inner frame to the front in chunks with
// bpf_skb_load_bytes and bpf_skb_store_bytes, then cutting the tail.
func pwDecTCProgram(rxMap, rx2Map int) *bpfAsm {
	a := newBPFAsm()
	const (
		sType  = -24 // 2 bytes: an ethertype
		sLSE   = -32 // 4 bytes: a label stack entry or the control word
		sMAC   = -56 // 20 bytes: the inner MAC addresses, or the start of an IP packet
		sTotal = -64 // the inner frame's length
		sLen   = -72 // the current chunk's length
		sBuf   = -72 - pwDecTCChunk
	)
	ld := func(slot int16, n int32, fail string) { // r2: the offset in the packet
		a.movX(r1, r6)
		a.movX(r3, rFP)
		a.addK(r3, int32(slot))
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, fail)
	}
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 20) // vlan_present: the VLAN device's frame
	a.jK(bpfJNE, r1, 0, "pass")
	a.movK(r2, 12)
	ld(sType, 2, "pass")
	a.ldx(bpfH, r1, rFP, sType)
	a.jK(bpfJNE, r1, le16(0x8847), "pass")
	a.movK(r2, 14)
	ld(sLSE, 4, "pass")
	a.ldx(bpfW, r1, rFP, sLSE)
	a.be(r1, 32)
	a.movX(r2, r1)
	a.rshK(r2, 12)
	a.movK(r8, 18) // where the payload starts
	a.jK(bpfJNE, r2, 0, "top")
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJNE, r3, 0, "pass") // explicit null alone: IP for the kernel
	a.movK(r2, 18)
	ld(sLSE, 4, "pass")
	a.ldx(bpfW, r1, rFP, sLSE)
	a.be(r1, 32)
	a.movX(r2, r1)
	a.rshK(r2, 12)
	a.movK(r8, 22)
	a.label("top")
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJEQ, r3, 0, "two")
	a.jK(bpfJLT, r2, 16, "pass")
	a.stx(bpfW, rFP, pwKey, r2)
	a.ldMapFD(r1, rxMap)
	a.movX(r2, rFP)
	a.addK(r2, pwKey)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	a.ja("pass")
	a.label("two") // EVPN: the flood label over an Ethernet segment's
	a.stx(bpfW, rFP, pwKey2, r2)
	a.movX(r2, r8)
	ld(sLSE, 4, "pass")
	a.addK(r8, 4)
	a.ldx(bpfW, r1, rFP, sLSE)
	a.be(r1, 32)
	a.movX(r3, r1)
	a.andK(r3, 0x100)
	a.jK(bpfJEQ, r3, 0, "pass")
	a.rshK(r1, 12)
	a.stx(bpfW, rFP, pwKey2+4, r1)
	a.ldMapFD(r1, rx2Map)
	a.movX(r2, rFP)
	a.addK(r2, pwKey2)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	a.ja("pass")
	a.label("found")
	a.movX(r9, r0)
	a.ldx(bpfW, r1, r9, pwRxFlags)
	a.stx(bpfW, rFP, pwTCI, r1)
	a.andK(r1, pwFlagIP)
	a.jK(bpfJNE, r1, 0, "ip")
	a.ldx(bpfW, r1, rFP, pwTCI)
	a.andK(r1, pwFlagCW)
	a.jK(bpfJEQ, r1, 0, "nocw")
	a.movX(r2, r8)
	ld(sLSE, 4, "drop")
	a.ldx(bpfB, r1, rFP, sLSE)
	a.andK(r1, 0xf0)
	a.jK(bpfJNE, r1, 0, "drop") // not a control word
	a.addK(r8, 4)
	a.label("nocw")
	a.ldx(bpfW, r7, r6, 0) // skb->len
	a.subX(r7, r8)         // the inner frame's length
	a.jK(bpfJLT, r7, 14, "drop")
	a.ldx(bpfW, r1, rFP, pwTCI)
	a.andK(r1, pwFlagVLAN)
	a.jK(bpfJEQ, r1, 0, "copy")
	a.movX(r2, r8)
	a.addK(r2, 12)
	ld(sType, 2, "drop")
	a.ldx(bpfH, r1, rFP, sType)
	a.jK(bpfJEQ, r1, le16(0x8100), "tagged")
	a.jK(bpfJEQ, r1, le16(0x88a8), "tagged")
	a.ja("copy")
	a.label("tagged") // the MACs move over the tag
	a.jK(bpfJLT, r7, 18, "drop")
	a.movX(r2, r8)
	ld(sMAC, 12, "drop")
	a.movX(r1, r6)
	a.movX(r2, r8)
	a.addK(r2, 4)
	a.movX(r3, rFP)
	a.addK(r3, sMAC)
	a.movK(r4, 12)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	a.addK(r8, 4)
	a.subK(r7, 4)

	a.ja("copy")
	a.label("ip") // a header is written over the labels, in front of the packet
	a.movX(r2, r8)
	ld(sMAC, 20, "drop") // a whole header is there; its first octet has the version
	a.ldx(bpfB, r1, rFP, sMAC)
	mvEtherType(a, "drop")
	a.stx(bpfH, rFP, sMAC+12, r2)
	a.ldx(bpfW, r3, rFP, pwTCI)
	a.rshK(r3, pwSenderShift)
	a.be(r3, 32)
	a.st(bpfW, rFP, sMAC, mvDstMACLow)
	a.st(bpfH, rFP, sMAC+4, 0)
	a.st(bpfH, rFP, sMAC+6, mvSrcMACLow)
	a.stx(bpfW, rFP, sMAC+8, r3)
	a.subK(r8, 14)
	a.movX(r1, r6)
	a.movX(r2, r8)
	a.movX(r3, rFP)
	a.addK(r3, sMAC)
	a.movK(r4, 14)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	a.ldx(bpfW, r7, r6, 0)
	a.subX(r7, r8)

	a.label("copy")
	a.jK(bpfJGT, r7, pwDecTCChunks*pwDecTCChunk, "drop")
	a.stx(bpfDW, rFP, sTotal, r7)
	a.movK(r1, 1)
	a.xadd(r9, pwRxPackets, r1)
	a.xadd(r9, pwRxBytes, r7)
	for i := int32(0); i < pwDecTCChunks; i++ {
		a.movX(r4, r7)
		fits := a.unique("fits")
		a.jK(bpfJLE, r4, pwDecTCChunk, fits)
		a.movK(r4, pwDecTCChunk)
		a.label(fits)
		a.jK(bpfJLT, r4, 1, "tail") // checked last: Linux 7's verifier forgets it at the comparison above
		a.stx(bpfDW, rFP, sLen, r4)
		a.movX(r1, r6)
		a.movX(r2, r8)
		a.addK(r2, i*pwDecTCChunk)
		a.movX(r3, rFP)
		a.addK(r3, sBuf)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "drop")
		a.ldx(bpfDW, r4, rFP, sLen)
		a.movX(r1, r6)
		a.movK(r2, i*pwDecTCChunk)
		a.movX(r3, rFP)
		a.addK(r3, sBuf)
		a.movK(r5, 0)
		a.call(fnSkbStoreBytes)
		a.jK(bpfJNE, r0, 0, "drop")
		a.ldx(bpfDW, r4, rFP, sLen)
		a.subX(r7, r4)
	}
	a.label("tail")
	a.movX(r1, r6)
	a.ldx(bpfDW, r2, rFP, sTotal)
	a.movK(r3, 0)
	a.call(fnSkbChangeTail)
	a.jK(bpfJNE, r0, 0, "drop")
	a.ldx(bpfW, r1, r9, pwRxIfindex)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	a.label("drop")
	a.movK(r1, 1)
	a.xadd(r9, pwRxDropped, r1)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// pwXCProgram generates the cross-connect program (tc): every frame goes out of
// the device the map names for the one it arrived on.
func pwXCProgram(xcMap int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, pwKey, r1)
	a.ldMapFD(r1, xcMap)
	a.movX(r2, rFP)
	a.addK(r2, pwKey)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, "found")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("found")
	a.ldx(bpfW, r1, r0, 0)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	return a
}

func pwBlockName(p string, nl int, cw, push, accel bool) string {
	n := p
	for _, f := range []bool{cw, push, accel} {
		n += string("01"[b2i(f)])
	}
	return n + string(rune('0'+nl))
}

func pwDecBlock(hdr int, cw, pop bool) string {
	return pwBlockName("dec", hdr-17, cw, pop, false)
}

func b2i(b bool) int32 {
	if b {
		return 1
	}
	return 0
}
