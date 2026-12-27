package main

import "encoding/binary"

// Frames of EVPN over SRv6 on their way out: H.Encaps.L2.Red of RFC 8986, an Ethernet
// header, an IPv6 header to the SID, and the frame. The kernel's own encapsulation is part
// of a route, and the frames of a bridge are not routed, so these programs do it. The way
// in needs none: End.DX2 of the kernel takes the frame out (srv6.go).
//
// The value of a next hop (pwTxValue) then has flag pwFlagSRv6, the SID, the source, and
// in place of the labels up to four interfaces that a route to the SID leaves by, all of
// them in the SR domain. The flow's hash chooses one, and the kernel's table says who is
// next there. When the table no longer agrees, the frame is dropped: userspace follows,
// and a frame must not leave the domain meanwhile.

const (
	pwFlagSRv6 = 8

	pwTxOutIfs = pwTxLSE // 4 interfaces, some more than once
	pwTxSID    = 64
	pwTxSrc    = 80

	evOutIfs   = 4
	evHash     = -124 // stack slot
	srv6L2Next = 143  // next header: Ethernet
	srv6L2Hop  = 64   // hop limit
	srv6L2Head = 14 + 40
	afInet6    = 10
)

// srv6Bytes adds what an encapsulation with a SID has to b.
func (v *pwTxValue) srv6Bytes(b []byte) {
	binary.NativeEndian.PutUint32(b[pwTxFlags:], pwFlagSRv6)
	binary.NativeEndian.PutUint32(b[pwTxNLabels:], 0)
	for i := range evOutIfs {
		out := v.OutIf
		if len(v.OutIfs) > 0 {
			out = v.OutIfs[i%len(v.OutIfs)]
		}
		binary.NativeEndian.PutUint32(b[pwTxOutIfs+4*i:], out)
	}
	sid, src := v.SID.As16(), v.Src.As16()
	copy(b[pwTxSID:], sid[:])
	copy(b[pwTxSrc:], src[:])
}

// evEncRest encapsulates and sends, with labels or to a SID: r6 is the packet's context
// and r0 its pwTxValue.
func evEncRest(a *bpfAsm) {
	a.ldx(bpfW, r1, r0, pwTxFlags)
	a.andK(r1, pwFlagSRv6)
	a.jK(bpfJNE, r1, 0, "srv6")
	pwEncRest(a, evMaxLabels, false)
	a.label("srv6")
	evEncSRv6(a)
}

func evEncSRv6(a *bpfAsm) {
	const offData, offEnd = 76, 80
	count := func(off int16) {
		a.movK(r1, 1)
		a.xadd(r9, off, r1)
	}
	a.movX(r9, r0)
	a.ldx(bpfW, r1, r6, 176) // gso_size
	a.jK(bpfJNE, r1, 0, "s6drop")
	a.movX(r1, r6)
	a.call(fnGetHashRecalc)
	a.stx(bpfW, rFP, evHash, r0)
	a.st(bpfW, rFP, pwAccel, 0)
	a.ldx(bpfW, r1, r6, 20) // vlan_present: the tag goes back into the frame
	a.jK(bpfJEQ, r1, 0, "s6plain")
	a.ldx(bpfW, r1, r6, 24)
	a.stx(bpfW, rFP, pwTCI, r1)
	a.ldx(bpfW, r1, r6, 28)
	a.stx(bpfW, rFP, pwProto, r1)
	a.movX(r1, r6)
	a.call(fnSkbVlanPop)
	a.st(bpfW, rFP, pwAccel, 1)
	for _, accel := range []bool{true, false} {
		h := int16(srv6L2Head)
		if accel {
			h += 4
		} else {
			a.label("s6plain")
		}
		a.movX(r1, r6)
		a.movK(r2, int32(h))
		a.movK(r3, 0)
		a.call(fnSkbChangeHead)
		a.jK(bpfJNE, r0, 0, "s6drop")
		a.ldx(bpfW, r7, r6, offData)
		a.ldx(bpfW, r8, r6, offEnd)
		a.movX(r0, r7)
		a.addK(r0, int32(h)+14)
		a.jX(bpfJGT, r0, r8, "s6drop")
		if accel {
			a.ldx(bpfDW, r1, r7, h)
			a.ldx(bpfW, r2, r7, h+8)
			a.stx(bpfDW, r7, h-4, r1)
			a.stx(bpfW, r7, h+4, r2)
			a.ldx(bpfW, r1, rFP, pwProto)
			a.stx(bpfH, r7, h+8, r1)
			a.ldx(bpfW, r1, rFP, pwTCI)
			a.be(r1, 16)
			a.stx(bpfH, r7, h+10, r1)
			a.ja("s6head")
		}
	}
	a.label("s6head") // r7 is the packet, with at least 68 octets
	a.ldx(bpfW, r1, rFP, evHash)
	a.andK(r1, 0xfffff)
	a.orK(r1, 0x60000000)
	a.be(r1, 32)
	a.stx(bpfW, r7, 14, r1)
	a.ldx(bpfW, r1, r6, 0)
	a.subK(r1, srv6L2Head)
	a.be(r1, 16)
	a.stx(bpfH, r7, 18, r1)
	a.st(bpfB, r7, 20, srv6L2Next)
	a.st(bpfB, r7, 21, srv6L2Hop)
	for i := int16(0); i < 16; i += 4 {
		a.ldx(bpfW, r1, r9, pwTxSrc+i)
		a.stx(bpfW, r7, 22+i, r1)
		a.ldx(bpfW, r1, r9, pwTxSID+i)
		a.stx(bpfW, r7, 38+i, r1)
	}
	a.st(bpfH, r7, 12, le16(0x86dd))

	for off := int16(pwFib); off < pwFib+64; off += 8 {
		a.st(bpfDW, rFP, off, 0)
	}
	a.st(bpfB, rFP, pwFib, afInet6)
	a.ldx(bpfW, r1, r6, 0)
	a.subK(r1, 14)
	a.stx(bpfH, rFP, pwFib+6, r1) // tot_len: the MTU check
	for i := int16(0); i < 16; i += 8 {
		a.ldx(bpfDW, r1, r9, pwTxSID+i)
		a.stx(bpfDW, rFP, pwFib+32+i, r1)
	}
	a.ldx(bpfW, r2, rFP, evHash) // other bits than those that choose a PE of a segment
	a.rshK(r2, 8)
	a.andK(r2, evOutIfs-1)
	for i := int32(0); i < evOutIfs; i++ {
		next := a.unique("s6out")
		if i < evOutIfs-1 {
			a.jK(bpfJNE, r2, i, next)
		}
		a.ldx(bpfW, r8, r9, int16(pwTxOutIfs+4*i))
		a.ja("s6fib")
		a.label(next)
	}
	a.label("s6fib")
	a.stx(bpfW, rFP, pwFib+8, r8)
	a.movX(r1, r6)
	a.movX(r2, rFP)
	a.addK(r2, pwFib)
	a.movK(r3, 64)
	a.movK(r4, bpfFibDirect|bpfFibOutput)
	a.call(fnFibLookup)
	a.jK(bpfJEQ, r0, 0, "s6found")
	a.jK(bpfJNE, r0, fibNoNeigh, "s6drop")
	count(pwTxNoNeigh)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("s6drop")
	count(pwTxDropped)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("s6found")
	a.ldx(bpfW, r1, rFP, pwFib+8)
	a.jX(bpfJNE, r1, r8, "s6drop") // the route has moved
	a.ldx(bpfH, r1, rFP, pwFib+58)
	a.stx(bpfH, r7, 0, r1)
	a.ldx(bpfW, r1, rFP, pwFib+60)
	a.stx(bpfW, r7, 2, r1)
	a.ldx(bpfW, r1, rFP, pwFib+52)
	a.stx(bpfW, r7, 6, r1)
	a.ldx(bpfH, r1, rFP, pwFib+56)
	a.stx(bpfH, r7, 10, r1)
	count(pwTxPackets)
	a.ldx(bpfW, r1, r6, 0)
	a.xadd(r9, pwTxBytes, r1)
	a.movX(r1, r8)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
}
