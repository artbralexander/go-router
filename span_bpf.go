package main

import (
	"encoding/binary"
	"net/netip"
)

// Port mirroring's eBPF programs. The two on a source port (tc ingress and egress) send
// a copy of each frame to the destinations of the sessions the port belongs to; the two
// on a destination port keep everything else away from it: what the router itself would
// send there, and what arrives there.
//
// A copy is recognised at the destination by skb->tc_index, which the source program
// sets for the time of the copy only. The original frame is never changed: the VLAN tag
// comes off the copy, at the destination.
//
// The copies of an ERSPAN session leave through some port as well. If that port is
// mirrored by the same session, its program must leave them alone or every copy would be
// copied again: GRE packets from the session's origin to its destination are skipped.
//
// Maps:
//
//	src    ifindex, direction -> the VLAN of untagged frames, up to 8 slot numbers
//	slot   slot -> output interface, flags, ERSPAN origin and destination
//	vlan   slot, VLAN, direction -> 1 (slots with spanFlagVLAN only)
//	stats  slot -> frames, octets, frames that could not be sent
//	dst    ifindex -> flags (spanFlagUntag), dropped frames

const (
	smSrc = iota
	smSlot
	smVLAN
	smStats
	smDst
)

const (
	spanMaxSlots   = 64 // destinations of all sessions together
	spanPortSlots  = 8  // of the sessions one port belongs to, per direction
	spanMagic      = 0x5350
	spanFlagVLAN   = 1
	spanFlagERSPAN = 2
	spanFlagUntag  = 1

	spanRX = 0
	spanTX = 1

	spanSrcLen = 4 + spanPortSlots
)

var spanMaps = []guardMapDef{
	smSrc:   {"span_src", 1, 8, spanSrcLen, 1024, 0},
	smSlot:  {"span_slot", 1, 4, 16, spanMaxSlots, 0},
	smVLAN:  {"span_vlan", 1, 8, 4, 65536, 1},
	smStats: {"span_stats", 1, 4, 24, spanMaxSlots, 0},
	smDst:   {"span_dst", 1, 4, 16, spanMaxSlots, 0},
}

const (
	spRX = iota
	spTX
	spDstIn
	spDstOut
)

var spanProgs = []tcProg{
	spRX:     {"bgpr_span_rx", false, 0x0500, func(f []int) *bpfAsm { return spanSourceProgram(f, spanRX) }},
	spTX:     {"bgpr_span_tx", true, 0xf000, func(f []int) *bpfAsm { return spanSourceProgram(f, spanTX) }},
	spDstIn:  {"bgpr_span_di", false, 0x0580, func(f []int) *bpfAsm { return spanDestProgram(f, false) }},
	spDstOut: {"bgpr_span_do", true, 0xf100, func(f []int) *bpfAsm { return spanDestProgram(f, true) }},
}

func ne32(vs ...uint32) []byte {
	var b []byte
	for _, v := range vs {
		b = binary.NativeEndian.AppendUint32(b, v)
	}
	return b
}

func spanVLANKey(slot, vlan, dir int) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(slot))
	b = binary.NativeEndian.AppendUint16(b, uint16(vlan))
	return binary.NativeEndian.AppendUint32(b, uint32(dir))
}

func spanSlotValue(ifindex, flags int, origin, dest netip.Addr) []byte {
	b := ne32(uint32(ifindex), uint32(flags))
	for _, a := range []netip.Addr{origin, dest} {
		if a.Is4() {
			b = append(b, a.AsSlice()...)
		} else {
			b = append(b, 0, 0, 0, 0)
		}
	}
	return b
}

func spanSourceProgram(fds []int, dir int32) *bpfAsm {
	const (
		kSrc   = -8  // ifindex, direction
		kSlot  = -12 // slot
		kVLAN  = -24 // slot, VLAN, direction
		sOut   = -28 // output interface
		sOld   = -32 // skb->tc_index
		sGRE   = -40 // source and destination of a GRE packet, or 0
		sVLAN  = -44
		buf    = -64 // 20 octets
		noTag  = 0
		ipGRE  = 47
		vlanID = 0xfff
	)
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, kSrc, r1)
	a.st(bpfW, rFP, kSrc+4, dir)
	bpfLookup(a, fds[smSrc], kSrc)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r9, r0)

	// the frame's VLAN: its tag, or the port's VLAN for untagged and priority-tagged ones
	a.movK(r1, noTag)
	a.ldx(bpfW, r2, r6, skbVlanPresent)
	a.jK(bpfJEQ, r2, 0, "untagged")
	a.ldx(bpfW, r1, r6, skbVlanTCI)
	a.andK(r1, vlanID)
	a.jK(bpfJNE, r1, 0, "tagged")
	a.label("untagged")
	a.ldx(bpfW, r1, r9, 0)
	a.label("tagged")
	a.stx(bpfW, rFP, sVLAN, r1)

	load := func(off bpfReg, n int32) {
		a.movX(r1, r6)
		a.movX(r2, off)
		a.movX(r3, rFP)
		a.addK(r3, buf)
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
	}
	a.st(bpfW, rFP, sGRE, 0)
	a.st(bpfW, rFP, sGRE+4, 0)
	a.movK(r7, 12)
	for i := 0; i < 2; i++ { // one tag may be in the frame itself
		load(r7, 2)
		a.jK(bpfJNE, r0, 0, "parsed")
		a.addK(r7, 2)
		a.ldx(bpfH, r1, rFP, buf)
		a.be(r1, 16)
		a.jK(bpfJEQ, r1, 0x0800, "ipv4")
		a.jK(bpfJEQ, r1, 0x8100, "tag"+string(rune('0'+i)))
		a.jK(bpfJNE, r1, 0x88a8, "parsed")
		a.label("tag" + string(rune('0'+i)))
		a.addK(r7, 2)
	}
	a.ja("parsed")
	a.label("ipv4")
	load(r7, 20)
	a.jK(bpfJNE, r0, 0, "parsed")
	a.ldx(bpfB, r1, rFP, buf+9)
	a.jK(bpfJNE, r1, ipGRE, "parsed")
	a.ldx(bpfW, r1, rFP, buf+12)
	a.stx(bpfW, rFP, sGRE, r1)
	a.ldx(bpfW, r1, rFP, buf+16)
	a.stx(bpfW, rFP, sGRE+4, r1)
	a.label("parsed")

	for i := 0; i < spanPortSlots; i++ {
		next := a.unique("next")
		a.ldx(bpfB, r1, r9, int16(4+i))
		a.jK(bpfJEQ, r1, 0, "pass")
		a.stx(bpfW, rFP, kSlot, r1)
		a.stx(bpfH, rFP, kVLAN, r1)
		bpfLookup(a, fds[smSlot], kSlot)
		a.jK(bpfJEQ, r0, 0, next)
		a.movX(r7, r0)
		a.ldx(bpfW, r1, r7, 4)
		notself := a.unique("notself")
		a.jK(bpfJSET, r1, spanFlagERSPAN, notself+"_check")
		a.ja(notself)
		a.label(notself + "_check")
		a.ldx(bpfW, r2, rFP, sGRE)
		a.jK(bpfJEQ, r2, 0, notself)
		a.ldx(bpfW, r3, r7, 8)
		a.jX(bpfJNE, r2, r3, notself)
		a.ldx(bpfW, r2, rFP, sGRE+4)
		a.ldx(bpfW, r3, r7, 12)
		a.jX(bpfJEQ, r2, r3, next) // this session's own packet
		a.label(notself)
		all := a.unique("all")
		a.andK(r1, spanFlagVLAN)
		a.jK(bpfJEQ, r1, 0, all)
		a.ldx(bpfW, r1, rFP, sVLAN)
		a.stx(bpfH, rFP, kVLAN+2, r1)
		a.st(bpfW, rFP, kVLAN+4, dir)
		bpfLookup(a, fds[smVLAN], kVLAN)
		a.jK(bpfJEQ, r0, 0, next)
		a.label(all)
		a.ldx(bpfW, r1, r7, 0)
		a.stx(bpfW, rFP, sOut, r1)

		a.ldx(bpfW, r1, r6, skbTCIndex)
		a.stx(bpfW, rFP, sOld, r1)
		a.movK(r1, spanMagic)
		a.stx(bpfW, r6, skbTCIndex, r1)
		a.movX(r1, r6)
		a.ldx(bpfW, r2, rFP, sOut)
		a.movK(r3, 0)
		a.call(fnCloneRedirect)
		a.movX(r8, r0)
		a.ldx(bpfW, r1, rFP, sOld)
		a.stx(bpfW, r6, skbTCIndex, r1)

		bpfLookup(a, fds[smStats], kSlot)
		a.jK(bpfJEQ, r0, 0, next)
		failed := a.unique("failed")
		a.jK(bpfJNE, r8, 0, failed)
		bpfCount(a, r0, 0, 8)
		a.ja(next)
		a.label(failed)
		bpfCount(a, r0, 16, -1)
		a.label(next)
	}
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

func spanDestProgram(fds []int, egress bool) *bpfAsm {
	const key = -4
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, key, r1)
	bpfLookup(a, fds[smDst], key)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r7, r0)
	if egress {
		a.ldx(bpfW, r1, r6, skbTCIndex)
		a.jK(bpfJEQ, r1, spanMagic, "copy")
	}
	bpfCount(a, r7, 8, -1)
	a.movK(r0, tcActShot)
	a.exit()
	if egress {
		a.label("copy")
		a.movK(r1, 0)
		a.stx(bpfW, r6, skbTCIndex, r1)
		a.ldx(bpfW, r1, r7, 0)
		a.jK(bpfJEQ, r1, 0, "pass")
		a.ldx(bpfW, r1, r6, skbVlanPresent)
		a.jK(bpfJEQ, r1, 0, "pass")
		a.movX(r1, r6)
		a.call(fnSkbVlanPop)
	}
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}
