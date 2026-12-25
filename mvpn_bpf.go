package main

import (
	"encoding/binary"
	"net/netip"
)

// The dataplane of multicast VPNs (mvpn.go) in eBPF. Linux routes the multicast of a VRF
// with its multicast table, but the table can neither copy a packet to several PEs nor
// push labels. Each VRF therefore has one veth pair, whose inner end is an interface of
// its multicast table:
//
//	mv<table>i  the inner end, in the VRF: packets for other PEs leave through it, packets
//	            of other PEs arrive on it
//	mv<table>o  the outer end, which nothing else uses
//
// Sending (bgpr_mv_tx, tc ingress of the outer end): the flow's entry lists the next hops,
// one per PE. Every one gets a copy under its own labels.
//
// Receiving: the decapsulation programs of the pseudowires (l2vpn_bpf.go) find the label,
// and give the packet an Ethernet header whose source address names the PE that the label
// was given to: every PE gets a label of its own (RFC 7988), so the label tells who sent
// the packet. bgpr_mv_rx, on tc ingress of the inner end, lets it in only if this PE takes
// the flow from that PE. This replaces the reverse path filter, which is off on the
// device: nothing comes in without a label that this router gave out for the VRF, for a
// flow it has not joined, or from another PE than the one it joined.
//
// Maps (all hash maps):
//
//	nh  next hop -> pwTxValue; label stacks of up to mvMaxLabels
//	tx  outer end, source and group -> mvTxFlow
//	rx  inner end, source and group -> mvRxFlow; without addresses: packets of flows that
//	    are not joined, counted in "other"
const (
	mvTxName = "bgpr_mv_tx"
	mvRxName = "bgpr_mv_rx"

	// mvMaxCopies is how many PEs one flow can go to.
	mvMaxCopies = 128
	mvMaxLabels = 4

	fnSkbAdjustRoom = 50
	bpfAdjRoomMAC   = 1

	// The header of a received packet. The destination is any multicast address, which
	// every device accepts; the source is 02:6d:00 and the sender's number. As loaded.
	mvDstMACLow = 0x005e0001 // 01:00:5e:00
	mvSrcMACLow = 0x6d02     // 02:6d

	// mvAnySender is the number of the label that all PEs share (inclusive tunnel)
	mvAnySender = 0xffffff

	mvKeyLen = 40 // device, family, source, group

	mvTxPackets  = 0
	mvTxBytes    = 8
	mvTxCount    = 16
	mvTxNHs      = 24
	mvTxValueLen = mvTxNHs + 4*mvMaxCopies

	mvRxFrom     = 0 // the numbers of the senders to take the flow from; 0: none
	mvRxFrom2    = 4
	mvRxPackets  = 8
	mvRxOther    = 16
	mvRxValueLen = 24
)

// mvFlowKey is the key of a flow on a device.
func mvFlowKey(ifindex uint32, s, g netip.Addr) []byte {
	k := make([]byte, mvKeyLen)
	binary.NativeEndian.PutUint32(k, ifindex)
	if s.Is4() {
		binary.NativeEndian.PutUint32(k[4:], 4)
	} else {
		binary.NativeEndian.PutUint32(k[4:], 6)
	}
	copy(k[8:24], s.AsSlice())
	copy(k[24:40], g.AsSlice())
	return k
}

// mvOtherKey is the entry that counts packets of flows that are not joined.
func mvOtherKey(ifindex uint32) []byte {
	k := make([]byte, mvKeyLen)
	binary.NativeEndian.PutUint32(k, ifindex)
	return k
}

func mvTxValue(nhs []uint32) []byte {
	b := make([]byte, mvTxValueLen)
	nhs = nhs[:min(len(nhs), mvMaxCopies)]
	binary.NativeEndian.PutUint32(b[mvTxCount:], uint32(len(nhs)))
	for i, n := range nhs {
		binary.NativeEndian.PutUint32(b[mvTxNHs+4*i:], n)
	}
	return b
}

func mvRxValue(from, from2 uint32) []byte {
	b := make([]byte, mvRxValueLen)
	binary.NativeEndian.PutUint32(b[mvRxFrom:], from)
	binary.NativeEndian.PutUint32(b[mvRxFrom2:], from2)
	return b
}

// mvEtherType turns the first octet of an IP packet, in r1, into its ethertype as a
// 16-bit store wants it, in r2.
func mvEtherType(a *bpfAsm, fail string) {
	done := a.unique("ethertype")
	a.rshK(r1, 4)
	a.movK(r2, le16(0x0800))
	a.jK(bpfJEQ, r1, 4, done)
	a.movK(r2, le16(0x86dd))
	a.jK(bpfJNE, r1, 6, fail)
	a.label(done)
}

const (
	mvKey  = -48  // the flow's key, 40 octets
	mvNH   = -4   // a next hop's number
	mvRoom = -8   // how many octets of labels the packet has room for now
	mvFib  = -112 // struct bpf_fib_lookup (64 octets)
	mvHdr  = -152 // Ethernet header and labels, 30 octets
)

// mvLoadKey fills the key's family and addresses from the packet of r6; the device is
// written by the caller. Anything but IP goes to fail.
func mvLoadKey(a *bpfAsm, fail string) {
	for off := int16(mvKey + 4); off < mvKey+40; off += 4 {
		a.st(bpfW, rFP, off, 0)
	}
	load := func(at, to, n int32) {
		a.movX(r1, r6)
		a.movK(r2, at)
		a.movX(r3, rFP)
		a.addK(r3, to)
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, fail)
	}
	a.ldx(bpfW, r1, r6, 16) // skb->protocol
	a.jK(bpfJEQ, r1, le16(0x86dd), "key6")
	a.jK(bpfJNE, r1, le16(0x0800), fail)
	a.st(bpfW, rFP, mvKey+4, 4)
	load(14+12, mvKey+8, 4)
	load(14+16, mvKey+24, 4)
	a.ja("key")
	a.label("key6")
	a.st(bpfW, rFP, mvKey+4, 6)
	load(14+8, mvKey+8, 32)
	a.label("key")
}

// mvTxProgram sends a packet of a VRF to every PE of its flow.
func mvTxProgram(tx, nh int) *bpfAsm {
	a := newBPFAsm()
	count := func(base bpfReg, off int16) {
		a.movK(r1, 1)
		a.xadd(base, off, r1)
	}
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, mvKey, r1)
	a.ldx(bpfW, r1, r6, 176) // gso_size: the pair's segmentation is off
	a.jK(bpfJNE, r1, 0, "drop")
	mvLoadKey(a, "drop")
	a.ldMapFD(r1, tx)
	a.movX(r2, rFP)
	a.addK(r2, mvKey)
	a.call(fnMapLookup)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r9, r0)
	count(r9, mvTxPackets)
	a.ldx(bpfW, r1, r6, 0)
	a.xadd(r9, mvTxBytes, r1)
	a.st(bpfW, rFP, mvRoom, 0)
	a.movK(r8, 0)

	a.label("next")
	a.jK(bpfJGE, r8, mvMaxCopies, "drop") // sent to all: the packet itself goes nowhere
	a.ldx(bpfW, r1, r9, mvTxCount)
	a.jX(bpfJGE, r8, r1, "drop")
	a.movX(r2, r8)
	a.lshK(r2, 2)
	a.movX(r1, r9)
	a.addX(r1, r2)
	a.ldx(bpfW, r1, r1, mvTxNHs)
	a.addK(r8, 1)
	a.stx(bpfW, rFP, mvNH, r1)
	a.ldMapFD(r1, nh)
	a.movX(r2, rFP)
	a.addK(r2, mvNH)
	a.call(fnMapLookup)
	a.jK(bpfJEQ, r0, 0, "next") // no path to this PE now
	a.movX(r7, r0)

	// the next hop's MAC addresses, and whether the packet fits
	for off := int16(mvFib); off < mvFib+64; off += 8 {
		a.st(bpfDW, rFP, off, 0)
	}
	a.st(bpfB, rFP, mvFib, afInet)
	a.ldx(bpfW, r1, r6, 0)
	a.subK(r1, 14)
	a.ldx(bpfW, r2, rFP, mvRoom)
	a.subX(r1, r2)
	a.ldx(bpfW, r2, r7, pwTxNLabels)
	a.lshK(r2, 2)
	a.addX(r1, r2)
	a.stx(bpfH, rFP, mvFib+6, r1) // tot_len
	a.ldx(bpfW, r1, r7, pwTxOutIf)
	a.stx(bpfW, rFP, mvFib+8, r1)
	a.ldx(bpfW, r1, r7, pwTxNextHop)
	a.stx(bpfW, rFP, mvFib+32, r1)
	a.movX(r1, r6)
	a.movX(r2, rFP)
	a.addK(r2, mvFib)
	a.movK(r3, 64)
	a.movK(r4, bpfFibDirect|bpfFibOutput)
	a.call(fnFibLookup)
	a.jK(bpfJEQ, r0, 0, "fibok")
	a.jK(bpfJNE, r0, fibNoNeigh, "lost")
	count(r7, pwTxNoNeigh)
	a.ja("next")
	a.label("lost")
	count(r7, pwTxDropped)
	a.ja("next")
	a.label("fibok")
	a.ldx(bpfW, r1, rFP, mvFib+8)
	a.ldx(bpfW, r2, r7, pwTxOutIf)
	a.jX(bpfJNE, r1, r2, "lost") // the next hop moved: userspace updates the entry

	// room for its labels, more or less than the PE before had
	a.ldx(bpfW, r2, r7, pwTxNLabels)
	a.lshK(r2, 2)
	a.ldx(bpfW, r1, rFP, mvRoom)
	a.jX(bpfJEQ, r1, r2, "fits")
	a.stx(bpfW, rFP, mvRoom, r2)
	a.subX(r2, r1)
	a.movX(r1, r6)
	a.movK(r3, bpfAdjRoomMAC)
	a.movK(r4, 0)
	a.call(fnSkbAdjustRoom)
	a.jK(bpfJEQ, r0, 0, "fits")
	count(r7, pwTxDropped)
	a.ja("drop") // the packet cannot be changed: nobody after this one gets it either
	a.label("fits")
	a.ldx(bpfH, r1, rFP, mvFib+58) // dmac
	a.stx(bpfH, rFP, mvHdr, r1)
	a.ldx(bpfH, r1, rFP, mvFib+60)
	a.stx(bpfH, rFP, mvHdr+2, r1)
	a.ldx(bpfH, r1, rFP, mvFib+62)
	a.stx(bpfH, rFP, mvHdr+4, r1)
	a.ldx(bpfH, r1, rFP, mvFib+52) // smac
	a.stx(bpfH, rFP, mvHdr+6, r1)
	a.ldx(bpfH, r1, rFP, mvFib+54)
	a.stx(bpfH, rFP, mvHdr+8, r1)
	a.ldx(bpfH, r1, rFP, mvFib+56)
	a.stx(bpfH, rFP, mvHdr+10, r1)
	a.st(bpfH, rFP, mvHdr+12, le16(0x8847))
	for i := int16(0); i < 2*mvMaxLabels; i++ {
		a.ldx(bpfH, r1, r7, pwTxLSE+2*i)
		a.stx(bpfH, rFP, mvHdr+14+2*i, r1)
	}
	// 14 octets and 1 to 4 labels; bounded by masks alone, without a comparison that a
	// verifier could forget
	a.ldx(bpfW, r4, r7, pwTxNLabels)
	a.subK(r4, 1)
	a.andK(r4, mvMaxLabels-1)
	a.lshK(r4, 2)
	a.addK(r4, 18)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, mvHdr)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "lost")
	count(r7, pwTxPackets)
	a.ldx(bpfW, r1, r6, 0)
	a.xadd(r7, pwTxBytes, r1)
	a.movX(r1, r6)
	a.ldx(bpfW, r2, r7, pwTxOutIf)
	a.movK(r3, 0)
	a.call(fnCloneRedirect)
	a.jK(bpfJNE, r0, 0, "lost")
	a.ja("next")
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

// mvRxProgram lets a packet into the VRF if it is of a flow this PE has joined, from the
// PE it has joined.
func mvRxProgram(rx int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.movK(r2, 6)
	a.movX(r3, rFP)
	a.addK(r3, mvNH-8) // the source address, 6 octets
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	a.ldx(bpfH, r1, rFP, mvNH-8)
	a.jK(bpfJNE, r1, mvSrcMACLow, "drop")
	a.ldx(bpfH, r7, rFP, mvNH-6)
	a.be(r7, 16)
	a.lshK(r7, 16)
	a.ldx(bpfH, r1, rFP, mvNH-4)
	a.be(r1, 16)
	a.orX(r7, r1) // the sender's number
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, mvKey, r1)
	mvLoadKey(a, "drop")
	lookup := func() {
		a.ldMapFD(r1, rx)
		a.movX(r2, rFP)
		a.addK(r2, mvKey)
		a.call(fnMapLookup)
	}
	lookup()
	a.jK(bpfJEQ, r0, 0, "unknown")
	a.jK(bpfJEQ, r7, 0, "other")
	a.ldx(bpfW, r1, r0, mvRxFrom)
	a.jX(bpfJEQ, r1, r7, "take")
	a.ldx(bpfW, r1, r0, mvRxFrom2)
	a.jX(bpfJEQ, r1, r7, "take")
	a.label("other")
	a.movK(r1, 1)
	a.xadd(r0, mvRxOther, r1)
	a.ja("drop")
	a.label("take")
	a.movK(r1, 1)
	a.xadd(r0, mvRxPackets, r1)
	a.movK(r0, tcActUnspec)
	a.exit()
	a.label("unknown")
	for off := int16(mvKey + 4); off < mvKey+40; off += 4 {
		a.st(bpfW, rFP, off, 0)
	}
	lookup()
	a.jK(bpfJNE, r0, 0, "other")
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}
