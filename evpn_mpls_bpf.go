package main

import "encoding/binary"

// The dataplane of EVPN over MPLS in eBPF, built from the parts of the pseudowires'
// (l2vpn_bpf.go). The bridge of the bridge domain does the switching; its ports toward
// the core are veth pairs:
//
//	l2ev<EVI>  known unicast: the bridge has the MACs of the other PEs on it, and
//	           bgpr_ev_uni finds the next hop of each, or a group of next hops
//	l2et<n>    floods to one PE: the bridge copies, bgpr_ev_bum encapsulates
//	l2eb<EVI>  where frames flooded by the other PEs come out (nothing goes in)
//	l2es<n>    the same for frames with the label of one Ethernet segment here
//	l2ew<n>    a point-to-point service, in no bridge (evpn_vpws.go)
//
// All of them are isolated from each other: a PE never passes on what another one sent.
// The bridge itself does the designated forwarder's part: a segment's port floods only on
// the designated forwarder. Two small programs do the split horizon (RFC 7432 section 8.3):
//
//   - bgpr_ev_src, egress of the inner end of an l2et device, puts the segment a frame
//     came from into the packet mark. bgpr_ev_bum, on the other end of the pair, adds the
//     label that the PE wants for that segment;
//   - bgpr_ev_es, egress of a segment's port, drops what came out of the segment's own
//     l2es device.
//
// Maps (all hash maps):
//
//	fdb    ifindex of an l2ev outer end, MAC -> next hop or group
//	group  group, bucket -> next hop; the group of a service is the ifindex of its
//	       l2ew outer end
//	nh     next hop -> pwTxValue
//	esitx  ifindex of an l2et outer end, segment -> pwTxValue with the segment's label
//	src    ifindex of a segment's port -> segment
//	split  ifindex of a segment's port, of its l2es inner end -> dropped frames;
//	       with evGated, of the inner end of l2eb: such frames pass the gate only

const (
	evUniName   = "bgpr_ev_uni"
	evFloodProg = "bgpr_ev_bum"
	evSrcName   = "bgpr_ev_src"
	evSplitName = "bgpr_ev_es"
	evWireName  = "bgpr_ev_wire"

	evMaxLabels = 4
	evBuckets   = 16

	fnGetHashRecalc = 34
)

func evPairKey(a, b uint32) []byte { return mhPeerKey(a, b) }

func evU32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

// evLookup looks up the key at a stack slot; the result is in r0.
func evLookup(a *bpfAsm, fd int, slot int32) {
	a.ldMapFD(r1, fd)
	a.movX(r2, rFP)
	a.addK(r2, slot)
	a.call(fnMapLookup)
}

const (
	evKeyA = -104 // 8 octets
	evKeyB = -120 // 12 octets
)

// evUniProgram encapsulates known unicast.
func evUniProgram(fdb, group, nh int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40) // ifindex
	a.stx(bpfW, rFP, evKeyB, r1)
	a.st(bpfW, rFP, evKeyB+4, 0)
	a.st(bpfW, rFP, evKeyB+8, 0)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, evKeyB+4)
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "unknown")
	evLookup(a, fdb, evKeyB)
	a.jK(bpfJEQ, r0, 0, "unknown")
	a.ldx(bpfW, r7, r0, 0)
	a.jK(bpfJLT, r7, mhGroupBase, "nexthop")
	a.stx(bpfW, rFP, evKeyA, r7)
	a.movX(r1, r6)
	a.call(fnGetHashRecalc)
	a.andK(r0, evBuckets-1)
	a.stx(bpfW, rFP, evKeyA+4, r0)
	evLookup(a, group, evKeyA)
	a.jK(bpfJEQ, r0, 0, "unknown")
	a.ldx(bpfW, r7, r0, 0)
	a.label("nexthop")
	a.stx(bpfW, rFP, evKeyA, r7)
	evLookup(a, nh, evKeyA)
	a.jK(bpfJNE, r0, 0, "found")
	a.label("unknown")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("found")
	pwEncRest(a, evMaxLabels, false)
	return a
}

// evWireProgram encapsulates the frames of a point-to-point service: its device is a
// group of its own.
func evWireProgram(group, nh int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, evKeyA, r1)
	a.movX(r1, r6)
	a.call(fnGetHashRecalc)
	a.andK(r0, evBuckets-1)
	a.stx(bpfW, rFP, evKeyA+4, r0)
	evLookup(a, group, evKeyA)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfW, r7, r0, 0)
	a.stx(bpfW, rFP, evKeyA, r7)
	evLookup(a, nh, evKeyA)
	a.jK(bpfJNE, r0, 0, "found")
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("found")
	pwEncRest(a, evMaxLabels, false)
	return a
}

// evFloodProgram encapsulates what is flooded to one PE.
func evFloodProgram(tx, esitx int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, evKeyA, r1)
	a.ldx(bpfW, r1, r6, 8) // mark: the segment, set by bgpr_ev_src
	a.stx(bpfW, rFP, evKeyA+4, r1)
	a.movK(r2, 0)
	a.stx(bpfW, r6, 8, r2)
	a.jK(bpfJEQ, r1, 0, "plain")
	evLookup(a, esitx, evKeyA)
	a.jK(bpfJNE, r0, 0, "found")
	a.label("plain") // not of a segment, or of one this PE has no link to
	evLookup(a, tx, evKeyA)
	a.jK(bpfJNE, r0, 0, "found")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("found")
	pwEncRest(a, evMaxLabels, false)
	return a
}

// evSrcProgram marks a frame with the segment it came from.
func evSrcProgram(src int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 36) // ingress_ifindex
	a.stx(bpfW, rFP, pwKey, r1)
	evLookup(a, src, pwKey)
	a.movK(r1, 0)
	a.jK(bpfJEQ, r0, 0, "set")
	a.ldx(bpfW, r1, r0, 0)
	a.label("set")
	a.stx(bpfW, r6, 8, r1)
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// evGated marks the device of flooded frames in a key of the split map.
const evGated = 1 << 31

// evSplitProgram keeps the segment's own frames off its port, and what the other PEs flood
// once the daemon is gone: the bridge would go on flooding (evpn_lease.go).
func evSplitProgram(split, lease, progs int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r2, r1, 40)
	a.stx(bpfW, rFP, pwKey, r2)
	a.ldx(bpfW, r2, r1, 36)
	a.stx(bpfW, rFP, pwKey+4, r2)
	evLookup(a, split, pwKey)
	a.jK(bpfJEQ, r0, 0, "other")
	a.movK(r1, 1)
	a.xadd(r0, 0, r1)
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("other")
	a.ldx(bpfW, r2, r6, 36)
	a.mov32K(r3, -1<<31)
	a.orX(r2, r3)
	a.stx(bpfW, rFP, pwKey+4, r2)
	evLookup(a, split, pwKey)
	a.jK(bpfJEQ, r0, 0, "pass")
	evGate(a, lease, progs)
	a.ja("drop")
	a.label("pass")
	a.movK(r0, tcActUnspec) // the port's other classifiers come next (tcprog.go)
	a.exit()
	return a
}
