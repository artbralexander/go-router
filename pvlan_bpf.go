package main

import "encoding/binary"

// Private VLANs' eBPF programs. Linux bridges know nothing of private VLANs. Here a whole
// domain (the primary VLAN and its secondaries) is one VLAN of the bridge, the primary,
// so every port learns the addresses of all others, as the standard way to build private
// VLANs, shared learning, wants it. Who may talk to whom is decided by two classifiers on
// every port of the domain:
//
//	ingress  notes in skb->tc_index which secondary VLAN the frame belongs to (from the
//	         port, or on a trunk from the tag, which it changes to the primary's)
//	egress   compares it with what the port may send; on a trunk it puts the secondary
//	         VLAN's tag back
//
// and one on the ingress of the primary VLAN's SVI, for "private-vlan mapping".
//
// skb->tc_index is pvFlag | secondary VLAN (0 for a frame of the primary VLAN itself).
// The egress program believes it only when the frame came in on a port that has the
// ingress program: what the router sends or routes itself has no secondary VLAN and may go
// to every port.
//
// Maps:
//
//	port  ifindex -> kind, VLAN, type of the VLAN, dropped frames
//	vlan  VLAN -> its primary VLAN, type
//	pair  ifindex, secondary VLAN -> 1: a promiscuous port or an SVI is mapped to it, a
//	      trunk carries it

const (
	pmPort = iota
	pmVLAN
	pmPair
)

const (
	pvFlag = 0x8000

	pvKindHost    = 1 // VLAN: the secondary
	pvKindPromisc = 2
	pvKindTrunk   = 3 // VLAN: the native one
	pvKindSVI     = 4

	pvIsolated  = 1
	pvCommunity = 2
	pvPrimary   = 3

	pvPortLen = 24
)

var pvlanMaps = []guardMapDef{
	pmPort: {"pv_port", 1, 4, pvPortLen, 4096, 0},
	pmVLAN: {"pv_vlan", 1, 4, 8, 4096, 0},
	pmPair: {"pv_pair", 1, 8, 4, 65536, 1},
}

const (
	pvIn = iota
	pvOut
)

var pvlanProgs = []tcProg{
	pvIn:  {"bgpr_pvlan_in", false, 0x0800, pvlanIngressProgram},
	pvOut: {"bgpr_pvlan_out", true, 0x8000, pvlanEgressProgram},
}

func pvPortValue(kind, vlan, typ int) []byte {
	return append(ne32(uint32(kind), uint32(vlan), uint32(typ), 0), make([]byte, 8)...)
}

func pvDrops(v []byte) uint64 {
	if len(v) != pvPortLen {
		return 0
	}
	return binary.NativeEndian.Uint64(v[16:])
}

const (
	pvKeyPort = -4
	pvKeyVLAN = -8
	pvKeyPair = -16
)

// pvlanStart looks the port up: r6 is the context, r9 the port's entry.
func pvlanStart(fds []int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, pvKeyPort, r1)
	a.stx(bpfW, rFP, pvKeyPair, r1)
	bpfLookup(a, fds[pmPort], pvKeyPort)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r9, r0)
	return a
}

func pvlanEnd(a *bpfAsm) *bpfAsm {
	a.ja("pass")
	a.label("drop")
	bpfCount(a, r9, 16, -1)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// pvlanRetag gives the frame the VLAN in r8, with the priority its tag had. A frame that
// cannot get its tag is dropped: it would end up in another VLAN.
func pvlanRetag(a *bpfAsm) {
	a.movK(r7, 0)
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "push")
	a.ldx(bpfW, r7, r6, skbVlanTCI)
	a.andK(r7, 0xf000)
	a.movX(r1, r6)
	a.call(fnSkbVlanPop)
	a.jK(bpfJNE, r0, 0, "drop")
	a.label("push")
	a.orX(r7, r8)
	a.movX(r1, r6)
	a.movK(r2, 0x0081) // 0x8100 in network order
	a.movX(r3, r7)
	a.call(fnSkbVlanPush)
	a.jK(bpfJNE, r0, 0, "drop")
}

func pvlanIngressProgram(fds []int) *bpfAsm {
	a := pvlanStart(fds)
	setIndex := func(src bpfReg) { // r8 is kept
		a.movX(r1, src)
		a.orK(r1, pvFlag)
		a.stx(bpfW, r6, skbTCIndex, r1)
	}
	a.ldx(bpfW, r1, r9, 0)
	a.jK(bpfJEQ, r1, pvKindTrunk, "trunk")
	a.jK(bpfJEQ, r1, pvKindSVI, "svi")
	a.ldx(bpfW, r8, r9, 4)
	setIndex(r8)
	a.ja("pass")

	a.label("svi")
	a.ldx(bpfW, r8, r6, skbTCIndex)
	a.movK(r1, 0)
	a.stx(bpfW, r6, skbTCIndex, r1) // it means nothing to what the router does next
	a.jK(bpfJSET, r8, pvFlag, "flagged")
	a.ja("pass")
	a.label("flagged")
	a.andK(r8, 0xfff)
	a.jK(bpfJEQ, r8, 0, "pass")
	a.stx(bpfW, rFP, pvKeyPair+4, r8)
	bpfLookup(a, fds[pmPair], pvKeyPair)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ja("pass")

	a.label("trunk")
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "native")
	a.ldx(bpfW, r7, r6, skbVlanTCI)
	a.andK(r7, 0xfff)
	a.jK(bpfJNE, r7, 0, "vid")
	a.label("native")
	a.ldx(bpfW, r7, r9, 4)
	a.label("vid")
	a.stx(bpfW, rFP, pvKeyVLAN, r7)
	bpfLookup(a, fds[pmVLAN], pvKeyVLAN)
	a.jK(bpfJNE, r0, 0, "private")
	a.movK(r1, 0)
	a.stx(bpfW, r6, skbTCIndex, r1)
	a.ja("pass")
	a.label("private")
	a.ldx(bpfW, r8, r0, 0) // the primary VLAN
	a.ldx(bpfW, r1, r0, 4)
	a.jK(bpfJNE, r1, pvPrimary, "secondary")
	a.movK(r7, 0)
	setIndex(r7)
	a.ja("pass")
	a.label("secondary")
	a.stx(bpfW, rFP, pvKeyPair+4, r7)
	setIndex(r7)
	bpfLookup(a, fds[pmPair], pvKeyPair)
	a.jK(bpfJEQ, r0, 0, "drop")
	pvlanRetag(a)
	return pvlanEnd(a)
}

func pvlanEgressProgram(fds []int) *bpfAsm {
	a := pvlanStart(fds)
	const iif = -20
	a.movK(r8, 0) // the secondary VLAN the frame comes from
	a.movK(r7, 0) // the kind of port it came in on
	a.ldx(bpfW, r1, r6, skbIngressIfindex)
	a.stx(bpfW, rFP, iif, r1)
	bpfLookup(a, fds[pmPort], iif)
	a.jK(bpfJEQ, r0, 0, "source")
	a.ldx(bpfW, r7, r0, 0)
	a.ldx(bpfW, r1, r6, skbTCIndex)
	a.jK(bpfJSET, r1, pvFlag, "flagged")
	a.ja("source")
	a.label("flagged")
	a.andK(r1, 0xfff)
	a.movX(r8, r1)
	a.label("source")
	a.movK(r1, 0)
	a.stx(bpfW, r6, skbTCIndex, r1)

	a.ldx(bpfW, r1, r9, 0)
	a.jK(bpfJEQ, r1, pvKindHost, "host")
	// promiscuous ports and trunks: the secondary VLAN must be mapped or carried
	a.jK(bpfJEQ, r8, 0, "pass")
	a.stx(bpfW, rFP, pvKeyPair+4, r8)
	bpfLookup(a, fds[pmPair], pvKeyPair)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfW, r1, r9, 0)
	a.jK(bpfJNE, r1, pvKindTrunk, "pass")
	pvlanRetag(a)
	a.ja("pass")

	a.label("host")
	a.ldx(bpfW, r1, r9, 4)
	a.jK(bpfJEQ, r8, 0, "fromprimary")
	a.jX(bpfJNE, r8, r1, "drop")
	a.ldx(bpfW, r1, r9, 8)
	a.jK(bpfJEQ, r1, pvCommunity, "pass")
	a.ja("drop")
	a.label("fromprimary")
	a.jK(bpfJNE, r7, pvKindPromisc, "pass") // a trunk, or the router itself
	a.stx(bpfW, rFP, pvKeyPair+4, r1)
	a.ldx(bpfW, r1, rFP, iif)
	a.stx(bpfW, rFP, pvKeyPair, r1)
	bpfLookup(a, fds[pmPair], pvKeyPair)
	a.jK(bpfJEQ, r0, 0, "drop")
	return pvlanEnd(a)
}
