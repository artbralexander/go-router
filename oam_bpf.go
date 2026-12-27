package main

import "encoding/binary"

// The classifiers of Ethernet OAM. Frames with ethertype 0x8902 are for the maintenance
// points on a port, by VLAN and level, and the bridge knows nothing of them: a program on
// the port's ingress and one on its egress decide for each frame whether
//
//   - a maintenance point gets it (it goes to the daemon through the device oam0),
//   - a maintenance end point keeps it from passing (its own level and those below), or
//   - it passes, as it does on ports without a maintenance point.
//
// The daemon gets a frame as a copy that arrives on oam0. The ethertype of the copy is a
// number that says where the frame was caught (oamSlot): the port and the VLAN tag are
// not visible on a socket any more. It sends a frame by writing it to oam0, with the port
// in the socket's priority and the direction in its mark; oamInject moves it there.
//
// Up maintenance end points sit on the bridge's side of a port: they get what is about
// to leave through it, and what they send enters the bridge as if the port received it.

const (
	oamMarkDown = 0x4f414d01 // a frame of this router that leaves through the port
	oamMarkUp   = 0x4f414d02 // one that enters the bridge at the port
	oamMarkOver = 0x4f414d03 // one that comes from the bridge and leaves through the port

	// The ethertypes of the copies: a range without a protocol the kernel knows
	oamSlotFirst = 0xa000
	oamSlots     = 4096 // times two directions

	oamDirIn  = 0
	oamDirOut = 1

	oamPuntRate = 2000 // frames a second that one entry gives to the daemon

	cfmInPrio  = 0x05c0
	cfmOutPrio = 0xb800
)

func oamSlot(n, dir int) uint16 { return uint16(oamSlotFirst + 2*n + dir) }

func oamSlotOf(typ uint16) (n, dir int, ok bool) {
	if typ < oamSlotFirst || int(typ) >= oamSlotFirst+2*oamSlots {
		return 0, 0, false
	}
	return int(typ-oamSlotFirst) / 2, int(typ-oamSlotFirst) & 1, true
}

// Maps: cfm_point, (interface index, VLAN, direction) -> what the maintenance points
// there want.
const cfmValueLen = 56

var cfmMaps = []guardMapDef{{"cfm_point", 1, 8, cfmValueLen, 2 * oamSlots, 0}}

var cfmProgs = []tcProg{
	{"bgpr_cfm_in", false, cfmInPrio, func(fds []int) *bpfAsm { return cfmProgram(fds, oamDirIn) }},
	{"bgpr_cfm_out", true, cfmOutPrio, func(fds []int) *bpfAsm { return cfmProgram(fds, oamDirOut) }},
}

// oamProgs is on oam0 itself.
var oamProgs = []tcProg{{"bgpr_oam_send", true, 1, func([]int) *bpfAsm { return oamInject() }}}

// cfmEntry is a map entry: per level, what goes to the daemon and no further, what is
// refused, and where a MIP gets its share.
type cfmEntry struct {
	Punt, Block, MIP uint8
	MAC              mac6 // of the MIP
}

func cfmKey(ifindex, vid, dir int) []byte {
	b := ne32(uint32(ifindex))
	b = binary.NativeEndian.AppendUint16(b, uint16(vid))
	return binary.NativeEndian.AppendUint16(b, uint16(dir))
}

func (e *cfmEntry) value(oamIndex int, slot uint16) []byte {
	b := ne32(uint32(oamIndex))
	b = binary.BigEndian.AppendUint16(b, slot)
	b = append(b, e.Punt, e.Block, e.MIP, 0)
	b = append(b, e.MAC[:]...)
	return append(b, make([]byte, cfmValueLen-len(b))...)
}

const (
	cfmvPunted  = 16
	cfmvRefused = 24
	cfmvWindow  = 32
	cfmvCount   = 40
	cfmvLimited = 48
)

func cfmProgram(fds []int, dir int32) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJNE, r1, int32(htons16(ethPCFM)), "pass")
	a.ldx(bpfW, r1, r6, skbMark)
	if dir == oamDirOut {
		a.jK(bpfJEQ, r1, oamMarkDown, "pass")
	} else {
		a.jK(bpfJNE, r1, oamMarkUp, "wire")
		a.movK(r1, 0) // the bridge's other ports must not take it for theirs
		a.stx(bpfW, r6, skbMark, r1)
		a.ja("pass")
		a.label("wire")
	}
	// the key
	a.movK(r7, 0)
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "key")
	a.ldx(bpfW, r1, r6, skbVlanProto)
	a.jK(bpfJNE, r1, int32(htons16(0x8100)), "pass")
	a.ldx(bpfW, r7, r6, skbVlanTCI)
	a.andK(r7, 0xfff)
	a.label("key")
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, -8, r1)
	a.stx(bpfH, rFP, -4, r7)
	a.movK(r1, dir)
	a.stx(bpfH, rFP, -2, r1)
	bpfLookup(a, fds[0], -8)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r8, r0)
	// destination, source, type, level and version, operation
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, -32)
	a.movK(r4, 16)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfB, r1, rFP, -32+15)
	a.jK(bpfJEQ, r1, oamAPS, "pass") // ring protection has its own classifier (erps_bpf.go)
	a.ldx(bpfB, r1, rFP, -32+14)
	a.rshK(r1, 5)
	a.movK(r7, 1)
	a.alu64X(bpfLSH, r7, r1)
	a.ldx(bpfB, r1, r8, 6)
	a.alu64X(bpfAND, r1, r7)
	a.jK(bpfJNE, r1, 0, "punt")
	a.ldx(bpfB, r1, r8, 7)
	a.alu64X(bpfAND, r1, r7)
	a.jK(bpfJNE, r1, 0, "refuse")
	a.ldx(bpfB, r1, r8, 8)
	a.alu64X(bpfAND, r1, r7)
	a.jK(bpfJEQ, r1, 0, "pass")
	a.ldx(bpfB, r1, rFP, -32+15)
	a.jK(bpfJEQ, r1, oamLTM, "punt")
	for i := int16(0); i < 6; i += 2 {
		a.ldx(bpfH, r1, rFP, -32+i)
		a.ldx(bpfH, r2, r8, 10+i)
		a.jX(bpfJNE, r1, r2, "pass")
	}

	a.label("punt")
	a.call(fnKtimeGetNS)
	a.ldx(bpfDW, r1, r8, cfmvWindow)
	a.movX(r2, r0)
	a.subX(r2, r1)
	a.jK(bpfJLT, r2, 1_000_000_000, "count")
	a.stx(bpfDW, r8, cfmvWindow, r0)
	a.movK(r1, 0)
	a.stx(bpfDW, r8, cfmvCount, r1)
	a.label("count")
	a.ldx(bpfDW, r1, r8, cfmvCount)
	a.jK(bpfJGE, r1, oamPuntRate, "limited")
	a.movK(r1, 1)
	a.xadd(r8, cfmvCount, r1)
	a.xadd(r8, cfmvPunted, r1)
	oamPunt(a, r8, 0, 4)
	a.ja("drop")

	a.label("limited")
	a.movK(r1, 1)
	a.xadd(r8, cfmvLimited, r1)
	a.ja("drop")
	a.label("refuse")
	a.movK(r1, 1)
	a.xadd(r8, cfmvRefused, r1)
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// oamPunt gives the daemon a copy of the frame in r6. At base are the index of oam0 and
// the type to write, at the offsets idx and slot. The frame keeps that type.
func oamPunt(a *bpfAsm, base bpfReg, idx, slot int16) {
	a.ldx(bpfH, r1, base, slot)
	a.stx(bpfH, rFP, -40, r1)
	a.movX(r1, r6)
	a.movK(r2, 12)
	a.movX(r3, rFP)
	a.addK(r3, -40)
	a.movK(r4, 2)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.movX(r1, r6)
	a.ldx(bpfW, r2, base, idx)
	a.movK(r3, bpfFIngress)
	a.call(fnCloneRedirect)
}

// oamInject sends what the daemon wrote to oam0 to the port it named.
func oamInject() *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r7, r1, skbPriority)
	a.movK(r2, 7) // TC_PRIO_CONTROL
	a.stx(bpfW, r1, skbPriority, r2)
	a.ldx(bpfW, r8, r1, skbMark)
	a.movX(r1, r7)
	a.movK(r2, 0)
	a.jK(bpfJEQ, r8, oamMarkDown, "send")
	a.jK(bpfJEQ, r8, oamMarkOver, "over")
	a.movK(r2, bpfFIngress)
	a.jK(bpfJEQ, r8, oamMarkUp, "send")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("over") // the port's classifiers take it for any frame of the bridge
	a.stx(bpfW, r6, skbMark, r2)
	a.label("send")
	a.call(fnRedirect)
	a.exit()
	return a
}
