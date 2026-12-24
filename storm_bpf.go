package main

import "encoding/binary"

// Storm control's eBPF program (tc ingress, bgpr_storm). It counts the broadcast,
// multicast and unicast frames of each port in windows of one second. When a window's
// count exceeds the rising threshold the rest of that kind is dropped, until a whole
// window has offered no more than the falling threshold.
//
// Spanning tree, LACP, LLDP and the other link-local control protocols (01:80:c2:00:00:0X)
// and Cisco's (01:00:0c:cc:cc:cc and cd) are neither counted nor dropped: losing them
// would make a storm worse.
//
// Map: ifindex, kind -> thresholds and state. The daemon writes the thresholds and reads
// the state.

const (
	stormBroadcast = iota
	stormMulticast
	stormUnicast
	stormKinds
)

const (
	smRise    = 0  // u64, per second
	smFall    = 8  // u64
	smBytes   = 16 // u32: count octets, not frames
	smBlocked = 20 // u32
	smStart   = 24 // u64: when this window began
	smCount   = 32 // u64: offered in this window
	smLast    = 40 // u64: offered in the window before
	smDrops   = 48 // u64
	smEvents  = 56 // u64: how often the rising threshold was crossed
	smLen     = 64

	stormWindow = 1_000_000_000 // ns
	skbGSOSegs  = 164
)

var stormMaps = []guardMapDef{{"storm", 1, 8, smLen, 4096, 0}}

var stormProgs = []tcProg{{"bgpr_storm", false, 0x0600, stormProgram}}

func stormKey(ifindex, kind int) []byte { return ne32(uint32(ifindex), uint32(kind)) }

func stormProgram(fds []int) *bpfAsm {
	const (
		key = -8
		mac = -16
	)
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, key, r1)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, mac)
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfW, r1, rFP, mac) // compared in network order
	a.be(r1, 32)
	a.ldx(bpfH, r2, rFP, mac+4)
	a.be(r2, 16)
	a.movK(r3, stormUnicast)
	a.ldx(bpfB, r4, rFP, mac)
	a.jK(bpfJSET, r4, 1, "group")
	a.ja("kind")
	a.label("group")
	jmp32K(a, bpfJNE, r1, -1, "notbcast")
	a.jK(bpfJNE, r2, 0xffff, "notbcast")
	a.movK(r3, stormBroadcast)
	a.ja("kind")
	a.label("notbcast")
	a.movK(r3, stormMulticast)
	jmp32K(a, bpfJNE, r1, 0x01000ccc, "notcisco")
	a.jK(bpfJEQ, r2, 0xcccc, "pass")
	a.jK(bpfJEQ, r2, 0xcccd, "pass")
	a.label("notcisco")
	jmp32K(a, bpfJNE, r1, 0x0180c200, "kind")
	a.jK(bpfJLE, r2, 0x000f, "pass")
	a.label("kind")
	a.stx(bpfW, rFP, key+4, r3)
	bpfLookup(a, fds[0], key)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r7, r0)
	a.call(fnKtimeGetNS)
	a.ldx(bpfDW, r1, r7, smStart)
	a.movX(r2, r0)
	a.subX(r2, r1) // age of the window
	a.jK(bpfJLT, r2, stormWindow, "inwindow")
	// a new window: what the last one saw decides whether the storm is over. Two
	// processors may do this at once; the counts of one are then lost, for one window
	a.movK(r3, 0)
	a.jK(bpfJGE, r2, 2*stormWindow, "silent") // nothing came for a whole window
	a.ldx(bpfDW, r3, r7, smCount)
	a.label("silent")
	a.stx(bpfDW, r7, smLast, r3)
	a.stx(bpfDW, r7, smStart, r0)
	a.movK(r1, 0)
	a.stx(bpfDW, r7, smCount, r1)
	a.ldx(bpfDW, r4, r7, smFall)
	a.jX(bpfJGT, r3, r4, "inwindow")
	a.stx(bpfW, r7, smBlocked, r1)
	a.label("inwindow")
	a.ldx(bpfW, r1, r7, smBytes)
	a.jK(bpfJNE, r1, 0, "octets")
	a.ldx(bpfW, r1, r6, skbGSOSegs) // several frames merged into one buffer
	a.jK(bpfJNE, r1, 0, "add")
	a.movK(r1, 1)
	a.ja("add")
	a.label("octets")
	a.ldx(bpfW, r1, r6, 0)
	a.label("add")
	a.xadd(r7, smCount, r1)
	a.ldx(bpfW, r2, r7, smBlocked)
	a.jK(bpfJNE, r2, 0, "drop")
	a.ldx(bpfDW, r2, r7, smCount)
	a.ldx(bpfDW, r3, r7, smRise)
	a.jX(bpfJLE, r2, r3, "pass")
	a.movK(r2, 1)
	a.stx(bpfW, r7, smBlocked, r2)
	a.movK(r2, 1)
	a.xadd(r7, smEvents, r2)
	a.label("drop")
	a.movK(r1, 1)
	a.xadd(r7, smDrops, r1)
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

type stormState struct {
	Rise, Fall           uint64
	Blocked              bool
	Start                uint64
	Count, Last          uint64
	Drops, Events, bytes uint64
}

func parseStormState(b []byte) stormState {
	u := func(at int) uint64 { return binary.NativeEndian.Uint64(b[at:]) }
	return stormState{Rise: u(smRise), Fall: u(smFall), Blocked: binary.NativeEndian.Uint32(b[smBlocked:]) != 0,
		Start: u(smStart), Count: u(smCount), Last: u(smLast), Drops: u(smDrops), Events: u(smEvents)}
}

// rate is what the port was offered in the last whole second, at time now.
func (s stormState) rate(now uint64) uint64 {
	switch age := now - s.Start; {
	case age < stormWindow:
		return s.Last
	case age < 2*stormWindow:
		return s.Count
	}
	return 0
}

// filtering reports whether frames are being dropped at time now: the program only
// notices the end of a storm when the next frame comes.
func (s stormState) filtering(now uint64) bool {
	return s.Blocked && (now-s.Start < stormWindow || s.rate(now) > s.Fall)
}
