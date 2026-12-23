package main

// The kernel side of port access control: two tc programs per port, on its ingress and
// egress, that pass only what the maps allow. They are generated here (bpf_asm.go) and
// have no build tags: dot1x_test.go runs them in the interpreter with whole ports of
// hosts, dot1x_linux_test.go in a kernel.
//
// Why here and not in the bridge (port state "blocking", nftables): a port must be
// closed before the bridge learns an address from it, on routed ports as well, and it
// must stay closed when the daemon is not running. The programs and their maps live in
// the kernel for as long as they are attached. What the daemon opens it opens until a
// time shortly ahead, which it keeps moving: when the daemon is gone for longer than
// dot1xLease, every port closes by itself. A port or host without an entry is closed.
//
// Maps (keys and values in host byte order, addresses as on the wire):
//
//	port   {ifindex u32}                      -> {flags u32, pad u32, until u64}
//	host   {ifindex u32, mac [6], pad u16}    -> {until u64, tag u32, pad u32}
//	count  host key                           -> {in frames, in bytes, out frames, out bytes: u64}
//	seen   {ifindex u32, mac [6], pad u16, tag u32} -> frames u64 (LRU, emptied by the daemon)
//
// An interface without a port entry that has the program is closed as well: the entry is
// written before the program is attached and removed after it is detached.

import "encoding/binary"

const (
	dot1xProgIn  = "bgprouter_1x_in"
	dot1xProgOut = "bgprouter_1x_ou" // 15 bytes at most, like every program name
	dot1xTCPrio  = 5                 // before the LAN guard and every other classifier

	dot1xMaxHosts = 4096
)

// The maps, by index.
const (
	dmPort = iota
	dmHost
	dmCount
	dmSeen
	dmMaps
)

var dot1xMapDefs = [dmMaps]guardMapDef{
	dmPort:  {"1x_port", 1, 4, 16, 1024, 1},
	dmHost:  {"1x_host", 1, 12, 16, dot1xMaxHosts, 1},
	dmCount: {"1x_count", 1, 12, 32, dot1xMaxHosts, 1},
	dmSeen:  {"1x_seen", guardMapLRU, 16, 8, 1024, 0},
}

// Flags of a port. An open direction is open until the port's time.
const (
	dfIn    = 1 << iota // any host may send
	dfOut               // frames may leave
	dfWatch             // report hosts that dfIn lets in without being known
)

const (
	dot1xAnyTag   = 0x10000       // beyond every tag
	dot1xUntagged = guardUntagged // a host on the port's own VLAN
	dot1xForever  = 1<<64 - 1
)

func dot1xPortKey(ifindex int) []byte {
	return binary.NativeEndian.AppendUint32(nil, uint32(ifindex))
}

func dot1xPortVal(flags uint32, until uint64) []byte {
	b := binary.NativeEndian.AppendUint32(nil, flags)
	return binary.NativeEndian.AppendUint64(append(b, 0, 0, 0, 0), until)
}

func dot1xHostKey(ifindex int, mac [6]byte) []byte {
	return append(append(dot1xPortKey(ifindex), mac[:]...), 0, 0)
}

func dot1xHostVal(until uint64, tag uint32) []byte {
	b := binary.NativeEndian.AppendUint64(nil, until)
	return append(binary.NativeEndian.AppendUint32(b, tag), 0, 0, 0, 0)
}

// dot1xCounters are a host's frames and bytes.
type dot1xCounters struct{ InPackets, InBytes, OutPackets, OutBytes uint64 }

func parseDot1xCounters(b []byte) (c dot1xCounters) {
	if len(b) == 32 {
		for i, p := range []*uint64{&c.InPackets, &c.InBytes, &c.OutPackets, &c.OutBytes} {
			*p = binary.NativeEndian.Uint64(b[8*i:])
		}
	}
	return c
}

func (c dot1xCounters) marshal() (b []byte) {
	for _, v := range []uint64{c.InPackets, c.InBytes, c.OutPackets, c.OutBytes} {
		b = binary.NativeEndian.AppendUint64(b, v)
	}
	return b
}

// parseDot1xSeen reads a key of the seen map.
func parseDot1xSeen(k []byte) (ifindex int, mac [6]byte, tag uint32, ok bool) {
	if len(k) != 16 {
		return 0, mac, 0, false
	}
	return int(binary.NativeEndian.Uint32(k)), [6]byte(k[4:10]), binary.NativeEndian.Uint32(k[12:]), true
}

// Stack layout, as offsets from the frame pointer.
const (
	dsEth = -16 // 14 bytes: destination, source (-10), type (-4)
	dsKey = -32 // 16 bytes: {ifindex, mac, pad}, and the tag for the seen map
	dsOne = -40 // 8 bytes
)

type dot1xAsm struct {
	*bpfAsm
	fds [dmMaps]int
}

func (a *dot1xAsm) lookup(m int) {
	a.ldMapFD(r1, a.fds[m])
	a.movX(r2, rFP)
	a.addK(r2, dsKey)
	a.call(fnMapLookup)
}

// hostKey makes the key of the address at a stack offset (4-byte aligned plus 2 for the
// source: read in halves).
func (a *dot1xAsm) hostKey(mac int16) {
	for i := int16(0); i < 6; i += 2 {
		a.ldx(bpfH, r1, rFP, mac+i)
		a.stx(bpfH, rFP, dsKey+4+i, r1)
	}
	a.st(bpfH, rFP, dsKey+10, 0)
}

// add counts the frame in the counters of the host whose key is on the stack.
func (a *dot1xAsm) add(packets int16) {
	none := a.unique("nocount")
	a.lookup(dmCount)
	a.jK(bpfJEQ, r0, 0, none)
	a.movK(r1, 1)
	a.xadd(r0, packets, r1)
	a.ldx(bpfW, r1, r6, 0) // skb->len
	a.xadd(r0, packets+8, r1)
	a.label(none)
}

// until jumps when the time at off(reg) has passed. r9 holds the time now.
func (a *dot1xAsm) until(reg bpfReg, off int16, to string) {
	a.ldx(bpfDW, r1, reg, off)
	a.jX(bpfJLE, r1, r9, to)
}

// dot1xStart loads what both programs need: the context in r6, the port in r7, the time
// in r9, the Ethernet header, and the interface in the key.
func dot1xStart(fds [dmMaps]int) *dot1xAsm {
	a := &dot1xAsm{newBPFAsm(), fds}
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, 40) // ifindex
	a.stx(bpfW, rFP, dsKey, r1)
	a.lookup(dmPort)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r7, r0)
	a.call(fnKtimeGetNS)
	a.movX(r9, r0)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, dsEth)
	a.movK(r4, 14)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	return a
}

// finish ends the program; drop is the verdict for a frame that does not pass. A frame to
// the port is taken silently: for tcActShot the kernel tells the sender "no buffer space",
// and a packet socket on a closed port (HSRP, VRRP, LLDP) would fail for good.
func (a *dot1xAsm) finish(drop int32) *bpfAsm {
	a.label("drop")
	a.movK(r0, drop)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec) // the next classifier decides
	a.exit()
	return a.bpfAsm
}

// dot1xIngress judges what hosts send.
func dot1xIngress(fds [dmMaps]int) *bpfAsm {
	a := dot1xStart(fds)
	// EAPOL is for this router, whose packet socket has seen it already. Passed on, a
	// closed host could send it to any address behind the bridge.
	a.ldx(bpfH, r1, rFP, dsEth+12)
	a.jK(bpfJEQ, r1, int32(htons16(ethPPAE)), "drop")
	a.hostKey(dsEth + 6)
	// the VLAN tag: VLAN 0 only carries a priority
	a.movK(r8, dot1xUntagged)
	a.ldx(bpfW, r1, r6, 20) // vlan_present
	a.jK(bpfJEQ, r1, 0, "tag")
	a.ldx(bpfW, r1, r6, 24) // vlan_tci
	a.andK(r1, 0xfff)
	a.jK(bpfJEQ, r1, 0, "tag")
	a.movX(r8, r1)
	a.label("tag")

	a.lookup(dmHost)
	a.jK(bpfJEQ, r0, 0, "unknown")
	a.until(r0, 0, "unknown")
	a.ldx(bpfW, r1, r0, 8)
	a.jK(bpfJEQ, r1, dot1xAnyTag, "admit")
	a.jX(bpfJNE, r1, r8, "unknown")
	a.label("admit")
	a.add(0)
	a.ja("pass")

	a.label("unknown")
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, dfIn)
	a.jK(bpfJEQ, r1, 0, "refuse")
	a.until(r7, 8, "refuse")
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, dfWatch)
	a.jK(bpfJEQ, r1, 0, "pass")
	a.see()
	a.ja("pass")
	a.label("refuse")
	a.see()
	return a.finish(tcActShot)
}

// see reports the frame's source to the daemon.
func (a *dot1xAsm) see() {
	have, done := a.unique("have"), a.unique("seen")
	a.stx(bpfW, rFP, dsKey+12, r8)
	a.lookup(dmSeen)
	a.jK(bpfJNE, r0, 0, have)
	a.st(bpfDW, rFP, dsOne, 1)
	a.ldMapFD(r1, a.fds[dmSeen])
	a.movX(r2, rFP)
	a.addK(r2, dsKey)
	a.movX(r3, rFP)
	a.addK(r3, dsOne)
	a.movK(r4, 0)
	a.call(fnMapUpdate)
	a.ja(done)
	a.label(have)
	a.movK(r1, 1)
	a.xadd(r0, 0, r1)
	a.label(done)
}

// dot1xEgress judges what leaves the port.
func dot1xEgress(fds [dmMaps]int) *bpfAsm {
	a := dot1xStart(fds)
	a.ldx(bpfH, r1, rFP, dsEth+12)
	a.jK(bpfJNE, r1, int32(htons16(ethPPAE)), "other")
	a.ldx(bpfW, r1, r6, 36)     // ingress_ifindex: 0 when the router made the frame
	a.jK(bpfJEQ, r1, 0, "pass") // our own EAPOL
	a.ja("drop")
	a.label("other")
	// what this router itself tells the device on the wire passes a closed port, as on IOS:
	// spanning tree and LLDP (01:80:c2:00:00:0X), CDP and UDLD (01:00:0c:cc:cc:cc), PVST+
	// (...cd). A switch behind it could otherwise make a loop, or see a broken fibre.
	a.ldx(bpfW, r1, r6, 36)
	a.jK(bpfJNE, r1, 0, "judge") // from another port
	a.ldx(bpfH, r1, rFP, dsEth)
	a.ldx(bpfH, r2, rFP, dsEth+2)
	a.ldx(bpfH, r3, rFP, dsEth+4)
	a.jK(bpfJEQ, r1, int32(htons16(0x0100)), "cisco")
	a.jK(bpfJNE, r1, int32(htons16(0x0180)), "judge")
	a.jK(bpfJNE, r2, int32(htons16(0xc200)), "judge")
	a.andK(r3, int32(htons16(0xfff0)))
	a.jK(bpfJEQ, r3, 0, "pass")
	a.ja("judge")
	a.label("cisco")
	a.jK(bpfJNE, r2, int32(htons16(0x0ccc)), "judge")
	a.jK(bpfJEQ, r3, int32(htons16(0xcccc)), "pass")
	a.jK(bpfJEQ, r3, int32(htons16(0xcccd)), "pass")
	a.label("judge")
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, dfOut)
	a.jK(bpfJEQ, r1, 0, "drop")
	a.until(r7, 8, "drop")
	a.hostKey(dsEth)
	a.add(16)
	a.ja("pass")
	return a.finish(tcActStolen)
}
