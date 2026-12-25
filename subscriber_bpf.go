package main

// The kernel side of subscriber sessions: two tc programs per interface, on its ingress
// and egress, that pass only what belongs to a session. They are generated here
// (bpf_asm.go) and have no build tags: subscriber_bpf_test.go runs them in the
// interpreter, the lab in a kernel.
//
// As with port access control (dot1x_bpf.go) the programs and their maps stay when the
// daemon goes, an interface without an entry is closed, and what is open is open until a
// time shortly ahead (subLease) that the daemon keeps moving.
//
// Maps (values in host byte order, addresses as on the wire, IPv4 as ::ffff:a.b.c.d):
//
//	port    {ifindex}                    -> {flags u32, pad, until u64}
//	mac     {ifindex, mac [6], pad}      -> session u32        l2-connected only
//	addr    LPM {len, ifindex, addr}     -> session u32, or subOwn for the router's own
//	sess    session u32                  -> subSessVal
//	count   session u32                  -> subCountVal, written by the programs only
//	seen    {addr, ifindex, mac, pad}    -> 1 or 2: hosts for the daemon, which empties it
//	held    {addr, ifindex, mac, pad}    -> until u64: refused lately, not reported (LRU)
//	budget  {ifindex}                    -> {second u64, new u64, repeated u64}
//	filter  array of u32                 -> which hosts tried before
//
// The last two are against floods. Each second the first subNewPerSec unknown hosts of an
// interface are reported. Beyond that a host is reported only if it tried before: a real
// one does, an invented address does not come back. Those that did have a budget of their
// own, so a flood of new addresses cannot use it up.

import (
	"encoding/binary"
	"net/netip"
)

const (
	subTCPrio  = 9 // after port access control and GETVPN, before mirroring
	subMaxSess = 16384
	subMaxAddr = 4*subMaxSess + 1024

	subOwn       = 1<<32 - 1
	subNewPerSec = 64  // reported at once
	subRepPerSec = 192 // reported on a further try
	subFilterLen = 1 << 16
	subACLMajor  = 0x4247 // skb->priority: which access list judges the packet
)

// The maps, by index.
const (
	sbmPort = iota
	sbmMAC
	sbmAddr
	sbmSess
	sbmCount
	sbmSeen
	sbmHeld
	sbmBudget
	sbmFilter
	sbmMaps
)

var subMapDefs = []guardMapDef{
	sbmPort:   {"sub_port", 1, 4, 16, 1024, 1},
	sbmMAC:    {"sub_mac", 1, 12, 4, subMaxSess, 1},
	sbmAddr:   {"sub_addr", guardMapLPM, 24, 4, subMaxAddr, 1},
	sbmSess:   {"sub_sess", 1, 4, subSessLen, subMaxSess, 1},
	sbmCount:  {"sub_count", 1, 4, subCountLen, subMaxSess, 1},
	sbmSeen:   {"sub_seen", 1, 28, 8, 4096, 0},
	sbmHeld:   {"sub_held", guardMapLRU, 28, 8, 8192, 0},
	sbmBudget: {"sub_budget", 1, 4, 24, 1024, 1},
	sbmFilter: {"sub_filter", 2, 4, 4, subFilterLen, 0},
}

// Flags of an interface.
const (
	sfRouted = 1 << iota
	sfDHCP
	sfLearn // unclassified: any packet may begin a session
)

func subPortVal(flags uint32, until uint64) []byte { return dot1xPortVal(flags, until) }

func subU32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func subAddrKey(ifindex int, p netip.Prefix) []byte {
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	a := p.Masked().Addr().As16()
	return append(append(subU32(uint32(32+bits)), subU32(uint32(ifindex))...), a[:]...)
}

func subSeenKey(ifindex int, mac [6]byte, a netip.Addr) []byte {
	var b [16]byte
	if a.IsValid() {
		b = a.As16()
	}
	return append(append(append(b[:], subU32(uint32(ifindex))...), mac[:]...), 0, 0)
}

func parseSubSeen(k []byte) (ifindex int, mac [6]byte, a netip.Addr, ok bool) {
	if len(k) != 28 {
		return 0, mac, a, false
	}
	if a = netip.AddrFrom16([16]byte(k)).Unmap(); a == netip.IPv6Unspecified() {
		a = netip.Addr{}
	}
	return int(binary.NativeEndian.Uint32(k[16:])), [6]byte(k[20:26]), a, true
}

// subRate is a policer's speed: nanoseconds per octet with 16 bits after the point, and how
// far a sender may be ahead.
type subRate struct{ Cost, Burst uint64 }

func newSubRate(bps, burst uint64) subRate {
	if bps == 0 {
		return subRate{}
	}
	if burst == 0 { // octets; 200 ms, and enough for a few full packets
		burst = max(bps/40, 15000)
	}
	return subRate{max(8_000_000_000<<16/bps, 1), burst * 8_000_000 / max(bps/1000, 1)}
}

// subSessVal is a session for the programs.
type subSessVal struct {
	ACL, Class uint32 // skb->priority on ingress and egress; 0: leave it
	In, Out    subRate
}

const (
	subSessLen  = 40
	subCountLen = 48
)

func (v subSessVal) marshal() []byte {
	b := append(subU32(v.ACL), subU32(v.Class)...)
	for _, n := range []uint64{v.In.Cost, v.In.Burst, v.Out.Cost, v.Out.Burst} {
		b = binary.NativeEndian.AppendUint64(b, n)
	}
	return b
}

func parseSubCount(b []byte) (in, out espUsage) {
	if len(b) != subCountLen {
		return
	}
	u := func(i int) uint64 { return binary.NativeEndian.Uint64(b[8*i:]) }
	return espUsage{Packets: u(0), Bytes: u(1)}, espUsage{Packets: u(2), Bytes: u(3)}
}

// Stack layout, as offsets from the frame pointer.
const (
	ssEth  = -16  // 14 bytes: destination, source (-10), type (-4)
	ssHdr  = -56  // 40 bytes: ARP, IPv4 or IPv6
	ssMAC  = -72  // key of mac
	ssAddr = -96  // key of addr; the address is at -88
	ssSeen = -128 // key of seen and held; interface at -112, MAC address at -108
	ssTmp  = -136
	ssICMP = -160 // 24 bytes of ICMPv6
	ssNone = -168 // 1: the packet has no source address
)

type subAsm struct {
	*bpfAsm
	fds []int
}

func (a *subAsm) lookup(m int, key int32) { bpfLookup(a.bpfAsm, a.fds[m], key) }

func (a *subAsm) load(from, to, n int32, fail string) {
	a.movX(r1, r6)
	a.movK(r2, from)
	a.movX(r3, rFP)
	a.addK(r3, to)
	a.movK(r4, n)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, fail)
}

// copyH copies n octets on the stack in halves.
func (a *subAsm) copyH(from, to, n int16) {
	for i := int16(0); i < n; i += 2 {
		a.ldx(bpfH, r1, rFP, from+i)
		a.stx(bpfH, rFP, to+i, r1)
	}
}

// v4 makes the address key from the IPv4 address at a stack offset.
func (a *subAsm) v4(from int16) {
	a.st(bpfDW, rFP, ssAddr+8, 0)
	a.st(bpfH, rFP, ssAddr+16, 0)
	a.st(bpfH, rFP, ssAddr+18, -1)
	a.copyH(from, ssAddr+20, 4)
}

func (a *subAsm) v6(from int16) {
	for i := int16(0); i < 16; i += 8 {
		a.ldx(bpfDW, r1, rFP, from+i)
		a.stx(bpfDW, rFP, ssAddr+8+i, r1)
	}
}

// typeIs jumps when the frame's type is t.
func (a *subAsm) typeIs(t uint16, to string) {
	a.ldx(bpfH, r1, rFP, ssEth+12)
	a.jK(bpfJEQ, r1, int32(htons16(t)), to)
}

// subStart loads what both programs need: the context in r6, the interface's entry in r7,
// the time in r9, the Ethernet header, and the interface in the keys.
func subStart(fds []int) *subAsm {
	a := &subAsm{newBPFAsm(), fds}
	a.movX(r6, r1)
	// a tagged frame belongs to a subinterface, which has programs of its own if it wants
	// them; tag 0 is only a priority
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "mine")
	a.ldx(bpfW, r1, r6, skbVlanTCI)
	a.andK(r1, 0xfff)
	a.jK(bpfJNE, r1, 0, "pass")
	a.label("mine")
	for o := int16(ssNone); o < ssHdr; o += 8 {
		a.st(bpfDW, rFP, o, 0)
	}
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, ssMAC, r1)
	a.stx(bpfW, rFP, ssAddr+4, r1)
	a.stx(bpfW, rFP, ssSeen+16, r1)
	a.st(bpfW, rFP, ssAddr, 32+128)
	a.lookup(sbmPort, ssMAC)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r7, r0)
	a.call(fnKtimeGetNS)
	a.movX(r9, r0)
	a.ldx(bpfDW, r1, r7, 8)
	a.jX(bpfJLE, r1, r9, "drop") // the daemon is gone
	a.load(0, ssEth, 14, "drop")
	a.typeIs(0x8863, "pass") // PPPoE has logins of its own
	a.typeIs(0x8864, "pass")
	return a
}

func (a *subAsm) finish(drop int32) *bpfAsm {
	a.label("drop")
	a.movK(r0, drop)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a.bpfAsm
}

// flag jumps when the interface does not have it.
func (a *subAsm) flag(f int32, no string) {
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, f)
	a.jK(bpfJEQ, r1, 0, no)
}

// account polices and counts the packet of the session whose number is in r8. dir is 0 for
// what the subscriber sends, 1 for what he gets.
func (a *subAsm) account(dir int16) {
	a.stx(bpfW, rFP, ssTmp, r8)
	a.lookup(sbmSess, ssTmp)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r8, r0)
	a.ldx(bpfW, r1, r8, 4*dir)
	keep := a.unique("keep")
	a.jK(bpfJEQ, r1, 0, keep)
	a.stx(bpfW, r6, 32, r1) // skb->priority
	a.label(keep)
	a.lookup(sbmCount, ssTmp)
	a.jK(bpfJEQ, r0, 0, "drop")
	free, late := a.unique("free"), a.unique("late")
	a.ldx(bpfDW, r2, r8, 8+16*dir)
	a.jK(bpfJEQ, r2, 0, free)
	a.ldx(bpfDW, r3, r0, 32+8*dir) // until when the bucket is used up
	a.jX(bpfJGE, r3, r9, late)
	a.movX(r3, r9)
	a.label(late)
	a.movX(r4, r9)
	a.ldx(bpfDW, r5, r8, 16+16*dir)
	a.addX(r4, r5)
	a.jX(bpfJGT, r3, r4, "drop")
	a.ldx(bpfW, r5, r6, 0)
	a.alu64X(bpfMUL, r5, r2)
	a.rshK(r5, 16)
	a.addX(r3, r5)
	a.stx(bpfDW, r0, 32+8*dir, r3)
	a.label(free)
	bpfCount(a.bpfAsm, r0, 16*dir, 16*dir+8)
	a.ja("pass")
}

// subIngress judges what hosts send.
func subIngress(fds []int, seed uint64) *bpfAsm {
	a := subStart(fds)
	a.copyH(ssEth+6, ssMAC+4, 6)
	a.movK(r8, 0)
	a.flag(sfRouted, "l2")
	a.ja("parse")
	a.label("l2")
	a.lookup(sbmMAC, ssMAC)
	a.jK(bpfJEQ, r0, 0, "parse")
	a.ldx(bpfW, r8, r0, 0)

	// the address the packet speaks for, into the key
	a.label("parse")
	a.typeIs(0x0806, "arp")
	a.typeIs(0x0800, "ip4")
	a.typeIs(0x86dd, "ip6")
	a.ja("drop")

	a.label("arp")
	a.flag(sfRouted, "arp2")
	a.ja("pass") // there are routers behind the interface, not hosts
	a.label("arp2")
	a.load(14, ssHdr, 28, "drop")
	a.ldx(bpfH, r1, rFP, ssHdr+4)
	a.jK(bpfJNE, r1, int32(htons16(0x0604)), "drop")
	for i := int16(0); i < 6; i += 2 { // the kernel believes the address inside
		a.ldx(bpfH, r1, rFP, ssHdr+8+i)
		a.ldx(bpfH, r2, rFP, ssEth+6+i)
		a.jX(bpfJNE, r1, r2, "drop")
	}
	a.v4(ssHdr + 14)
	a.ja("v4src")

	a.label("ip4")
	a.load(14, ssHdr, 20, "drop")
	a.ldx(bpfB, r1, rFP, ssHdr+9)
	a.jK(bpfJNE, r1, 17, "v4plain")
	a.ldx(bpfH, r1, rFP, ssHdr+6)
	a.andK(r1, int32(htons16(0x1fff)))
	a.jK(bpfJNE, r1, 0, "v4plain")
	a.ldx(bpfB, r2, rFP, ssHdr) // the destination port
	a.andK(r2, 15)
	a.lshK(r2, 2)
	a.addK(r2, 16)
	a.movX(r1, r6)
	a.movX(r3, rFP)
	a.addK(r3, ssTmp)
	a.movK(r4, 2)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	a.ldx(bpfH, r1, rFP, ssTmp)
	a.st(bpfDW, rFP, ssTmp, 0)
	a.jK(bpfJNE, r1, int32(htons16(67)), "v4plain")
	a.flag(sfRouted, "chaddr")
	a.ja("dhcpto")
	a.label("chaddr") // the DHCP server believes the address inside
	a.ldx(bpfB, r2, rFP, ssHdr)
	a.andK(r2, 15)
	a.lshK(r2, 2)
	a.addK(r2, 50)
	a.movX(r1, r6)
	a.movX(r3, rFP)
	a.addK(r3, ssICMP)
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "drop")
	for i := int16(0); i < 6; i += 2 {
		a.ldx(bpfH, r1, rFP, ssICMP+i)
		a.ldx(bpfH, r2, rFP, ssEth+6+i)
		a.jX(bpfJNE, r1, r2, "drop")
	}
	a.label("dhcpto")
	// DHCP to the router itself: its server and relay agent ask before they answer
	a.flag(sfDHCP|sfRouted, "v4plain")
	a.ldx(bpfW, r1, rFP, ssHdr+16)
	a.mov32K(r2, -1)
	a.jX(bpfJEQ, r1, r2, "dhcp")
	a.v4(ssHdr + 16)
	a.lookup(sbmAddr, ssAddr)
	a.jK(bpfJEQ, r0, 0, "v4plain")
	a.ldx(bpfW, r1, r0, 0)
	a.mov32K(r2, -1)
	a.jX(bpfJNE, r1, r2, "v4plain")
	a.label("dhcp")
	a.jK(bpfJEQ, r8, 0, "pass")
	a.ja("admit")
	a.label("v4plain")
	a.v4(ssHdr + 12)
	a.label("v4src")
	a.ldx(bpfW, r1, rFP, ssAddr+20)
	a.jK(bpfJNE, r1, 0, "judge")
	a.st(bpfW, rFP, ssNone, 1)
	a.ja("judge")

	a.label("ip6")
	a.load(14, ssHdr, 40, "drop")
	a.v6(ssHdr + 8)
	a.ldx(bpfB, r1, rFP, ssHdr+6)
	// a header in front of ICMPv6 would hide a neighbor advertisement from us, not from
	// the kernel
	a.jK(bpfJEQ, r1, 43, "drop")
	a.jK(bpfJEQ, r1, 60, "drop")
	a.jK(bpfJEQ, r1, 17, "udp6")
	a.jK(bpfJEQ, r1, 58, "icmp6")
	a.jK(bpfJNE, r1, 0, "v6src")
	a.load(54, ssICMP, 12, "drop") // hop-by-hop options: only of multicast listener reports
	a.ldx(bpfB, r1, rFP, ssICMP)
	a.jK(bpfJNE, r1, 58, "drop")
	a.ldx(bpfB, r1, rFP, ssICMP+1)
	a.jK(bpfJNE, r1, 0, "drop")
	a.ldx(bpfB, r1, rFP, ssICMP+8)
	for _, t := range []int32{130, 131, 132, 143} {
		a.jK(bpfJEQ, r1, t, "v6src")
	}
	a.ja("drop")
	a.label("udp6")
	a.load(56, ssTmp, 2, "drop")
	a.ldx(bpfH, r1, rFP, ssTmp)
	a.st(bpfDW, rFP, ssTmp, 0)
	a.jK(bpfJNE, r1, int32(htons16(547)), "v6src")
	a.flag(sfRouted, "dhcp6")
	a.v6(ssHdr + 24) // from a relay agent
	a.lookup(sbmAddr, ssAddr)
	a.jK(bpfJEQ, r0, 0, "udp6src")
	a.ldx(bpfW, r1, r0, 0)
	a.mov32K(r2, -1)
	a.jX(bpfJEQ, r1, r2, "pass")
	a.label("udp6src")
	a.v6(ssHdr + 8)
	a.ja("v6src")
	a.label("dhcp6")
	a.jK(bpfJNE, r8, 0, "v6src")
	a.flag(sfDHCP, "v6src")
	a.ja("see") // its repetition finds the session
	a.label("icmp6")
	a.load(54, ssICMP, 1, "drop")
	a.ldx(bpfB, r1, rFP, ssICMP)
	a.jK(bpfJEQ, r1, 134, "drop") // only this router is one
	a.jK(bpfJEQ, r1, 137, "drop")
	a.jK(bpfJEQ, r1, 136, "target")
	a.jK(bpfJEQ, r1, 133, "routernd")
	a.jK(bpfJNE, r1, 135, "v6src")
	a.ldx(bpfDW, r1, rFP, ssHdr+8)
	a.jK(bpfJNE, r1, 0, "routernd")
	a.ldx(bpfDW, r1, rFP, ssHdr+16)
	a.jK(bpfJNE, r1, 0, "routernd")
	a.label("target") // an advertisement, or the search for a duplicate address
	a.load(62, ssICMP, 16, "drop")
	a.v6(ssICMP)
	a.label("routernd")
	a.flag(sfRouted, "v6src")
	for _, o := range []int16{8, 24} { // between neighbors: the kernel forwards none of them
		a.ldx(bpfH, r1, rFP, ssHdr+o)
		a.andK(r1, int32(htons16(0xffc0)))
		a.jK(bpfJEQ, r1, int32(htons16(0xfe80)), "pass")
	}
	a.label("v6src")
	a.ldx(bpfDW, r1, rFP, ssAddr+8)
	a.jK(bpfJNE, r1, 0, "judge")
	a.ldx(bpfDW, r1, rFP, ssAddr+16)
	a.jK(bpfJNE, r1, 0, "judge")
	a.st(bpfW, rFP, ssNone, 1)

	a.label("judge")
	a.flag(sfRouted, "judge2")
	a.ldx(bpfW, r1, rFP, ssNone)
	a.jK(bpfJNE, r1, 0, "drop")
	a.lookup(sbmAddr, ssAddr)
	a.jK(bpfJEQ, r0, 0, "newaddr")
	a.ldx(bpfW, r8, r0, 0)
	a.mov32K(r2, -1)
	a.jX(bpfJEQ, r8, r2, "drop") // the router's own address
	a.ja("admit")

	a.label("judge2")
	a.jK(bpfJEQ, r8, 0, "newhost")
	a.ldx(bpfW, r1, rFP, ssNone)
	a.jK(bpfJNE, r1, 0, "admit")
	a.lookup(sbmAddr, ssAddr)
	a.jK(bpfJEQ, r0, 0, "newaddr2")
	a.ldx(bpfW, r1, r0, 0)
	a.jX(bpfJNE, r1, r8, "newaddr2") // of another session: the daemon notes who tried
	a.label("admit")
	a.account(0)

	a.label("newaddr2") // of a session's host
	a.typeIs(0x86dd, "see")
	a.label("newhost")
	a.label("newaddr")
	a.flag(sfLearn, "drop")
	a.label("see")
	a.see(seed)
	return a.finish(tcActShot)
}

// see reports a host, or a further address of one, to the daemon, and drops the packet.
func (a *subAsm) see(seed uint64) {
	report := func() {
		a.ldMapFD(r1, a.fds[sbmSeen])
		a.movX(r2, rFP)
		a.addK(r2, ssSeen)
		a.movX(r3, rFP)
		a.addK(r3, ssTmp)
		a.movK(r4, 0)
		a.call(fnMapUpdate)
		a.ja("drop")
	}
	addr := func() {
		for i := int16(0); i < 16; i += 8 {
			a.ldx(bpfDW, r1, rFP, ssAddr+8+i)
			a.stx(bpfDW, rFP, ssSeen+i, r1)
		}
	}
	// the host: its MAC address, or behind a router its IP address, in IPv6 the /64
	a.flag(sfRouted, "seemac")
	addr()
	a.ldx(bpfH, r1, rFP, ssEth+12)
	a.jK(bpfJNE, r1, int32(htons16(0x86dd)), "seehost")
	a.st(bpfDW, rFP, ssSeen+8, 0)
	a.ja("seehost")
	a.label("seemac")
	a.copyH(ssEth+6, ssSeen+20, 6)
	a.label("seehost")
	a.lookup(sbmHeld, ssSeen)
	a.jK(bpfJEQ, r0, 0, "notheld")
	a.ldx(bpfDW, r1, r0, 0)
	a.jX(bpfJGT, r1, r9, "drop")
	a.label("notheld")
	// r8: a hash of the host
	a.ldx(bpfW, r8, rFP, ssSeen+20)
	a.ldx(bpfW, r1, rFP, ssSeen+24)
	a.lshK(r1, 32)
	a.orX(r8, r1)
	a.ldx(bpfDW, r1, rFP, ssSeen)
	a.addX(r8, r1)
	a.ldx(bpfDW, r1, rFP, ssSeen+8)
	a.ldImm64(r2, seed|1)
	a.alu64X(bpfMUL, r8, r2)
	a.alu64X(bpfXOR, r8, r1)
	a.alu64X(bpfMUL, r8, r2)
	a.movX(r1, r8)
	a.rshK(r1, 32)
	a.alu64X(bpfXOR, r8, r1)
	a.alu64X(bpfMUL, r8, r2)
	a.flag(sfRouted, "seeaddr")
	a.ja("seekey")
	a.label("seeaddr")
	a.ldx(bpfW, r1, rFP, ssNone)
	a.jK(bpfJNE, r1, 0, "seekey")
	addr()
	a.label("seekey")

	a.lookup(sbmBudget, ssMAC)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.movX(r7, r0) // the interface's entry is not needed any more
	a.movX(r2, r9)
	a.rshK(r2, 30) // about a second
	a.ldx(bpfDW, r1, r7, 0)
	a.jX(bpfJEQ, r1, r2, "second")
	a.stx(bpfDW, r7, 0, r2)
	a.st(bpfDW, r7, 8, 0)
	a.st(bpfDW, r7, 16, 0)
	a.label("second")
	a.movK(r1, 1)
	a.xadd(r7, 8, r1)
	a.ldx(bpfDW, r1, r7, 8)
	a.jK(bpfJGT, r1, subNewPerSec, "crowd")
	a.st(bpfDW, rFP, ssTmp, 1)
	report()

	a.label("crowd")
	a.movX(r1, r8)
	a.rshK(r1, 48)
	a.stx(bpfW, rFP, ssTmp, r1)
	a.lookup(sbmFilter, ssTmp)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.lshK(r8, 32)
	a.rshK(r8, 32)
	a.orK(r8, 1)
	a.ldx(bpfW, r1, r0, 0)
	a.jX(bpfJEQ, r1, r8, "again")
	a.stx(bpfW, r0, 0, r8)
	a.ja("drop")
	a.label("again")
	a.movK(r1, 1)
	a.xadd(r7, 16, r1)
	a.ldx(bpfDW, r1, r7, 16)
	a.jK(bpfJGT, r1, subRepPerSec, "drop")
	a.st(bpfDW, rFP, ssTmp, 2)
	report()
}

// subEgress judges what goes to the hosts.
func subEgress(fds []int) *bpfAsm {
	a := subStart(fds)
	a.typeIs(0x8100, "pass") // of a subinterface, on a device that puts tags into the frame
	a.typeIs(0x88a8, "pass")
	// to everybody: advertisements, the router's ARP requests, multicast somebody joined
	a.ldx(bpfB, r1, rFP, ssEth)
	a.andK(r1, 1)
	a.jK(bpfJNE, r1, 0, "pass")
	a.flag(sfRouted, "l2")
	a.typeIs(0x0800, "ip4")
	a.typeIs(0x86dd, "ip6")
	a.ja("own")
	a.label("ip4")
	a.load(14, ssHdr, 20, "drop")
	a.v4(ssHdr + 16)
	a.ja("addr")
	a.label("ip6")
	a.load(14, ssHdr, 40, "drop")
	a.v6(ssHdr + 24)
	a.label("addr")
	a.lookup(sbmAddr, ssAddr)
	a.jK(bpfJEQ, r0, 0, "own")
	a.ldx(bpfW, r8, r0, 0)
	a.mov32K(r2, -1)
	a.jX(bpfJNE, r8, r2, "admit")
	a.label("own") // the router speaks to its neighbor
	a.ldx(bpfW, r1, r6, skbIngressIfindex)
	a.jK(bpfJEQ, r1, 0, "pass")
	a.ja("drop")
	a.label("l2")
	a.copyH(ssEth, ssMAC+4, 6)
	a.lookup(sbmMAC, ssMAC)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfW, r8, r0, 0)
	a.label("admit")
	a.account(1)
	return a.finish(tcActStolen)
}

func subPrograms(seed uint64) []tcProg {
	return []tcProg{
		{"bgprouter_ipoei", false, subTCPrio, func(fds []int) *bpfAsm { return subIngress(fds, seed) }},
		{"bgprouter_ipoeo", true, subTCPrio, subEgress},
	}
}
