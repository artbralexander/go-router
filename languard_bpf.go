package main

// The kernel side of the LAN guard: one tc program on the ingress of every guarded
// port, before the bridge sees the frame. It is generated here (bpf_asm.go) and has
// no build tags: languard_test.go runs it in the interpreter with whole LANs of
// frames, languard_linux_test.go in a kernel.
//
// Why eBPF and not the nftables bridge family: the checks compare fields of a frame
// with each other (the DHCP client's hardware address or the ARP sender with the
// Ethernet source), walk DHCP options and IPv6 extension headers, and see frames
// with a second VLAN tag or an LLC/SNAP header, which nftables cannot do; and tc
// works on trunks and on kernels without the bridge family.
//
// Maps (keys and values in host byte order, addresses as on the wire):
//
//	ctx     {ifindex u32, tag u32}        -> {flags u32, domain u32, hopmin, hopmax,
//	                                          ramask, raval, prefmax, acl, pad u16}
//	bind4   {domain u32, ip [4]}          -> {ifindex u32 (0 any), mac [6], pad u16}
//	bind6   {domain u32, ip [16]}         -> the same
//	prefix6 {bits u32, domain u32, [16]}  -> {ifindex u32, pad u32}   (LPM)
//	rate    {ifindex u32, kind u32}       -> {start u64, count u64, max u64, window ns u64}
//	stats   {ifindex, domain, reason}     -> frames u64
//	events  stats key, mac [6], pad u16, ip [16] -> frames u64 (LRU, emptied every second)

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	guardProgName = "bgprouter_guard"
	guardTCPrio   = 0x0b67 // before every other classifier of the router

	guardMaxDHCPOpts = 64
	guardMaxExtHdrs  = 8
	guardMaxNDOpts   = 8
)

const (
	guardRateDHCP = iota + 1
	guardRateARP
)

// The maps, by index.
const (
	gmCtx = iota
	gmBind4
	gmBind6
	gmPrefix6
	gmRate
	gmStats
	gmEvents
	gmCount
)

const (
	fnMapUpdate = 2
	guardMapLRU = 9
	guardMapLPM = 11
)

// guardMapDef describes a map to create.
type guardMapDef struct {
	name                string
	typ                 uint32
	key, value, entries uint32
	flags               uint32
}

var guardMaps = [gmCount]guardMapDef{
	gmCtx:     {"lg_ctx", 1, 8, 16, 131072, 1},
	gmBind4:   {"lg_bind4", 1, 8, 12, guardMaxBindings, 1},
	gmBind6:   {"lg_bind6", 1, 20, 12, guardMaxBindings, 1},
	gmPrefix6: {"lg_prefix6", guardMapLPM, 24, 8, 8192, 1}, // flags: BPF_F_NO_PREALLOC
	gmRate:    {"lg_rate", 1, 8, 32, 8192, 1},
	gmStats:   {"lg_stats", 1, 12, 8, 65536, 1},
	gmEvents:  {"lg_events", guardMapLRU, 36, 8, 1024, 0},
}

// Reasons a frame is refused; from guardPermitARP on, frames counted as accepted.
const (
	grDHCPServer = iota + 1
	grDHCPMAC
	grDHCPRelay
	grDHCPRelease
	grDHCPBad
	grDHCPRate
	grARPBinding
	grARPInvalid
	grARPRate
	grARPACL
	grSource4
	grRA
	grDHCP6Server
	grND
	grSource6
	grHeaders
	grEncap
	guardReasons

	guardPermitARP  = 32
	guardPermitDHCP = 33
)

// guardReasonText names a reason in show output, logs and the API.
var guardReasonText = map[uint32]string{
	grDHCPServer:    "DHCP server message on an untrusted port",
	grDHCPMAC:       "DHCP client address is not the source MAC",
	grDHCPRelay:     "DHCP message with a relay address or option 82",
	grDHCPRelease:   "DHCP release or decline of another host's address",
	grDHCPBad:       "malformed or fragmented DHCP message",
	grDHCPRate:      "DHCP rate limit",
	grARPBinding:    "ARP without a matching binding",
	grARPInvalid:    "invalid ARP",
	grARPRate:       "ARP rate limit",
	grARPACL:        "ARP denied by an access list",
	grSource4:       "source IP address without a matching binding",
	grRA:            "router advertisement or redirect",
	grDHCP6Server:   "DHCPv6 server message on an untrusted port",
	grND:            "neighbor discovery message without a matching binding",
	grSource6:       "source IPv6 address without a matching binding",
	grHeaders:       "IPv6 headers that hide or fragment a guarded message",
	grEncap:         "second VLAN tag or LLC/SNAP header",
	guardPermitARP:  "ARP accepted",
	guardPermitDHCP: "DHCP accepted",
}

// ---------------------------------------------------------------- encoding

func guardCtxKey(ifindex int, tag uint32) []byte {
	return binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, uint32(ifindex)), tag)
}

func guardCtxVal(x *guardCtx) []byte {
	b := binary.NativeEndian.AppendUint32(nil, x.Flags)
	b = binary.NativeEndian.AppendUint32(b, uint32(x.Domain))
	return append(b, x.HopMin, x.HopMax, x.RAMask, x.RAVal, x.PrefMax, x.ACL, 0, 0)
}

// guardBindKV encodes a binding: the map it goes to, its key and its value.
func guardBindKV(k guardKey, mac [6]byte, ifindex int) (m int, key, val []byte) {
	d := binary.NativeEndian.AppendUint32(nil, uint32(k.Domain))
	a := k.Addr.Addr()
	val = binary.NativeEndian.AppendUint32(nil, uint32(ifindex))
	val = append(append(val, mac[:]...), 0, 0)
	switch {
	case a.Is4():
		b := a.As4()
		return gmBind4, append(d, b[:]...), val
	case k.Addr.IsSingleIP():
		b := a.As16()
		return gmBind6, append(d, b[:]...), val
	}
	b := a.As16()
	key = binary.NativeEndian.AppendUint32(nil, uint32(32+k.Addr.Bits()))
	return gmPrefix6, append(append(key, d...), b[:]...), append(val[:4:4], 0, 0, 0, 0)
}

func guardRateVal(r guardRate) []byte {
	b := make([]byte, 32)
	binary.NativeEndian.PutUint64(b[16:], r.Max)
	binary.NativeEndian.PutUint64(b[24:], r.Secs*1e9)
	return b
}

// guardEvent is a decoded key of the events map (or, without MAC and IP, of stats).
type guardEvent struct {
	Ifindex int
	Domain  guardDomain
	Reason  uint32
	MAC     [6]byte
	IP      netip.Addr
}

func parseGuardEvent(k []byte) (e guardEvent, ok bool) {
	if len(k) != 12 && len(k) != 36 {
		return e, false
	}
	e.Ifindex = int(binary.NativeEndian.Uint32(k))
	e.Domain = guardDomain(binary.NativeEndian.Uint32(k[4:]))
	e.Reason = binary.NativeEndian.Uint32(k[8:])
	if len(k) == 36 {
		e.MAC = [6]byte(k[12:18])
		if a := netip.AddrFrom16([16]byte(k[20:36])).Unmap(); !a.IsUnspecified() {
			e.IP = a
		}
	}
	return e, true
}

// ---------------------------------------------------------------- the program

// Stack layout, as offsets from the frame pointer. Buffers are placed so that the
// addresses compared most are aligned; ld32 copes with the others.
const (
	gsEth  = -18  // 14 bytes: destination, source (-12), type (-6)
	gsSrc  = -12  // source MAC
	gsIP   = -64  // 40 bytes: the IPv4 or IPv6 header
	gsL4   = -112 // 44 bytes: ARP, BOOTP, ICMPv6
	gsKey  = -136 // 24 bytes: map keys
	gsEv   = -176 // 36 bytes: the event key, of which the stats key is the start
	gsOne  = -184 // 8 bytes: the first count of a new entry
	gsFlag = -188 // DHCP option flags; IPv6: a fragment header was seen
	gsReq  = -192 // DHCP requested address
	gsOpt  = -200 // 8 bytes: an option or extension header
)

type guardAsm struct {
	*bpfAsm
	fds [gmCount]int
}

// load copies n packet bytes at off (a register or a constant) to the stack, and
// jumps to fail when the packet is shorter.
func (a *guardAsm) load(off bpfReg, add int32, to int16, n int32, fail string) {
	a.movX(r1, r6)
	if off == r0 {
		a.movK(r2, add)
	} else {
		a.movX(r2, off)
		if add != 0 {
			a.addK(r2, add)
		}
	}
	a.movX(r3, rFP)
	a.addK(r3, int32(to))
	a.movK(r4, n)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, fail)
}

// ld32 reads 4 stack bytes at any even offset.
func (a *guardAsm) ld32(dst, tmp bpfReg, off int16) {
	if off%4 == 0 {
		a.ldx(bpfW, dst, rFP, off)
		return
	}
	a.ldx(bpfH, dst, rFP, off)
	a.ldx(bpfH, tmp, rFP, off+2)
	a.lshK(tmp, 16)
	a.orX(dst, tmp)
}

// macNE jumps when the MAC addresses at two stack offsets differ.
func (a *guardAsm) macNE(x, y int16, to string) {
	a.ld32(r1, r3, x)
	a.ld32(r2, r3, y)
	a.jX(bpfJNE, r1, r2, to)
	a.ldx(bpfH, r1, rFP, x+4)
	a.ldx(bpfH, r2, rFP, y+4)
	a.jX(bpfJNE, r1, r2, to)
}

// valMacNE jumps when the MAC in the map value at r0+4 differs from one on the stack.
func (a *guardAsm) valMacNE(y int16, to string) {
	a.ldx(bpfW, r1, r0, 4)
	a.ld32(r2, r3, y)
	a.jX(bpfJNE, r1, r2, to)
	a.ldx(bpfH, r1, r0, 8)
	a.ldx(bpfH, r2, rFP, y+4)
	a.jX(bpfJNE, r1, r2, to)
}

func (a *guardAsm) copy32(from, to int16) {
	a.ld32(r1, r2, from)
	a.stx(bpfW, rFP, to, r1)
}

// flag jumps when none of the bits (or, unless, any of them) is set in the context.
func (a *guardAsm) flagClear(bits uint32, to string) {
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, int32(bits))
	a.jK(bpfJEQ, r1, 0, to)
}
func (a *guardAsm) flagSet(bits uint32, to string) {
	a.ldx(bpfW, r1, r7, 0)
	a.andK(r1, int32(bits))
	a.jK(bpfJNE, r1, 0, to)
}

func (a *guardAsm) deny(reason int32) {
	a.st(bpfW, rFP, gsEv+8, reason)
	a.ja("deny")
}

// denyIf emits a refusal behind a label, for a forward jump.
func (a *guardAsm) denyAt(label string, reason int32) {
	a.label(label)
	a.deny(reason)
}

func (a *guardAsm) lookup(m int) {
	a.ldMapFD(r1, a.fds[m])
	a.movX(r2, rFP)
	a.addK(r2, gsKey)
	a.call(fnMapLookup)
}

// evIP4 and evIP6 put the address a frame claims into the event.
func (a *guardAsm) evIP4(from int16) {
	a.st(bpfW, rFP, gsEv+28, -65536) // ::ffff:0:0/96
	a.copy32(from, gsEv+32)
}
func (a *guardAsm) evIP6(from int16) {
	for i := int16(0); i < 16; i += 4 {
		a.copy32(from+i, gsEv+20+i)
	}
}

// key4 and key6 make the key of a binding.
func (a *guardAsm) key4(from int16) {
	a.ldx(bpfW, r1, r7, 4)
	a.stx(bpfW, rFP, gsKey, r1)
	a.copy32(from, gsKey+4)
}
func (a *guardAsm) key6(from int16) {
	a.ldx(bpfW, r1, r7, 4)
	a.stx(bpfW, rFP, gsKey, r1)
	for i := int16(0); i < 16; i += 4 {
		a.copy32(from+i, gsKey+4+i)
	}
}

// count adds one to the entry of a statistics map whose key is the event's start.
func (a *guardAsm) count(m int) {
	have, done := a.unique("have"), a.unique("counted")
	a.ldMapFD(r1, a.fds[m])
	a.movX(r2, rFP)
	a.addK(r2, gsEv)
	a.call(fnMapLookup)
	a.jK(bpfJNE, r0, 0, have)
	a.st(bpfDW, rFP, gsOne, 1)
	a.ldMapFD(r1, a.fds[m])
	a.movX(r2, rFP)
	a.addK(r2, gsEv)
	a.movX(r3, rFP)
	a.addK(r3, gsOne)
	a.movK(r4, 0)
	a.call(fnMapUpdate)
	a.ja(done)
	a.label(have)
	a.movK(r1, 1)
	a.xadd(r0, 0, r1)
	a.label(done)
}

// permit counts an accepted frame.
func (a *guardAsm) permit(what int32) {
	a.st(bpfW, rFP, gsEv+8, what)
	a.count(gmStats)
}

// rate refuses the frames beyond the port's limit in the current window. The window
// is per CPU race free enough: a lost update lets one frame more pass.
func (a *guardAsm) rate(kind uint32, reason int32) {
	ok, over, in := a.unique("rateok"), a.unique("rateover"), a.unique("ratein")
	a.ldx(bpfW, r1, r6, 40) // ifindex
	a.stx(bpfW, rFP, gsKey, r1)
	a.st(bpfW, rFP, gsKey+4, int32(kind))
	a.lookup(gmRate)
	a.jK(bpfJEQ, r0, 0, ok)
	a.movX(r9, r0)
	a.call(fnKtimeGetNS)
	a.ldx(bpfDW, r1, r9, 0)
	a.movX(r2, r0)
	a.subX(r2, r1)
	a.ldx(bpfDW, r3, r9, 24)
	a.jX(bpfJLT, r2, r3, in)
	a.stx(bpfDW, r9, 0, r0)
	a.st(bpfDW, r9, 8, 0)
	a.label(in)
	a.movK(r1, 1)
	a.xadd(r9, 8, r1)
	a.ldx(bpfDW, r1, r9, 8)
	a.ldx(bpfDW, r2, r9, 16)
	a.jX(bpfJGT, r1, r2, over)
	a.ja(ok)
	a.denyAt(over, reason)
	a.label(ok)
}

// guardProgram generates the program for a set of ARP filters.
func guardProgram(filters []guardFilter, fds [gmCount]int) *bpfAsm {
	a := &guardAsm{newBPFAsm(), fds}
	be16 := func(v uint16) int32 { return int32(htons16(v)) }

	a.movX(r6, r1)
	// which port and VLAN: a tag with VLAN 0 only carries a priority
	a.ldx(bpfW, r1, r6, 40)
	a.stx(bpfW, rFP, gsKey, r1)
	a.stx(bpfW, rFP, gsEv, r1)
	a.movK(r2, guardUntagged)
	a.ldx(bpfW, r1, r6, 20) // vlan_present
	a.jK(bpfJEQ, r1, 0, "tag")
	a.ldx(bpfW, r1, r6, 24) // vlan_tci
	a.andK(r1, 0xfff)
	a.jK(bpfJEQ, r1, 0, "tag")
	a.movX(r2, r1)
	a.label("tag")
	a.stx(bpfW, rFP, gsKey+4, r2)
	a.lookup(gmCtx)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r7, r0)

	a.load(r0, 0, gsEth, 14, "pass")
	a.ldx(bpfW, r1, r7, 4)
	a.stx(bpfW, rFP, gsEv+4, r1)
	a.copy32(gsSrc, gsEv+12)
	a.ldx(bpfH, r1, rFP, gsSrc+4)
	a.stx(bpfW, rFP, gsEv+16, r1)
	for i := int16(20); i < 36; i += 4 {
		a.st(bpfW, rFP, gsEv+i, 0)
	}

	a.ldx(bpfH, r1, rFP, gsEth+12)
	a.jK(bpfJEQ, r1, be16(0x0806), "arp")
	a.jK(bpfJEQ, r1, be16(0x0800), "ip4")
	a.jK(bpfJEQ, r1, be16(0x86dd), "ip6")
	for _, t := range []uint16{0x8100, 0x88a8, 0x9100} {
		a.jK(bpfJEQ, r1, be16(t), "encap")
	}
	a.be(r1, 16)
	a.jK(bpfJGE, r1, 0x600, "pass")
	// an 802.3 length: LLC/SNAP can carry IP, ARP or a VLAN tag past the checks, and
	// several systems accept that
	a.load(r0, 14, gsOpt, 8, "pass")
	a.ldx(bpfH, r1, rFP, gsOpt)
	a.jK(bpfJNE, r1, 0xaaaa, "pass")
	a.ldx(bpfH, r1, rFP, gsOpt+6)
	for _, t := range []uint16{0x0800, 0x0806, 0x86dd, 0x8100, 0x88a8, 0x9100} {
		a.jK(bpfJEQ, r1, be16(t), "encap")
	}
	a.ja("pass")
	a.denyAt("encap", grEncap)

	a.arp(filters, be16)
	a.ip4(be16)
	a.ip6(be16)

	// ---- the end: count, log, and drop unless monitoring
	a.label("deny")
	a.count(gmStats)
	a.count(gmEvents)
	a.flagSet(gfMonitor, "pass")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a.bpfAsm
}

func (a *guardAsm) arp(filters []guardFilter, be16 func(uint16) int32) {
	const sha, spa, tha, tpa = gsL4 + 8, gsL4 + 14, gsL4 + 18, gsL4 + 24
	a.label("arp")
	a.flagClear(gfARP, "pass")
	a.rate(guardRateARP, grARPRate)
	a.load(r0, 14, gsL4, 28, "arpbad")
	a.ldx(bpfW, r1, rFP, gsL4)
	a.jK(bpfJNE, r1, 0x00080100, "arpbad") // Ethernet, IPv4
	a.ldx(bpfH, r1, rFP, gsL4+4)
	a.jK(bpfJNE, r1, 0x0406, "arpbad") // address lengths 6 and 4
	a.evIP4(spa)

	a.flagClear(gfARPSrc, "arp_dst")
	a.macNE(sha, gsSrc, "arpbad")
	a.label("arp_dst")
	a.ldx(bpfH, r9, rFP, gsL4+6) // operation
	a.flagClear(gfARPDst, "arp_ip")
	a.jK(bpfJNE, r9, be16(2), "arp_ip")
	a.macNE(tha, gsEth, "arpbad")
	a.label("arp_ip")
	a.flagClear(gfARPIP, "arp_acl")
	badIP := func(off int16, zeroOK, next string) {
		a.ld32(r1, r2, off)
		a.jK(bpfJNE, r1, 0, next+"_nz")
		if zeroOK != "" {
			a.flagSet(gfARPZero, zeroOK)
		}
		a.ja("arpbad")
		a.label(next + "_nz")
		a.mov32K(r2, -1)
		a.jX(bpfJEQ, r1, r2, "arpbad")
		a.andK(r1, 0xf0)
		a.jK(bpfJEQ, r1, 0xe0, "arpbad") // multicast
	}
	badIP(spa, "arp_target", "arp_sender")
	a.label("arp_target")
	a.jK(bpfJNE, r9, be16(2), "arp_acl")
	badIP(tpa, "", "arp_tpa")

	a.label("arp_acl")
	a.ldx(bpfB, r8, r7, 13)
	a.jK(bpfJEQ, r8, 0, "arp_bind")
	for i, f := range filters {
		next := fmt.Sprintf("acl%d", i+2)
		a.jK(bpfJNE, r8, int32(i+1), next)
		a.ld32(r1, r5, spa)
		a.ld32(r2, r5, sha)
		a.ldx(bpfH, r3, rFP, sha+4)
		for _, e := range f.Entries {
			no := a.unique("ace")
			match := func(reg bpfReg, val, mask uint32, all uint32) {
				switch mask {
				case 0:
				case all:
					jmp32K(a.bpfAsm, bpfJNE, reg, int32(val), no)
				default:
					a.movX(r4, reg)
					a.and32K(r4, int32(mask))
					jmp32K(a.bpfAsm, bpfJNE, r4, int32(val), no)
				}
			}
			le := binary.LittleEndian
			match(r1, le.Uint32(e.ip[:]), le.Uint32(e.ipM[:]), 0xffffffff)
			match(r2, le.Uint32(e.mac[:]), le.Uint32(e.mM[:]), 0xffffffff)
			match(r3, uint32(le.Uint16(e.mac[4:])), uint32(le.Uint16(e.mM[4:])), 0xffff)
			if e.permit {
				a.ja("arpok")
			} else {
				a.ja("arpacl")
			}
			a.label(no)
		}
		a.ja("arp_nomatch")
		a.label(next)
	}
	a.label("arp_nomatch")
	a.flagSet(gfARPStatic, "arpacl")

	a.label("arp_bind")
	// a probe (sender 0.0.0.0) claims no address
	a.ld32(r1, r2, spa)
	a.jK(bpfJNE, r1, 0, "arp_look")
	a.jK(bpfJEQ, r9, be16(1), "arpok")
	a.label("arp_look")
	a.key4(spa)
	a.lookup(gmBind4)
	a.jK(bpfJEQ, r0, 0, "arpnobind")
	a.valMacNE(sha, "arpnobind")
	a.label("arpok")
	a.permit(guardPermitARP)
	a.ja("pass")
	a.denyAt("arpbad", grARPInvalid)
	a.denyAt("arpacl", grARPACL)
	a.denyAt("arpnobind", grARPBinding)
}

func (a *guardAsm) ip4(be16 func(uint16) int32) {
	const (
		bootp     = gsL4
		optForged = 1 // RELEASE or DECLINE
		opt82     = 2
		optOver   = 4 // options hidden in sname or file
	)
	a.label("ip4")
	a.flagClear(gfSnoop|gfSource, "pass")
	a.load(r0, 14, gsIP, 20, "ip4src_short")
	a.evIP4(gsIP + 12)
	a.ldx(bpfB, r8, rFP, gsIP)
	a.andK(r8, 0x0f)
	a.lshK(r8, 2)
	a.addK(r8, 14) // the transport header
	a.flagClear(gfSnoop, "ip4src")
	a.ldx(bpfB, r1, rFP, gsIP+9)
	a.jK(bpfJNE, r1, 17, "ip4src")
	a.ldx(bpfH, r1, rFP, gsIP+6)
	a.be(r1, 16)
	a.andK(r1, 0x1fff)
	a.jK(bpfJNE, r1, 0, "ip4src") // a later fragment: useless without its first
	a.load(r8, 0, gsL4, 8, "dhcpbad")
	a.ldx(bpfH, r1, rFP, gsL4+2)
	a.jK(bpfJEQ, r1, be16(68), "dhcpserver")
	a.jK(bpfJNE, r1, be16(67), "ip4src")

	// a message to a DHCP server (or relay)
	a.rate(guardRateDHCP, grDHCPRate)
	a.ldx(bpfH, r1, rFP, gsIP+6)
	a.andK(r1, be16(0x2000))
	a.jK(bpfJNE, r1, 0, "dhcpbad") // the rest is in fragments
	a.load(r8, 8, bootp, 44, "dhcpbad")
	a.ldx(bpfB, r1, rFP, bootp)
	a.jK(bpfJNE, r1, 1, "dhcpserver") // a reply, to a relay agent
	a.ldx(bpfW, r1, rFP, bootp+24)
	a.jK(bpfJEQ, r1, 0, "dhcp_direct")
	a.flagClear(gfAllow82, "dhcprelay")
	a.ja("dhcpok") // relayed: the hardware address is a host's behind the relay
	a.label("dhcp_direct")
	a.flagClear(gfVerifyMAC, "dhcp_opts")
	a.macNE(bootp+28, gsSrc, "dhcpmac")

	a.label("dhcp_opts")
	a.st(bpfW, rFP, gsFlag, 0)
	a.st(bpfW, rFP, gsReq, 0)
	a.movX(r9, r8)
	a.addK(r9, 8+240)
	flag := func(bit int32) {
		a.ldx(bpfW, r1, rFP, gsFlag)
		a.orK(r1, bit)
		a.stx(bpfW, rFP, gsFlag, r1)
	}
	for i := 0; i < guardMaxDHCPOpts; i++ {
		l := func(s string) string { return fmt.Sprintf("dopt%d_%s", i, s) }
		a.load(r9, 0, gsOpt, 2, "dhcp_end")
		a.ldx(bpfB, r1, rFP, gsOpt)
		a.jK(bpfJEQ, r1, 255, "dhcp_end")
		a.jK(bpfJNE, r1, 0, l("code"))
		a.addK(r9, 1)
		a.ja(l("next"))
		a.label(l("code"))
		a.jK(bpfJEQ, r1, 82, l("82"))
		a.jK(bpfJEQ, r1, 52, l("52"))
		a.jK(bpfJEQ, r1, 53, l("53"))
		a.jK(bpfJEQ, r1, 50, l("50"))
		a.ja(l("skip"))
		a.label(l("82"))
		flag(opt82)
		a.ja(l("skip"))
		a.label(l("52"))
		flag(optOver)
		a.ja(l("skip"))
		a.label(l("50"))
		a.load(r9, 2, gsReq, 4, "dhcpbad")
		a.ja(l("skip"))
		a.label(l("53"))
		a.load(r9, 2, gsOpt+4, 1, "dhcpbad")
		a.ldx(bpfB, r1, rFP, gsOpt+4)
		a.jK(bpfJEQ, r1, 7, l("forged"))
		a.jK(bpfJNE, r1, 4, l("skip"))
		a.label(l("forged"))
		flag(optForged)
		a.label(l("skip"))
		a.ldx(bpfB, r1, rFP, gsOpt+1)
		a.addX(r9, r1)
		a.addK(r9, 2)
		a.label(l("next"))
	}
	a.ja("dhcpbad") // more options than any client sends
	a.label("dhcp_end")
	a.ldx(bpfW, r9, rFP, gsFlag)
	a.jK(bpfJSET, r9, optOver, "dhcpbad")
	a.jK(bpfJSET, r9, opt82, "dhcp_82")
	a.ja("dhcp_type")
	a.label("dhcp_82")
	a.flagClear(gfAllow82, "dhcprelay")
	a.label("dhcp_type")
	a.jK(bpfJSET, r9, optForged, "dhcp_giveup")
	a.ja("dhcpok")
	// RELEASE names the address in ciaddr, DECLINE in the requested address option:
	// neither may name an address bound to somebody else
	a.label("dhcp_giveup")
	for i, off := range []int16{bootp + 12, gsReq} {
		next := fmt.Sprintf("dhcp_giveup%d", i)
		a.key4(off)
		a.lookup(gmBind4)
		a.jK(bpfJEQ, r0, 0, next)
		a.valMacNE(bootp+28, "dhcprelease")
		a.ldx(bpfW, r1, r0, 0)
		a.jK(bpfJEQ, r1, 0, next)
		a.ldx(bpfW, r2, r6, 40)
		a.jX(bpfJNE, r1, r2, "dhcprelease")
		a.label(next)
	}
	a.label("dhcpok")
	a.permit(guardPermitDHCP)
	a.ja("pass") // not subject to the source guard: a client may have no address yet
	a.denyAt("dhcpserver", grDHCPServer)
	a.denyAt("dhcpbad", grDHCPBad)
	a.denyAt("dhcpmac", grDHCPMAC)
	a.denyAt("dhcprelay", grDHCPRelay)
	a.denyAt("dhcprelease", grDHCPRelease)

	a.label("ip4src_short")
	a.flagSet(gfSource, "ip4drop")
	a.ja("pass")
	a.label("ip4src")
	a.flagClear(gfSource, "pass")
	a.key4(gsIP + 12)
	a.lookup(gmBind4)
	a.jK(bpfJEQ, r0, 0, "ip4drop")
	a.ldx(bpfW, r1, r0, 0)
	a.ldx(bpfW, r2, r6, 40)
	a.jX(bpfJNE, r1, r2, "ip4drop")
	a.flagClear(gfSourceMAC, "pass")
	a.valMacNE(gsSrc, "ip4drop")
	a.ja("pass")
	a.denyAt("ip4drop", grSource4)
}

func (a *guardAsm) ip6(be16 func(uint16) int32) {
	const src, dst, icmp = gsIP + 8, gsIP + 24, gsL4
	const guards = gfRA | gfDHCP6 | gfND
	a.label("ip6")
	a.flagClear(guards|gfSource6, "pass")
	a.load(r0, 14, gsIP, 40, "ip6short")
	a.evIP6(src)
	a.st(bpfW, rFP, gsFlag, 0)
	a.ldx(bpfB, r9, rFP, gsIP+6)
	a.movK(r8, 54)
	// the header chain (RFC 7113): what cannot be followed to its end cannot be
	// shown to be harmless
	for i := 0; i < guardMaxExtHdrs; i++ {
		l := func(s string) string { return fmt.Sprintf("ext%d_%s", i, s) }
		a.jK(bpfJEQ, r9, 44, l("frag"))
		for _, h := range []int32{0, 43, 51, 60, 135, 139, 140} {
			a.jK(bpfJEQ, r9, h, l("opt"))
		}
		a.ja("ip6upper")
		a.label(l("frag"))
		a.load(r8, 0, gsOpt, 8, "ip6hidden")
		a.ldx(bpfB, r9, rFP, gsOpt)
		a.ldx(bpfH, r1, rFP, gsOpt+2)
		a.be(r1, 16)
		a.andK(r1, 0xfff8)
		a.jK(bpfJNE, r1, 0, "ip6later")
		a.st(bpfW, rFP, gsFlag, 1)
		a.addK(r8, 8)
		a.ja(l("next"))
		a.label(l("opt"))
		a.load(r8, 0, gsOpt, 2, "ip6hidden")
		a.ldx(bpfB, r1, rFP, gsOpt+1)
		a.jK(bpfJEQ, r9, 51, l("ah"))
		a.lshK(r1, 3)
		a.addK(r1, 8)
		a.ja(l("add"))
		a.label(l("ah"))
		a.lshK(r1, 2)
		a.addK(r1, 8)
		a.label(l("add"))
		a.addX(r8, r1)
		a.ldx(bpfB, r9, rFP, gsOpt)
		a.label(l("next"))
	}
	a.ja("ip6hidden")
	a.label("ip6hidden")
	a.flagClear(guards, "ip6src")
	a.label("ip6headers")
	a.deny(grHeaders)
	// a later fragment is useless without its first, which is checked; what it
	// carries is not known here
	a.label("ip6later")
	a.movK(r9, 44)
	a.ja("ip6src")

	a.label("ip6upper")
	a.jK(bpfJEQ, r9, 58, "icmp6")
	a.jK(bpfJEQ, r9, 17, "udp6")
	a.ja("ip6src")

	a.label("icmp6")
	a.load(r8, 0, icmp, 1, "ip6hidden")
	a.ldx(bpfB, r1, rFP, icmp)
	a.jK(bpfJEQ, r1, 134, "ra")
	a.jK(bpfJEQ, r1, 137, "redirect")
	a.jK(bpfJEQ, r1, 133, "rs")
	a.jK(bpfJEQ, r1, 135, "ns")
	a.jK(bpfJEQ, r1, 136, "na")
	a.ja("ip6src")

	a.label("redirect")
	a.flagClear(gfRA, "ip6src")
	a.flagSet(gfRARouter, "ip6src")
	a.ja("radeny")
	a.label("ra")
	a.flagClear(gfRA, "ip6src")
	a.flagClear(gfRARouter, "radeny")
	a.ldx(bpfW, r1, rFP, gsFlag)
	a.jK(bpfJNE, r1, 0, "ip6headers") // RFC 6980
	a.load(r8, 0, icmp, 16, "radeny")
	a.ldx(bpfB, r1, rFP, icmp+4)
	a.ldx(bpfB, r2, r7, 8)
	a.jX(bpfJLT, r1, r2, "radeny")
	a.ldx(bpfB, r2, r7, 9)
	a.jX(bpfJGT, r1, r2, "radeny")
	a.ldx(bpfB, r1, rFP, icmp+5)
	a.ldx(bpfB, r2, r7, 10)
	a.alu64X(bpfAND, r2, r1)
	a.ldx(bpfB, r3, r7, 11)
	a.jX(bpfJNE, r2, r3, "radeny")
	// preference (RFC 4191): 01 high, 00 and the reserved 10 medium, 11 low
	a.rshK(r1, 3)
	a.andK(r1, 3)
	a.ldx(bpfB, r2, r7, 12)
	a.jK(bpfJEQ, r1, 3, "ip6src")
	a.jK(bpfJEQ, r1, 1, "rahigh")
	a.jK(bpfJEQ, r2, 0, "radeny")
	a.ja("ip6src")
	a.label("rahigh")
	a.jK(bpfJNE, r2, 2, "radeny")
	a.ja("ip6src")
	a.denyAt("radeny", grRA)

	// neighbor discovery: the address claimed must be bound to the sender
	zero6 := func(off int16, to string) { // jump when the address is ::
		a.ld32(r1, r2, off)
		for i := int16(4); i < 16; i += 4 {
			a.ld32(r3, r2, off+i)
			a.orX(r1, r3)
		}
		a.jK(bpfJEQ, r1, 0, to)
	}
	notFrag := func() {
		a.ldx(bpfW, r1, rFP, gsFlag)
		a.jK(bpfJNE, r1, 0, "ip6headers")
	}
	claim := func(off int16) {
		a.evIP6(off)
		a.key6(off)
		a.lookup(gmBind6)
		a.jK(bpfJEQ, r0, 0, "nddeny")
		a.valMacNE(gsSrc, "nddeny")
	}
	a.label("rs")
	a.flagClear(gfND, "ip6src")
	notFrag()
	a.movX(r9, r8)
	a.addK(r9, 8)
	zero6(src, "nd_opts")
	claim(src)
	a.ja("nd_opts")
	a.label("ns")
	a.flagClear(gfND, "ip6src")
	notFrag()
	zero6(src, "ip6src_nd") // duplicate address detection claims nothing yet
	a.movX(r9, r8)
	a.addK(r9, 24)
	claim(src)
	a.ja("nd_opts")
	a.label("na")
	a.flagClear(gfND, "ip6src")
	notFrag()
	a.load(r8, 0, icmp, 24, "nddeny")
	a.movX(r9, r8)
	a.addK(r9, 24)
	claim(icmp + 8)
	a.evIP6(src)
	a.label("nd_opts")
	for i := 0; i < guardMaxNDOpts; i++ {
		next, lla := fmt.Sprintf("ndopt%d", i), fmt.Sprintf("ndlla%d", i)
		a.load(r9, 0, gsOpt, 8, "ip6src_nd")
		a.ldx(bpfB, r1, rFP, gsOpt+1)
		a.jK(bpfJEQ, r1, 0, "nddeny")
		a.lshK(r1, 3)
		a.addX(r9, r1)
		a.ldx(bpfB, r1, rFP, gsOpt)
		a.jK(bpfJEQ, r1, 1, lla)
		a.jK(bpfJNE, r1, 2, next)
		a.label(lla) // a link-layer address: the sender's own
		a.macNE(gsOpt+2, gsSrc, "nddeny")
		a.label(next)
	}
	a.ja("nddeny")
	a.denyAt("nddeny", grND)
	a.label("ip6src_nd")
	a.movK(r9, 58)
	a.ja("ip6src")

	a.label("udp6")
	a.load(r8, 0, gsL4, 4, "ip6hidden")
	a.ldx(bpfH, r1, rFP, gsL4+2)
	a.jK(bpfJEQ, r1, be16(546), "dhcp6_client")
	a.jK(bpfJNE, r1, be16(547), "ip6src")
	a.flagClear(gfDHCP6, "dhcp6_ok")
	a.load(r8, 8, gsOpt, 1, "ip6hidden")
	a.ldx(bpfB, r1, rFP, gsOpt)
	for _, t := range []int32{2, 7, 10, 13} { // ADVERTISE, REPLY, RECONFIGURE, RELAY-REPL
		a.jK(bpfJEQ, r1, t, "dhcp6deny")
	}
	a.label("dhcp6_ok") // a client's message from its link-local address
	a.ldx(bpfH, r1, rFP, src)
	a.andK(r1, be16(0xffc0))
	a.jK(bpfJEQ, r1, be16(0xfe80), "pass")
	a.ja("ip6src")
	a.label("dhcp6_client")
	a.flagClear(gfDHCP6, "ip6src")
	a.denyAt("dhcp6deny", grDHCP6Server)

	a.label("ip6short")
	a.flagSet(gfSource6, "ip6drop")
	a.ja("pass")
	a.label("ip6src")
	a.flagClear(gfSource6, "pass")
	zero6(src, "ip6unspec")
	a.flagClear(gfSource6LL, "ip6bind")
	a.ldx(bpfH, r1, rFP, src)
	a.andK(r1, be16(0xffc0))
	a.jK(bpfJEQ, r1, be16(0xfe80), "pass")
	a.label("ip6bind")
	a.key6(src)
	a.lookup(gmBind6)
	a.jK(bpfJEQ, r0, 0, "ip6prefix")
	a.ldx(bpfW, r1, r0, 0)
	a.ldx(bpfW, r2, r6, 40)
	a.jX(bpfJNE, r1, r2, "ip6drop")
	a.valMacNE(gsSrc, "ip6drop")
	a.ja("pass")
	a.label("ip6prefix") // a delegated prefix: the hosts behind that router
	a.st(bpfW, rFP, gsKey, 32+128)
	a.ldx(bpfW, r1, r7, 4)
	a.stx(bpfW, rFP, gsKey+4, r1)
	for i := int16(0); i < 16; i += 4 {
		a.copy32(src+i, gsKey+8+i)
	}
	a.lookup(gmPrefix6)
	a.jK(bpfJEQ, r0, 0, "ip6drop")
	a.ldx(bpfW, r1, r0, 0)
	a.ldx(bpfW, r2, r6, 40)
	a.jX(bpfJEQ, r1, r2, "pass")
	a.ja("ip6drop")
	a.label("ip6unspec") // only ICMPv6 (DAD, router solicitation, MLD) has no source
	a.jK(bpfJEQ, r9, 58, "pass")
	a.denyAt("ip6drop", grSource6)
	_ = dst
}
