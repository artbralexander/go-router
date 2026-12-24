package main

import (
	"encoding/binary"
	"net/netip"
)

// The programs of the LISP data plane (lisp_dp.go has the whole picture):
//
//   - bgpr_lisp_tx, tc egress of an instance's device (lisp0): looks the destination up
//     in the map cache, sets the tunnel key and hands the packet to the encapsulating
//     device. What has no answer yet passes, into the TUN device's reader.
//   - bgpr_lisp_rx, tc ingress of the interfaces of the underlay: gives a LISP header the
//     form of VXLAN-GPE, which the kernel's device takes. bgpr_lisp_rx3 is the same for
//     interfaces without an Ethernet header.
//   - bgpr_lisp_decap, tc ingress of the encapsulating device: checks what came out of
//     the tunnel and gives it to its instance's device.

const (
	fnSkbGetTunnelKey = 20
	fnSkbSetTunnelKey = 21

	skbMark = 8

	bpfFRecomputeCsum = 1
	bpfFTunnelIPv6    = 1
	bpfFZeroCsumTx    = 2

	lispSlots    = 64 // the flows' shares: each slot names a locator
	lispFwdLocs  = 8  // locators of a mapping that are used at once
	lispMaxCache = 131072
)

// maps
const (
	lmDev    = iota // interface index of an instance's device -> instance, encapsulating device, mark, families of a proxy ITR
	lmInst          // instance -> its device, flags, counters
	lmDB4           // our EID prefixes
	lmDB6           //
	lmCache4        // the map cache
	lmCache6        //
	lmOwn           // our locators
	lmPeers         // who sent us packets lately
	lmStat          // counters
	lmCount
)

var lispMaps = [lmCount]guardMapDef{
	lmDev:    {"lisp_dev", 1, 4, 16, 4096, 1},
	lmInst:   {"lisp_inst", 1, 4, 24, 4096, 1},
	lmDB4:    {"lisp_db4", guardMapLPM, 12, 4, 16384, 1},
	lmDB6:    {"lisp_db6", guardMapLPM, 24, 4, 16384, 1},
	lmCache4: {"lisp_cache4", guardMapLPM, 12, lvLen, lispMaxCache, 1},
	lmCache6: {"lisp_cache6", guardMapLPM, 24, lvLen, lispMaxCache, 1},
	lmOwn:    {"lisp_own", 1, 16, 4, 4096, 1},
	lmPeers:  {"lisp_peers", 9, 24, 24, lispMaxPeers, 0}, // LRU
	lmStat:   {"lisp_stat", 1, 4, 8, lispStatCount, 1},
}

// counters in lmStat
const (
	lsEncrypted  = iota // a header with a key ID: we have no keys
	lsBadPacket         // no IP packet inside
	lsNoInstance        // an instance that is not configured
	lsNotOurs           // to an EID that is not ours, without proxy-etr
	lsSpoofed           // from an EID that is ours
	lsTxError           // the kernel refused the tunnel key
	lsTxDrop            // the mapping says drop, or has no locator that is up
	lispStatCount
)

// a value of the map cache
const (
	lvAct     = 0 // lispFwd...
	lvUsed    = 8 // bpf_ktime_get_ns of the last packet
	lvPackets = 16
	lvBytes   = 24
	lvSlots   = 32
	lvLocs    = lvSlots + lispSlots
	lvLocLen  = 36 // family flag, remote and local address
	lvLen     = lvLocs + lispFwdLocs*lvLocLen

	lispFwdEncap = 0
	lispFwdMiss  = 1
	lispFwdDrop  = 2

	// flags in lmInst for IPv4; IPv6 has the next bit
	lispInstIn   = 1 // takes packets out of the tunnels
	lispInstPETR = 4 // to anybody

	tunnelKeyLen    = 44 // struct bpf_tunnel_key
	tunnelKeyOldLen = 28 // before it had the local address (Linux 6.0)
	tunnelKeyGetLen = 24 // up to tunnel_label: identifier, remote address, TOS, TTL
)

const (
	lispTxPrio    = 1
	lispRxPrio    = 0x4e00
	lispRx3Prio   = 0x4e01 // not the same: a filter replaces another one of its priority
	lispDecapPrio = 1
)

// indexes in lispProgs
const (
	lpTx = iota
	lpRx
	lpRx3
	lpDecap
)

var lispProgs = []tcProg{
	lpTx:    {"bgpr_lisp_tx", true, lispTxPrio, lispTxProgram},
	lpRx:    {"bgpr_lisp_rx", false, lispRxPrio, func(fds []int) *bpfAsm { return lispRxProgram(fds, 14) }},
	lpRx3:   {"bgpr_lisp_rx3", false, lispRx3Prio, func(fds []int) *bpfAsm { return lispRxProgram(fds, 0) }},
	lpDecap: {"bgpr_lisp_decap", false, lispDecapPrio, lispDecapProgram},
}

// lispFwdLoc is a locator packets go to.
type lispFwdLoc struct {
	Remote, Local netip.Addr
	Weight        uint8
}

// lispSlotsOf shares the slots among locators by weight; with all weights 0 equally.
// Every locator that has a weight gets a slot.
func lispSlotsOf(ls []lispFwdLoc) (out [lispSlots]uint8) {
	total := 0
	for _, l := range ls {
		total += int(l.Weight)
	}
	w := func(l lispFwdLoc) int {
		if total == 0 {
			return 1
		}
		return int(l.Weight)
	}
	credit := make([]int, len(ls))
	sum := max(total, len(ls))
	if total > 0 {
		sum = total
	}
	n := 0
	for i, l := range ls { // a share below one slot is not lost
		if w(l) > 0 {
			out[n] = uint8(i)
			credit[i] -= sum
			n++
		}
	}
	for ; n < lispSlots; n++ {
		best := -1
		for i, l := range ls {
			credit[i] += w(l)
			if w(l) > 0 && (best < 0 || credit[i] > credit[best]) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		credit[best] -= sum
		out[n] = uint8(best)
	}
	return out
}

// lispTunnelAddr is an address as struct bpf_tunnel_key has it: IPv4 in host order.
func lispTunnelAddr(b []byte, a netip.Addr) {
	switch {
	case a.Is4():
		x := a.As4()
		binary.NativeEndian.PutUint32(b, binary.BigEndian.Uint32(x[:]))
	case a.Is6():
		x := a.As16()
		copy(b, x[:])
	}
}

func lispTunnelAddrOf(b []byte, v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16([16]byte(b[:16]))
	}
	var x [4]byte
	binary.BigEndian.PutUint32(x[:], binary.NativeEndian.Uint32(b))
	return netip.AddrFrom4(x)
}

func lispCacheValue(act uint32, ls []lispFwdLoc) []byte {
	b := make([]byte, lvLen)
	if len(ls) > lispFwdLocs {
		ls = ls[:lispFwdLocs]
	}
	if act == lispFwdEncap && len(ls) == 0 {
		act = lispFwdDrop
	}
	binary.NativeEndian.PutUint32(b[lvAct:], act)
	s := lispSlotsOf(ls)
	copy(b[lvSlots:], s[:])
	for i, l := range ls {
		x := b[lvLocs+i*lvLocLen:]
		binary.NativeEndian.PutUint32(x, uint32(b2i(l.Remote.Is6()))*bpfFTunnelIPv6)
		lispTunnelAddr(x[4:], l.Remote)
		lispTunnelAddr(x[20:], l.Local)
	}
	return b
}

// lispLPMKey is a prefix of an instance as a key of the longest-match maps.
func lispLPMKey(e lispEID) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(32+e.Prefix.Bits()))
	b = binary.BigEndian.AppendUint32(b, e.IID)
	return append(b, e.Prefix.Addr().AsSlice()...)
}

func lispInstKey(iid uint32) []byte { return binary.BigEndian.AppendUint32(nil, iid) }

// lispPeersKey reads a key of lmPeers: the router, the instance and the inner family.
func lispPeersKey(b []byte) (from netip.Addr, k lispKey) {
	f := binary.NativeEndian.Uint32(b[20:])
	return lispTunnelAddrOf(b, f&1 != 0), lispKey{binary.BigEndian.Uint32(b[16:]), f&2 != 0}
}

// lispStat adds one to a counter; it uses r0 to r5.
func lispStat(a *bpfAsm, fds []int, n int32, key int16) {
	no := a.unique("nostat")
	a.st(bpfW, rFP, key, n)
	bpfLookup(a, fds[lmStat], int32(key))
	a.jK(bpfJEQ, r0, 0, no)
	a.movK(r1, 1)
	a.xadd(r0, 0, r1)
	a.label(no)
}

// lispLoad copies n octets of the packet at a fixed offset to the stack.
func lispLoad(a *bpfAsm, off, buf, n int32, fail string) {
	a.movX(r1, r6)
	a.movK(r2, off)
	a.movX(r3, rFP)
	a.addK(r3, buf)
	a.movK(r4, n)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, fail)
}

func lispTxProgram(fds []int) *bpfAsm {
	a := newBPFAsm()
	const (
		hdr  = -48 // the inner IP header
		key  = -72 // longest-match key
		tkey = -120
		tos  = -124
		ttl  = -128
		tmp  = -132
		any  = -136 // families whose packets may have any source
	)
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, tmp, r1)
	bpfLookup(a, fds[lmDev], tmp)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.ldx(bpfW, r9, r0, 0) // instance, network order
	a.ldx(bpfW, r8, r0, 4) // encapsulating device
	a.stx(bpfW, rFP, key+4, r9)
	a.ldx(bpfW, r1, r0, 12)
	a.stx(bpfW, rFP, any, r1)
	a.ldx(bpfW, r1, r0, 8)
	a.jK(bpfJEQ, r1, 0, "nomark")
	a.stx(bpfW, r6, skbMark, r1) // locators in a VRF: the mark finds its table
	a.label("nomark")
	lispLoad(a, 0, hdr, 20, "pass")
	a.ldx(bpfB, r1, rFP, hdr)
	a.rshK(r1, 4)
	a.jK(bpfJEQ, r1, 6, "v6")
	a.jK(bpfJNE, r1, 4, "pass")
	a.ldx(bpfB, r1, rFP, hdr+1)
	a.stx(bpfW, rFP, tos, r1)
	a.ldx(bpfB, r1, rFP, hdr+8)
	a.stx(bpfW, rFP, ttl, r1)
	a.st(bpfW, rFP, key, 32+32)
	// the last default route of a VRF brings packets of any source here
	a.ldx(bpfW, r1, rFP, any)
	a.andK(r1, 1)
	a.jK(bpfJNE, r1, 0, "source4")
	a.ldx(bpfW, r1, rFP, hdr+12)
	a.stx(bpfW, rFP, key+8, r1)
	bpfLookup(a, fds[lmDB4], key)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.label("source4")
	a.ldx(bpfW, r1, rFP, hdr+16)
	a.stx(bpfW, rFP, key+8, r1)
	bpfLookup(a, fds[lmCache4], key)
	a.ja("looked")
	a.label("v6")
	lispLoad(a, 0, hdr, 40, "pass")
	a.ldx(bpfB, r1, rFP, hdr)
	a.andK(r1, 15)
	a.lshK(r1, 4)
	a.ldx(bpfB, r2, rFP, hdr+1)
	a.rshK(r2, 4)
	a.orX(r1, r2)
	a.stx(bpfW, rFP, tos, r1)
	a.ldx(bpfB, r1, rFP, hdr+7)
	a.stx(bpfW, rFP, ttl, r1)
	a.st(bpfW, rFP, key, 32+128)
	a.ldx(bpfW, r1, rFP, any)
	a.andK(r1, 2)
	a.jK(bpfJNE, r1, 0, "source6")
	for i := int16(0); i < 16; i += 8 {
		a.ldx(bpfDW, r1, rFP, hdr+8+i)
		a.stx(bpfDW, rFP, key+8+i, r1)
	}
	bpfLookup(a, fds[lmDB6], key)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.label("source6")
	a.ldx(bpfDW, r1, rFP, hdr+24)
	a.stx(bpfDW, rFP, key+8, r1)
	a.ldx(bpfDW, r1, rFP, hdr+32)
	a.stx(bpfDW, rFP, key+16, r1)
	bpfLookup(a, fds[lmCache6], key)
	a.label("looked")
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r7, r0)
	a.ldx(bpfW, r1, r7, lvAct)
	a.jK(bpfJEQ, r1, lispFwdMiss, "pass")
	a.jK(bpfJNE, r1, lispFwdEncap, "drop")

	a.call(fnKtimeGetNS)
	a.stx(bpfDW, r7, lvUsed, r0)
	bpfCount(a, r7, lvPackets, lvBytes)
	a.be(r9, 32)
	a.stx(bpfW, rFP, tkey, r9)
	// the flow's locator
	a.movX(r1, r6)
	a.call(fnGetHashRecalc)
	a.movX(r1, r0)
	a.rshK(r1, 16)
	a.alu64X(bpfXOR, r0, r1)
	a.andK(r0, lispSlots-1)
	a.movX(r1, r7)
	a.addX(r1, r0)
	a.ldx(bpfB, r2, r1, lvSlots)
	a.andK(r2, lispFwdLocs-1)
	a.alu64K(bpfMUL, r2, lvLocLen)
	a.movX(r9, r7)
	a.addX(r9, r2)
	for i := int16(0); i < 16; i += 4 {
		a.ldx(bpfW, r1, r9, lvLocs+4+i)
		a.stx(bpfW, rFP, tkey+4+i, r1)
		a.ldx(bpfW, r1, r9, lvLocs+20+i)
		a.stx(bpfW, rFP, tkey+28+i, r1)
	}
	a.ldx(bpfW, r1, rFP, tos)
	a.stx(bpfB, rFP, tkey+20, r1)
	a.ldx(bpfW, r1, rFP, ttl)
	a.stx(bpfB, rFP, tkey+21, r1)
	a.st(bpfH, rFP, tkey+22, 0)
	a.st(bpfW, rFP, tkey+24, 0)
	for i, n := range []int32{tunnelKeyLen, tunnelKeyOldLen} {
		a.movX(r1, r6)
		a.movX(r2, rFP)
		a.addK(r2, tkey)
		a.movK(r3, n)
		a.ldx(bpfW, r4, r9, lvLocs)
		a.orK(r4, bpfFZeroCsumTx)
		a.call(fnSkbSetTunnelKey)
		if i == 0 {
			a.jK(bpfJEQ, r0, 0, "send")
		}
	}
	a.jK(bpfJEQ, r0, 0, "send")
	lispStat(a, fds, lsTxError, tmp)
	a.ja("shot")
	a.label("send")
	a.movX(r1, r8)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	a.label("drop")
	lispStat(a, fds, lsTxDrop, tmp)
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

func lispRxProgram(fds []int, l3 int32) *bpfAsm {
	a := newBPFAsm()
	const (
		hdr = -48 // outer IP header
		own = -64 // key of lmOwn
		udp = -88 // UDP and LISP headers and the start of the packet inside
		neu = -96 // the new header
		tmp = -100
	)
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJEQ, r1, le16(0x86dd), "v6")
	a.jK(bpfJNE, r1, le16(0x0800), "pass")
	lispLoad(a, l3, hdr, 20, "pass")
	a.ldx(bpfB, r1, rFP, hdr+9)
	a.jK(bpfJNE, r1, 17, "pass")
	a.ldx(bpfH, r1, rFP, hdr+6)
	a.andK(r1, le16(0x1fff))
	a.jK(bpfJNE, r1, 0, "pass") // a later fragment has no header
	a.ldx(bpfB, r7, rFP, hdr)
	a.andK(r7, 15)
	a.lshK(r7, 2)
	a.addK(r7, l3)
	a.st(bpfDW, rFP, own, 0)
	a.st(bpfW, rFP, own+8, -65536) // ::ffff:0:0/96
	a.ldx(bpfW, r1, rFP, hdr+16)
	a.stx(bpfW, rFP, own+12, r1)
	a.ja("udp")
	a.label("v6")
	lispLoad(a, l3, hdr, 40, "pass")
	a.ldx(bpfB, r1, rFP, hdr+6)
	a.jK(bpfJNE, r1, 17, "pass")
	a.ldx(bpfDW, r1, rFP, hdr+24)
	a.stx(bpfDW, rFP, own, r1)
	a.ldx(bpfDW, r1, rFP, hdr+32)
	a.stx(bpfDW, rFP, own+8, r1)
	a.movK(r7, l3+40)
	a.label("udp")
	a.movX(r1, r6)
	a.movX(r2, r7)
	a.movX(r3, rFP)
	a.addK(r3, udp)
	a.movK(r4, 20)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfH, r1, rFP, udp+2)
	a.jK(bpfJNE, r1, le16(lispDataPort), "pass")
	bpfLookup(a, fds[lmOwn], own)
	a.jK(bpfJEQ, r0, 0, "pass") // in transit
	a.ldx(bpfB, r1, rFP, udp+8)
	a.movX(r2, r1)
	a.andK(r2, 4)
	a.jK(bpfJEQ, r2, 0, "plain")
	// LISP-GPE (RFC 9305): only IP, no OAM. The header is written anew as well, because the
	// device wants the I bit, which VPP leaves out for instance 0.
	a.ldx(bpfB, r2, rFP, udp+11)
	a.jK(bpfJEQ, r2, 1, "gpe")
	a.jK(bpfJNE, r2, 2, "bad")
	a.label("gpe")
	a.movX(r2, r1)
	a.andK(r2, 1)
	a.jK(bpfJNE, r2, 0, "bad")
	a.label("plain")
	a.movX(r2, r1)
	a.andK(r2, 3)
	a.jK(bpfJNE, r2, 0, "encrypted")
	a.ldx(bpfB, r2, rFP, udp+16)
	a.rshK(r2, 4)
	a.mov32K(r8, 0x0100000c) // I and P bits, next protocol IPv4
	a.jK(bpfJEQ, r2, 4, "known")
	a.jK(bpfJNE, r2, 6, "bad")
	a.mov32K(r8, 0x0200000c)
	a.label("known")
	a.movK(r9, 0)
	a.andK(r1, 8)
	a.jK(bpfJEQ, r1, 0, "noinst") // without the I bit it is instance 0
	a.ldx(bpfW, r9, rFP, udp+12)
	a.and32K(r9, 0x00ffffff) // the last octet has locator status bits
	a.label("noinst")
	a.stx(bpfW, rFP, neu, r8)
	a.stx(bpfW, rFP, neu+4, r9)
	a.movK(r9, bpfFRecomputeCsum)
	a.ldx(bpfH, r1, rFP, udp+6)
	a.jK(bpfJEQ, r1, 0, "store") // no UDP checksum
	for i := int16(0); i < 8; i += 4 {
		a.movX(r1, r6)
		a.movX(r2, r7)
		a.addK(r2, 6)
		a.ldx(bpfW, r3, rFP, udp+8+i)
		a.ldx(bpfW, r4, rFP, neu+i)
		a.movK(r5, 4|bpfFMangled0)
		a.call(fnL4CsumReplace)
	}
	a.movK(r9, 0)
	a.label("store")
	a.movX(r1, r6)
	a.movX(r2, r7)
	a.addK(r2, 8)
	a.movX(r3, rFP)
	a.addK(r3, neu)
	a.movK(r4, 8)
	a.movX(r5, r9)
	a.call(fnSkbStoreBytes)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	a.label("encrypted")
	lispStat(a, fds, lsEncrypted, tmp)
	a.ja("shot")
	a.label("bad")
	lispStat(a, fds, lsBadPacket, tmp)
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

func lispDecapProgram(fds []int) *bpfAsm {
	a := newBPFAsm()
	const (
		hdr  = -48
		key  = -72
		tkey = -96 // the first 24 octets
		peer = -120
		val  = -144
		tmp  = -148
	)
	a.movX(r6, r1)
	for v6 := int32(0); v6 < 2; v6++ {
		a.st(bpfW, rFP, peer+20, v6)
		a.movX(r1, r6)
		a.movX(r2, rFP)
		a.addK(r2, tkey)
		a.movK(r3, tunnelKeyGetLen)
		a.movK(r4, v6*bpfFTunnelIPv6)
		a.call(fnSkbGetTunnelKey)
		a.jK(bpfJEQ, r0, 0, "key")
	}
	a.ja("shot")
	a.label("key")
	a.ldx(bpfW, r1, rFP, tkey)
	a.be(r1, 32)
	a.stx(bpfW, rFP, key+4, r1)
	a.stx(bpfW, rFP, peer+16, r1)
	a.stx(bpfW, rFP, tmp, r1)
	for i := int16(0); i < 16; i += 4 {
		a.ldx(bpfW, r1, rFP, tkey+4+i)
		a.stx(bpfW, rFP, peer+i, r1)
	}
	bpfLookup(a, fds[lmInst], tmp)
	a.jK(bpfJEQ, r0, 0, "noinst")
	a.movX(r7, r0)
	lispLoad(a, 0, hdr, 20, "bad")
	a.ldx(bpfB, r1, rFP, hdr)
	a.rshK(r1, 4)
	a.jK(bpfJEQ, r1, 6, "v6")
	a.jK(bpfJNE, r1, 4, "bad")

	a.ldx(bpfW, r1, r7, 4)
	a.andK(r1, lispInstIn)
	a.jK(bpfJEQ, r1, 0, "noinst")
	a.st(bpfW, rFP, key, 32+32)
	a.ldx(bpfW, r1, rFP, hdr+16)
	a.stx(bpfW, rFP, key+8, r1)
	bpfLookup(a, fds[lmDB4], key)
	a.jK(bpfJNE, r0, 0, "ours4")
	a.ldx(bpfW, r1, r7, 4)
	a.andK(r1, lispInstPETR)
	a.jK(bpfJEQ, r1, 0, "notours")
	a.label("ours4")
	a.st(bpfW, rFP, key, 32+32)
	a.ldx(bpfW, r1, rFP, hdr+12)
	a.stx(bpfW, rFP, key+8, r1)
	a.stx(bpfW, rFP, val+8, r1)
	a.st(bpfW, rFP, val+12, 0)
	a.st(bpfDW, rFP, val+16, 0)
	bpfLookup(a, fds[lmDB4], key)
	a.jK(bpfJNE, r0, 0, "spoofed")
	a.ja("good")

	a.label("v6")
	a.ldx(bpfW, r1, r7, 4)
	a.andK(r1, lispInstIn<<1)
	a.jK(bpfJEQ, r1, 0, "noinst")
	lispLoad(a, 0, hdr, 40, "bad")
	a.ldx(bpfW, r1, rFP, peer+20)
	a.orK(r1, 2)
	a.stx(bpfW, rFP, peer+20, r1)
	a.st(bpfW, rFP, key, 32+128)
	for i := int16(0); i < 16; i += 8 {
		a.ldx(bpfDW, r1, rFP, hdr+24+i)
		a.stx(bpfDW, rFP, key+8+i, r1)
	}
	bpfLookup(a, fds[lmDB6], key)
	a.jK(bpfJNE, r0, 0, "ours6")
	a.ldx(bpfW, r1, r7, 4)
	a.andK(r1, lispInstPETR<<1)
	a.jK(bpfJEQ, r1, 0, "notours")
	a.label("ours6")
	a.st(bpfW, rFP, key, 32+128)
	for i := int16(0); i < 16; i += 8 {
		a.ldx(bpfDW, r1, rFP, hdr+8+i)
		a.stx(bpfDW, rFP, key+8+i, r1)
		a.stx(bpfDW, rFP, val+8+i, r1)
	}
	bpfLookup(a, fds[lmDB6], key)
	a.jK(bpfJNE, r0, 0, "spoofed")

	a.label("good")
	bpfCount(a, r7, 8, 16)
	// remember the router, at most once a second
	a.call(fnKtimeGetNS)
	a.movX(r8, r0)
	bpfLookup(a, fds[lmPeers], peer)
	a.jK(bpfJEQ, r0, 0, "note")
	a.ldx(bpfDW, r1, r0, 0)
	a.movX(r2, r8)
	a.subX(r2, r1)
	a.jK(bpfJLT, r2, 1_000_000_000, "noted")
	a.label("note")
	a.stx(bpfDW, rFP, val, r8)
	a.ldMapFD(r1, fds[lmPeers])
	a.movX(r2, rFP)
	a.addK(r2, peer)
	a.movX(r3, rFP)
	a.addK(r3, val)
	a.movK(r4, 0)
	a.call(fnMapUpdate)
	a.label("noted")
	a.ldx(bpfW, r1, r7, 0)
	a.movK(r2, bpfFIngress)
	a.call(fnRedirect)
	a.exit()
	for _, x := range []struct {
		l string
		n int32
	}{{"noinst", lsNoInstance}, {"bad", lsBadPacket}, {"notours", lsNotOurs}, {"spoofed", lsSpoofed}} {
		a.label(x.l)
		lispStat(a, fds, x.n, tmp)
		a.ja("shot")
	}
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}
