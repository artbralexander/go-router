package main

// The XDP access-list classifier. An interface's inbound IPv4 and IPv6 lists are
// compiled into tables (maps) and a program that looks packets up in them; the
// program depends only on the size of the tables, the rules live in the maps.
//
// Classification is a bit-vector first match: every rule of a family has a bit.
// For each field of a packet a table gives the set of rules whose condition on
// that field the value satisfies; the AND of those sets is the set of rules that
// match the packet, and its lowest bit is the first match:
//
//   source and destination  LPM trie keyed by (dimension, prefix): the entry of
//                           each distinct rule prefix holds the rules whose prefix
//                           contains it, so the longest match holds exactly the
//                           rules that contain the address. A /0 entry is always
//                           present.
//   protocol                256 bitmaps, one per protocol number.
//   ports, ICMP type/code   the 65536 values are cut into the intervals the rules'
//                           boundaries define; an index array maps a value to its
//                           interval, and each interval has a bitmap.
//
// A TCP or UDP packet ANDs source, destination, protocol and both ports; an ICMP
// packet source, destination, protocol and type/code; any other packet the first
// three (a rule with ports or an ICMP type is excluded by its protocol bit).
//
// Each rule's bit is also set in one of two action bitmaps: permit or defer. A
// rule in neither denies. The program returns:
//   XDP_DROP  the first matching rule denies, or none matches (implicit deny);
//   XDP_PASS  everything else: permits, rules XDP cannot enforce (logging,
//             TCP flags), and every packet it cannot classify exactly as nftables
//             would (fragments, IPv6 extension headers, VLAN tags, truncated or
//             malformed headers, DHCP replies to the router's client, families
//             without a list).
// XDP_PASS is not "accept": the packet continues to the stack, and the same list,
// compiled into nftables, is authoritative. XDP can only drop earlier what
// nftables would drop.
//
// Maps (one set per attached interface, created by xdp_linux.go):
//   lpm    LPM trie  key {u32 prefixlen; u32 dimension (big endian); u8 addr[16]}
//                    -> bitmap; dimension = family*2 + (0 source | 1 destination)
//   idx    array     (family*3 + dim)*65536 + value -> interval (u32); dim 0
//                    source port, 1 destination port, 2 ICMP type<<8|code
//   bm     array     bitmaps: per family 256 protocols, then the intervals, then
//                    the permit and defer bitmaps
//   cnt    per-CPU array {packets, bytes} per rule, then the implicit deny
//   stats  per-CPU array of xdpStat counters

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

const (
	xdpAborted = 0
	xdpDrop    = 1
	xdpPass    = 2

	xdpMaxWords = 256 // bitmaps of 256 words: 16384 rules per family
	xdpLPMKey   = 24
)

// xdpStat indexes the stats map.
const (
	xdpStatPermit = iota
	xdpStatDeny
	xdpStatImplicit
	xdpStatDeferRule
	xdpStatFragment
	xdpStatExtHdr
	xdpStatMalformed
	xdpStatVLAN
	xdpStatDHCP
	xdpStatMapMiss
	xdpStatNotIP
	xdpStatNoList
	xdpStatDropBytes
	xdpStatCount
)

var xdpStatNames = [xdpStatCount]string{
	"permitted", "denied", "implicit_deny", "deferred_rule", "deferred_fragment", "deferred_ipv6_ext_header",
	"deferred_malformed", "deferred_vlan", "deferred_dhcp_client", "deferred_map_miss", "not_ip", "no_list", "dropped_bytes",
}

// xdpFam is where one family's tables are.
type xdpFam struct {
	Prog      *aclProg
	ProtoBase int    // first protocol bitmap in bm
	IvBase    [3]int // first interval bitmap of each dim in bm
	Permit    int
	Defer     int
	CntBase   int // first rule counter
}

// xdpTables is the content of an interface's maps.
type xdpTables struct {
	W    int // 64-bit words per bitmap
	Fams [2]*xdpFam
	LPM  []xdpLPMEntry
	Idx  map[uint32]uint32 // entries that are not 0 (0 is each dimension's largest interval)
	BM   [][]uint64
	Cnt  int // counter entries
}

type xdpLPMEntry struct {
	Key [xdpLPMKey]byte
	Val []uint64
}

func xdpLPMKeyFor(fam, dim int, addr []byte, bits int) [xdpLPMKey]byte {
	var k [xdpLPMKey]byte
	binary.NativeEndian.PutUint32(k[0:], uint32(32+bits))
	binary.BigEndian.PutUint32(k[4:], uint32(fam*2+dim))
	copy(k[8:], addr)
	return k
}

// xdpWords is the bitmap size for n rules, a power of two.
func xdpWords(n int) int {
	w := 1
	for w*64 < n {
		w *= 2
	}
	return w
}

// buildXDPTables compiles the lists. in4 or in6 may be nil.
func buildXDPTables(in4, in6 *aclProg) (*xdpTables, error) {
	n := 1
	for _, p := range []*aclProg{in4, in6} {
		if p != nil {
			n = max(n, len(p.Rules))
		}
	}
	w := xdpWords(n)
	if w > xdpMaxWords {
		return nil, fmt.Errorf("%d entries: XDP takes at most %d per family", n, xdpMaxWords*64)
	}
	t := &xdpTables{W: w, Idx: map[uint32]uint32{}}
	newBM := func() int {
		t.BM = append(t.BM, make([]uint64, w))
		return len(t.BM) - 1
	}
	for f, p := range []*aclProg{in4, in6} {
		if p == nil {
			continue
		}
		fam := &xdpFam{Prog: p, CntBase: t.Cnt}
		t.Fams[f] = fam
		t.Cnt += len(p.Rules) + 1
		set := func(bm []uint64, i int) { bm[i/64] |= 1 << (i % 64) }
		// addresses
		for dim := range 2 {
			prefixOf := func(r *aclRule) netip.Prefix {
				if dim == 0 {
					return r.Src
				}
				return r.Dst
			}
			zero := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if p.V6 {
				zero = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
			distinct := []netip.Prefix{zero}
			seen := map[netip.Prefix]bool{zero: true}
			for i := range p.Rules {
				if q := prefixOf(&p.Rules[i]); !seen[q] {
					seen[q] = true
					distinct = append(distinct, q)
				}
			}
			for _, d := range distinct {
				bm := make([]uint64, w)
				for i := range p.Rules {
					if rp := prefixOf(&p.Rules[i]); rp.Bits() <= d.Bits() && rp.Contains(d.Addr()) {
						set(bm, i)
					}
				}
				t.LPM = append(t.LPM, xdpLPMEntry{Key: xdpLPMKeyFor(f, dim, d.Addr().AsSlice(), d.Bits()), Val: bm})
			}
		}
		// protocols
		fam.ProtoBase = len(t.BM)
		for proto := range 256 {
			bm := t.BM[newBM()]
			for i, r := range p.Rules {
				if r.Proto < 0 || r.Proto == proto {
					set(bm, i)
				}
			}
		}
		// ports and ICMP
		for dim := range 3 {
			cond := func(r *aclRule) []portRange {
				switch dim {
				case 0:
					return r.SPort
				case 1:
					return r.DPort
				}
				switch {
				case r.ICMPType < 0:
					return nil
				case r.ICMPCode < 0:
					return []portRange{{r.ICMPType << 8, r.ICMPType<<8 | 255}}
				}
				v := r.ICMPType<<8 | r.ICMPCode
				return []portRange{{v, v}}
			}
			// interval starts
			cuts := map[int]bool{0: true}
			for i := range p.Rules {
				for _, pr := range cond(&p.Rules[i]) {
					cuts[pr.Lo] = true
					if pr.Hi < 65535 {
						cuts[pr.Hi+1] = true
					}
				}
			}
			starts := slices.Sorted(func(yield func(int) bool) {
				for c := range cuts {
					if !yield(c) {
						return
					}
				}
			})
			type iv struct{ lo, hi int }
			ivs := make([]iv, len(starts))
			for i, s := range starts {
				hi := 65535
				if i+1 < len(starts) {
					hi = starts[i+1] - 1
				}
				ivs[i] = iv{s, hi}
			}
			// the largest interval gets number 0, so its index entries need no write
			slices.SortStableFunc(ivs, func(a, b iv) int { return cmp.Compare(b.hi-b.lo, a.hi-a.lo) })
			fam.IvBase[dim] = len(t.BM)
			for num, v := range ivs {
				bm := t.BM[newBM()]
				for i := range p.Rules {
					c := cond(&p.Rules[i])
					if c == nil || inRanges(v.lo, c) {
						set(bm, i)
					}
				}
				if num == 0 {
					continue
				}
				for x := v.lo; x <= v.hi; x++ {
					t.Idx[uint32((f*3+dim)*65536+x)] = uint32(num)
				}
			}
		}
		fam.Permit, fam.Defer = newBM(), newBM()
		for i, r := range p.Rules {
			switch {
			case r.XDPDefer != "":
				set(t.BM[fam.Defer], i)
			case r.Permit:
				set(t.BM[fam.Permit], i)
			}
		}
	}
	return t, nil
}

// classify is what the program decides for a packet the parser fully read, from
// the tables alone: the tests compare it with aclProg.eval and with the program.
func (t *xdpTables) classify(k aclPkt) (rule int, verdict int, deferred bool) {
	f := 0
	if k.V6 {
		f = 1
	}
	fam := t.Fams[f]
	if fam == nil {
		return -1, xdpPass, false
	}
	lpm := func(dim int, a []byte, bits int) []uint64 {
		var best []uint64
		bestBits := -1
		for _, e := range t.LPM {
			plen := int(binary.NativeEndian.Uint32(e.Key[0:])) - 32
			if int(binary.BigEndian.Uint32(e.Key[4:])) != f*2+dim || plen > bits || plen <= bestBits {
				continue
			}
			ok := true
			for b := 0; b < plen; b++ {
				if (e.Key[8+b/8]^a[b/8])&(0x80>>(b%8)) != 0 {
					ok = false
					break
				}
			}
			if ok {
				best, bestBits = e.Val, plen
			}
		}
		return best
	}
	sets := [][]uint64{lpm(0, k.Src.AsSlice(), k.Src.BitLen()), lpm(1, k.Dst.AsSlice(), k.Dst.BitLen()), t.BM[fam.ProtoBase+k.Proto]}
	iv := func(dim, v int) []uint64 {
		return t.BM[fam.IvBase[dim]+int(t.Idx[uint32((f*3+dim)*65536+v)])]
	}
	switch {
	case k.SPort >= 0:
		sets = append(sets, iv(0, k.SPort), iv(1, k.DPort))
	case k.ICMPType >= 0:
		sets = append(sets, iv(2, k.ICMPType<<8|k.ICMPCode))
	}
	for i := range t.W {
		word := ^uint64(0)
		for _, s := range sets {
			word &= s[i]
		}
		if word == 0 {
			continue
		}
		bit := 0
		for word&1 == 0 {
			word >>= 1
			bit++
		}
		r := i*64 + bit
		switch {
		case t.BM[fam.Permit][i]>>bit&1 == 1:
			return r, xdpPass, false
		case t.BM[fam.Defer][i]>>bit&1 == 1:
			return r, xdpPass, true
		}
		return r, xdpDrop, false
	}
	return len(fam.Prog.Rules), xdpDrop, false
}

// ---------------------------------------------------------------------------
// the program

// xdpProgSpec is what a program is generated for: the tables' layout and the
// maps' file descriptors.
type xdpProgSpec struct {
	t                        *xdpTables
	lpm, idx, bm, cnt, stats int
}

// stack layout, below the frame pointer
const (
	xsLen    = -8   // packet length
	xsProto  = -16  // protocol
	xsSPort  = -24  // source port
	xsDPort  = -32  // destination port
	xsICMP   = -40  // type<<8 | code
	xsSrcKey = -64  // 24-byte LPM key
	xsDstKey = -88  // 24-byte LPM key
	xsPtr    = -152 // 8 pointers: src, dst, proto, sport, dport, icmp, permit, defer
	xsKey    = -160 // u32 key
)

const (
	xpSrc = iota
	xpDst
	xpProto
	xpSPort
	xpDPort
	xpICMP
	xpPermit
	xpDefer
)

func xsP(i int) int16 { return int16(xsPtr + 8*i) }

// xdpACLProgram generates the classifier.
func xdpACLProgram(s xdpProgSpec) *bpfAsm {
	a := newBPFAsm()
	t := s.t
	// stat counts in the stats map and returns verdict; uses r1-r5
	outcome := func(label string, stat int, verdict int32) {
		a.label(label)
		a.st(bpfW, rFP, xsKey, int32(stat))
		a.ldMapFD(r1, s.stats)
		a.movX(r2, rFP)
		a.addK(r2, xsKey)
		a.call(fnMapLookup)
		done := a.unique("done")
		a.jK(bpfJEQ, r0, 0, done)
		a.ldx(bpfDW, r1, r0, 0)
		a.addK(r1, 1)
		a.stx(bpfDW, r0, 0, r1)
		a.label(done)
		a.movK(r0, verdict)
		a.exit()
	}

	a.movX(r6, r1)
	a.ldx(bpfW, r7, r6, 0) // data
	a.ldx(bpfW, r8, r6, 4) // data_end
	a.movX(r1, r8)
	a.subX(r1, r7)
	a.stx(bpfDW, rFP, xsLen, r1)
	a.movX(r1, r7)
	a.addK(r1, 14)
	a.jX(bpfJGT, r1, r8, "notip")
	a.ldx(bpfH, r1, r7, 12)
	a.jK(bpfJEQ, r1, 0x0008, "v4")
	a.jK(bpfJEQ, r1, 0xdd86, "v6")
	a.jK(bpfJEQ, r1, 0x0081, "vlan")
	a.jK(bpfJEQ, r1, 0xa888, "vlan")
	a.ja("notip")

	// zeroKeys clears the two LPM keys and the L4 fields
	zeroKeys := func() {
		for off := int16(xsDstKey); off < xsSrcKey+xdpLPMKey; off += 8 {
			a.st(bpfDW, rFP, off, 0)
		}
		for _, off := range []int16{xsSPort, xsDPort, xsICMP} {
			a.st(bpfDW, rFP, off, 0)
		}
	}
	// l4 reads ports or ICMP from the header at r9 (checked against r8), given
	// that r5 bytes of IP payload are declared; proto is in r1. Jumps to "classify".
	l4 := func(fam int) {
		icmp := int32(1)
		if fam == 1 {
			icmp = 58
		}
		ports, ic := a.unique("ports"), a.unique("icmp")
		a.stx(bpfDW, rFP, xsProto, r1)
		a.jK(bpfJEQ, r1, 6, ports)
		a.jK(bpfJEQ, r1, 17, ports)
		a.jK(bpfJEQ, r1, icmp, ic)
		a.movK(r1, 2)
		a.ja(fmt.Sprintf("lookup%d", fam))
		a.label(ports)
		a.jK(bpfJLT, r5, 4, "malformed")
		a.movX(r2, r9)
		a.addK(r2, 4)
		a.jX(bpfJGT, r2, r8, "malformed")
		a.ldx(bpfH, r2, r9, 0)
		a.be(r2, 16)
		a.stx(bpfDW, rFP, xsSPort, r2)
		a.ldx(bpfH, r3, r9, 2)
		a.be(r3, 16)
		a.stx(bpfDW, rFP, xsDPort, r3)
		if fam == 0 { // the router's DHCP client reads its replies from a packet socket
			nd := a.unique("notdhcp")
			a.jK(bpfJNE, r1, 17, nd)
			a.jK(bpfJNE, r2, 67, nd)
			a.jK(bpfJEQ, r3, 68, "dhcp")
			a.label(nd)
		}
		a.movK(r1, 0)
		a.ja(fmt.Sprintf("lookup%d", fam))
		a.label(ic)
		a.jK(bpfJLT, r5, 2, "malformed")
		a.movX(r2, r9)
		a.addK(r2, 2)
		a.jX(bpfJGT, r2, r8, "malformed")
		a.ldx(bpfB, r2, r9, 0)
		a.lshK(r2, 8)
		a.ldx(bpfB, r3, r9, 1)
		a.orX(r2, r3)
		a.stx(bpfDW, rFP, xsICMP, r2)
		a.movK(r1, 1)
		a.ja(fmt.Sprintf("lookup%d", fam))
	}

	// ---- IPv4
	a.label("v4")
	if t.Fams[0] == nil {
		a.ja("nolist")
	} else {
		zeroKeys()
		a.movX(r1, r7)
		a.addK(r1, 34)
		a.jX(bpfJGT, r1, r8, "malformed")
		a.ldx(bpfB, r1, r7, 14)
		a.movX(r2, r1)
		a.rshK(r2, 4)
		a.jK(bpfJNE, r2, 4, "malformed")
		a.andK(r1, 0xf)
		a.lshK(r1, 2) // header length
		a.jK(bpfJLT, r1, 20, "malformed")
		a.ldx(bpfH, r2, r7, 20) // flags, fragment offset
		a.be(r2, 16)
		a.andK(r2, 0x3fff)
		a.jK(bpfJNE, r2, 0, "fragment")
		a.ldx(bpfH, r5, r7, 16) // total length
		a.be(r5, 16)
		a.jX(bpfJLT, r5, r1, "malformed")
		a.subX(r5, r1) // payload length
		a.movX(r9, r7)
		a.addK(r9, 14)
		a.addX(r9, r1) // L4 header
		a.ldx(bpfW, r2, r7, 26)
		a.st(bpfW, rFP, xsSrcKey, 64)
		a.st(bpfW, rFP, xsSrcKey+4, 0)
		a.stx(bpfW, rFP, xsSrcKey+8, r2)
		a.ldx(bpfW, r2, r7, 30)
		a.st(bpfW, rFP, xsDstKey, 64)
		a.st(bpfW, rFP, xsDstKey+4, 1<<24)
		a.stx(bpfW, rFP, xsDstKey+8, r2)
		a.ldx(bpfB, r1, r7, 23)
		l4(0)
	}

	// ---- IPv6
	a.label("v6")
	if t.Fams[1] == nil {
		a.ja("nolist")
	} else {
		zeroKeys()
		a.movX(r1, r7)
		a.addK(r1, 54)
		a.jX(bpfJGT, r1, r8, "malformed")
		a.ldx(bpfB, r1, r7, 14)
		a.rshK(r1, 4)
		a.jK(bpfJNE, r1, 6, "malformed")
		a.ldx(bpfH, r5, r7, 18) // payload length
		a.be(r5, 16)
		a.ldx(bpfB, r1, r7, 20) // next header
		// extension headers, and protocols the kernel may parse past, go to nftables
		for _, h := range []int32{0, 43, 44, 50, 51, 59, 60, 135, 139, 140, 253, 254} {
			a.jK(bpfJEQ, r1, h, "exthdr")
		}
		a.movX(r9, r7)
		a.addK(r9, 54)
		a.st(bpfW, rFP, xsSrcKey, 160)
		a.st(bpfW, rFP, xsSrcKey+4, 2<<24)
		a.st(bpfW, rFP, xsDstKey, 160)
		a.st(bpfW, rFP, xsDstKey+4, 3<<24)
		for i := int16(0); i < 16; i += 8 {
			a.ldx(bpfDW, r2, r7, 22+i)
			a.stx(bpfDW, rFP, xsSrcKey+8+i, r2)
			a.ldx(bpfDW, r2, r7, 38+i)
			a.stx(bpfDW, rFP, xsDstKey+8+i, r2)
		}
		l4(1)
	}

	// ---- lookups and classification, per family; r1 is the packet kind:
	// 0 TCP/UDP, 1 ICMP, 2 other
	for f, fam := range t.Fams {
		if fam == nil {
			continue
		}
		a.label(fmt.Sprintf("lookup%d", f))
		a.movX(r9, r1) // kind
		lookup := func(mapFD int, keyOff int16, slot int) {
			a.ldMapFD(r1, mapFD)
			a.movX(r2, rFP)
			a.addK(r2, int32(keyOff))
			a.call(fnMapLookup)
			a.jK(bpfJEQ, r0, 0, "mapmiss")
			a.stx(bpfDW, rFP, xsP(slot), r0)
		}
		bmAt := func(base int, slot int) { // key already in xsKey as an offset from base
			a.ldx(bpfW, r1, rFP, xsKey)
			a.addK(r1, int32(base))
			a.stx(bpfW, rFP, xsKey, r1)
			lookup(s.bm, xsKey, slot)
		}
		ivAt := func(dim int, valOff int16, slot int) {
			a.ldx(bpfDW, r1, rFP, valOff)
			a.addK(r1, int32((f*3+dim)*65536))
			a.stx(bpfW, rFP, xsKey, r1)
			a.ldMapFD(r1, s.idx)
			a.movX(r2, rFP)
			a.addK(r2, xsKey)
			a.call(fnMapLookup)
			a.jK(bpfJEQ, r0, 0, "mapmiss")
			a.ldx(bpfW, r1, r0, 0)
			a.stx(bpfW, rFP, xsKey, r1)
			bmAt(fam.IvBase[dim], slot)
		}
		lookup(s.lpm, xsSrcKey, xpSrc)
		lookup(s.lpm, xsDstKey, xpDst)
		a.ldx(bpfDW, r1, rFP, xsProto)
		a.stx(bpfW, rFP, xsKey, r1)
		bmAt(fam.ProtoBase, xpProto)
		a.st(bpfW, rFP, xsKey, int32(fam.Permit))
		lookup(s.bm, xsKey, xpPermit)
		a.st(bpfW, rFP, xsKey, int32(fam.Defer))
		lookup(s.bm, xsKey, xpDefer)
		kindICMP, kindOther := fmt.Sprintf("icmp%d", f), fmt.Sprintf("other%d", f)
		a.jK(bpfJEQ, r9, 1, kindICMP)
		a.jK(bpfJEQ, r9, 2, kindOther)
		ivAt(0, xsSPort, xpSPort)
		ivAt(1, xsDPort, xpDPort)
		and := func(kind string, slots ...int) {
			a.label(kind)
			regs := []bpfReg{r1, r2, r3, r4, r5}
			for i, sl := range slots {
				a.ldx(bpfDW, regs[i], rFP, xsP(sl))
			}
			for w := 0; w < t.W; w++ {
				off := int16(8 * w)
				a.ldx(bpfDW, r6, regs[0], off)
				for i := 1; i < len(slots); i++ {
					a.ldx(bpfDW, r7, regs[i], off)
					a.alu64X(bpfAND, r6, r7)
				}
				a.jK(bpfJNE, r6, 0, fmt.Sprintf("%s_w%d", kind, w))
			}
			a.movK(r9, int32(fam.CntBase+len(fam.Prog.Rules)))
			a.ja("implicit")
			for w := 0; w < t.W; w++ {
				a.label(fmt.Sprintf("%s_w%d", kind, w))
				a.movK(r8, int32(w))
				a.ja(fmt.Sprintf("found%d", f))
			}
		}
		and(fmt.Sprintf("tcpudp%d", f), xpSrc, xpDst, xpProto, xpSPort, xpDPort)
		a.label(kindICMP)
		ivAt(2, xsICMP, xpICMP)
		and(fmt.Sprintf("icmpand%d", f), xpSrc, xpDst, xpProto, xpICMP)
		and(kindOther, xpSrc, xpDst, xpProto)

		// r6: the word with matches, r8: its index
		a.label(fmt.Sprintf("found%d", f))
		a.movK(r7, 0)
		a.subX(r7, r6)
		a.alu64X(bpfAND, r7, r6) // lowest set bit
		a.subK(r7, 1)            // the bits below it
		popcount(a, r7, r1)      // r7: bit number
		a.movX(r9, r8)
		a.lshK(r9, 6)
		a.addX(r9, r7) // rule index
		a.andK(r8, int32(t.W-1))
		a.lshK(r8, 3) // byte offset of the word
		for _, act := range []struct {
			slot  int
			label string
		}{{xpPermit, "permit"}, {xpDefer, "deferrule"}} {
			a.ldx(bpfDW, r1, rFP, xsP(act.slot))
			a.addX(r1, r8)
			a.ldx(bpfDW, r2, r1, 0)
			a.alu64X(bpfRSH, r2, r7)
			a.andK(r2, 1)
			a.jK(bpfJNE, r2, 0, fmt.Sprintf("%s%d", act.label, f))
		}
		a.addK(r9, int32(fam.CntBase))
		a.ja("deny")
		for _, l := range []string{"permit", "deferrule"} {
			a.label(fmt.Sprintf("%s%d", l, f))
			a.addK(r9, int32(fam.CntBase))
			a.ja(l)
		}
	}

	// count the rule in r9 (a counter index) and its bytes
	count := func() {
		a.stx(bpfW, rFP, xsKey, r9)
		a.ldMapFD(r1, s.cnt)
		a.movX(r2, rFP)
		a.addK(r2, xsKey)
		a.call(fnMapLookup)
		skip := a.unique("nocnt")
		a.jK(bpfJEQ, r0, 0, skip)
		a.ldx(bpfDW, r1, r0, 0)
		a.addK(r1, 1)
		a.stx(bpfDW, r0, 0, r1)
		a.ldx(bpfDW, r1, r0, 8)
		a.ldx(bpfDW, r2, rFP, xsLen)
		a.addX(r1, r2)
		a.stx(bpfDW, r0, 8, r1)
		a.label(skip)
	}
	dropBytes := func() {
		a.st(bpfW, rFP, xsKey, xdpStatDropBytes)
		a.ldMapFD(r1, s.stats)
		a.movX(r2, rFP)
		a.addK(r2, xsKey)
		a.call(fnMapLookup)
		skip := a.unique("nob")
		a.jK(bpfJEQ, r0, 0, skip)
		a.ldx(bpfDW, r1, r0, 0)
		a.ldx(bpfDW, r2, rFP, xsLen)
		a.addX(r1, r2)
		a.stx(bpfDW, r0, 0, r1)
		a.label(skip)
	}
	if t.Fams[0] != nil || t.Fams[1] != nil {
		a.label("permit")
		count()
		a.ja("o_permit")
		a.label("deferrule")
		count()
		a.ja("o_deferrule")
		a.label("deny")
		count()
		dropBytes()
		a.ja("o_deny")
		a.label("implicit")
		count()
		dropBytes()
		a.ja("o_implicit")
		outcome("o_permit", xdpStatPermit, xdpPass)
		outcome("o_deferrule", xdpStatDeferRule, xdpPass)
		outcome("o_deny", xdpStatDeny, xdpDrop)
		outcome("o_implicit", xdpStatImplicit, xdpDrop)
		outcome("fragment", xdpStatFragment, xdpPass)
		outcome("exthdr", xdpStatExtHdr, xdpPass)
		outcome("malformed", xdpStatMalformed, xdpPass)
		outcome("mapmiss", xdpStatMapMiss, xdpPass)
	}
	if t.Fams[0] != nil {
		outcome("dhcp", xdpStatDHCP, xdpPass)
	}
	outcome("vlan", xdpStatVLAN, xdpPass)
	outcome("notip", xdpStatNotIP, xdpPass)
	outcome("nolist", xdpStatNoList, xdpPass)
	a.prune()
	return a
}

// popcount sets x to the number of its bits set, branch-free (so the verifier
// sees one path), using tmp.
func popcount(a *bpfAsm, x, tmp bpfReg) {
	m := func(reg bpfReg, v uint64) { a.ldImm64(reg, v) }
	// x - ((x >> 1) & 0x55..)
	a.movX(tmp, x)
	a.rshK(tmp, 1)
	m(r2, 0x5555555555555555)
	a.alu64X(bpfAND, tmp, r2)
	a.subX(x, tmp)
	// (x & 0x33..) + ((x >> 2) & 0x33..)
	m(r2, 0x3333333333333333)
	a.movX(tmp, x)
	a.rshK(tmp, 2)
	a.alu64X(bpfAND, tmp, r2)
	a.alu64X(bpfAND, x, r2)
	a.addX(x, tmp)
	// (x + (x >> 4)) & 0x0f..
	a.movX(tmp, x)
	a.rshK(tmp, 4)
	a.addX(x, tmp)
	m(r2, 0x0f0f0f0f0f0f0f0f)
	a.alu64X(bpfAND, x, r2)
	// (x * 0x01..) >> 56
	m(r2, 0x0101010101010101)
	a.alu64X(bpfMUL, x, r2)
	a.rshK(x, 56)
}
