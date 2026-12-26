package main

// The DF bit of L2TPv3 (`ip pmtu`, `ip dfbit set`). The kernel's L2TP never sets it, and
// has no option for it. The rule of l2tpNFT does it on kernels before 7.3; from there on
// nftables refuses to write that field of the IPv4 header, silently: the rule simply
// does not match any more. This small tc program does it on every kernel, on the egress
// of the devices that lead to the peers. It leaves fragments alone: a packet that this
// router fragments to the path's MTU must reach the peer whatever happens on the way.
//
// What the program cannot see are packets that leave the router inside of something else
// (MPLS, a policy of IPsec): on such a path only the rule helps, on the older kernels.

import (
	"encoding/binary"
	"slices"
)

const (
	ipprotoL2TP = 115

	l2tpDFName   = "bgpr_l2tp_df"
	l2tpDFPrio   = 0xe000 // tcprog.go has the order
	l2tpDFKeyLen = 8
)

// l2tpDFKey is an outer header's source and destination.
func l2tpDFKey(p l2tpPath) []byte {
	l, r := p.Local.As4(), p.Remote.As4()
	return append(l[:], r[:]...)
}

// l2tpDFProgram sets DF in unfragmented packets of protocol 115 whose addresses are in
// the map. l3 is where the IPv4 header starts.
func l2tpDFProgram(fd int, l3 int16) *bpfAsm {
	const hdr, df = -24, -28 // the stack
	a := newBPFAsm()
	a.movX(r6, r1)
	a.movK(r2, int32(l3))
	a.movX(r3, rFP)
	a.addK(r3, hdr)
	a.movK(r4, 20)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfB, r2, rFP, hdr)
	a.rshK(r2, 4)
	a.jK(bpfJNE, r2, 4, "pass")
	a.ldx(bpfB, r2, rFP, hdr+9)
	a.jK(bpfJNE, r2, ipprotoL2TP, "pass")
	a.ldx(bpfH, r7, rFP, hdr+6)
	a.movX(r2, r7)
	a.andK(r2, int32(htons16(0x7fff))) // DF, MF and the offset
	a.jK(bpfJNE, r2, 0, "pass")
	a.ldMapFD(r1, fd)
	a.movX(r2, rFP)
	a.addK(r2, hdr+12)
	a.call(fnMapLookup)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r1, r6)
	a.movK(r2, int32(l3)+10)
	a.movX(r3, r7)
	a.movX(r4, r7)
	a.orK(r4, int32(htons16(0x4000)))
	a.stx(bpfH, rFP, df, r4)
	a.movK(r5, 2)
	a.call(fnL3CsumReplace)
	a.jK(bpfJNE, r0, 0, "pass")
	a.movX(r1, r6)
	a.movK(r2, int32(l3)+6)
	a.movX(r3, rFP)
	a.addK(r3, df)
	a.movK(r4, 2)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// routeOIFs lists the devices of a route message (RTM_NEWROUTE), all of a multipath
// route's.
func routeOIFs(b []byte) []int {
	if len(b) < 12 {
		return nil
	}
	var out []int
	add := func(v []byte) {
		if i := int(binary.NativeEndian.Uint32(v)); i > 0 && !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	at := parseAttrs(b[12:])
	if v := at[rtaOIFAttr]; len(v) == 4 {
		add(v)
	}
	for nh := at[rtaMultipath]; len(nh) >= 8; { // struct rtnexthop: len, flags, hops, ifindex
		n := int(binary.NativeEndian.Uint16(nh))
		add(nh[4:8])
		if n < 8 || (n+3)&^3 >= len(nh) {
			break
		}
		nh = nh[(n+3)&^3:]
	}
	return out
}
