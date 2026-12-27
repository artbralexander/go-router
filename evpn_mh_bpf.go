package main

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// The filter on the access ports of an Ethernet segment (tc egress, bgpr_evpn_mh). Of
// the frames that came through a VXLAN tunnel it drops:
//
//   - broadcast, multicast and unknown unicast from a VTEP that shares the segment.
//     That VTEP has sent them to the segment itself (local bias, RFC 8365 section
//     8.3.1), or they came from it;
//   - broadcast, multicast and unknown unicast from any VTEP, if this one is not the
//     designated forwarder, or was it when its daemon died (evpn_lease.go).
//
// Of the frames that did not, it drops broadcast and multicast for as long as the port is
// muted (evpnMH.muted): the VTEPs that share the segment still serve it in this one's place.
//
// A VXLAN frame does not say that it was flooded, nor, once the tunnel header is gone,
// who sent it. "Unknown" is therefore every unicast MAC the control plane has not put
// behind the port: such a frame can only have been flooded, because no VTEP was told of
// the MAC. The sender is in the packet mark: an nftables map sets it from the outer
// source address before the kernel takes the tunnel header off (evpnMHRules).
//
// Maps (hash):
//
//	ports  ifindex -> mhPortValue
//	peers  ifindex, mark -> 1: the VTEP with this mark shares the port's segment
//	known  ifindex, MAC -> 1
//
// The generator is portable; the tests run the program in the interpreter.

const (
	mhProgName = "bgpr_evpn_mh"
	mhTCPrio   = 7

	mhPortVXLAN   = 0
	mhPortDF      = 4
	mhPortNotDF   = 8 // counters
	mhPortHorizon = 16
	mhPortMute    = 24 // until when, on the kernel's monotonic clock
	mhPortLen     = 32

	mhPeerKeyLen  = 8
	mhKnownKeyLen = 12
)

func mhPortValue(vxlan uint32, df bool, mute uint64) []byte {
	b := make([]byte, mhPortLen)
	binary.NativeEndian.PutUint32(b[mhPortVXLAN:], vxlan)
	if df {
		b[mhPortDF] = 1
	}
	binary.NativeEndian.PutUint64(b[mhPortMute:], mute)
	return b
}

func mhPeerKey(ifindex, mark uint32) []byte {
	return binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, ifindex), mark)
}

func mhKnownKey(ifindex uint32, mac []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, ifindex)
	b = append(b, mac[:6]...)
	return append(b, 0, 0)
}

func mhFilterProgram(ports, peers, known, lease, progs int) *bpfAsm {
	a := newBPFAsm()
	const (
		keyPeer  = -8  // ifindex, mark
		keyKnown = -24 // ifindex, MAC, two zero octets
	)
	lookup := func(fd int, key int32) {
		a.ldMapFD(r1, fd)
		a.movX(r2, rFP)
		a.addK(r2, key)
		a.call(fnMapLookup)
	}
	drop := func(counter int16) {
		a.movK(r1, 1)
		a.xadd(r9, counter, r1)
		a.movK(r0, tcActShot)
		a.exit()
	}
	a.movX(r6, r1)
	a.ldx(bpfW, r7, r6, 40) // ifindex
	a.stx(bpfW, rFP, keyPeer, r7)
	lookup(ports, keyPeer)
	a.jK(bpfJEQ, r0, 0, "pass")
	a.movX(r9, r0)
	a.ldx(bpfW, r1, r6, 36) // ingress_ifindex: 0 for frames of this router
	a.ldx(bpfW, r2, r9, mhPortVXLAN)
	a.jX(bpfJEQ, r1, r2, "tunnel")

	// Local bias: what comes from here goes to the segment, unless the port is muted.
	a.ldx(bpfDW, r8, r9, mhPortMute)
	a.jK(bpfJEQ, r8, 0, "pass")
	a.call(fnKtimeGetNS)
	a.jX(bpfJGE, r0, r8, "pass")
	a.st(bpfW, rFP, keyKnown+4, 0)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, keyKnown+4)
	a.movK(r4, 3)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfB, r1, rFP, keyKnown+4)
	a.jK(bpfJEQ, r1, 1, "group")
	a.jK(bpfJSET, r1, 1, "muted")
	a.ja("pass")
	a.label("group") // 01:00:5e is IPv4 multicast; the others are for the neighbor on the link
	a.ldx(bpfB, r1, rFP, keyKnown+6)
	a.jK(bpfJNE, r1, 0x5e, "pass")
	a.label("muted")
	drop(mhPortHorizon)

	a.label("tunnel")
	a.st(bpfW, rFP, keyKnown+4, 0)
	a.st(bpfW, rFP, keyKnown+8, 0)
	a.stx(bpfW, rFP, keyKnown, r7)
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, keyKnown+4)
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	a.ldx(bpfB, r1, rFP, keyKnown+4)
	a.jK(bpfJSET, r1, 1, "flooded")
	lookup(known, keyKnown)
	a.jK(bpfJNE, r0, 0, "pass")

	a.label("flooded")
	a.stx(bpfW, rFP, keyPeer, r7)
	a.ldx(bpfW, r1, r6, 8) // mark
	a.stx(bpfW, rFP, keyPeer+4, r1)
	lookup(peers, keyPeer)
	a.jK(bpfJEQ, r0, 0, "notpeer")
	drop(mhPortHorizon)
	a.label("notpeer")
	a.ldx(bpfW, r1, r9, mhPortDF)
	a.jK(bpfJEQ, r1, 0, "notdf")
	evGate(a, lease, progs) // the role ends with the daemon (evpn_lease.go)
	a.label("notdf")
	drop(mhPortNotDF)
	a.label("pass")
	a.movK(r0, tcActUnspec) // the port's other classifiers come next (tcprog.go)
	a.exit()
	return a
}

const mhNFTTable = "bgprouter_evpnmh" // family ip or ip6, the underlay's

// mhRules is the nftables script that marks VXLAN packets with the VTEP they came
// from. The mark replaces what the outer packet had: it has reached this router, so
// nothing looks at that any more. Without peers the table goes.
func mhRules(peers map[netip.Addr]uint32) string {
	var b strings.Builder
	for _, fam := range []string{"ip", "ip6"} {
		fmt.Fprintf(&b, "table %s %s {}\ndelete table %s %s\n", fam, mhNFTTable, fam, mhNFTTable)
	}
	if len(peers) == 0 {
		return b.String()
	}
	var el []string
	fam, typ := "ip", "ipv4_addr"
	for _, a := range slices.SortedFunc(maps.Keys(peers), netip.Addr.Compare) {
		el = append(el, fmt.Sprintf("%s : 0x%x", a, peers[a]))
		if a.Is6() { // the others have the family of this VTEP
			fam, typ = "ip6", "ipv6_addr"
		}
	}
	fmt.Fprintf(&b, "table %s %s {\n\tmap vteps {\n\t\ttype %s : mark\n\t\telements = { %s }\n\t}\n", fam, mhNFTTable, typ, strings.Join(el, ", "))
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority -300; policy accept;\n\t\tudp dport 4789 meta mark set %s saddr map @vteps\n\t}\n}\n", fam)
	return b.String()
}
