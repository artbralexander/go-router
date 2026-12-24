package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// What the listener on the access ports reads: which address a host says it has, from its
// ARP, neighbor discovery and RARP messages.

type arpHeard struct {
	IP     netip.Addr // invalid for a RARP: only the MAC has news (a hypervisor moved it)
	MAC    net.HardwareAddr
	Router bool
}

// arpFilter is the socket filter (classic BPF) for the messages parseARP reads.
func arpFilter() [][4]uint32 {
	const ldh, ldb, jeq, jge, jgt, ret = 0x28, 0x30, 0x15, 0x35, 0x25, 0x06
	return [][4]uint32{
		{ldh, 0, 0, 12},
		{jeq, 8, 0, 0x0806},
		{jeq, 7, 0, 0x8035}, // RARP
		{jeq, 0, 5, 0x86dd},
		{ldb, 0, 0, 20},
		{jeq, 0, 3, 58}, // ICMPv6
		{ldb, 0, 0, 54},
		{jge, 0, 1, 135}, // neighbor solicitation and advertisement
		{jgt, 0, 1, 136},
		{ret, 0, 0, 0},
		{ret, 0, 0, 512},
	}
}

// parseARP reads an Ethernet frame. ok is false for one that says nothing about its
// sender: probes for duplicates, whose sender does not have the address yet, and anything
// malformed.
func parseARP(b []byte) (h arpHeard, ok bool) {
	if len(b) < 14 {
		return h, false
	}
	src := net.HardwareAddr(bytes.Clone(b[6:12]))
	host := func(a netip.Addr, m net.HardwareAddr) bool {
		h.IP, h.MAC = a, m
		return m[0]&1 == 0 && !bytes.Equal(m, zeroHW) && a.IsValid() && !a.IsUnspecified() && !a.IsMulticast()
	}
	switch typ, p := binary.BigEndian.Uint16(b[12:]), b[14:]; typ {
	case 0x8035:
		h.MAC = src
		return h, src[0]&1 == 0
	case 0x0806:
		if len(p) < 28 || !bytes.Equal(p[:6], []byte{0, 1, 8, 0, 6, 4}) {
			return h, false
		}
		if op := binary.BigEndian.Uint16(p[6:]); op != 1 && op != 2 {
			return h, false
		}
		return h, host(addr4(p[14:18]), net.HardwareAddr(bytes.Clone(p[8:14])))
	case 0x86dd:
		// RFC 4861 section 7.1: hop limit 255, or it came through a router
		if len(p) < 40+24 || p[0]>>4 != 6 || p[6] != 58 || p[7] != 255 || p[41] != 0 {
			return h, false
		}
		n := int(binary.BigEndian.Uint16(p[4:]))
		if n < 24 || n > len(p)-40 {
			return h, false
		}
		from, icmp := netip.AddrFrom16([16]byte(p[8:24])), p[40:40+n]
		target := netip.AddrFrom16([16]byte(icmp[8:24]))
		// the link-layer address option says who answers for the address; without one the
		// frame's sender does
		lladdr := func(typ byte) net.HardwareAddr {
			for o := icmp[24:]; len(o) >= 8 && o[1] != 0 && len(o) >= int(o[1])*8; o = o[int(o[1])*8:] {
				if o[0] == typ && o[1] == 1 {
					return net.HardwareAddr(bytes.Clone(o[2:8]))
				}
			}
			return src
		}
		switch icmp[0] {
		case 135:
			return h, host(from, lladdr(1)) // from "::" it is duplicate address detection
		case 136:
			h.Router = icmp[4]&0x80 != 0
			return h, host(target, lladdr(2))
		}
	}
	return h, false
}

var zeroHW = make(net.HardwareAddr, 6)

// The filter that keeps an anycast gateway to its VTEP (tc, ingress and egress of the
// VNI's VXLAN device, bgpr_evpn_gw). It drops:
//
//   - ARP and neighbor discovery messages that ask for a gateway address or answer for
//     it: every VTEP has the gateway, and a host must hear its own only once;
//   - router advertisements sent from the gateway MAC, for the same reason;
//   - packets for the gateway MAC: a VTEP routes for its own hosts, and a bridge that does
//     not know the MAC as its own (FRR's with VLANs) floods what it also routes.
//
// The gateways' questions about hosts pass: a silent host may be on any VTEP.

const (
	gwProgName = "bgpr_evpn_gw"
	gwTCPrio   = 8
	gwMaxAddrs = 128 // per VNI; the program must not become too long to jump across
)

func gwFilterProgram(mac net.HardwareAddr, addrs []netip.Addr) (*bpfAsm, error) {
	if len(mac) != 6 || len(addrs) > gwMaxAddrs {
		return nil, fmt.Errorf("a gateway MAC and at most %d addresses are possible, not %q and %d", gwMaxAddrs, mac, len(addrs))
	}
	a := newBPFAsm()
	const (
		buf = -80 // the frame from its source address on: offset 6
		at  = buf - 6
		dst = buf - 8 // the destination address, on its own
	)
	load := func(n int32) {
		a.movX(r1, r6)
		a.movK(r2, 6)
		a.movX(r3, rFP)
		a.addK(r3, buf)
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, "pass")
	}
	b16 := func(v uint16) int32 { return int32(binary.NativeEndian.Uint16([]byte{byte(v >> 8), byte(v)})) }
	// unless goes to a label if the octets at off are not want. In halves: the stack is
	// read aligned, and the addresses of an ARP message are not on a word's boundary.
	unless := func(off int16, want []byte, to string) {
		for i := 0; i < len(want); i += 2 {
			a.ldx(bpfH, r1, rFP, at+off+int16(i))
			a.jK(bpfJNE, r1, int32(binary.NativeEndian.Uint16(want[i:])), to)
		}
	}
	a.movX(r6, r1)
	load(42 - 6)
	a.ldx(bpfH, r7, rFP, at+12)
	a.jK(bpfJEQ, r7, b16(0x86dd), "v6")
	a.jK(bpfJEQ, r7, b16(0x0800), "routed")
	a.jK(bpfJNE, r7, b16(0x0806), "pass")
	a.ldx(bpfH, r8, rFP, at+20) // operation
	for _, x := range addrs {
		if !x.Is4() {
			continue
		}
		reply, next := a.unique("arp"), a.unique("arp")
		unless(38, x.AsSlice(), reply)
		a.ja("drop") // about the gateway
		a.label(reply)
		a.jK(bpfJNE, r8, b16(2), next)
		unless(28, x.AsSlice(), next)
		a.ja("drop") // the answer of a gateway
		a.label(next)
	}
	a.ja("pass")

	a.label("v6")
	a.ldx(bpfB, r7, rFP, at+20)
	a.jK(bpfJNE, r7, 58, "routed")
	load(78 - 6)
	a.ldx(bpfB, r7, rFP, at+54)
	a.jK(bpfJEQ, r7, 134, "ra")
	a.jK(bpfJEQ, r7, 135, "nd")
	a.jK(bpfJNE, r7, 136, "routed")
	a.label("nd")
	for _, x := range addrs {
		if !x.Is6() {
			continue
		}
		next := a.unique("nd")
		unless(62, x.AsSlice(), next)
		a.ja("drop")
		a.label(next)
	}
	a.ja("pass")
	a.label("ra")
	unless(6, mac, "pass")
	a.ja("drop")

	a.label("routed")
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, dst)
	a.movK(r4, 6)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, "pass")
	unless(dst-at, mac, "pass")
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec) // others follow: bgpr_ev_src marks the segment a frame came from
	a.exit()
	return a, nil
}
