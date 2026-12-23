package main

// A second MAC address on an interface. HSRP answers for the virtual address with a
// virtual MAC, as every IOS router does. A macvlan device would take the hosts'
// packets away from the interface, and with them its access lists, zones, NAT and
// policies. So the frames stay on the interface: the packet socket adds the MAC to the
// device's receive filter, and a small tc classifier on ingress marks frames for it as
// addressed to this host (the kernel drops them otherwise). The same program drops ARP
// requests and neighbour solicitations for the virtual addresses, which the kernel would
// answer with the interface's own MAC: the group answers them itself (it reads the
// packets before tc does).

import (
	"encoding/binary"
	"net/netip"
)

const (
	vmacTCPrio   = 0x0010 // before every other classifier: their verdict may end the walk
	vmacProgName = "bgprouter_vmac"

	fnSkbChangeType = 32
)

// vmacProgram is the classifier for one group: mac and its virtual addresses.
func vmacProgram(mac []byte, vips []netip.Addr) *bpfAsm {
	a := newBPFAsm()
	// (skb, offset, stack buffer, length): "next" when the packet is shorter
	load := func(off int32, buf int16, n int32) {
		a.movX(r1, r6)
		a.movK(r2, off)
		a.movX(r3, rFP)
		a.addK(r3, int32(buf))
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
	}
	// as the program loads them: words in the machine's byte order
	word := func(b []byte) int32 { return int32(binary.NativeEndian.Uint32(b)) }
	half := func(b []byte) int32 { return int32(binary.NativeEndian.Uint16(b)) }
	jne32 := func(b []byte, to string) { // r2 holds the loaded word
		a.mov32K(r3, word(b))
		a.jX(bpfJNE, r2, r3, to)
	}

	a.movX(r6, r1)
	a.ldx(bpfW, r2, r6, 20) // vlan_present: a frame of a subinterface comes back on that
	a.jK(bpfJNE, r2, 0, "next")
	load(0, -16, 14)
	a.jK(bpfJNE, r0, 0, "next")
	a.ldx(bpfH, r7, rFP, -4) // EtherType

	a.jK(bpfJNE, r7, half([]byte{0x08, 0x06}), "not-arp")
	load(14, -48, 28)
	a.jK(bpfJNE, r0, 0, "mac")
	a.ldx(bpfH, r2, rFP, -48+6) // operation: request
	a.jK(bpfJNE, r2, half([]byte{0, 1}), "mac")
	a.ldx(bpfW, r2, rFP, -48+24) // target address
	for _, v := range vips {
		if v.Is4() {
			a.mov32K(r3, word(v.AsSlice()))
			a.jX(bpfJEQ, r2, r3, "drop")
		}
	}
	a.ja("mac")

	a.label("not-arp")
	a.jK(bpfJNE, r7, half([]byte{0x86, 0xdd}), "mac")
	load(20, -48, 1) // next header: ICMPv6
	a.jK(bpfJNE, r0, 0, "mac")
	a.ldx(bpfB, r2, rFP, -48)
	a.jK(bpfJNE, r2, 58, "mac")
	load(54, -48, 24)
	a.jK(bpfJNE, r0, 0, "mac")
	a.ldx(bpfB, r2, rFP, -48)
	a.jK(bpfJNE, r2, 135, "mac") // neighbour solicitation
	for _, v := range vips {
		if !v.Is6() {
			continue
		}
		no, b := a.unique("vip"), v.AsSlice()
		for i := 0; i < 16; i += 4 {
			a.ldx(bpfW, r2, rFP, int16(-48+8+i))
			jne32(b[i:], no)
		}
		a.ja("drop")
		a.label(no)
	}

	a.label("mac")
	a.ldx(bpfW, r2, rFP, -16)
	jne32(mac, "next")
	a.ldx(bpfH, r2, rFP, -12)
	a.jK(bpfJNE, r2, half(mac[4:]), "next")
	a.movX(r1, r6)
	a.movK(r2, 0) // PACKET_HOST
	a.call(fnSkbChangeType)
	a.label("next")
	a.movK(r0, tcActUnspec)
	a.exit()
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

// arpAnswer is the reply to an ARP request for one of vips, from mac: the frame's
// destination and payload.
func arpAnswer(frame []byte, vips []netip.Addr, mac []byte) (dst, payload []byte, ok bool) {
	if len(frame) < 42 || binary.BigEndian.Uint16(frame[12:]) != 0x806 {
		return nil, nil, false
	}
	p := frame[14:42]
	if [8]byte(p[:8]) != [8]byte{0, 1, 8, 0, 6, 4, 0, 1} {
		return nil, nil, false
	}
	target := netip.AddrFrom4([4]byte(p[24:28]))
	for _, v := range vips {
		if v != target {
			continue
		}
		b := make([]byte, 28)
		copy(b, []byte{0, 1, 8, 0, 6, 4, 0, 2})
		copy(b[8:], mac)
		copy(b[14:], p[24:28])
		copy(b[18:], p[8:18]) // to the sender
		return p[8:14], b, true
	}
	return nil, nil, false
}

// ndAnswer is the neighbour advertisement that answers a solicitation for one of vips.
func ndAnswer(frame []byte, vips []netip.Addr, mac []byte) (dst, payload []byte, ok bool) {
	if len(frame) < 78 || binary.BigEndian.Uint16(frame[12:]) != 0x86dd || frame[20] != 58 || frame[21] != 255 || frame[54] != 135 {
		return nil, nil, false
	}
	target := netip.AddrFrom16([16]byte(frame[62:78]))
	for _, v := range vips {
		if v != target {
			continue
		}
		src := netip.AddrFrom16([16]byte(frame[22:38]))
		b := make([]byte, 32)
		b[0], b[4] = 136, 0xe0 // router, solicited, override
		copy(b[8:], target.AsSlice())
		b[24], b[25] = 2, 1
		copy(b[26:], mac)
		if src.IsUnspecified() { // duplicate address detection: tell every node
			b[4] = 0xa0
			return []byte{0x33, 0x33, 0, 0, 0, 1}, vrrp6Packet(target, netip.MustParseAddr("ff02::1"), 58, b, 2), true
		}
		return frame[6:12], vrrp6Packet(target, src, 58, b, 2), true
	}
	return nil, nil, false
}
