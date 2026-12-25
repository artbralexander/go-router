package main

// The eBPF programs of a group member (docs/getvpn.md, "The data path").
//
// Linux finds an IPsec SA by the exact destination of the ESP packet, and its tunnel mode
// has one pair of outer addresses. A group SA has neither: the outer addresses are those of
// each packet, which is the point of it. So the kernel encrypts between two addresses of
// its own (gkmDevice.Out, In), and three classifiers put the packets' addresses back:
//
//	gkm_tx   egress of the outside interface: decides by the policy. What is to be
//	         encrypted notes its addresses and frame header in a slot and is received
//	         again on the group device, where the kernel's IPsec policy takes it
//	gkm_enc  egress of the group device: ESP gets the addresses of its slot and leaves
//	         by the outside interface. Anything that is not ESP is dropped
//	gkm_rx   ingress of the outside interface: ESP of a group SA goes to the address
//	         the kernel has the SA under, and its own addresses to a slot. What comes out
//	         of the SA is seen here again: it must have the addresses it had outside, and
//	         the policy must cover it. What should have been encrypted and was not is dropped
//
// Packets are fragmented before encryption, not after: ESP in fragments costs every
// receiver the reassembly, and later fragments have no SPI. A packet that may be fragmented
// and is too large goes through the group device twice, first in clear, over a route with
// the MTU that ESP leaves; gkm_enc sends its fragments back for the encryption. One that
// must not be fragmented gets the kernel's ICMP "too big", as from any tunnel.

import (
	"encoding/binary"
	"net/netip"
)

const (
	fnGetCPU       = 8
	fnGetXfrmState = 66

	gkmMark     = 0x47000000 // of packets in the group device: device number, slot
	gkmMarkFrag = 0x46000000 // the same, to be fragmented first
	gkmSlots    = 65536      // 1024 for each of 64 CPUs
	gkmReqid    = 0x47000000

	// the last but MACsec to see a clear packet on its way out, the first behind MACsec and
	// port access control on its way in: the others see what is not encrypted
	gkmTxPrio  = 0xf180
	gkmRxPrio  = 6
	gkmEncPrio = 1
)

// maps
const (
	gkmMapSlots = iota
	gkmMapCursor
	gkmMapInSlots
	gkmMapSA
	gkmMapStats
	gkmMapCount
)

var gkmMaps = [gkmMapCount]guardMapDef{
	gkmMapSlots:   {"gkm_slots", 2, 4, 32, gkmSlots, 0},
	gkmMapCursor:  {"gkm_cursor", 2, 4, 8, 128, 0}, // per CPU: 64 for each kind of slots
	gkmMapInSlots: {"gkm_inslots", 2, 4, 8, gkmSlots, 0},
	gkmMapSA:      {"gkm_sas", 1, 8, 4, 4096, 0},
	gkmMapStats:   {"gkm_stats", 2, 4, 8, 256 * gkmStatCount, 0},
}

// counters of a device
const (
	gkmStatEncrypt    = iota // given to IPsec
	gkmStatDecrypt           // came out of IPsec
	gkmStatNoKey             // dropped on the way out: protected, and there is no key
	gkmStatPolicy            // dropped on the way out by the policy, or before there is one
	gkmStatMulticast         // dropped on the way out: protected multicast
	gkmStatClearIn           // dropped on the way in: should have been encrypted
	gkmStatUnknownSPI        // ESP on the way in between protected addresses, unknown SPI
	gkmStatSelectorIn        // came out of IPsec, but the policy does not cover it
	gkmStatOuter             // came out of IPsec with other addresses than the ESP packet had
	gkmStatNotESP            // clear packets that got as far as the end of the group device
	gkmStatCount
)

type gkmAct uint8

const (
	gkmPass gkmAct = iota
	gkmDrop
	gkmEncrypt
)

// gkmItem is a step of an interface's policy; the first that matches decides. The box is
// written for packets that leave; those that arrive are compared the other way around.
type gkmItem struct {
	Box   cmapBox
	Act   gkmAct
	Local bool // only packets from and to the router itself
}

// gkmDevice is what the programs of one outside interface need.
type gkmDevice struct {
	N             int // 0-255: in the marks, the counters and the SA map
	Outside, Dev  int // interface indexes
	DevMAC        [6]byte
	Out, In       netip.Addr // the kernel's pair: from In (local) to Out
	Items         []gkmItem
	Default       gkmAct
	NoKey         gkmAct       // what happens to protected packets without a key
	Own           []netip.Addr // the router's addresses on the interface
	AcceptClearIn bool         // fail-open without a key
	MTU           int          // of clear packets
}

func gkmSAKey(n int, spi uint32) []byte {
	k := make([]byte, 8)
	binary.BigEndian.PutUint32(k, spi)
	k[4] = byte(n)
	return k
}

func gkmStatKey(n, stat int) []byte {
	return binary.LittleEndian.AppendUint32(nil, uint32(n*gkmStatCount+stat))
}

const ( // stack
	gkFrag  = -4
	gkSlot  = -8
	gkKey   = -16
	gkPorts = -20
	gkIP    = -40 // 20 octets
	gkVal   = -80 // 32 octets: source, destination, priority, mark, frame header
	gkXfrm  = -112
)

type gkmAsm struct {
	*bpfAsm
	fds []int
	d   gkmDevice
}

func le32Addr(a netip.Addr) int32 { b := a.As4(); return le32(b[:]) }

// count adds to a counter of the device, and answers with a verdict.
func (a *gkmAsm) count(stat int) {
	skip := a.unique("nostat")
	a.st(bpfW, rFP, gkSlot, int32(a.d.N*gkmStatCount+stat))
	bpfLookup(a.bpfAsm, a.fds[gkmMapStats], gkSlot)
	a.jK(bpfJEQ, r0, 0, skip)
	bpfCount(a.bpfAsm, r0, 0, -1)
	a.label(skip)
}

func (a *gkmAsm) verdicts() {
	drop := func(label string, stat int) {
		a.label(label)
		a.count(stat)
		a.movK(r0, tcActShot)
		a.exit()
	}
	drop("nokey", gkmStatNoKey)
	drop("policy", gkmStatPolicy)
	drop("multicast", gkmStatMulticast)
	drop("clearin", gkmStatClearIn)
	drop("spi", gkmStatUnknownSPI)
	drop("selector", gkmStatSelectorIn)
	drop("outer", gkmStatOuter)
	drop("notesp", gkmStatNotESP)
	a.label("shot")
	a.movK(r0, tcActShot)
	a.exit()
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
}

// header reads the IP header: r7 source, r8 destination, r9 protocol, the ports and
// whether it is a later fragment on the stack. Other frames than IPv4 pass.
func (a *gkmAsm) header() {
	a.movX(r6, r1)
	// Frames of a VLAN belong to its subinterface, those with VLAN 0 to this interface. A
	// second tag behind VLAN 0 is taken off after this program: nobody sends that
	a.ldx(bpfW, r2, r6, skbProtocol)
	a.ldx(bpfW, r1, r6, skbVlanPresent)
	a.jK(bpfJEQ, r1, 0, "untagged")
	a.ldx(bpfW, r1, r6, skbVlanTCI)
	a.andK(r1, 0xfff)
	a.jK(bpfJNE, r1, 0, "pass")
	a.jK(bpfJEQ, r2, int32(htons16(0x8100)), "shot")
	a.jK(bpfJEQ, r2, int32(htons16(0x88a8)), "shot")
	a.label("untagged")
	a.jK(bpfJNE, r2, int32(htons16(0x0800)), "pass")
	a.loadBytes(14, gkIP, 20, "shot")
	a.ldx(bpfW, r7, rFP, gkIP+12)
	a.ldx(bpfW, r8, rFP, gkIP+16)
	a.ldx(bpfB, r9, rFP, gkIP+9)
	a.st(bpfW, rFP, gkPorts, 0)
	a.ldx(bpfH, r1, rFP, gkIP+6)
	a.be(r1, 16)
	a.andK(r1, 0x1fff)
	a.stx(bpfW, rFP, gkFrag, r1)
}

func (a *gkmAsm) loadBytes(off, stack, n int32, fail string) {
	a.movX(r1, r6)
	a.movK(r2, off)
	a.movX(r3, rFP)
	a.addK(r3, stack)
	a.movK(r4, n)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, fail)
}

func (a *gkmAsm) storeBytes(off, stack, n int32) {
	a.movX(r1, r6)
	a.movK(r2, off)
	a.movX(r3, rFP)
	a.addK(r3, stack)
	a.movK(r4, n)
	a.movK(r5, 0)
	a.call(fnSkbStoreBytes)
	a.jK(bpfJNE, r0, 0, "shot")
}

// slot takes the next of this CPU's slots: its number is in r7.
func (a *gkmAsm) slot(kind int32) {
	a.call(fnGetCPU)
	a.andK(r0, 63)
	a.movX(r7, r0)
	a.addK(r0, 64*kind)
	a.stx(bpfW, rFP, gkSlot, r0)
	bpfLookup(a.bpfAsm, a.fds[gkmMapCursor], gkSlot)
	a.jK(bpfJEQ, r0, 0, "shot")
	a.ldx(bpfDW, r1, r0, 0)
	a.movX(r2, r1)
	a.addK(r2, 1)
	a.stx(bpfDW, r0, 0, r2)
	a.andK(r1, 1023)
	a.lshK(r7, 10)
	a.orX(r7, r1)
	a.stx(bpfW, rFP, gkSlot, r7)
}

// again has the packet be received on the group device with the mark in r7. The device is
// one more router on its way, which must not show in the TTL. Uses r8.
func (a *gkmAsm) again() {
	ttl := a.unique("ttl")
	a.ldx(bpfB, r8, rFP, gkIP+8)
	a.jK(bpfJEQ, r8, 255, ttl)
	a.ldx(bpfH, r3, rFP, gkIP+8)
	a.addK(r8, 1)
	a.stx(bpfB, rFP, gkIP+8, r8)
	a.ldx(bpfH, r4, rFP, gkIP+8)
	a.movX(r1, r6)
	a.movK(r2, 14+10)
	a.movK(r5, 2)
	a.call(fnL3CsumReplace)
	a.jK(bpfJNE, r0, 0, "shot")
	a.storeBytes(14+8, gkIP+8, 1)
	a.label(ttl)
	mac := make([]byte, 8)
	copy(mac, a.d.DevMAC[:])
	a.st(bpfW, rFP, gkVal, le32(mac))
	a.st(bpfW, rFP, gkVal+4, le32(mac[4:]))
	a.storeBytes(0, gkVal, 6)
	a.stx(bpfW, r6, skbMark, r7)
	a.movK(r1, int32(a.d.Dev))
	a.movK(r2, bpfFIngress)
	a.call(fnRedirect)
	a.exit()
}

// l4 reads four octets behind the IP header to the stack: ports, or the SPI.
func (a *gkmAsm) l4(fail string) {
	a.ldx(bpfB, r2, rFP, gkIP)
	a.andK(r2, 15)
	a.lshK(r2, 2)
	a.addK(r2, 14)
	a.movX(r1, r6)
	a.movX(r3, rFP)
	a.addK(r3, gkPorts)
	a.movK(r4, 4)
	a.call(fnSkbLoadBytes)
	a.jK(bpfJNE, r0, 0, fail)
}

func (a *gkmAsm) ports() {
	no, yes := a.unique("noports"), a.unique("ports")
	a.jK(bpfJEQ, r9, protoTCP, yes)
	a.jK(bpfJEQ, r9, protoUDP, yes)
	a.ja(no)
	a.label(yes)
	a.ldx(bpfW, r1, rFP, gkFrag)
	a.jK(bpfJNE, r1, 0, no)
	a.l4("shot")
	a.label(no)
}

// key looks up an SA of this device; SPI 0 stands for "there is a key to encrypt with".
func (a *gkmAsm) key(spi bool) {
	if spi {
		a.ldx(bpfW, r1, rFP, gkPorts)
		a.stx(bpfW, rFP, gkKey, r1)
	} else {
		a.st(bpfW, rFP, gkKey, 0)
	}
	a.st(bpfW, rFP, gkKey+4, int32(a.d.N))
	bpfLookup(a.bpfAsm, a.fds[gkmMapSA], gkKey)
}

func (a *gkmAsm) prefix(r bpfReg, p netip.Prefix, no string) {
	if p.Bits() == 0 {
		return
	}
	a.movX(r1, r)
	if p.Bits() < 32 {
		a.and32K(r1, le32(binary.BigEndian.AppendUint32(nil, ^uint32(0)<<(32-p.Bits()))))
	}
	jmp32K(a.bpfAsm, bpfJNE, r1, le32Addr(p.Masked().Addr()), no)
}

func (a *gkmAsm) port(off int16, port uint16, no string) {
	if port != 0 {
		a.ldx(bpfH, r1, rFP, gkPorts+off)
		a.jK(bpfJNE, r1, int32(htons16(port)), no)
	}
}

// items compares the packet with the policy and jumps to a label for each action.
func (a *gkmAsm) items(in bool, to [3]string) {
	src, dst := r7, r8
	sport, dport := int16(0), int16(2)
	if in {
		src, dst, sport, dport = dst, src, dport, sport
	}
	for _, x := range a.d.Items {
		no, hit := a.unique("no"), a.unique("hit")
		b := x.Box
		switch {
		case x.Local && !in:
			a.ldx(bpfW, r1, r6, skbIngressIfindex)
			a.jK(bpfJNE, r1, 0, no)
		case x.Local: // to the router: its addresses, or multicast
			own := a.unique("own")
			for _, o := range a.d.Own {
				jmp32K(a.bpfAsm, bpfJEQ, r8, le32Addr(o), own)
			}
			a.movX(r1, r8)
			a.andK(r1, 0xff)
			a.jK(bpfJLT, r1, 224, no)
			a.label(own)
		}
		if b.Proto != 0 {
			a.jK(bpfJNE, r9, int32(b.Proto), no)
		}
		a.prefix(src, b.Local, no)
		a.prefix(dst, b.Remote, no)
		if b.ports() {
			// a later fragment has no ports: it is never let through for its ports, and
			// protected if some packet with its addresses is
			frag := no
			if x.Act != gkmPass {
				frag = hit
			}
			a.ldx(bpfW, r1, rFP, gkFrag)
			a.jK(bpfJNE, r1, 0, frag)
			a.port(sport, b.LPort, no)
			a.port(dport, b.RPort, no)
		}
		a.label(hit)
		a.ja(to[x.Act])
		a.label(no)
	}
	a.ja(to[a.d.Default])
}

// ownIKE lets the router's own key exchange through.
func (a *gkmAsm) ownIKE(addr bpfReg, port int16) {
	no, own := a.unique("noike"), a.unique("own")
	a.jK(bpfJNE, r9, protoUDP, no)
	a.ldx(bpfW, r1, rFP, gkFrag)
	a.jK(bpfJNE, r1, 0, no)
	for _, x := range a.d.Own {
		jmp32K(a.bpfAsm, bpfJEQ, addr, le32Addr(x), own)
	}
	a.ja(no)
	a.label(own)
	a.ldx(bpfH, r1, rFP, gkPorts+port)
	for _, p := range []uint16{gkmUDPPort, ikePort, ikeNATTPort} {
		a.jK(bpfJEQ, r1, int32(htons16(p)), "pass")
	}
	a.label(no)
}

func gkmTx(d gkmDevice, fds []int) *bpfAsm {
	a := &gkmAsm{newBPFAsm(), fds, d}
	a.header()
	own := a.unique("clear")
	a.jK(bpfJNE, r9, protoESP, own)
	a.ldx(bpfW, r1, r6, skbIngressIfindex)
	a.jK(bpfJEQ, r1, int32(d.Dev), "pass") // of gkm_enc
	a.label(own)
	a.ports()
	if d.Own != nil {
		a.ownIKE(r7, 0)
	}
	a.items(false, [3]string{"pass", "policy", "encrypt"})

	a.label("encrypt")
	a.key(false)
	noKey := "nokey"
	if d.NoKey == gkmPass {
		noKey = "pass"
	}
	a.jK(bpfJEQ, r0, 0, noKey)
	a.movX(r1, r8)
	a.andK(r1, 0xff)
	a.jK(bpfJGE, r1, 224, "multicast") // and broadcast
	a.slot(0)
	for i := int16(0); i < 32; i += 8 {
		a.st(bpfDW, rFP, gkVal+i, 0)
	}
	a.loadBytes(0, gkVal+16, 14, "shot")
	a.ldx(bpfW, r1, rFP, gkIP+12)
	a.stx(bpfW, rFP, gkVal, r1)
	a.stx(bpfW, rFP, gkVal+4, r8)
	a.ldx(bpfW, r1, r6, skbPriority)
	a.stx(bpfW, rFP, gkVal+8, r1)
	a.ldx(bpfW, r1, r6, skbMark)
	a.stx(bpfW, rFP, gkVal+12, r1)
	bpfLookup(a.bpfAsm, fds[gkmMapSlots], gkSlot)
	a.jK(bpfJEQ, r0, 0, "shot")
	for i := int16(0); i < 32; i += 8 {
		a.ldx(bpfDW, r1, rFP, gkVal+i)
		a.stx(bpfDW, r0, i, r1)
	}
	a.count(gkmStatEncrypt)
	a.orK(r7, int32(gkmMark|uint32(d.N)<<16))
	a.ldx(bpfW, r1, r6, 0)
	a.jK(bpfJLE, r1, int32(d.MTU+14), "fits")
	a.ldx(bpfH, r1, rFP, gkIP+6)
	a.andK(r1, int32(htons16(0x4000)))
	a.jK(bpfJNE, r1, 0, "fits")
	a.xorK(r7, gkmMark^gkmMarkFrag)
	a.label("fits")
	a.again()
	a.verdicts()
	return a.bpfAsm
}

func gkmEnc(d gkmDevice, fds []int) *bpfAsm {
	a := &gkmAsm{newBPFAsm(), fds, d}
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbProtocol)
	a.jK(bpfJNE, r1, int32(htons16(0x0800)), "shot")
	a.loadBytes(14, gkIP, 20, "shot")
	a.ldx(bpfW, r7, r6, skbMark)
	a.movX(r2, r7)
	a.rshK(r2, 16)
	a.jK(bpfJNE, r2, int32(gkmMarkFrag>>16|uint32(d.N)), "encrypted")
	a.xorK(r7, gkmMark^gkmMarkFrag)
	a.again()
	a.label("encrypted")
	a.ldx(bpfB, r1, rFP, gkIP+9)
	a.jK(bpfJNE, r1, protoESP, "notesp")
	a.movX(r1, r7)
	a.movX(r2, r1)
	a.rshK(r2, 16)
	a.jK(bpfJNE, r2, int32(gkmMark>>16|uint32(d.N)), "notesp")
	a.andK(r1, gkmSlots-1)
	a.stx(bpfW, rFP, gkSlot, r1)
	bpfLookup(a.bpfAsm, fds[gkmMapSlots], gkSlot)
	a.jK(bpfJEQ, r0, 0, "shot")
	for i := int16(0); i < 32; i += 8 {
		a.ldx(bpfDW, r1, r0, i)
		a.stx(bpfDW, rFP, gkVal+i, r1)
	}
	for i := int16(0); i < 8; i += 4 {
		a.ldx(bpfW, r3, rFP, gkIP+12+i)
		a.ldx(bpfW, r4, rFP, gkVal+i)
		a.movX(r1, r6)
		a.movK(r2, 14+10)
		a.movK(r5, 4)
		a.call(fnL3CsumReplace)
		a.jK(bpfJNE, r0, 0, "shot")
	}
	a.storeBytes(14+12, gkVal, 8)
	a.storeBytes(0, gkVal+16, 14)
	a.ldx(bpfW, r1, rFP, gkVal+8)
	a.stx(bpfW, r6, skbPriority, r1)
	a.ldx(bpfW, r1, rFP, gkVal+12)
	a.stx(bpfW, r6, skbMark, r1)
	a.movK(r1, int32(d.Outside))
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	a.verdicts()
	return a.bpfAsm
}

func gkmRx(d gkmDevice, fds []int) *bpfAsm {
	a := &gkmAsm{newBPFAsm(), fds, d}
	a.header()
	jmp32K(a.bpfAsm, bpfJEQ, r8, le32Addr(d.In), "shot") // nobody else sends to it
	a.jK(bpfJNE, r9, protoESP, "clear")
	a.ldx(bpfH, r1, rFP, gkIP+6)
	a.andK(r1, int32(htons16(0x3fff)))
	a.jK(bpfJNE, r1, 0, "fragment")
	a.l4("shot")
	a.key(true)
	a.jK(bpfJEQ, r0, 0, "clear")
	a.ja("take")

	// Only the first fragment has the SPI. All go by their addresses, so that they go the
	// same way; the kernel puts them together and then looks for the SA
	a.label("fragment")
	for _, x := range d.Items {
		if x.Act == gkmDrop || x.Local || x.Act == gkmPass && (x.Box.Proto != 0 || x.Box.ports()) {
			continue
		}
		no := a.unique("no")
		a.prefix(r8, x.Box.Local, no)
		a.prefix(r7, x.Box.Remote, no)
		a.ja(map[gkmAct]string{gkmEncrypt: "take", gkmPass: "clear"}[x.Act])
		a.label(no)
	}
	a.ja("clear")

	a.label("take")
	a.stx(bpfW, rFP, gkVal+8, r7)
	a.stx(bpfW, rFP, gkVal+12, r8)
	a.slot(1)
	bpfLookup(a.bpfAsm, fds[gkmMapInSlots], gkSlot)
	a.jK(bpfJEQ, r0, 0, "shot")
	a.ldx(bpfDW, r1, rFP, gkVal+8)
	a.stx(bpfDW, r0, 0, r1)
	a.stx(bpfW, r6, skbTCIndex, r7)
	in := d.In.As4()
	a.st(bpfW, rFP, gkVal, le32(in[:]))
	a.movX(r3, r8)
	a.ldx(bpfW, r4, rFP, gkVal)
	a.movX(r1, r6)
	a.movK(r2, 14+10)
	a.movK(r5, 4)
	a.call(fnL3CsumReplace)
	a.jK(bpfJNE, r0, 0, "shot")
	a.storeBytes(14+16, gkVal, 4)
	a.ja("pass")

	a.label("clear")
	a.st(bpfW, rFP, gkPorts, 0)
	a.ports()
	for i := int16(0); i < 32; i += 8 {
		a.st(bpfDW, rFP, gkXfrm+i, 0)
	}
	a.movX(r1, r6)
	a.movK(r2, 0)
	a.movX(r3, rFP)
	a.addK(r3, gkXfrm)
	a.movK(r4, 28)
	a.movK(r5, 0)
	a.call(fnGetXfrmState)
	a.jK(bpfJNE, r0, 0, "neverenc")
	a.ldx(bpfW, r1, rFP, gkXfrm)
	jmp32K(a.bpfAsm, bpfJNE, r1, int32(gkmReqid|uint32(d.N)), "neverenc")
	a.ldx(bpfW, r1, r6, skbTCIndex)
	a.andK(r1, gkmSlots-1)
	a.stx(bpfW, rFP, gkSlot, r1)
	bpfLookup(a.bpfAsm, fds[gkmMapInSlots], gkSlot)
	a.jK(bpfJEQ, r0, 0, "shot")
	a.ldx(bpfW, r1, r0, 0)
	a.jX(bpfJNE, r1, r7, "outer")
	a.ldx(bpfW, r1, r0, 4)
	a.jX(bpfJNE, r1, r8, "outer")
	a.movK(r1, 0)
	a.stx(bpfW, r6, skbTCIndex, r1)
	// what the group encrypts, whatever exceptions there are: a member may have fewer
	all := a.d
	a.d.Default = gkmDrop
	a.d.Items = nil
	for _, x := range all.Items {
		if x.Act == gkmEncrypt {
			a.d.Items = append(a.d.Items, x)
		}
	}
	a.items(true, [3]string{"decrypted", "selector", "decrypted"})
	a.d = all
	a.label("decrypted")
	a.count(gkmStatDecrypt)
	a.ja("pass")

	a.label("neverenc")
	if d.Own != nil {
		a.ownIKE(r8, 2)
	}
	enc := "wasclear"
	if d.AcceptClearIn {
		enc = "pass"
	}
	a.items(true, [3]string{"pass", "clearin", enc})
	a.label("wasclear")
	a.jK(bpfJEQ, r9, protoESP, "spi")
	a.ja("clearin")
	a.verdicts()
	return a.bpfAsm
}

// gkmProgs are the programs of a device: gkm_tx, gkm_rx, gkm_enc.
func gkmProgs(d gkmDevice) []tcProg {
	return []tcProg{
		{"bgkm_tx", true, gkmTxPrio, func(fds []int) *bpfAsm { return gkmTx(d, fds) }},
		{"bgkm_rx", false, gkmRxPrio, func(fds []int) *bpfAsm { return gkmRx(d, fds) }},
		{"bgkm_enc", true, gkmEncPrio, func(fds []int) *bpfAsm { return gkmEnc(d, fds) }},
	}
}
