package main

// The eBPF program of outside NAT (nat_outside.go), one per direction and device kind.
// Ingress maps the source from outside global to outside local, egress the destination
// back. An ICMP error quotes a packet of the other direction, so the quoted packet's
// other address is mapped too (the quote's IP checksum with it; that leaves the ICMP
// checksum as it was).
//
// The addresses are in one hash map: direction, protocol and port, address -> address
// and port. A packet is looked up with its port, then without, then in the networks,
// which are part of the program. Checksums are corrected by the kernel's
// helpers, which know about offloaded ones. Later fragments carry no ports: a port
// translation does not apply to them.
//
// natOutMapper is the reference; nat_outside_test.go compares both.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	fnL3CsumReplace = 10

	natOutProgName = "bgprouter_onat"
	natOutTCPrio   = 0x4e51
	natOutKeyLen   = 8
	natOutValLen   = 8
)

// natOutKey is the hash key: address, port, protocol, direction (0 ingress).
func natOutKey(a netip.Addr, port uint16, proto int, egress bool) []byte {
	k := make([]byte, natOutKeyLen)
	b := a.As4()
	copy(k, b[:])
	binary.BigEndian.PutUint16(k[4:], port)
	k[6], k[7] = byte(proto), byte(b2i(egress))
	return k
}

func natOutVal(a netip.Addr, port uint16) []byte {
	v := make([]byte, natOutValLen)
	b := a.As4()
	copy(v, b[:])
	binary.BigEndian.PutUint16(v[4:], port)
	return v
}

// natOutProgram generates the translator. l3 is the offset of the IPv4 header.
func natOutProgram(nets []natOutRule, egress bool, l3 int16, fd int) *bpfAsm {
	const ( // the stack
		hdr   = -24 // the IPv4 header
		key   = -32
		ports = -40 // the first bytes after it
		val   = -48
		quote = -56 // where the ICMP header is, 0 outside a quote
	)
	a := newBPFAsm()
	a.movX(r6, r1)
	load := func(off bpfReg, to int16, n int32, fail string) {
		a.movX(r1, r6)
		a.movX(r2, off)
		a.movX(r3, rFP)
		a.addK(r3, int32(to))
		a.movK(r4, n)
		a.call(fnSkbLoadBytes)
		a.jK(bpfJNE, r0, 0, fail)
	}
	storeAt := func(off bpfReg, add int32, from int16, n int32) {
		a.movX(r1, r6)
		a.movX(r2, off)
		a.addK(r2, add)
		a.movX(r3, rFP)
		a.addK(r3, int32(from))
		a.movK(r4, n)
		a.movK(r5, 0)
		a.call(fnSkbStoreBytes)
	}
	// csum corrects a checksum at off+add for a word on the stack that changes
	csum := func(helper int32, off bpfReg, add int32, size uint8, old, new int16, flags int32) {
		a.movX(r1, r6)
		a.movX(r2, off)
		a.addK(r2, add)
		a.ldx(size, r3, rFP, old)
		a.ldx(size, r4, rFP, new)
		a.movK(r5, flags)
		a.call(helper)
	}
	// parse reads the header at r9 and sets r7 (after it) and r8 (protocol, 0 for a
	// later fragment)
	parse := func() {
		load(r9, hdr, 20, "pass")
		a.ldx(bpfB, r7, rFP, hdr)
		a.movX(r2, r7)
		a.rshK(r2, 4)
		a.jK(bpfJNE, r2, 4, "pass")
		a.andK(r7, 15)
		a.lshK(r7, 2)
		a.jK(bpfJLT, r7, 20, "pass")
		a.addX(r7, r9)
		a.ldx(bpfB, r8, rFP, hdr+9)
		first := a.unique("first")
		a.ldx(bpfH, r2, rFP, hdr+6)
		a.andK(r2, int32(htons16(0x1fff)))
		a.jK(bpfJEQ, r2, 0, first)
		a.movK(r8, 0)
		a.label(first)
	}
	lookup := func(miss string) { // the value goes to the stack
		a.ldMapFD(r1, fd)
		a.movX(r2, rFP)
		a.addK(r2, key)
		a.call(fnMapLookup)
		a.jK(bpfJEQ, r0, 0, miss)
		a.ldx(bpfDW, r1, r0, 0)
		a.stx(bpfDW, rFP, val, r1)
	}
	// translate maps one address of the parsed header, and its port
	translate := func(src, quoted bool) {
		addr, port := int16(hdr+16), int16(ports+2)
		if src {
			addr, port = hdr+12, ports
		}
		host, found, done := a.unique("host"), a.unique("found"), a.unique("done")
		a.ldx(bpfW, r1, rFP, addr)
		a.stx(bpfW, rFP, key, r1)
		a.st(bpfW, rFP, key+4, 0)
		if egress {
			a.st(bpfB, rFP, key+7, 1)
		}
		l4 := a.unique("l4")
		a.jK(bpfJEQ, r8, 6, l4)
		a.jK(bpfJNE, r8, 17, host)
		a.label(l4)
		load(r7, ports, 4, host)
		a.ldx(bpfH, r1, rFP, port)
		a.stx(bpfH, rFP, key+4, r1)
		a.stx(bpfB, rFP, key+6, r8)
		lookup(host)
		a.ja(found)
		a.label(host)
		a.st(bpfH, rFP, key+4, 0)
		a.st(bpfB, rFP, key+6, 0)
		netsLabel := a.unique("nets")
		lookup(netsLabel)
		a.ja(found)
		a.label(netsLabel)
		for _, n := range nets {
			if n.OG.Bits() == 32 {
				continue
			}
			from, to := n.OG, n.OL
			if egress {
				from, to = to, from
			}
			next := a.unique("net")
			var mb [4]byte
			binary.BigEndian.PutUint32(mb[:], ^uint32(0)<<(32-from.Bits()))
			fb, tb := from.Addr().As4(), to.Addr().As4()
			a.ldx(bpfW, r1, rFP, addr)
			a.movX(r2, r1)
			a.alu64K(bpfAND, r2, le32(mb[:]))
			jmp32K(a, bpfJNE, r2, le32(fb[:]), next)
			a.alu64K(bpfAND, r1, ^le32(mb[:]))
			a.alu64K(bpfOR, r1, le32(tb[:]))
			a.stx(bpfW, rFP, val, r1)
			a.st(bpfW, rFP, val+4, 0)
			a.ja(found)
			a.label(next)
		}
		a.ja(done)
		a.label(found)
		noPort, addrOnly := a.unique("noport"), a.unique("addr")
		if quoted {
			// only a port changes the ICMP checksum
			a.ldx(bpfH, r1, rFP, val+4)
			a.jK(bpfJEQ, r1, 0, noPort)
			a.ldx(bpfDW, r2, rFP, quote)
			a.movX(r1, r6)
			a.addK(r2, 2)
			a.ldx(bpfH, r3, rFP, port)
			a.ldx(bpfH, r4, rFP, val+4)
			a.movK(r5, 2)
			a.call(fnL4CsumReplace)
			storeAt(r7, int32(port-ports), val+4, 2)
			a.label(noPort)
		} else {
			udp := a.unique("udp")
			for _, p := range []struct {
				label        string
				proto        int32
				at, mangled0 int32
			}{{"", 6, 16, 0}, {udp, 17, 6, bpfFMangled0}} {
				if p.label != "" {
					a.label(p.label)
				}
				next := addrOnly
				if p.proto == 6 {
					next = udp
				}
				a.jK(bpfJNE, r8, p.proto, next)
				csum(fnL4CsumReplace, r7, p.at, bpfW, addr, val, bpfFPseudoHdr|4|p.mangled0)
				a.ldx(bpfH, r1, rFP, val+4)
				a.jK(bpfJEQ, r1, 0, addrOnly)
				csum(fnL4CsumReplace, r7, p.at, bpfH, port, val+4, 2|p.mangled0)
				storeAt(r7, int32(port-ports), val+4, 2)
				a.ja(addrOnly)
			}
			a.label(addrOnly)
		}
		csum(fnL3CsumReplace, r9, 10, bpfW, addr, val, 4)
		storeAt(r9, int32(addr-hdr), val, 4)
		a.label(done)
	}

	for off := int16(quote); off < 0; off += 8 { // the verifier wants no unwritten bytes read
		a.st(bpfDW, rFP, off, 0)
	}
	a.movK(r9, int32(l3))
	parse()
	translate(!egress, false)
	// an ICMP error: the packet it quotes went the other way
	a.jK(bpfJNE, r8, 1, "pass")
	load(r7, ports, 1, "pass")
	a.ldx(bpfB, r1, rFP, ports)
	for _, t := range []int32{3, 4, 5, 11, 12} {
		a.jK(bpfJEQ, r1, t, "quote")
	}
	a.ja("pass")
	a.label("quote")
	a.stx(bpfDW, rFP, quote, r7)
	a.movX(r9, r7)
	a.addK(r9, 8)
	parse()
	translate(egress, true)
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	return a
}

// natOutMapper holds the translations of one context: the reference for the program.
type natOutMapper struct {
	hash map[string][]byte
	nets []natOutRule
}

func newNATOutMapper(x natOutCtx) *natOutMapper {
	m := &natOutMapper{hash: map[string][]byte{}, nets: x.Rules}
	for _, r := range x.Rules {
		if r.OG.Bits() == 32 {
			m.set(r.OG.Addr(), r.OL.Addr(), r.GPort, r.LPort, r.Proto)
		}
	}
	return m
}

func (m *natOutMapper) set(og, ol netip.Addr, gport, lport uint16, proto int) {
	m.hash[string(natOutKey(og, gport, proto, false))] = natOutVal(ol, lport)
	m.hash[string(natOutKey(ol, lport, proto, true))] = natOutVal(og, gport)
}

func (m *natOutMapper) lookup(a netip.Addr, port uint16, proto int, egress bool) (netip.Addr, uint16, bool) {
	get := func(k []byte) (netip.Addr, uint16, bool) {
		v := m.hash[string(k)]
		if v == nil {
			return a, 0, false
		}
		return netip.AddrFrom4([4]byte(v[:4])), binary.BigEndian.Uint16(v[4:]), true
	}
	if proto == 6 || proto == 17 {
		if b, p, ok := get(natOutKey(a, port, proto, egress)); ok {
			return b, p, true
		}
	}
	if b, _, ok := get(natOutKey(a, 0, 0, egress)); ok {
		return b, port, true
	}
	for _, n := range m.nets {
		from, to := n.OG, n.OL
		if egress {
			from, to = to, from
		}
		if n.OG.Bits() < 32 && from.Contains(a) {
			return natOutMap(a, from, to), port, true
		}
	}
	return a, port, false
}

func (r natOutRule) String() string {
	return fmt.Sprintf("outside %d %s:%d->%s:%d", r.ID, r.OG, r.GPort, r.OL, r.LPort)
}
