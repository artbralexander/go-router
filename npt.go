package main

// ============================================================================
// Checksum-neutral NPTv6 (RFC 6296):
//
//	nat66 prefix inside fd00:10::/48 outside 2001:db8:66::/48 checksum-neutral
//	interface eth0
//	 nat66 outside
//
// IOS XE's "nat66 prefix" without the keyword stays the stateful translation of
// nat.go (nftables "snat/dnat ip6 prefix to", which keeps the host bits and lets
// conntrack fix each transport checksum). With "checksum-neutral" the router
// translates statelessly, as RFC 6296 describes: the prefix is replaced and one
// 16-bit word of the address is adjusted so that the one's-complement sum of the
// address does not change. Transport checksums (TCP, UDP, ICMPv6, and anything
// else that covers the pseudo-header) stay valid without being touched, nothing
// is tracked, every protocol passes (IPsec ESP, SCTP, ...), and inbound
// connections reach the inside host as soon as the policy allows them.
//
// Section 3.2: for a prefix of /48 or shorter the subnet word (word 3) is
// adjusted; for /49 to /64 the first interface-identifier word (4 to 7) that is
// not 0xFFFF; a result of 0xFFFF is written as 0x0000; an address whose words
// 4-7 are all 0xFFFF cannot be mapped and is dropped.
//
// The kernel has no checksum-neutral NPT in nftables, so it is an eBPF tc
// program on each "nat66 outside" interface (bpf_asm.go): on egress it maps the
// source from the inside prefix to the outside one, on ingress the destination
// back. Ingress runs before the firewall and connection tracking, egress after
// them, so the firewall, conntrack and NAT see only inside addresses. The
// program is generated per rule set and checked against nptMap, the reference
// translator, in npt_test.go.
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// nptRule is one checksum-neutral "nat66 prefix" statement; ID is its 1-based
// position among the nat66 statements ("nat66 ID" in the statistics).
type nptRule struct {
	ID      int
	In, Out netip.Prefix
}

// nptRules returns the checksum-neutral statements, validated.
func nptRules(f *FirewallConfig) ([]nptRule, error) {
	if f == nil {
		return nil, nil
	}
	var out []nptRule
	type pair struct{ in, out netip.Prefix }
	all := make([]pair, len(f.NAT66))
	for i, p := range f.NAT66 {
		in, err1 := netip.ParsePrefix(p.Inside)
		glob, err2 := netip.ParsePrefix(p.Outside)
		if err1 == nil && err2 == nil {
			all[i] = pair{in.Masked(), glob.Masked()}
		}
	}
	for i, p := range f.NAT66 {
		in, glob := all[i].in, all[i].out
		if !p.ChecksumNeutral || !in.IsValid() || !glob.IsValid() {
			continue // compileNAT reports bad prefixes
		}
		for j, q := range all {
			if j != i && q.in.IsValid() && (q.in.Overlaps(in) || q.out.Overlaps(glob) || q.in.Overlaps(glob) || q.out.Overlaps(in)) {
				return nil, fmt.Errorf("nat66 prefix %s %s: overlaps another nat66 prefix", p.Inside, p.Outside)
			}
		}
		if !p.ChecksumNeutral {
			continue
		}
		if in.Bits() > 64 {
			return nil, fmt.Errorf("nat66 prefix %s %s checksum-neutral: prefixes longer than /64 leave no interface-identifier word to adjust", p.Inside, p.Outside)
		}
		if in.Masked().Overlaps(glob.Masked()) {
			return nil, fmt.Errorf("nat66 prefix %s %s: the inside and outside prefixes overlap", p.Inside, p.Outside)
		}
		out = append(out, nptRule{ID: i + 1, In: in, Out: glob})
	}
	if len(out) > 0 && len(f.NAT66Outside) == 0 {
		return nil, fmt.Errorf("nat66 prefix ... checksum-neutral: no interface is \"nat66 outside\"")
	}
	return out, nil
}

// nptOutside tells whether an interface carries checksum-neutral NPTv6.
func nptOutside(f *FirewallConfig, iface string) bool {
	if f == nil || !slices.Contains(f.NAT66Outside, iface) {
		return false
	}
	for _, p := range f.NAT66 {
		if p.ChecksumNeutral {
			return true
		}
	}
	return false
}

// add1c adds in one's complement.
func add1c(a, b uint16) uint16 {
	s := uint32(a) + uint32(b)
	return uint16(s&0xffff + s>>16)
}

// sum1c is the one's-complement sum of a prefix's words (host bits zero).
func sum1c(p netip.Prefix) uint16 {
	b := p.Masked().Addr().As16()
	var s uint16
	for i := 0; i < 16; i += 2 {
		s = add1c(s, binary.BigEndian.Uint16(b[i:]))
	}
	return s
}

// nptAdjustment is what is added to the adjusted word going from one prefix to
// the other: sum(from) - sum(to).
func nptAdjustment(from, to netip.Prefix) uint16 { return add1c(sum1c(from), ^sum1c(to)) }

// nptMap is the reference translator: addr in from becomes the address in to.
// ok is false when the address is not in from, or cannot be mapped (dropped).
func nptMap(addr netip.Addr, from, to netip.Prefix) (netip.Addr, bool) {
	if !from.Contains(addr) {
		return addr, false
	}
	b := addr.As16()
	t := to.Masked().Addr().As16()
	bits := to.Bits()
	for i := 0; i < 16 && bits > 0; i++ {
		m := byte(0xff)
		if bits < 8 {
			m = byte(0xff << (8 - bits))
		}
		b[i] = b[i]&^m | t[i]&m
		bits -= 8
	}
	idx := 6
	if to.Bits() > 48 {
		idx = -1
		for i := 8; i < 16; i += 2 {
			if binary.BigEndian.Uint16(b[i:]) != 0xffff {
				idx = i
				break
			}
		}
		if idx < 0 {
			return addr, false
		}
	}
	w := add1c(binary.BigEndian.Uint16(b[idx:]), nptAdjustment(from, to))
	if w == 0xffff {
		w = 0
	}
	binary.BigEndian.PutUint16(b[idx:], w)
	return netip.AddrFrom16(b), true
}

// tc actions the program returns
const (
	nptTCPrio   = 0x4e50
	nptProgName = "bgprouter_npt"
)

// nptProgram generates the translator for one direction: egress maps sources
// from the inside prefixes, ingress destinations from the outside ones. l3 is
// the offset of the IPv6 header (14 on Ethernet, 0 on layer-3 devices). Counter
// k*2 (egress) or k*2+1 (ingress) of the stats array counts rule k's packets.
func nptProgram(rules []nptRule, egress bool, l3 int16, stats int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r7, r6, 76) // data
	a.ldx(bpfW, r8, r6, 80) // data_end
	a.movX(r2, r7)
	a.addK(r2, int32(l3)+40)
	a.jX(bpfJGT, r2, r8, "pass")
	if l3 == 14 {
		a.ldx(bpfH, r2, r7, 12)
		a.jK(bpfJNE, r2, int32(htons16(0x86dd)), "pass")
	} else {
		a.ldx(bpfB, r2, r7, 0)
		a.andK(r2, 0xf0)
		a.jK(bpfJNE, r2, 0x60, "pass")
	}
	a.movX(r9, r7)
	if egress {
		a.addK(r9, int32(l3)+8)
	} else {
		a.addK(r9, int32(l3)+24)
	}
	for k, r := range rules {
		from, to := r.In, r.Out
		if !egress {
			from, to = r.Out, r.In
		}
		next := fmt.Sprintf("rule%d", k+1)
		fb, tb := from.Addr().As16(), to.Addr().As16()
		var mb [16]byte
		for i := 0; i < from.Bits(); i++ {
			mb[i/8] |= 0x80 >> (i % 8)
		}
		// match the prefix: words 0 and 1 (prefixes are at most /64)
		for wd := 0; wd < 2; wd++ {
			m := le32(mb[4*wd:])
			if m == 0 {
				continue
			}
			reg := r2 + bpfReg(wd)
			a.ldx(bpfW, reg, r9, int16(4*wd))
			if m != -1 {
				a.alu64K(bpfAND, reg, m)
			}
			jmp32K(a, bpfJNE, reg, le32(fb[4*wd:])&m, next)
		}
		// write the new prefix
		for wd := 0; wd < 2; wd++ {
			m := le32(mb[4*wd:])
			switch m {
			case 0:
			case -1:
				a.st(bpfW, r9, int16(4*wd), le32(tb[4*wd:]))
			default:
				a.ldx(bpfW, r2, r9, int16(4*wd))
				a.alu64K(bpfAND, r2, ^m)
				a.alu64K(bpfOR, r2, le32(tb[4*wd:])&m)
				a.stx(bpfW, r9, int16(4*wd), r2)
			}
		}
		// the word to adjust
		adj := int32(nptAdjustment(from, to))
		done := a.unique("done")
		adjust := func(off int16) {
			a.ldx(bpfB, r2, r9, off)
			a.lshK(r2, 8)
			a.ldx(bpfB, r3, r9, off+1)
			a.orX(r2, r3)
			a.addK(r2, adj)
			a.movX(r3, r2)
			a.rshK(r3, 16)
			a.andK(r2, 0xffff)
			a.addX(r2, r3)
			z := a.unique("nz")
			a.jK(bpfJNE, r2, 0xffff, z)
			a.movK(r2, 0)
			a.label(z)
			a.stx(bpfB, r9, off+1, r2)
			a.rshK(r2, 8)
			a.stx(bpfB, r9, off, r2)
			a.ja(done)
		}
		if to.Bits() <= 48 {
			adjust(6)
		} else {
			for _, off := range []int16{8, 10, 12, 14} {
				skip := a.unique("ffff")
				a.ldx(bpfB, r2, r9, off)
				a.ldx(bpfB, r3, r9, off+1)
				a.lshK(r2, 8)
				a.orX(r2, r3)
				a.jK(bpfJEQ, r2, 0xffff, skip)
				adjust(off)
				a.label(skip)
			}
			a.ja("drop")
		}
		a.label(done)
		if stats >= 0 {
			idx := int32(2 * k)
			if !egress {
				idx++
			}
			a.st(bpfW, rFP, -8, idx)
			a.ldMapFD(r1, stats)
			a.movX(r2, rFP)
			a.addK(r2, -8)
			a.call(fnMapLookup)
			a.jK(bpfJEQ, r0, 0, "pass")
			a.movK(r1, 1)
			a.xadd(r0, 0, r1)
		}
		a.ja("pass")
		a.label(next)
	}
	a.label("pass")
	a.movK(r0, tcActUnspec)
	a.exit()
	a.label("drop")
	a.movK(r0, tcActShot)
	a.exit()
	return a
}

// nptSpec is what the nptv6 unit is built from.
type nptSpec struct {
	Rules []nptRule
	Devs  []string
}

func nptUnitSpec(c *Config) any {
	rules, err := nptRules(c.Firewall)
	if err != nil || len(rules) == 0 {
		return nil
	}
	return nptSpec{Rules: rules, Devs: slices.Sorted(slices.Values(c.Firewall.NAT66Outside))}
}
