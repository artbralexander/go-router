package main

// ============================================================================
// MAP, Mapping of Address and Port (RFC 7597 for encapsulation, MAP-E; RFC 7599 for
// translation, MAP-T). Many customers share an IPv4 address, each with its own ports, and
// a customer's IPv6 prefix says which address and which ports: no device of the provider
// keeps a table of connections. This file is the arithmetic, which touches no OS: rules,
// port sets, addresses, and the rules a DHCPv6 server hands out (RFC 7598). mapxlat.go
// handles packets with it, map_run.go the interface.
// ============================================================================

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// mapRule is a mapping rule. A customer's prefix is V6 followed by EA bits: the rest of
// its IPv4 address after V4, then its port set identifier (PSID).
type mapRule struct {
	V6, V4 netip.Prefix
	EA     int
	Offset int // the port bits before the PSID: which of the port ranges
	// PSIDLen and PSID are given when there are no EA bits, computed otherwise.
	PSIDLen int
	PSID    uint16
	Forward bool // DHCPv6: also for traffic to other customers
}

// newMapRule checks a rule, which may come from the network, and fills in PSIDLen.
func newMapRule(r mapRule) (mapRule, error) {
	fail := func(f string, a ...any) (mapRule, error) { return mapRule{}, fmt.Errorf(f, a...) }
	switch a := r.V6.Addr(); {
	case !r.V6.IsValid() || !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || r.V6.Bits() < 8:
		return fail("%s is no unicast IPv6 prefix", r.V6)
	case !r.V4.IsValid() || !r.V4.Addr().Is4() || !r.V4.Addr().IsGlobalUnicast() || r.V4.Bits() < 8:
		return fail("%s is no unicast IPv4 prefix", r.V4)
	case r.EA < 0 || r.EA > 48:
		return fail("%d embedded address bits: 0 to 48 are possible", r.EA)
	case r.V6.Bits()+r.EA > 64:
		return fail("the IPv6 prefix %s and %d embedded address bits are longer than a /64", r.V6, r.EA)
	case r.Offset < 0 || r.Offset > 15:
		return fail("port offset of %d bits: 0 to 15 are possible", r.Offset)
	}
	r.V6, r.V4 = r.V6.Masked(), r.V4.Masked()
	if r.EA > 0 {
		r.PSIDLen, r.PSID = max(0, r.EA-(32-r.V4.Bits())), 0
	} else if r.V4.Bits() != 32 { // RFC 7598 section 4.5: a port set needs a full address
		r.PSIDLen, r.PSID = 0, 0
	}
	switch {
	case r.PSIDLen < 0 || r.PSIDLen > 16 || r.PSIDLen+r.Offset > 16:
		return fail("a port set identifier of %d bits after %d does not fit a port", r.PSIDLen, r.Offset)
	case int(r.PSID)>>r.PSIDLen != 0:
		return fail("the port set identifier %d has more than %d bits", r.PSID, r.PSIDLen)
	}
	return r, nil
}

// v4Bits is the length of what a customer gets: 32 for an address, whole or shared.
func (r *mapRule) v4Bits() int { return min(32, r.V4.Bits()+r.EA) }

func be4(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func v4Of(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func hi6(a netip.Addr) uint64 { b := a.As16(); return binary.BigEndian.Uint64(b[:8]) }

// addr is the IPv6 address of the customer that has v4 and the port set (RFC 7597
// section 6): its prefix, subnet 0, and an interface identifier with both.
func (r *mapRule) addr(v4 netip.Addr, psid uint16) netip.Addr {
	hi := hi6(r.V6.Addr())
	if r.EA > 0 {
		host := uint64(be4(v4)) & (1<<(32-r.V4.Bits()) - 1)
		ea := host<<r.PSIDLen | uint64(psid)
		if short := 32 - r.v4Bits(); short > 0 { // a customer with an IPv4 prefix
			ea = host >> short
		}
		hi |= ea << (64 - r.V6.Bits() - r.EA)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:], hi)
	a4 := v4.As4()
	copy(b[10:], a4[:])
	binary.BigEndian.PutUint16(b[14:], psid)
	return netip.AddrFrom16(b)
}

// split reads an address that addr made; ok is false for any other.
func (r *mapRule) split(a netip.Addr) (v4 netip.Addr, psid uint16, ok bool) {
	if !r.V6.Contains(a) {
		return v4, 0, false
	}
	b := a.As16()
	v4, psid = netip.AddrFrom4([4]byte(b[10:14])), binary.BigEndian.Uint16(b[14:])
	return v4, psid, r.V4.Contains(v4) && int(psid)>>r.PSIDLen == 0 && (r.EA > 0 || psid == r.PSID) && r.addr(v4, psid) == a
}

// customer reads the IPv4 prefix and port set out of a customer's IPv6 prefix.
func (r *mapRule) customer(p netip.Prefix) (v4 netip.Prefix, psid uint16, ok bool) {
	if !r.matches(p) {
		return v4, 0, false
	}
	if r.EA == 0 {
		return r.V4, r.PSID, true
	}
	ea := hi6(p.Addr()) >> (64 - r.V6.Bits() - r.EA) & (1<<r.EA - 1)
	host := uint32(ea >> r.PSIDLen)
	psid = uint16(ea & (1<<r.PSIDLen - 1))
	host <<= 32 - r.v4Bits()
	return netip.PrefixFrom(v4Of(be4(r.V4.Addr())|host), r.v4Bits()), psid, true
}

// matches reports whether a customer's prefix is of this rule: long enough to hold the
// embedded bits.
func (r *mapRule) matches(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() >= r.V6.Bits()+r.EA && r.V6.Contains(p.Addr())
}

// psidOf is the port set a port belongs to; the ports below the first range are in none.
func (r *mapRule) psidOf(port uint16) (uint16, bool) {
	if r.PSIDLen == 0 {
		return 0, true
	}
	m := 16 - r.Offset - r.PSIDLen
	return uint16(int(port) >> m & (1<<r.PSIDLen - 1)), r.Offset == 0 || int(port)>>(16-r.Offset) != 0
}

type mapPortRange struct{ Lo, Hi uint16 }

func (p mapPortRange) String() string { return fmt.Sprintf("%d-%d", p.Lo, p.Hi) }

// ports are the ranges of a port set, without port 0.
func (r *mapRule) ports(psid uint16) []mapPortRange {
	if r.PSIDLen == 0 {
		return []mapPortRange{{1, 65535}}
	}
	m := 16 - r.Offset - r.PSIDLen
	var out []mapPortRange
	for i := range 1 << r.Offset {
		if i == 0 && r.Offset > 0 {
			continue
		}
		lo := i<<(16-r.Offset) | int(psid)<<m
		p := mapPortRange{uint16(lo), uint16(lo + 1<<m - 1)}
		if p.Lo == 0 {
			if p.Lo = 1; p.Hi == 0 {
				continue
			}
		}
		if n := len(out); n > 0 && out[n-1].Hi+1 == p.Lo {
			out[n-1].Hi = p.Hi
			continue
		}
		out = append(out, p)
	}
	return out
}

// portsText is a port set in a few words.
func portsText(rs []mapPortRange) string {
	n := 0
	for _, r := range rs {
		n += int(r.Hi) - int(r.Lo) + 1
	}
	var w []string
	for i, r := range rs {
		if i == 3 && len(rs) > 4 {
			w = append(w, fmt.Sprintf("... %s", rs[len(rs)-1]))
			break
		}
		w = append(w, r.String())
	}
	return fmt.Sprintf("%d ports in %d ranges: %s", n, len(rs), strings.Join(w, ", "))
}

// mapParams is a MAP domain, from the configuration or from DHCPv6.
type mapParams struct {
	Encap   bool      // MAP-E
	Basic   []mapRule // one of them is this router's
	Forward []mapRule // traffic to these customers goes to them directly; longest first
	DMR     netip.Prefix
	BRs     []netip.Addr
}

func (p *mapParams) finish() {
	slices.SortStableFunc(p.Forward, func(a, b mapRule) int { return b.V4.Bits() - a.V4.Bits() })
}

// usableDMR checks a default mapping rule: IPv4 addresses are embedded as RFC 6052 says.
func usableDMR(p netip.Prefix) error {
	if err := usablePLAT(p); err != nil {
		return fmt.Errorf("default mapping rule: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// DHCPv6 (RFC 7598)

const (
	o6S46Rule       = 89
	o6S46BR         = 90
	o6S46DMR        = 91
	o6S46PortParams = 93
	o6S46ContMAPE   = 94
	o6S46ContMAPT   = 95

	maxS46Rules = 256
)

// s46Prefix reads a prefix written with only its significant bytes, and what follows.
func s46Prefix(bits int, b []byte) (netip.Prefix, []byte, error) {
	n := (bits + 7) / 8
	if bits > 128 || len(b) < n {
		return netip.Prefix{}, nil, errors.New("malformed prefix")
	}
	var a [16]byte
	copy(a[:], b[:n])
	return netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked(), b[n:], nil
}

func parseS46Rule(b []byte) (mapRule, error) {
	var r mapRule
	if len(b) < 8 || b[2] > 32 {
		return r, errors.New("malformed mapping rule")
	}
	r.Forward, r.EA = b[0]&1 != 0, int(b[1])
	r.V4 = netip.PrefixFrom(netip.AddrFrom4([4]byte(b[3:7])), int(b[2])).Masked()
	var rest []byte
	var err error
	if r.V6, rest, err = s46Prefix(int(b[7]), b[8:]); err != nil {
		return r, err
	}
	opts, err := parseDH6Opts(rest)
	if err != nil {
		return r, err
	}
	r.Offset = 6 // RFC 7597 section 5.1: without port parameters
	for _, o := range opts {
		if o.Code != o6S46PortParams {
			continue
		}
		if len(o.Data) != 4 || o.Data[0] > 15 || o.Data[1] > 16 {
			return r, errors.New("malformed port parameters")
		}
		r.Offset, r.PSIDLen = int(o.Data[0]), int(o.Data[1])
		// the identifier is in the first PSIDLen bits
		r.PSID = uint16(uint32(binary.BigEndian.Uint16(o.Data[2:])) >> (16 - r.PSIDLen))
	}
	return newMapRule(r)
}

// parseS46 reads a MAP-E or MAP-T container. A container that breaks the rules of RFC
// 7598 is refused as a whole.
func parseS46(code uint16, b []byte) (_ mapParams, err error) {
	defer recoverInput("DHCPv6 MAP option", &err)
	p := mapParams{Encap: code == o6S46ContMAPE}
	opts, err := parseDH6Opts(b)
	if err != nil {
		return p, err
	}
	for _, o := range opts {
		switch o.Code {
		case o6S46Rule:
			r, err := parseS46Rule(o.Data)
			if err != nil {
				return p, err
			}
			if len(p.Basic) == maxS46Rules {
				return p, errors.New("too many mapping rules")
			}
			p.Basic = append(p.Basic, r)
			if r.Forward {
				p.Forward = append(p.Forward, r)
			}
		case o6S46BR:
			if len(o.Data) != 16 || !p.Encap {
				return p, errors.New("malformed border relay option")
			}
			a := netip.AddrFrom16([16]byte(o.Data))
			if !usableAFTR(a) {
				return p, fmt.Errorf("%s cannot be a border relay", a)
			}
			if len(p.BRs) < 8 {
				p.BRs = append(p.BRs, a)
			}
		case o6S46DMR:
			if len(o.Data) < 1 || p.Encap || p.DMR.IsValid() {
				return p, errors.New("malformed default mapping rule")
			}
			if p.DMR, _, err = s46Prefix(int(o.Data[0]), o.Data[1:]); err != nil {
				return p, err
			}
			if err := usableDMR(p.DMR); err != nil {
				return p, err
			}
		}
	}
	switch {
	case len(p.Basic) == 0:
		return p, errors.New("no mapping rule")
	case p.Encap && len(p.BRs) == 0:
		return p, errors.New("no border relay")
	case !p.Encap && !p.DMR.IsValid():
		return p, errors.New("no default mapping rule")
	}
	p.finish()
	return p, nil
}

// parseS46Domains reads the containers of a reply, each a domain, joined as options.
func parseS46Domains(code uint16, b []byte) (out []mapParams, err error) {
	opts, err := parseDH6Opts(b)
	if err != nil {
		return nil, err
	}
	for _, o := range opts[:min(len(opts), 8)] {
		p, e := parseS46(code, o.Data)
		if e != nil {
			err = e
			continue
		}
		out = append(out, p)
	}
	if len(out) > 0 {
		err = nil
	}
	return out, err
}
