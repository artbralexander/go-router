package main

// IOS grammar and rendering for NAT and the standard access lists it uses.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (b *iosB) accessList(name string) *AccessList {
	f := b.fw()
	for i := range f.AccessLists {
		if f.AccessLists[i].Name == name {
			return &f.AccessLists[i]
		}
	}
	f.AccessLists = append(f.AccessLists, AccessList{Name: name})
	return &f.AccessLists[len(f.AccessLists)-1]
}

func numberedACL(name string) bool {
	n, err := strconv.Atoi(name)
	return err == nil && n >= 1 && n <= 99 && strconv.Itoa(n) == name
}

// aclSource reads "any", "host A", "A" or "A WILDCARD".
func aclSource(t []string) (string, error) {
	switch {
	case t[0] == "any":
		return "any", nil
	case t[0] == "host":
		return t[1] + "/32", nil
	case len(t) == 1:
		return t[0] + "/32", nil
	}
	w := netip.MustParseAddr(t[1]).As4()
	mask := uint32(w[0])<<24 | uint32(w[1])<<16 | uint32(w[2])<<8 | uint32(w[3])
	bits := 32
	for ; mask&1 == 1; mask >>= 1 {
		bits--
	}
	if mask != 0 {
		return "", fmt.Errorf("wildcard %s is not supported: its ones must be contiguous at the end", t[1])
	}
	return netip.PrefixFrom(netip.MustParseAddr(t[0]), bits).Masked().String(), nil
}

// aclEntry is permit|deny followed by a source; name says which list the line is in.
func aclEntry(name func(b *iosB, t []string) string, at int) []*cliNode {
	set := func(b *iosB, t []string) error {
		src, err := aclSource(t[at+1:])
		if err != nil {
			return err
		}
		l := b.accessList(name(b, t))
		l.Entries = append(l.Entries, ACLEntry{Action: t[at], Source: src})
		return nil
	}
	var out []*cliNode
	for _, action := range []string{"permit", "deny"} {
		out = append(out, kw(action, "Specify packets to "+action,
			kw("any", "Any source host").set(set).many(),
			kw("host", "A single host address", param("A.B.C.D", "Host address").set(set).many()),
			param("A.B.C.D", "Address to match",
				param("A.B.C.D", "Wildcard bits").set(set).many()).set(set).many()))
	}
	return out
}

// natGrammar is what goes under "ip nat" in global configuration.
func natGrammar() *cliNode {
	pool := func(b *iosB, t []string) error {
		p := NATPool{Name: t[3], Start: t[4], End: t[5], Length: atoi(t[7])}
		if t[6] == "netmask" {
			mask := netip.MustParseAddr(t[7])
			p.Length = maskBits(mask)
			if m := ^uint32(0) << (32 - p.Length); m != addrToU32(mask) {
				return fmt.Errorf("bad network mask %s", t[7])
			}
		}
		if err := parsePoolFlags(&p, t[8:]); err != nil {
			return err
		}
		if _, err := poolAddrs(p); err != nil {
			return err
		}
		f := b.fw()
		f.NATPools = append(slices.DeleteFunc(f.NATPools, func(x NATPool) bool { return x.Name == p.Name }), p)
		return nil
	}
	list := func(b *iosB, t []string) error {
		// ip nat inside source list NAME interface|pool X [vrf NAME] overload
		r := SourceNAT{List: t[5]}
		if t[4] == "route-map" {
			r = SourceNAT{RouteMap: t[5]}
		}
		if t[6] == "interface" {
			r.Interface = t[7]
		} else {
			r.Pool = t[7]
		}
		if len(t) > 9 && t[8] == "vrf" {
			r.VRF = t[9]
		}
		r.NoOverload = t[len(t)-1] != "overload" // one-to-one (nat_pool11.go)
		f := b.fw()
		f.SourceNAT = append(slices.DeleteFunc(f.SourceNAT, func(x SourceNAT) bool { return x.List == r.List && x.RouteMap == r.RouteMap && x.VRF == r.VRF }), r)
		return nil
	}
	oneToOne := func(b *iosB, t []string) error {
		// ip nat inside source static LOCAL GLOBAL [vrf NAME]
		s := StaticNAT{To: t[5], Glob: t[6]}
		if len(t) > 8 {
			s.VRF = t[8]
		}
		b.fw().PortForwards = append(b.fw().PortForwards, s)
		return nil
	}
	portFwd := func(b *iosB, t []string) error {
		// ip nat inside source static PROTO LOCAL LPORT (interface IF | GLOBAL) GPORT
		// [vrf NAME] [extendable] [range LAST]
		s := StaticNAT{Proto: t[5], To: netip.AddrPortFrom(netip.MustParseAddr(t[6]), uint16(atoi(t[7]))).String()}
		rest := t[10:]
		if t[8] == "interface" {
			s.In, s.DPort = t[9], atoi(t[10])
			rest = t[11:]
		} else {
			s.Glob, s.DPort = t[8], atoi(t[9])
		}
		if i := slices.Index(rest, "range"); i >= 0 {
			s.PortEnd = atoi(rest[i+1])
		}
		if i := slices.Index(rest, "vrf"); i >= 0 {
			s.VRF = rest[i+1]
		}
		b.fw().PortForwards = append(b.fw().PortForwards, s)
		return nil
	}
	static := func(proto string) *cliNode {
		gport := func() *cliNode {
			rng := func() *cliNode {
				return kw("range", "Forward a range of ports, keeping them (the inside port must equal the outside one)",
					param("<1-65535>", "Last port of the range").set(portFwd).many())
			}
			ext := func() *cliNode {
				return kw("extendable", "Accepted for IOS compatibility", rng()).set(portFwd).many()
			}
			return param("<1-65535>", "Global (outside) port",
				natVRFNode(portFwd, ext(), rng()), ext(), rng()).set(portFwd).many()
		}
		return kw(proto, strings.ToUpper(proto)+" port translation",
			param("A.B.C.D", "Inside local address",
				param("<1-65535>", "Inside local port",
					kw("interface", "Use an outside interface's address", interfaceParam("Interface name", gport())),
					param("A.B.C.D", "Inside global address", gport()),
				)))
	}
	overload := func() *cliNode {
		return kw("overload", "Share the address between many inside hosts by port").set(list).many().key(6)
	}
	vrfOverload := func() *cliNode {
		// no key: the same list may be used by several VRFs
		return natVRFNode(nil, kw("overload", "Share the address between many inside hosts by port").set(list).many())
	}
	return kw("nat", "NAT configuration commands",
		kw("hairpin", "Let inside hosts reach static translations by their outside address").set(func(b *iosB, _ []string) error {
			b.fw().NATHairpin = true
			return nil
		}),
		natTranslationGrammar(),
		cgnSettingsGrammar(), // carrier-grade NAT (ios_cgnat.go)
		cgnLogGrammar(),
		ctHelperGrammar(),
		natOutsideGrammar(),
		portMapGrammar(), // ios_portmap.go
		kw("pool", "Define a pool of addresses",
			param("WORD", "Pool name",
				param("A.B.C.D", "Start IP address",
					param("A.B.C.D", "End IP address",
						kw("netmask", "Specify the network mask", param("A.B.C.D", "Network mask", poolFlagGrammar(pool)...).set(pool).key(4)),
						kw("prefix-length", "Specify the prefix length", param("<1-32>", "Prefix length", poolFlagGrammar(pool)...).set(pool).key(4)),
					)))),
		kw("inside", "Inside address translation",
			kw("source", "Source address translation",
				kw("list", "Translate sources an access list permits",
					param("WORD", "Access list number or name",
						kw("interface", "Use an interface's address", interfaceParam("Interface name", overload(), vrfOverload())),
						// without overload: one pool address per inside host (nat_pool11.go)
						kw("pool", "Use an address pool", param("WORD", "Pool name", overload(), vrfOverload()).set(list).many().key(6)),
					)),
				kw("route-map", "Translate sources a route-map's permit entries match",
					param("WORD", "Route-map name",
						kw("interface", "Use an interface's address", interfaceParam("Interface name", overload(), vrfOverload())),
						kw("pool", "Use an address pool", param("WORD", "Pool name", overload(), vrfOverload())),
					)),
				cgnDeterministicGrammar(),
				kw("static", "Fixed translation",
					static("tcp"), static("udp"),
					param("A.B.C.D", "Inside local address",
						param("A.B.C.D", "Inside global address", natVRFNode(oneToOne)).set(oneToOne).many())))),
	)
}

// nat66Grammar is the global "nat66" command.
func nat66Grammar() *cliNode {
	prefix := func(b *iosB, t []string) error {
		p := NAT66Prefix{Inside: t[3], Outside: t[5], ChecksumNeutral: len(t) > 6}
		if netip.MustParsePrefix(p.Inside).Bits() != netip.MustParsePrefix(p.Outside).Bits() {
			return fmt.Errorf("the inside and outside prefixes must have the same length")
		}
		b.fw().NAT66 = append(b.fw().NAT66, p)
		return nil
	}
	return kw("nat66", "IPv6-to-IPv6 prefix translation",
		kw("prefix", "Translate between two prefixes",
			kw("inside", "Prefix used inside", param("X:X::X/M", "Inside prefix",
				kw("outside", "Prefix seen outside", param("X:X::X/M", "Outside prefix",
					kw("checksum-neutral", "Stateless RFC 6296 NPTv6: adjust the address, never the checksums").set(prefix).many()).set(prefix).many())))))
}

// accessListGrammar is the global numbered "access-list" command.
func accessListGrammar() *cliNode {
	return kw("access-list", "Add a standard access list entry",
		append([]*cliNode{param("<1-99>", "Standard access list number", aclEntry(func(_ *iosB, t []string) string { return t[1] }, 2)...)},
			numberedExtGrammar()...)...)
}

// namedACLGrammar is "ip access-list standard NAME" and its sub-mode.
func namedACLGrammar() (global, sub *cliNode) {
	global = kw("access-list", "Named access list",
		kw("standard", "Standard access list",
			param("WORD", "Access list name").enter(modeACL).set(func(b *iosB, t []string) error {
				b.acl = t[3]
				b.accessList(b.acl)
				return nil
			})))
	sub = kw("", "", aclEntry(func(b *iosB, _ []string) string { return b.acl }, 0)...)
	return global, sub
}

// aclSourceText is the IOS spelling of an access list source.
func aclSourceText(s string) string {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return s
	case p.Bits() == 32:
		return p.Addr().String()
	}
	w := ^uint32(0) >> p.Bits()
	return p.Addr().String() + " " + netip.AddrFrom4([4]byte{byte(w >> 24), byte(w >> 16), byte(w >> 8), byte(w)}).String()
}

// renderNAT writes the access lists and NAT statements.
func renderNAT(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	for _, l := range f.AccessLists {
		if numberedACL(l.Name) {
			for _, e := range l.Entries {
				w(0, "access-list %s %s %s", l.Name, e.Action, aclSourceText(e.Source))
			}
			continue
		}
		w(0, "ip access-list standard %s", l.Name)
		for _, e := range l.Entries {
			w(1, "%s %s", e.Action, aclSourceText(e.Source))
		}
	}
	if len(f.AccessLists) > 0 {
		sep()
	}
	for _, p := range f.NATPools {
		w(0, "ip nat pool %s %s %s prefix-length %d%s", p.Name, p.Start, p.End, p.Length, poolFlagText(p))
	}
	for _, r := range f.SourceNAT {
		kind, name := "interface", r.Interface
		if r.Pool != "" {
			kind, name = "pool", r.Pool
		}
		what, sel := "list", r.List
		if r.RouteMap != "" {
			what, sel = "route-map", r.RouteMap
		}
		ov := " overload"
		if r.NoOverload {
			ov = ""
		}
		w(0, "ip nat inside source %s %s %s %s%s%s", what, sel, kind, name, natVRFText(r.VRF), ov)
	}
	for _, s := range f.PortForwards {
		if s.Proto == "" {
			w(0, "ip nat inside source static %s %s%s", s.To, s.Glob, natVRFText(s.VRF))
			continue
		}
		to := netip.MustParseAddrPort(s.To)
		outside := s.Glob
		if s.In != "" {
			outside = "interface " + s.In
		}
		rng := ""
		if s.PortEnd != 0 {
			rng = fmt.Sprintf(" range %d", s.PortEnd)
		}
		w(0, "ip nat inside source static %s %s %d %s %d%s%s", s.Proto, to.Addr(), to.Port(), outside, s.DPort, natVRFText(s.VRF), rng)
	}
	for _, o := range f.OutsideNAT {
		w(0, "%s", natOutsideLine(o))
	}
	if f.NATHairpin {
		w(0, "ip nat hairpin")
	}
	renderCGN(f, w)
	renderCTHelpers(f, w)
	renderCTExclude(f, w)
	for _, p := range f.NAT66 {
		w(0, "nat66 prefix inside %s outside %s%s", p.Inside, p.Outside, map[bool]string{true: " checksum-neutral"}[p.ChecksumNeutral])
	}
}

// natVRFNode is "vrf NAME" on a NAT statement, followed by children; set (nil
// when the line must go on) applies a line that ends with the name.
func natVRFNode(set func(b *iosB, t []string) error, children ...*cliNode) *cliNode {
	name := param("WORD", "VRF of the inside local addresses", children...)
	if set != nil {
		name = name.set(set).many()
	}
	return kw("vrf", "Translate hosts of a VRF", name)
}

func natVRFText(vrf string) string {
	if vrf == "" {
		return ""
	}
	return " vrf " + vrf
}
