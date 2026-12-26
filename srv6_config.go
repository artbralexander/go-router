package main

// Segment routing over IPv6 (RFC 8402, 8754, 8986): configuration, grammar, rendering.
// docs/srv6.md explains the feature; the other parts are
//
//	srv6_sid.go    who has which SID (locators, functions, the allocator and its file)
//	srv6_msg.go    netlink encodings of the kernel's seg6local, seg6 and ip6 tunnels
//	srv6.go        the runtime: what the kernel must hold, and keeping it there
//	srv6_guard.go  the border of the SR domain (nftables)
//	srv6_linux.go  the kernel
//	srv6_bgp.go    BGP services over SRv6 (RFC 9252)
//	srv6_vrf.go    VPN routes through SIDs in the VRFs
//	srv6_isis.go   IS-IS extensions (RFC 9352)
//	cli_srv6.go    show commands and the API
//
//	segment-routing srv6
//	 encapsulation source-address X:X::X
//	 locators
//	  locator NAME
//	   prefix X:X::/N [block-len N] [node-len N] [func-bits N]
//	   format usid-f3216
//	   algorithm 128                         the locator of a flexible algorithm
//	interface IF
//	 segment-routing srv6                     the interface belongs to the SR domain
//	router bgp N
//	 address-family vpnv4|vpnv6
//	  neighbor X encapsulation-type srv6
//	 address-family ipv4|ipv6 vrf NAME
//	  segment-routing srv6 locator NAME
//	  segment-routing srv6 alloc mode per-vrf
//	router isis
//	 segment-routing srv6 locator NAME

import (
	"fmt"
	"net/netip"
	"slices"
)

// SRv6Config is "segment-routing srv6".
type SRv6Config struct {
	// Source is the outer source address of packets this router encapsulates; empty
	// takes the first global address of a loopback interface.
	Source   string        `json:"encapsulation_source,omitempty"`
	Locators []SRv6Locator `json:"locators,omitempty"`
}

// SRv6Locator is one "locator NAME".
type SRv6Locator struct {
	Name     string `json:"name"`
	Prefix   string `json:"prefix,omitempty"`
	BlockLen int    `json:"block_len,omitempty"` // 0: what is left of the prefix
	NodeLen  int    `json:"node_len,omitempty"`  // 0: 24 bits, or what is left
	FuncBits int    `json:"func_bits,omitempty"` // 0: 16
	Format   string `json:"format,omitempty"`    // "" or usid-f3216
	// Algorithm is the flexible algorithm (128-255) whose paths lead to the locator; 0 is
	// the ordinary shortest path.
	Algorithm int `json:"algorithm,omitempty"`
}

// VRFSRv6 is "segment-routing srv6 ..." of a VRF's address family.
type VRFSRv6 struct {
	Locator string `json:"locator,omitempty"`
	// PerVRF is "alloc mode per-vrf": the only mode there is, and the default
	PerVRF bool `json:"alloc_mode_per_vrf,omitempty"`
}

const srv6F3216 = "usid-f3216"

// srv6Loc is a locator with its lengths settled.
type srv6Loc struct {
	Name                   string
	Prefix                 netip.Prefix
	Block, Node, Func, Arg int
	USID                   bool
	Algo                   uint8 // the flexible algorithm, 0 without one
	// Explicit: the operator named the block length or uses micro-SIDs, so that the whole
	// block is known to be SIDs of this domain
	Explicit bool
}

// settle gives the lengths of a locator; ok is false when it has no prefix yet.
func (l SRv6Locator) settle() (srv6Loc, bool, error) {
	out := srv6Loc{Name: l.Name, USID: l.Format == srv6F3216, Func: l.FuncBits, Explicit: l.BlockLen != 0 || l.Format == srv6F3216}
	fail := func(f string, a ...any) (srv6Loc, bool, error) {
		return srv6Loc{}, false, fmt.Errorf("segment-routing srv6 locator %s: %s", l.Name, fmt.Sprintf(f, a...))
	}
	if l.Algorithm != 0 && (l.Algorithm < flexAlgoMin || l.Algorithm > flexAlgoMax) {
		return fail("algorithm must be %d-%d", flexAlgoMin, flexAlgoMax)
	}
	out.Algo = uint8(l.Algorithm)
	if l.Format != "" && l.Format != srv6F3216 {
		return fail("the format must be %s", srv6F3216)
	}
	if l.Prefix == "" {
		return out, false, nil
	}
	p, err := netip.ParsePrefix(l.Prefix)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return fail("%q is not an IPv6 prefix", l.Prefix)
	}
	if p.Masked() != p {
		return fail("%s has bits set beyond its length (%s?)", p, p.Masked())
	}
	if a := p.Addr(); a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsLoopback() {
		return fail("%s cannot be used for SIDs", p)
	}
	out.Prefix = p
	if out.Func == 0 {
		out.Func = 16
	}
	out.Block, out.Node = l.BlockLen, l.NodeLen
	if out.USID {
		if p.Bits() != 48 || l.BlockLen != 0 && l.BlockLen != 32 || l.NodeLen != 0 && l.NodeLen != 16 || out.Func != 16 {
			return fail("format %s needs a /48: 32 bits of block, 16 of node, 16 of function", srv6F3216)
		}
		out.Block, out.Node = 32, 16
	}
	n := p.Bits()
	switch {
	case out.Block == 0 && out.Node == 0:
		out.Node = min(24, n/2)
		out.Block = n - out.Node
	case out.Block == 0:
		out.Block = n - out.Node
	case out.Node == 0:
		out.Node = n - out.Block
	}
	if out.Block < 1 || out.Node < 1 || out.Block+out.Node != n {
		return fail("block and node length must add up to the prefix length %d", n)
	}
	if n < 16 || n > 112 {
		return fail("the prefix length must be 16-112")
	}
	if out.Func < 8 || out.Func > 20 {
		return fail("func-bits must be 8-20")
	}
	// The lowest byte stays free: the neighbour of an End.X SID is written there (srv6.go).
	if n+out.Func > 120 {
		return fail("prefix and function must leave 8 bits (%d+%d of at most 120)", n, out.Func)
	}
	return out, true, nil
}

// srv6Locators lists the locators that can be used, by name.
func (c *Config) srv6Locators() []srv6Loc {
	if c == nil || c.SRv6 == nil {
		return nil
	}
	var out []srv6Loc
	for _, l := range c.SRv6.Locators {
		if s, ok, err := l.settle(); ok && err == nil {
			out = append(out, s)
		}
	}
	return out
}

func srv6FindLoc(ls []srv6Loc, name string) (srv6Loc, bool) {
	i := slices.IndexFunc(ls, func(l srv6Loc) bool { return l.Name == name })
	if i < 0 {
		return srv6Loc{}, false
	}
	return ls[i], true
}

// srv6Domain lists the interfaces of the SR domain, those in the default table only: a
// VRF's interface leads to a customer.
func (c *Config) srv6Domain() []string {
	if c == nil || c.SRv6 == nil {
		return nil
	}
	var out []string
	for _, i := range c.Interfaces {
		if i.SRv6 && i.VRF == "" {
			out = append(out, i.Name)
		}
	}
	slices.Sort(out)
	return out
}

// srv6Source is the configured encapsulation source, or the first global address of a
// loopback interface of the default table.
func (c *Config) srv6Source() netip.Addr {
	if c == nil || c.SRv6 == nil {
		return netip.Addr{}
	}
	if a, err := netip.ParseAddr(c.SRv6.Source); err == nil {
		return a
	}
	var ifs []InterfaceConf
	for _, i := range c.Interfaces {
		if i.VRF == "" && loopbackRE.MatchString(i.Name) {
			ifs = append(ifs, i)
		}
	}
	slices.SortFunc(ifs, func(a, b InterfaceConf) int {
		if ifaceLess(a.Name, b.Name) {
			return -1
		}
		return 1
	})
	for _, i := range ifs {
		for _, s := range i.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() && p.Addr().IsGlobalUnicast() {
				return p.Addr()
			}
		}
	}
	return netip.Addr{}
}

// srv6Any: the VRF has a SID for some address family.
func (v *VRFConfig) srv6Any() bool {
	return v.BGP != nil && (v.BGP.SRv6["ipv4"].Locator != "" || v.BGP.SRv6["ipv6"].Locator != "")
}

// validateSRv6 checks what can never work. References to locators that do not exist are
// no error: the lines may come in any order, and "show segment-routing srv6" says so.
func validateSRv6(c *Config) error {
	for i := range c.VRFs { // one spelling of nothing, and of addresses, for JSON too
		if b := c.VRFs[i].BGP; b != nil && len(b.SRv6) > 0 {
			for k := range b.SRv6 {
				if k != "ipv4" && k != "ipv6" {
					return fmt.Errorf("vrf %s: segment-routing srv6: no address family %q", c.VRFs[i].Name, k)
				}
			}
			b.SRv6 = dropEmpty(b.SRv6)
		}
	}
	s := c.SRv6
	if s == nil {
		return nil
	}
	if s.Source != "" {
		a, err := netip.ParseAddr(s.Source)
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() {
			return fmt.Errorf("segment-routing srv6: encapsulation source-address %q is not a global IPv6 address", s.Source)
		}
		s.Source = a.String()
	}
	var ls []srv6Loc
	seen := map[string]bool{}
	for i, l := range s.Locators {
		if err := validObjName(l.Name); err != nil {
			return fmt.Errorf("segment-routing srv6: bad locator name %q", l.Name)
		}
		if seen[l.Name] {
			return fmt.Errorf("segment-routing srv6: locator %s is defined twice", l.Name)
		}
		seen[l.Name] = true
		x, ok, err := l.settle()
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		s.Locators[i].Prefix = x.Prefix.String()
		for _, o := range ls {
			if o.Prefix.Overlaps(x.Prefix) {
				return fmt.Errorf("segment-routing srv6: locators %s and %s overlap", o.Name, x.Name)
			}
		}
		// A micro-SID locator takes every address in it for a list of segments.
		if a := c.srv6Source(); x.USID && a.IsValid() && x.Prefix.Contains(a) {
			return fmt.Errorf("segment-routing srv6: the encapsulation source %s is inside the micro-SID locator %s", a, x.Name)
		}
		ls = append(ls, x)
	}
	return nil
}

// ---------------------------------------------------------------- grammar

const (
	modeSRv6     = "config-srv6"
	modeSRv6Locs = "config-srv6-locators"
	modeSRv6Loc  = "config-srv6-locator"
)

func (b *iosB) srv6() *SRv6Config {
	if b.c.SRv6 == nil {
		b.c.SRv6 = &SRv6Config{}
	}
	return b.c.SRv6
}

func (b *iosB) srv6Locator() *SRv6Locator {
	s := b.srv6()
	for i := range s.Locators {
		if s.Locators[i].Name == b.srv6Loc {
			return &s.Locators[i]
		}
	}
	s.Locators = append(s.Locators, SRv6Locator{Name: b.srv6Loc})
	return &s.Locators[len(s.Locators)-1]
}

// srv6Keyword finds or adds "segment-routing" in a mode: segment routing over MPLS has its own
// commands beside "srv6".
func srv6Keyword(n *cliNode, sub ...*cliNode) {
	mergeNodes(n, []*cliNode{kw("segment-routing", "Segment routing", sub...)})
}

func addSRv6Grammar(g map[string]*cliNode) {
	modePrompt[modeSRv6] = "config-srv6"
	modePrompt[modeSRv6Locs] = "config-srv6-locators"
	modePrompt[modeSRv6Loc] = "config-srv6-locator"

	srv6Keyword(g[modeGlobal], kw("srv6", "Segment routing over IPv6").enter(modeSRv6).set(func(b *iosB, _ []string) error {
		b.srv6()
		return nil
	}))
	g[modeSRv6] = kw("", "",
		kw("encapsulation", "Packets this router encapsulates",
			kw("source-address", "Outer source address",
				param("X:X::X", "IPv6 address (default: the first loopback interface's)").set(func(b *iosB, t []string) error {
					a, err := netip.ParseAddr(t[2])
					if err != nil {
						return err
					}
					b.srv6().Source = a.String()
					return nil
				}))),
		kw("locators", "Prefixes this router has its SIDs in").enter(modeSRv6Locs).set(func(b *iosB, _ []string) error {
			b.srv6()
			return nil
		}))
	g[modeSRv6Locs] = kw("", "",
		kw("locator", "A locator",
			param("WORD", "Locator name").enter(modeSRv6Loc).set(func(b *iosB, t []string) error {
				if err := validObjName(t[1]); err != nil {
					return fmt.Errorf("bad locator name %q", t[1])
				}
				b.srv6Loc = t[1]
				b.srv6Locator()
				return nil
			})))
	prefix := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[1])
		if err != nil {
			return err
		}
		l := b.srv6Locator()
		l.Prefix, l.BlockLen, l.NodeLen, l.FuncBits = p.String(), 0, 0, 0
		for i := 2; i+1 < len(t); i += 2 {
			switch v := atoi(t[i+1]); t[i] {
			case "block-len":
				l.BlockLen = v
			case "node-len":
				l.NodeLen = v
			case "func-bits":
				l.FuncBits = v
			}
		}
		_, _, err = l.settle()
		return err
	}
	fn := func() *cliNode {
		return kw("func-bits", "Length of the function", param("<8-20>", "Bits (default 16)").set(prefix).key(1))
	}
	node := func() *cliNode {
		return kw("node-len", "Length of the node part", param("<1-111>", "Bits (default 24)", fn()).set(prefix).key(1))
	}
	g[modeSRv6Loc] = kw("", "",
		kw("prefix", "The locator's prefix, announced to the SR domain",
			param("X:X::X/M", "IPv6 prefix",
				kw("block-len", "Length of the domain's SID block", param("<1-111>", "Bits", node(), fn()).set(prefix).key(1)),
				node(), fn()).set(prefix).key(1)),
		kw("format", "SID format",
			kw(srv6F3216, "Micro-SIDs (RFC 9800): 32 bits of block, 16 of node, 16 of function").set(func(b *iosB, t []string) error {
				l := b.srv6Locator()
				l.Format = t[1]
				_, _, err := l.settle()
				return err
			})),
		kw("algorithm", "The locator belongs to a flexible algorithm (RFC 9350)",
			param("<128-255>", "Algorithm whose paths lead to the locator").set(func(b *iosB, t []string) error {
				b.srv6Locator().Algorithm = atoi(t[1])
				return nil
			})))

	srv6Keyword(g[modeIf], kw("srv6", "The interface belongs to the SR domain: packets to SIDs are accepted on it").set(func(b *iosB, _ []string) error {
		b.ifConf(b.iface).SRv6 = true
		return nil
	}))

	fam := func(b *iosB, change func(v *VRFSRv6)) error {
		vb := b.curVRFNamed(b.bgpVRF).BGP
		if vb.SRv6 == nil {
			vb.SRv6 = map[string]VRFSRv6{}
		}
		v := vb.SRv6[b.bgpAF]
		change(&v)
		vb.SRv6[b.bgpAF] = v
		return nil
	}
	srv6Keyword(g[modeBGPVRF], kw("srv6", "The VRF's routes over SRv6 (RFC 9252)",
		kw("locator", "Locator of the VRF's SID",
			param("WORD", "Locator name").set(func(b *iosB, t []string) error {
				return fam(b, func(v *VRFSRv6) { v.Locator = t[3] })
			})),
		kw("alloc", "How SIDs are allocated",
			kw("mode", "How SIDs are allocated",
				kw("per-vrf", "One SID for the VRF (default)").set(func(b *iosB, _ []string) error {
					return fam(b, func(v *VRFSRv6) { v.PerVRF = true })
				})))))

	srv6Keyword(g[modeISIS], kw("srv6", "Announce SRv6 locators and SIDs (RFC 9352)",
		kw("locator", "A locator to announce",
			param("WORD", "Locator name").set(func(b *iosB, t []string) error {
				is := b.isis()
				is.SRv6Locators = appendUnique(is.SRv6Locators, t[3])
				return nil
			}).many())))

	for _, p := range childNamed(g[modeBGPAF], "neighbor").children {
		mergeNodes(p, []*cliNode{kw("encapsulation-type", "How packets to the neighbor's VPN routes travel",
			kw("srv6", "In IPv6, to the SIDs of the routes (RFC 9252)").set(func(b *iosB, t []string) error {
				if b.bgpAF != "ipv4-vpn" && b.bgpAF != "ipv6-vpn" && b.bgpAF != "evpn" {
					return fmt.Errorf("encapsulation-type belongs to address-family vpnv4, vpnv6 and l2vpn evpn")
				}
				b.neighbor(t[1]).setAFOptions(b.bgpAF, func(o *NeighborAFOptions) { o.SRv6 = true })
				return nil
			}))})
	}
}

// ---------------------------------------------------------------- rendering

func (l SRv6Locator) prefixLine() string {
	s := "prefix " + l.Prefix
	for _, o := range []struct {
		word string
		v    int
	}{{"block-len", l.BlockLen}, {"node-len", l.NodeLen}, {"func-bits", l.FuncBits}} {
		if o.v != 0 {
			s += fmt.Sprintf(" %s %d", o.word, o.v)
		}
	}
	return s
}

func renderSRv6(w func(int, string, ...any), sep func(), s *SRv6Config) {
	if s == nil {
		return
	}
	w(0, "segment-routing srv6")
	if s.Source != "" {
		w(1, "encapsulation source-address %s", s.Source)
	}
	if len(s.Locators) > 0 {
		w(1, "locators")
	}
	for _, l := range s.Locators {
		w(2, "locator %s", l.Name)
		if l.Algorithm != 0 {
			w(3, "algorithm %d", l.Algorithm)
		}
		if l.Format != "" {
			w(3, "format %s", l.Format)
		}
		if l.Prefix != "" {
			w(3, "%s", l.prefixLine())
		}
	}
	sep()
}

func srv6InterfaceLines(c *Config, add func(name, line string)) {
	for _, i := range c.Interfaces {
		if i.SRv6 {
			add(i.Name, "segment-routing srv6")
		}
	}
}

// renderVRFSRv6 is the lines of one address family of a VRF.
func renderVRFSRv6(v VRFSRv6) []string {
	var out []string
	if v.Locator != "" {
		out = append(out, "segment-routing srv6 locator "+v.Locator)
	}
	if v.PerVRF {
		out = append(out, "segment-routing srv6 alloc mode per-vrf")
	}
	return out
}
