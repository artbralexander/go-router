package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// Segment routing: IOS XE grammar and rendering.
//
//	segment-routing mpls
//	 global-block 16000 23999
//	 local-block 15000 15999
//	 set-attributes
//	  address-family ipv4
//	   sr-label-preferred
//	   explicit-null
//	 connected-prefix-sid-map
//	  address-family ipv4
//	   192.0.2.1/32 index 1 range 1
//	 mapping-server
//	  prefix-sid-map
//	   address-family ipv4
//	    198.51.100.0/24 index 100 range 32
//	router isis | router ospf 1
//	 segment-routing mpls
//	 segment-routing prefix-sid-map advertise-local
//	 segment-routing prefix-sid-map receive disable

const (
	modeSR       = "config-srmpls"
	modeSRConn   = "config-srmpls-conn"
	modeSRAttr   = "config-srmpls-attr"
	modeSRMap    = "config-srmpls-ms"
	modeSRMapPfx = "config-srmpls-ms-pfx"
)

// srAFMode is the address family mode below one of the modes above.
func srAFMode(mode string, v6 bool) string {
	if v6 {
		return mode + "-af6"
	}
	return mode + "-af"
}

// srDataplaneNodes are the children of the global "segment-routing" keyword, one per
// data plane: another one is added here, with its field in SegmentRoutingConfig and its
// lines in renderSegmentRouting.
func srDataplaneNodes() []*cliNode {
	return []*cliNode{
		kw("mpls", "Segment routing with the MPLS data plane").enter(modeSR).set(func(b *iosB, _ []string) error { b.srMPLS(); return nil }),
		srteConfigNode(), // srte_config.go
	}
}

// srIGPNodes are the children of "segment-routing" in router isis and router ospf.
func srIGPNodes(c func(b *iosB) *SRIGPConfig) []*cliNode {
	return []*cliNode{
		kw("mpls", "Advertise and use SIDs with the MPLS data plane").set(func(b *iosB, _ []string) error { c(b).MPLS = true; return nil }),
		kw("prefix-sid-map", "Mapping server entries",
			kw("advertise-local", "Advertise the entries of this router's mapping server").set(func(b *iosB, _ []string) error { c(b).AdvertiseMap = true; return nil }),
			kw("receive", "Use the entries other mapping servers advertise (the default)",
				kw("disable", "Do not use them").set(func(b *iosB, _ []string) error { c(b).IgnoreMap = true; return nil }).key(3),
			).set(func(b *iosB, _ []string) error { c(b).IgnoreMap = false; return nil }).key(3)),
	}
}

func (b *iosB) srMPLS() *SRMPLSConfig {
	if b.c.SegmentRouting == nil {
		b.c.SegmentRouting = &SegmentRoutingConfig{}
	}
	if b.c.SegmentRouting.MPLS == nil {
		b.c.SegmentRouting.MPLS = &SRMPLSConfig{}
	}
	return b.c.SegmentRouting.MPLS
}

func (b *iosB) srAF(v6 bool) *SRAF {
	m := b.srMPLS()
	p := &m.IPv4
	if v6 {
		p = &m.IPv6
	}
	if *p == nil {
		*p = &SRAF{}
	}
	return *p
}

// putSRMap adds an entry or replaces the one of its prefix; the list stays sorted, so
// that the order of typing does not matter.
func putSRMap(l *[]SRMap, m SRMap) {
	*l = slices.DeleteFunc(*l, func(x SRMap) bool { return x.Prefix == m.Prefix })
	*l = append(*l, m)
	slices.SortStableFunc(*l, func(a, b SRMap) int {
		x, _ := netip.ParsePrefix(a.Prefix)
		y, _ := netip.ParsePrefix(b.Prefix)
		return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
	})
}

// srMapNode is "P/L index|absolute N [range N]" of an address family.
func srMapNode(v6 bool, list func(b *iosB) *[]SRMap) *cliNode {
	set := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[0])
		if err != nil || p.Addr().Is6() != v6 || p.Addr().Is4In6() {
			return fmt.Errorf("%q is not a prefix of this address family", t[0])
		}
		m := SRMap{Prefix: p.Masked().String(), Index: uint32(atoi(t[2])), Absolute: t[1] == "absolute"}
		if len(t) > 4 && atoi(t[4]) != 1 {
			m.Range = atoi(t[4])
		}
		putSRMap(list(b), m)
		return nil
	}
	name, help := "A.B.C.D/M", "IPv4 prefix"
	if v6 {
		name, help = "X:X:X:X::X/<0-128>", "IPv6 prefix"
	}
	rng := func() *cliNode {
		return kw("range", "SIDs for the prefixes that follow too", param("<1-65535>", "Number of prefixes").set(set).key(1))
	}
	return param(name, help,
		kw("index", "SID index: its place in the global block", param("<0-1048575>", "Index", rng()).set(set).key(1)),
		kw("absolute", "The label, which lies in the global block", param("<16-1048575>", "Label", rng()).set(set).key(1)))
}

func addSRGrammar(g map[string]*cliNode) {
	block := func(word, help string, set func(m *SRMPLSConfig, b *SRBlock)) *cliNode {
		return kw(word, help, param("<16-1048575>", "First label", param("<16-1048575>", "Last label").set(func(b *iosB, t []string) error {
			r := &SRBlock{uint32(atoi(t[1])), uint32(atoi(t[2]))}
			if err := r.validate(word); err != nil {
				return err
			}
			set(b.srMPLS(), r)
			return nil
		}).key(1)))
	}
	nop := func(*iosB, []string) error { return nil }
	af := func(mode string) *cliNode {
		var fams []*cliNode
		for _, v6 := range []bool{false, true} {
			f := "ipv4"
			if v6 {
				f = "ipv6"
			}
			fams = append(fams, kw(f, "Address family").enter(srAFMode(mode, v6)).set(nop))
		}
		return kw("address-family", "Enter address family configuration mode", fams...)
	}
	g[modeSR] = kw("", "",
		block("global-block", "Labels of prefix SIDs (SRGB), the same on every router if possible", func(m *SRMPLSConfig, b *SRBlock) { m.GlobalBlock = b }),
		block("local-block", "Labels set aside for local SIDs (SRLB)", func(m *SRMPLSConfig, b *SRBlock) { m.LocalBlock = b }),
		kw("set-attributes", "Attributes of segment routing labels").enter(modeSRAttr).set(nop),
		kw("connected-prefix-sid-map", "SIDs of this router's own prefixes").enter(modeSRConn).set(nop),
		kw("mapping-server", "SIDs for prefixes of routers without segment routing").enter(modeSRMap).set(nop))
	g[modeSRConn] = kw("", "", af(modeSRConn))
	g[modeSRAttr] = kw("", "", af(modeSRAttr))
	g[modeSRMap] = kw("", "", kw("prefix-sid-map", "Prefix to SID table").enter(modeSRMapPfx).set(nop))
	g[modeSRMapPfx] = kw("", "", af(modeSRMapPfx))
	for _, m := range []string{modeSR, modeSRConn, modeSRAttr, modeSRMap, modeSRMapPfx} {
		modePrompt[m] = m
	}
	for _, v6 := range []bool{false, true} {
		g[srAFMode(modeSRConn, v6)] = kw("", "", srMapNode(v6, func(b *iosB) *[]SRMap { return &b.srAF(v6).Connected }))
		g[srAFMode(modeSRMapPfx, v6)] = kw("", "", srMapNode(v6, func(b *iosB) *[]SRMap { return &b.srMPLS().Mapping }))
		g[srAFMode(modeSRAttr, v6)] = kw("", "",
			kw("sr-label-preferred", "Use the segment routing label where LDP has one too").set(func(b *iosB, _ []string) error { b.srAF(v6).Preferred = true; return nil }),
			kw("explicit-null", "Ask the neighbors for an explicit null label on packets for our SIDs").set(func(b *iosB, _ []string) error { b.srAF(v6).ExplicitNull = true; return nil }))
		for _, m := range []string{modeSRConn, modeSRAttr, modeSRMapPfx} {
			modePrompt[srAFMode(m, v6)] = m + "-af"
		}
	}
	addSRTEGrammar(g)
	g[modeGlobal].children = append(g[modeGlobal].children, kw("segment-routing", "Segment routing", srDataplaneNodes()...))

	sr := func(p **SRIGPConfig) *SRIGPConfig {
		if *p == nil {
			*p = &SRIGPConfig{}
		}
		return *p
	}
	g[modeISIS].children = append(g[modeISIS].children, kw("segment-routing", "Segment routing",
		srIGPNodes(func(b *iosB) *SRIGPConfig { return sr(&b.isis().SR) })...))
	g[modeOSPF].children = append(g[modeOSPF].children, kw("segment-routing", "Segment routing",
		srIGPNodes(func(b *iosB) *SRIGPConfig { return sr(&b.ospf().SR) })...))
	attr := func(f func(b *iosB) *bool) *cliNode {
		return kw("prefix-attributes", "Attributes of the interface's prefixes",
			kw("n-flag-clear", "The address does not name this router: an anycast address").set(func(b *iosB, _ []string) error { *f(b) = true; return nil }))
	}
	if n := childNamed(g[modeIf], "isis"); n != nil {
		n.children = append(n.children, attr(func(b *iosB) *bool { return &b.isisIf(b.iface).NoNodeSID }))
	}
	if n := childNamed(childNamed(g[modeIf], "ip"), "ospf"); n != nil {
		n.children = append(n.children, attr(func(b *iosB) *bool { return &b.ospfIf(b.iface).NoNodeSID }))
	}
}

// isSRAFMode reports whether exit-address-family leaves the mode.
func isSRAFMode(m string) bool {
	for _, x := range []string{modeSRConn, modeSRAttr, modeSRMapPfx, modeSRConnAlgo} {
		if m == srAFMode(x, false) || m == srAFMode(x, true) {
			return true
		}
	}
	return false
}

func renderSegmentRouting(w func(int, string, ...any), sep func(), c *SegmentRoutingConfig) {
	if c == nil {
		return
	}
	if c.MPLS != nil {
		renderSRMPLS(w, c.MPLS)
		sep()
	}
	if c.TE != nil {
		renderSRTE(w, c.TE)
		sep()
	}
}

func renderSRMPLS(w func(int, string, ...any), m *SRMPLSConfig) {
	w(0, "segment-routing mpls")
	if b := m.GlobalBlock; b != nil {
		w(1, "global-block %d %d", b.Lo, b.Hi)
	}
	if b := m.LocalBlock; b != nil {
		w(1, "local-block %d %d", b.Lo, b.Hi)
	}
	// section prints a sub-mode with the families that have lines
	type afLines struct {
		af    string
		lines []string
	}
	blocks := func(depth int, head string, all []afLines) {
		first := true
		for _, b := range all {
			if len(b.lines) == 0 {
				continue
			}
			if first {
				w(depth, "%s", head)
				first = false
			}
			w(depth+1, "address-family %s", b.af)
			for _, l := range b.lines {
				w(depth+2, "%s", l)
			}
			w(depth+1, "exit-address-family")
		}
	}
	section := func(depth int, head string, lines func(v6 bool) []string) {
		blocks(depth, head, []afLines{{"ipv4", lines(false)}, {"ipv6", lines(true)}})
	}
	entry := func(e SRMap) string {
		kind := "index"
		if e.Absolute {
			kind = "absolute"
		}
		return fmt.Sprintf("%s %s %d range %d", e.Prefix, kind, e.Index, e.count())
	}
	section(1, "set-attributes", func(v6 bool) (l []string) {
		if m.af(v6).Preferred {
			l = append(l, "sr-label-preferred")
		}
		if m.af(v6).ExplicitNull {
			l = append(l, "explicit-null")
		}
		return l
	})
	entries := func(es []SRMap) (l []string) {
		for _, e := range es {
			l = append(l, entry(e))
		}
		return l
	}
	var conn []afLines
	for _, v6 := range []bool{false, true} {
		af := "ipv4"
		if v6 {
			af = "ipv6"
		}
		conn = append(conn, afLines{af, entries(m.af(v6).Connected)})
		for _, f := range m.af(v6).Flex { // flexalgo_config.go
			conn = append(conn, afLines{fmt.Sprintf("%s algorithm %d", af, f.Algorithm), entries(f.Connected)})
		}
	}
	blocks(1, "connected-prefix-sid-map", conn)
	if len(m.Mapping) > 0 {
		w(1, "mapping-server")
		section(2, "prefix-sid-map", func(v6 bool) (l []string) {
			for _, e := range m.Mapping {
				if isV6Text(e.Prefix) == v6 {
					l = append(l, entry(e))
				}
			}
			return l
		})
	}
}

// srIGPLines are the lines of router isis and router ospf.
func srIGPLines(c *SRIGPConfig) []string {
	if c == nil {
		return nil
	}
	var l []string
	if c.MPLS {
		l = append(l, "segment-routing mpls")
	}
	if c.AdvertiseMap {
		l = append(l, "segment-routing prefix-sid-map advertise-local")
	}
	if c.IgnoreMap {
		l = append(l, "segment-routing prefix-sid-map receive disable")
	}
	return l
}
