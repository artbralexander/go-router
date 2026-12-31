package main

// Grammar and rendering of the OSPFv3 options in ospf6_opts.go and ospf6_ifopts.go, for
// "ipv6 router ospf" and "router ospfv3" alike: ios_ospfv3.go copies the router commands
// of the former for the latter. An IPv4 address family writes prefixes as address and
// mask, IPv6 as prefix/length.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

func ospf6AreaOf(b *iosB, id string) *OSPF6AreaConf {
	id = dottedArea(id)
	o := b.ospf6()
	i := slices.IndexFunc(o.Areas, func(a OSPF6AreaConf) bool { return a.ID == id })
	if i < 0 {
		o.Areas = append(o.Areas, OSPF6AreaConf{ID: id})
		i = len(o.Areas) - 1
	}
	return &o.Areas[i]
}

func ospf6NSSAArea(b *iosB, id string) nssaArea {
	a := ospf6AreaOf(b, id)
	return nssaArea{&a.Type, &a.NoSummary, &a.DefaultOriginate, &a.NSSA}
}

// checkFamily refuses a prefix that is not of the address family being configured.
func (b *iosB) checkFamily(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		if p, err = netip.ParsePrefix(s + "/32"); err != nil {
			return err
		}
	}
	if v4 := b.v3.cur != nil && b.v3.cur.fam == "ipv4"; p.Addr().Is4() != v4 {
		return fmt.Errorf("%s: an %s address family takes a prefix as %s", s, familyWord(v4),
			map[bool]string{true: "address and mask", false: "prefix/length"}[v4])
	}
	return nil
}

// ospf6PrefixNodes is a prefix in either spelling. more gives what may follow it, told how
// many tokens come before that.
func ospf6PrefixNodes(at int, set func(b *iosB, t []string) error, more func(k int) []*cliNode) []*cliNode {
	return []*cliNode{
		param("X:X::X/M", "IPv6 prefix", more(at+1)...).set(set).many().key(at + 1),
		param("A.B.C.D", "IP address (IPv4 address family)", param("A.B.C.D", "IP mask", more(at+2)...).set(set).many().key(at+2)),
	}
}

func addOSPF6OptsGrammar(g map[string]*cliNode) {
	root := g[modeOSPF6]
	filter := func(b *iosB, t []string) error {
		if a := ospf6AreaOf(b, t[1]); t[5] == "in" {
			a.FilterIn = t[4]
		} else {
			a.FilterOut = t[4]
		}
		return nil
	}
	nssaRange := func(set func(b *iosB, t []string) error) []*cliNode {
		f := func(b *iosB, t []string) error {
			if err := b.checkFamily(t[4]); err != nil {
				return err
			}
			return set(b, t)
		}
		return ospf6PrefixNodes(4, f, func(k int) []*cliNode {
			return []*cliNode{
				kw("not-advertise", "DoNotAdvertise this range").set(f).many().key(k),
				kw("cost", "User specified metric for this range",
					param("<0-16777215>", "Advertised metric for this range").set(f).many().key(k)),
			}
		})
	}
	for _, id := range childNamed(root, "area").children {
		id.children = slices.DeleteFunc(slices.Clone(id.children), func(n *cliNode) bool { return n.word == "nssa" }) // the two spellings of an area share the slice
		id.children = append(id.children, nssaGrammar(ospf6NSSAArea, nssaRange), vlink6Grammar(),
			kw("filter-list", "Filter networks between OSPF areas",
				kw("prefix", "Filter networks by a prefix-list",
					param("WORD", "Name of an IP prefix-list",
						kw("in", "Filter networks sent to this area").set(filter),
						kw("out", "Filter networks sent from this area").set(filter)))))
	}
	sum := func(b *iosB, t []string) error {
		if err := b.checkFamily(t[1]); err != nil {
			return err
		}
		p, rest, err := prefixArgs(t[1:])
		if err != nil {
			return err
		}
		s := OSPFSummaryAddr{Prefix: p.String()}
		if len(rest) > 0 {
			if rest[0] == "tag" {
				s.Tag = asnArg(rest[1])
			} else {
				s.NotAdvertise = true
			}
		}
		o := b.ospf6()
		if i := slices.IndexFunc(o.Summaries, func(x OSPFSummaryAddr) bool { return x.Prefix == s.Prefix }); i >= 0 {
			o.Summaries[i] = s
			return nil
		}
		o.Summaries = append(o.Summaries, s)
		return nil
	}
	root.children = append(root.children,
		kw("summary-prefix", "Summarize the external routes this router originates", ospf6PrefixNodes(1, sum, func(k int) []*cliNode {
			return []*cliNode{
				kw("not-advertise", "Suppress the externals the prefix covers, advertise nothing").set(sum).many().key(k),
				kw("tag", "Set the tag of the summary", param("<0-4294967295>", "Tag value").set(sum).many().key(k)),
			}
		})...),
		discardGrammar(func(b *iosB) **OSPFDiscard { return &b.ospf6().Discard }),
		kw("prefix-suppression", "Leave the prefixes of links between routers out of the LSAs").set(func(b *iosB, _ []string) error {
			b.ospf6().PrefixSuppression = true
			return nil
		}))

	root.children = append(root.children,
		kw("extended-lsa", "Extended LSAs (RFC 8362)", kw("only", "Use them instead of the others, on every router of the network").set(func(b *iosB, _ []string) error {
			b.ospf6().ExtendedOnly = true
			return nil
		})),
		kw("segment-routing", "Segment routing", append(srIGPNodes(func(b *iosB) *SRIGPConfig { // ios_sr.go
			o := b.ospf6()
			if o.SR == nil {
				o.SR = &SRIGPConfig{}
			}
			return o.SR
		}), srv6LocatorNode("RFC 9513", func(b *iosB) *[]string { return &b.ospf6().SRv6Locators }))...))

	ospf := childNamed(childNamed(g[modeIf], "ipv6"), "ospf")
	ospf.children = append(ospf.children, ospf6IfOptNodes(2, func(b *iosB, _ []string) *OSPF6IfaceOpts { return &b.ospf6If(b.iface).OSPF6IfaceOpts })...)
	net := childNamed(ospf, "network")
	net.children = append(net.children, ospf6NetworkNodes(0, func(v string) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error { b.ospf6If(b.iface).Network = v; return nil }
	})...)
	auth := childNamed(ospf, "authentication")
	auth.children = append(auth.children, kw("key-chain", "Use a key-chain for cryptographic authentication keys",
		param("WORD", "Name of key-chain").set(func(b *iosB, t []string) error {
			b.ospf6If(b.iface).Auth = &OSPF6Auth{KeyChain: t[4]}
			return nil
		}).key(3)))
	for _, id := range childNamed(auth, "key-id").children { // either one replaces the other
		id.children[0].children[0].children[0].children[0].key(3)
	}
}

// ospf6NetworkNodes are the network types without a designated router on every link.
func ospf6NetworkNodes(key int, set func(v string) func(b *iosB, t []string) error) []*cliNode {
	return []*cliNode{
		kw("point-to-multipoint", "Specify OSPFv3 point-to-multipoint network",
			kw("non-broadcast", "Specify non-broadcast point-to-multipoint network").set(set(ospfNetP2MPNB)).key(key)).set(set(ospfNetP2MP)).key(key),
		kw("non-broadcast", "Specify OSPFv3 NBMA network").set(set(ospfNetNBMA)).key(key),
	}
}

func renderOSPF6Options(w func(depth int, f string, a ...any), o *OSPF6Options) {
	for _, s := range o.Summaries {
		l := "summary-prefix " + iosPrefixArg(s.Prefix)
		switch {
		case s.NotAdvertise:
			l += " not-advertise"
		case s.Tag != 0:
			l += " tag " + strconv.FormatUint(uint64(s.Tag), 10)
		}
		w(1, "%s", l)
	}
	renderDiscard(w, o.Discard) // ospf_summary.go
	if o.PrefixSuppression {
		w(1, "prefix-suppression")
	}
	if o.ExtendedOnly {
		w(1, "extended-lsa only")
	}
	for _, n := range o.SRv6Locators { // srv6_ospf6.go
		w(1, "segment-routing srv6 locator %s", n)
	}
	for _, l := range append(srIGPLines(o.SR), o.FlexAlgoIGP.lines(true)...) { // ios_sr.go, flexalgo_config.go
		w(1, "%s", l)
	}
}

// iosPrefixArg writes an IPv4 prefix as address and mask, an IPv6 one with its length.
func iosPrefixArg(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Addr().String() + " " + maskString(p.Bits())
	}
	return s
}

// ospf6AreaOptLines are the lines of an area besides stub, nssa, default-cost and range.
func ospf6AreaOptLines(a OSPF6AreaConf) (out []string) {
	if a.AuthKeyChain != "" {
		out = append(out, "authentication key-chain "+a.AuthKeyChain)
	}
	if a.FilterIn != "" {
		out = append(out, "filter-list prefix "+a.FilterIn+" in")
	}
	if a.FilterOut != "" {
		out = append(out, "filter-list prefix "+a.FilterOut+" out")
	}
	return out
}
