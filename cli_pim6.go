package main

// show ipv6 pim ..., show ipv6 mroute and show ipv6 mld ...: the commands of cli_pim.go on
// the IPv6 instances, under the names IOS XE gives them.

func pim6ShowNodes(vrfNode func(func() *cliNode) *cliNode) []*cliNode {
	six := func(f func(*cliCtx, []string) error) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			c.mcast6 = true
			defer func() { c.mcast6 = false }()
			return f(c, a)
		}
	}
	mapping := six(func(c *cliCtx, _ []string) error { return c.showPIMMapping() })
	pim := func() []*cliNode {
		return []*cliNode{
			kw("neighbor", "PIM neighbor information",
				interfaceParam("Interface name").do(six(func(c *cliCtx, a []string) error { return c.showPIMNeighbors(a[0]) })),
			).do(six(func(c *cliCtx, _ []string) error { return c.showPIMNeighbors("") })),
			kw("interface", "PIM interface information",
				kw("df", "Designated forwarders of bidirectional RPs",
					param("X:X::X", "RP address").do(six(func(c *cliCtx, a []string) error { return c.showPIMDF(a[0]) })),
				).do(six(func(c *cliCtx, _ []string) error { return c.showPIMDF("") })),
				interfaceParam("Interface name").do(six(func(c *cliCtx, a []string) error { return c.showPIMInterfaces(a[0]) })),
			).do(six(func(c *cliCtx, _ []string) error { return c.showPIMInterfaces("") })),
			kw("group-map", "Group-to-RP mappings, or the RP of one group",
				param("X:X::X", "Group address").do(six(func(c *cliCtx, a []string) error { return c.showPIMRPHash(a[0]) })),
			).do(mapping),
			kw("bsr", "Bootstrap router",
				kw("election", "State of the election").do(six(func(c *cliCtx, _ []string) error { return c.showPIMBSR() })),
				kw("rp-cache", "Candidate RPs and the groups they serve").do(mapping)),
			kw("assert", "Assert winners and losers per interface").do(six(func(c *cliCtx, _ []string) error { return c.showPIMAsserts() })),
		}
	}
	mroute := func() []*cliNode {
		return []*cliNode{
			kw("count", "Packets per source and group").do(six(func(c *cliCtx, _ []string) error { return c.showMroute(true) })),
			param("X:X::X", "Group or source address",
				param("X:X::X", "Source or group address").do(six(func(c *cliCtx, a []string) error { return c.showMroute(false, a[0], a[1]) })),
			).do(six(func(c *cliCtx, a []string) error { return c.showMroute(false, a[0]) })),
		}
	}
	all := six(func(c *cliCtx, _ []string) error { return c.showMroute(false) })
	mld := func() []*cliNode {
		return []*cliNode{
			kw("groups", "MLD group membership",
				kw("detail", "With sources and timers").do(six(func(c *cliCtx, _ []string) error { return c.showIGMPGroups(true) })),
			).do(six(func(c *cliCtx, _ []string) error { return c.showIGMPGroups(false) })),
			kw("interface", "MLD interface information").do(six(func(c *cliCtx, _ []string) error { return c.showIGMPInterfaces() })),
		}
	}
	rpf := func() *cliNode {
		return param("X:X::X", "Source or RP address").do(six(func(c *cliCtx, a []string) error { return c.showRPF(a[0]) }))
	}
	return []*cliNode{
		kw("rpf", "The reverse path multicast uses toward an address", rpf(), vrfNode(func() *cliNode { return kw("", "", rpf()) })),
		kw("pim", "PIM information", append(pim(), vrfNode(func() *cliNode { return kw("", "", pim()...) }))...),
		kw("mroute", "IPv6 multicast routing table", append(mroute(), vrfNode(func() *cliNode { return kw("", "", mroute()...).do(all) }))...).do(all),
		kw("mld", "MLD information", append(mld(), vrfNode(func() *cliNode { return kw("", "", mld()...) }))...),
	}
}
