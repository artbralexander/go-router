package main

import (
	"fmt"
	"strconv"
)

// IOS grammar and rendering for IS-IS.

var isisAuthKinds = []string{"clear", "md5", "hmac-sha-1", "hmac-sha-256", "hmac-sha-384", "hmac-sha-512"}

// authNodes builds "<clear|md5|hmac-sha-N> KEY [key-id N]" starting at token index i
// (the index of the type word); set receives the parsed key, or nil for "no ...".
func authNodes(set func(b *iosB, a *ISISAuth)) []*cliNode {
	var out []*cliNode
	for _, k := range isisAuthKinds {
		k := k
		apply := func(b *iosB, t []string) error {
			i := 0
			for i < len(t) && t[i] != k {
				i++
			}
			if i+1 >= len(t) {
				return fmt.Errorf("incomplete command")
			}
			a := &ISISAuth{Type: k, Key: t[i+1]}
			if i+3 < len(t) && t[i+2] == "key-id" {
				a.KeyID = atoi(t[i+3])
			}
			set(b, a)
			return nil
		}
		keyID := kw("key-id", "RFC 5310 key identifier",
			param("<0-65535>", "Key ID").set(apply))
		out = append(out, kw(k, authHelp(k), param("WORD", "The password or key", keyID).set(apply)))
	}
	return out
}

func authHelp(k string) string {
	switch k {
	case "clear":
		return "Cleartext password (RFC 1195)"
	case "md5":
		return "HMAC-MD5 (RFC 5304)"
	}
	return "HMAC-SHA (RFC 5310)"
}

func levelNodes(help string, f func(b *iosB, level string)) []*cliNode {
	var out []*cliNode
	for _, l := range []string{"level-1", "level-1-2", "level-2-only"} {
		l := l
		out = append(out, kw(l, help+" "+l).set(func(b *iosB, _ []string) error { f(b, l); return nil }))
	}
	return out
}

func numNode(name, help, rng string, f func(b *iosB, v int)) *cliNode {
	return kw(name, help, param(rng, "Value").set(func(b *iosB, t []string) error { f(b, atoi(t[len(t)-1])); return nil })).
		negatable().set(func(b *iosB, t []string) error {
		if t[0] == "no" {
			f(b, 0)
			return nil
		}
		return fmt.Errorf("incomplete command")
	})
}

func flagNode(name, help string, f func(b *iosB, on bool)) *cliNode {
	return kw(name, help).negatable().set(func(b *iosB, t []string) error { f(b, t[0] != "no"); return nil })
}

func isisRouterNodes(extra ...*cliNode) []*cliNode {
	is := func(b *iosB) *ISISConfig { return b.isis() }
	nodes := []*cliNode{
		kw("net", "A Network Entity Title for this process",
			param("WORD", "XX.XXXX. ... .XXXX.XX").set(func(b *iosB, t []string) error { is(b).NET = t[1]; return nil })),
		kw("hostname", "Dynamic hostname advertised in LSPs",
			param("WORD", "Hostname").set(func(b *iosB, t []string) error { is(b).Hostname = t[1]; return nil })),
		kw("is-type", "Area type (level) of this router", levelNodes("Act as", func(b *iosB, l string) {
			is(b).IsType = l
			if l == "level-2-only" {
				is(b).IsType = ""
			}
		})...),
		kw("metric-style", "Use old-style (ISO 10589) or new-style packet formats",
			kw("wide", "Send and accept only new-style TLVs").set(func(b *iosB, _ []string) error { is(b).MetricStyle = ""; return nil }),
			kw("narrow", "Send and accept only old-style TLVs").set(func(b *iosB, _ []string) error { is(b).MetricStyle = "narrow"; return nil }),
			kw("transition", "Send and accept both styles").set(func(b *iosB, _ []string) error { is(b).MetricStyle = "transition"; return nil })),
		kw("set-overload-bit", "Signal other routers not to use this router as transit",
			kw("on-startup", "Set the bit for a period after startup",
				param("<1-86400>", "Seconds").set(func(b *iosB, t []string) error { is(b).OverloadOnStartup = atoi(t[2]); return nil })),
		).negatable().set(func(b *iosB, t []string) error {
			on := t[0] != "no"
			is(b).SetOverload = on
			if !on {
				is(b).OverloadOnStartup = 0
			}
			return nil
		}),
		kw("default-information", "Control distribution of default information",
			kw("originate", "Distribute a default route").negatable().set(func(b *iosB, t []string) error {
				is(b).DefaultOriginate = t[0] != "no"
				return nil
			})),
		kw("area-password", "Configure the authentication password for an area (Level-1 LSPs and SNPs)",
			authNodes(func(b *iosB, a *ISISAuth) { is(b).AreaAuth = a })...).negatable().
			set(func(b *iosB, t []string) error {
				if t[0] != "no" {
					return fmt.Errorf("incomplete command")
				}
				is(b).AreaAuth = nil
				return nil
			}),
		kw("domain-password", "Set the authentication password for a routing domain (Level-2 LSPs and SNPs)",
			authNodes(func(b *iosB, a *ISISAuth) { is(b).DomainAuth = a })...).negatable().
			set(func(b *iosB, t []string) error {
				if t[0] != "no" {
					return fmt.Errorf("incomplete command")
				}
				is(b).DomainAuth = nil
				return nil
			}),
		numNode("lsp-mtu", "Set the maximum LSP packet size", "<128-9000>", func(b *iosB, v int) { is(b).LSPMTU = v }),
		numNode("lsp-refresh-interval", "Set LSP refresh interval", "<1-65535>", func(b *iosB, v int) { is(b).LSPRefresh = v }),
		numNode("max-lsp-lifetime", "Set maximum LSP lifetime", "<350-65535>", func(b *iosB, v int) { is(b).LSPLife = v }),
		numNode("lsp-gen-interval", "Minimum interval between regenerating our LSP", "<1-120>", func(b *iosB, v int) { is(b).LSPGen = v }),
		numNode("maximum-paths", "Maximum number of equal-cost paths per route", "<1-64>", func(b *iosB, v int) { is(b).MaxPaths = v }),
		kw("advertise", "Advertise prefixes",
			kw("passive-only", "Advertise only prefixes of passive interfaces").negatable().set(func(b *iosB, t []string) error {
				is(b).AdvertisePassiveOnly = t[0] != "no"
				return nil
			})),
		flagNode("set-attached-bit", "Always set the attached bit in Level-1 LSPs", func(b *iosB, on bool) { is(b).SetAttached = on }),
		flagNode("ignore-attached-bit", "Do not install a default route from the attached bit", func(b *iosB, on bool) { is(b).IgnoreAttached = on }),
		flagNode("ignore-lsp-errors", "Accept LSPs with checksum errors", func(b *iosB, on bool) { is(b).IgnoreLSPError = on }),
		kw("passive-interface", "Suppress routing updates on an interface",
			interfaceParam("Interface name or address").set(func(b *iosB, t []string) error { b.isisIf(t[1]).Passive = true; return nil }).many()),
		kw("redistribute", "Redistribute information from another routing protocol",
			append(redistNodes("isis", func(b *iosB, p string) { is(b).Redistribute = appendUnique(is(b).Redistribute, p) }),
				kw("isis", "Leak IS-IS routes between levels",
					kw("level-2", "From Level 2",
						kw("into", "Into",
							kw("level-1", "Level 1").negatable().set(func(b *iosB, t []string) error {
								is(b).LeakL2L1 = t[0] != "no"
								return nil
							})))))...),
	}
	return append(nodes, extra...)
}

// isisIfNodes are the "isis ..." interface subcommands.
func isisIfNodes() []*cliNode {
	ic := func(b *iosB) *ISISIfaceConf { return b.isisIf(b.iface) }
	return []*cliNode{
		kw("metric", "Configure the metric for interface",
			param("<1-16777215>", "Metric value").set(func(b *iosB, t []string) error { ic(b).Metric = atoi(t[2]); return nil })),
		kw("circuit-type", "Configure circuit type for interface", levelNodes("Level", func(b *iosB, l string) {
			ic(b).CircuitType = l
		})...),
		kw("network", "Configure network type for interface",
			kw("point-to-point", "Point-to-point network type").set(func(b *iosB, _ []string) error { ic(b).Network = ""; return nil }),
			kw("broadcast", "Broadcast network type (DIS election)").set(func(b *iosB, _ []string) error { ic(b).Network = "broadcast"; return nil })),
		kw("hello-interval", "Set the hello interval",
			param("<1-600>", "Seconds").set(func(b *iosB, t []string) error { ic(b).HelloInterval = atoi(t[2]); return nil })),
		kw("hello-multiplier", "Set the hello multiplier",
			param("<2-100>", "Hello intervals before the neighbor is declared down").set(func(b *iosB, t []string) error { ic(b).HelloMultiplier = atoi(t[2]); return nil })),
		kw("csnp-interval", "Set the CSNP interval",
			param("<1-600>", "Seconds").set(func(b *iosB, t []string) error { ic(b).CSNPInterval = atoi(t[2]); return nil })),
		kw("priority", "Set the DIS election priority",
			param("<0-127>", "Priority").set(func(b *iosB, t []string) error { v := atoi(t[2]); ic(b).Priority = &v; return nil })),
		kw("password", "Configure the authentication password for hellos",
			authNodes(func(b *iosB, a *ISISAuth) { ic(b).Auth = a })...).negatable().
			set(func(b *iosB, t []string) error {
				if t[0] != "no" {
					return fmt.Errorf("incomplete command")
				}
				ic(b).Auth = nil
				return nil
			}),
		kw("bfd", "Fast failure detection with BFD").set(func(b *iosB, _ []string) error { ic(b).BFD = true; return nil }),
		kw("hello-padding", "Pad hellos to the full MTU",
			kw("disable", "Do not pad hellos").set(func(b *iosB, _ []string) error { f := false; ic(b).HelloPadding = &f; return nil }),
			kw("enable", "Pad hellos (default)").set(func(b *iosB, _ []string) error { ic(b).HelloPadding = nil; return nil })),
		flagNode("prefix-suppression", "Do not advertise the interface prefix (RFC 6860 style)", func(b *iosB, on bool) { ic(b).PrefixSuppress = on }),
		isisFRRIfNode(ic),
	}
}

func authLine(kind string, a *ISISAuth) string {
	s := fmt.Sprintf("%s %s %s", kind, a.Type, a.Key)
	if a.KeyID != 0 {
		s += " key-id " + strconv.Itoa(a.KeyID)
	}
	return s
}

// isisRouterLines renders the body of "router isis" after net and hostname.
func isisRouterLines(is *ISISConfig) []string {
	var l []string
	if is.IsType != "" && is.IsType != "level-2-only" {
		l = append(l, "is-type "+is.IsType)
	}
	if is.MetricStyle != "" && is.MetricStyle != "wide" {
		l = append(l, "metric-style "+is.MetricStyle)
	}
	if is.SetOverload {
		l = append(l, "set-overload-bit")
	} else if is.OverloadOnStartup > 0 {
		l = append(l, fmt.Sprintf("set-overload-bit on-startup %d", is.OverloadOnStartup))
	}
	if is.DefaultOriginate {
		l = append(l, "default-information originate")
	}
	if is.LinkState != nil {
		l = append(l, is.LinkState.line()) // bgp_ls.go
	}
	if is.AreaAuth != nil {
		l = append(l, authLine("area-password", is.AreaAuth))
	}
	if is.DomainAuth != nil {
		l = append(l, authLine("domain-password", is.DomainAuth))
	}
	for _, n := range []struct {
		name string
		v    int
	}{{"lsp-mtu", is.LSPMTU}, {"lsp-refresh-interval", is.LSPRefresh}, {"max-lsp-lifetime", is.LSPLife},
		{"lsp-gen-interval", is.LSPGen}, {"maximum-paths", is.MaxPaths}} {
		if n.v != 0 {
			l = append(l, fmt.Sprintf("%s %d", n.name, n.v))
		}
	}
	for _, f := range []struct {
		on   bool
		line string
	}{{is.AdvertisePassiveOnly, "advertise passive-only"}, {is.SetAttached, "set-attached-bit"},
		{is.IgnoreAttached, "ignore-attached-bit"}, {is.IgnoreLSPError, "ignore-lsp-errors"},
		{is.LeakL2L1, isisLeakLine(is)}} { // isis_levels.go
		if f.on {
			l = append(l, f.line)
		}
	}
	for _, n := range is.SRv6Locators { // srv6_isis.go
		l = append(l, "segment-routing srv6 locator "+n)
	}
	return append(append(append(l, isisOptLines(is)...), is.FastReroute.lines()...), append(append(srIGPLines(is.SR), teIGPLines(is.TE)...), is.FlexAlgoIGP.lines(false)...)...) // isis_opts.go, igp_frr.go, ios_sr.go, ios_te.go, flexalgo_config.go
}

// isisIfLines renders the "isis ..." interface commands (without ip router isis).
func isisIfLines(i ISISIfaceConf) []string {
	var l []string
	if i.Metric != 0 {
		l = append(l, fmt.Sprintf("isis metric %d", i.Metric))
	}
	if i.Metric6 != 0 {
		l = append(l, fmt.Sprintf("isis ipv6 metric %d", i.Metric6))
	}
	if i.CircuitType != "" {
		l = append(l, "isis circuit-type "+i.CircuitType)
	}
	if i.Network == "broadcast" {
		l = append(l, "isis network broadcast")
	}
	if i.NoNodeSID { // ios_sr.go
		l = append(l, "isis prefix-attributes n-flag-clear")
	}
	l = append(l, i.FlexAlgoIface.lines("isis")...) // flexalgo_config.go
	l = append(l, i.FRR.lines()...)                 // igp_frr.go
	if i.BFD {
		l = append(l, "isis bfd")
	}
	if i.HelloInterval != 0 {
		l = append(l, fmt.Sprintf("isis hello-interval %d", i.HelloInterval))
	}
	if i.HelloMultiplier != 0 {
		l = append(l, fmt.Sprintf("isis hello-multiplier %d", i.HelloMultiplier))
	}
	if i.CSNPInterval != 0 {
		l = append(l, fmt.Sprintf("isis csnp-interval %d", i.CSNPInterval))
	}
	if i.Priority != nil {
		l = append(l, fmt.Sprintf("isis priority %d", *i.Priority))
	}
	if i.Auth != nil {
		l = append(l, authLine("isis password", i.Auth))
	}
	if i.HelloPadding != nil && !*i.HelloPadding {
		l = append(l, "isis hello-padding disable")
	}
	if i.PrefixSuppress {
		l = append(l, "isis prefix-suppression")
	}
	return l
}
