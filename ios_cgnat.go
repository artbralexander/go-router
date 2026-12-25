package main

// IOS grammar and rendering of carrier-grade NAT (cgnat.go). The words are those of
// IOS XE; "max-sets" and "ip nat inside source deterministic" are bgprouter's own.
//
//	ip nat settings mode cgn
//	ip nat settings pap [limit N] [bpa [set-size N] [step-size 1] [max-sets N | single-set]]
//	no ip nat settings support mapping outside
//	ip nat translation max-entries all-host N | host A N | all-vrf N | vrf NAME N
//	ip nat log translations syslog
//	ip nat log translations flow-export v9|ipfix udp destination A PORT [vrf NAME] [source IF]
//	ip nat inside source deterministic PREFIX pool NAME [vrf NAME] [set-size N]

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func (b *iosB) cgn() *CGNConfig {
	f := b.fw()
	if f.CGN == nil {
		f.CGN = &CGNConfig{}
	}
	return f.CGN
}

func vrfNameParam(help string, children ...*cliNode) *cliNode {
	n := param("WORD", help, children...)
	n.vrfArg = true
	return n
}

// cgnSettingsGrammar is "ip nat settings ...".
func cgnSettingsGrammar() *cliNode {
	pap := func(b *iosB, t []string) error {
		p := &CGNPAP{}
		for i := 4; i < len(t); i++ {
			switch t[i] {
			case "limit":
				i++
				p.Limit = atoi(t[i])
			case "bpa":
				p.BPA = true
			case "set-size":
				i++
				p.SetSize = atoi(t[i])
			case "step-size":
				i++ // 1, the default
			case "max-sets":
				i++
				p.MaxSets = atoi(t[i])
			case "single-set":
				p.MaxSets = 1
			}
		}
		// the defaults have one spelling
		if p.Limit == (&CGNPAP{}).limit() {
			p.Limit = 0
		}
		if p.SetSize == (&CGNPAP{}).setSize() {
			p.SetSize = 0
		}
		if p.MaxSets == (&CGNPAP{}).maxSets() {
			p.MaxSets = 0
		}
		b.cgn().PAP = p
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.set(pap).many().key(4) }
	numbers := func(v []int, what string, next func() []*cliNode) []*cliNode {
		var out []*cliNode
		for _, n := range v {
			out = append(out, end(kw(strconv.Itoa(n), fmt.Sprintf("%d %s", n, what), next()...)))
		}
		return out
	}
	sets := func() []*cliNode {
		return []*cliNode{
			kw("max-sets", "Port blocks one subscriber may have (default 4)", end(param("<1-64>", "Blocks"))),
			end(kw("single-set", "One port block per subscriber, the same as max-sets 1"))}
	}
	step := func() []*cliNode {
		return append([]*cliNode{kw("step-size", "Distance between the ports of a block", end(kw("1", "Consecutive ports, all that the Linux kernel can do", sets()...)))}, sets()...)
	}
	bpa := func() []*cliNode {
		return []*cliNode{end(kw("bpa", "Give each subscriber blocks of ports, and log the blocks",
			append([]*cliNode{kw("set-size", "Ports in a block (default 512)", numbers(cgnSetSizes, "ports", step)...)}, step()...)...))}
	}
	return kw("settings", "NAT settings",
		kw("mode", "NAT mode", kw("cgn", "Carrier-grade NAT").set(func(b *iosB, _ []string) error {
			b.cgn().Mode = "cgn"
			return nil
		})),
		end(kw("pap", "Paired address pooling: one outside address per subscriber",
			append([]*cliNode{kw("limit", "Subscribers per outside address (default 120)", numbers(cgnLimits, "subscribers", bpa)...)}, bpa()...)...)),
		kw("support", "NAT behaviour", kw("mapping", "What a mapping depends on",
			kw("outside", "Mappings depend on the outside host (default); \"no\" makes them endpoint-independent").negatable().set(func(b *iosB, t []string) error {
				if t[0] != "no" {
					// the default: naming it must not start a firewall
					if f := b.c.Firewall; f != nil && f.CGN != nil {
						f.CGN.EndpointIndependent = false
					}
					return nil
				}
				b.cgn().EndpointIndependent = true
				return nil
			}))))
}

// cgnMaxEntriesGrammar goes under "ip nat translation max-entries".
func cgnMaxEntriesGrammar() []*cliNode {
	n := func(set func(g *CGNConfig, t []string, n int)) *cliNode {
		return param(fmt.Sprintf("<1-%d>", 1<<31-1), "Translations").set(func(b *iosB, t []string) error {
			set(b.cgn(), t, atoi(t[len(t)-1]))
			return nil
		})
	}
	return []*cliNode{
		kw("all-host", "Limit of each inside host", n(func(g *CGNConfig, _ []string, n int) { g.AllHostMax = n })),
		kw("all-vrf", "Limit of each VRF", n(func(g *CGNConfig, _ []string, n int) { g.AllVRFMax = n })),
		kw("host", "Limit of one inside host", param("A.B.C.D", "Inside local address", n(func(g *CGNConfig, t []string, n int) {
			g.HostMax = append(slices.DeleteFunc(g.HostMax, func(x CGNHostMax) bool { return x.Host == t[5] }), CGNHostMax{t[5], n})
		}).many().key(6))),
		kw("vrf", "Limit of one VRF", vrfNameParam("VRF name", n(func(g *CGNConfig, t []string, n int) {
			g.VRFMax = append(slices.DeleteFunc(g.VRFMax, func(x CGNVRFMax) bool { return x.VRF == t[5] }), CGNVRFMax{t[5], n})
		}).many().key(6))),
	}
}

// cgnLogGrammar is "ip nat log translations ...".
func cgnLogGrammar() *cliNode {
	export := func(b *iosB, t []string) error {
		// ip nat log translations flow-export v9 udp destination A PORT [vrf V] [source IF]
		x := CGNExport{Protocol: "netflow-v9", Destination: t[8], Port: atoi(t[9])}
		if t[5] == "ipfix" {
			x.Protocol = "ipfix"
		}
		for i := 10; i+1 < len(t); i += 2 {
			if t[i] == "vrf" {
				x.VRF = t[i+1]
			} else {
				x.Source = t[i+1]
			}
		}
		g := b.cgn()
		if !slices.Contains(g.LogExport, x) {
			g.LogExport = append(g.LogExport, x)
		}
		return nil
	}
	source := func() *cliNode {
		return kw("source", "Interface whose address the packets carry", interfaceParam("Interface name").set(export).many())
	}
	to := func() *cliNode {
		return kw("udp", "Send over UDP", kw("destination", "Collector", param("A.B.C.D", "Address of the collector",
			param("<1-65535>", "UDP port", kw("vrf", "VRF the collector is in", vrfNameParam("VRF name", source()).set(export).many()), source()).set(export).many())))
	}
	return kw("log", "Logging of translations", kw("translations", "Who used which outside address and ports",
		kw("syslog", "Log lines").set(func(b *iosB, _ []string) error {
			b.cgn().LogSyslog = true
			return nil
		}),
		kw("flow-export", "Send records to a flow collector (RFC 8158 events)",
			kw("v9", "NetFlow version 9", to()), kw("ipfix", "IPFIX", to()))))
}

// cgnDeterministicGrammar goes under "ip nat inside source".
func cgnDeterministicGrammar() *cliNode {
	det := func(b *iosB, t []string) error {
		// ip nat inside source deterministic PREFIX pool NAME [vrf NAME] [set-size N]
		d := DetNAT{Prefix: t[5], Pool: t[7]}
		for i := 8; i+1 < len(t); i += 2 {
			if t[i] == "vrf" {
				d.VRF = t[i+1]
			} else {
				d.SetSize = atoi(t[i+1])
			}
		}
		g := b.cgn()
		g.Deterministic = append(slices.DeleteFunc(g.Deterministic, func(x DetNAT) bool { return x.Prefix == d.Prefix && x.VRF == d.VRF }), d)
		return nil
	}
	size := func() *cliNode {
		return param(fmt.Sprintf("<%d-%d>", cgnMinSet, cgnPorts), "Ports").set(det).many()
	}
	const help = "Ports of each subscriber (default: as many as fit)"
	return kw("deterministic", "Compute each host's outside address and ports from its address (RFC 7422)",
		param("A.B.C.D/M", "Inside prefix", kw("pool", "Pool of outside addresses", param("WORD", "Pool name",
			kw("vrf", "Translate hosts of a VRF", vrfNameParam("VRF of the inside local addresses", kw("set-size", help, size())).set(det).many()),
			kw("set-size", help, size().key(6))).set(det).many().key(6))))
}

func (d *DetNAT) line() string {
	s := fmt.Sprintf("ip nat inside source deterministic %s pool %s%s", d.Prefix, d.Pool, natVRFText(d.VRF))
	if d.SetSize != 0 {
		s += fmt.Sprintf(" set-size %d", d.SetSize)
	}
	return s
}

func (p *CGNPAP) line() string {
	var s strings.Builder
	s.WriteString("ip nat settings pap")
	opt := func(word string, n int) {
		if n != 0 {
			fmt.Fprintf(&s, " %s %d", word, n)
		}
	}
	opt("limit", p.Limit)
	if p.BPA {
		s.WriteString(" bpa")
		opt("set-size", p.SetSize)
		opt("max-sets", p.MaxSets)
	}
	return s.String()
}

// renderCGN writes the carrier-grade NAT lines, after the other "ip nat" ones.
func renderCGN(f *FirewallConfig, w func(int, string, ...any)) {
	g := f.CGN
	if g == nil {
		return
	}
	for i := range g.Deterministic {
		w(0, "%s", g.Deterministic[i].line())
	}
	if g.Mode != "" {
		w(0, "ip nat settings mode %s", g.Mode)
	}
	if g.PAP != nil {
		w(0, "%s", g.PAP.line())
	}
	if g.EndpointIndependent {
		w(0, "no ip nat settings support mapping outside")
	}
	if g.AllHostMax != 0 {
		w(0, "ip nat translation max-entries all-host %d", g.AllHostMax)
	}
	for _, h := range g.HostMax {
		w(0, "ip nat translation max-entries host %s %d", h.Host, h.Entries)
	}
	if g.AllVRFMax != 0 {
		w(0, "ip nat translation max-entries all-vrf %d", g.AllVRFMax)
	}
	for _, v := range g.VRFMax {
		w(0, "ip nat translation max-entries vrf %s %d", v.VRF, v.Entries)
	}
	if g.LogSyslog {
		w(0, "ip nat log translations syslog")
	}
	for _, x := range g.LogExport {
		s := fmt.Sprintf("ip nat log translations flow-export %s udp destination %s %d%s",
			map[bool]string{true: "ipfix", false: "v9"}[x.Protocol == "ipfix"], x.Destination, x.Port, natVRFText(x.VRF))
		if x.Source != "" {
			s += " source " + x.Source
		}
		w(0, "%s", s)
	}
}
