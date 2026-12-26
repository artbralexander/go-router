package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// IOS grammar and rendering of RIP and RIPng (rip_config.go).

const (
	modeRIP    = "config-router-rip"
	modeRIPVRF = "config-router-rip-af"
	modeRIPng  = "config-rtr-rip"
)

// iosDV is the parser state of the distance vector protocols.
type iosDV struct {
	ripVRF string   // current "address-family ipv4 vrf NAME" of router rip
	ngVRF  string   // VRF of the current "ipv6 router rip NAME"
	e      iosEIGRP // ios_eigrp.go
}

func (b *iosB) rip() *RIPConfig {
	at := &b.c.RIP
	if b.dv.ripVRF != "" {
		at = &b.curVRFNamed(b.dv.ripVRF).RIP
	}
	if *at == nil {
		*at = &RIPConfig{}
	}
	return *at
}

func (b *iosB) ripng() *RIPConfig {
	at := &b.c.RIPng
	if b.dv.ngVRF != "" {
		at = &b.curVRFNamed(b.dv.ngVRF).RIPng
	}
	if *at == nil {
		*at = &RIPConfig{}
	}
	return *at
}

// routingIface is the current interface's entry in Config.RoutingIfaces.
func (b *iosB) routingIface() *RoutingIface {
	l := &b.c.RoutingIfaces
	i := slices.IndexFunc(*l, func(x RoutingIface) bool { return x.Name == b.iface })
	if i < 0 {
		*l = append(*l, RoutingIface{Name: b.iface})
		i = len(*l) - 1
	}
	return &(*l)[i]
}

func (b *iosB) ripIf() *RIPIface {
	i := b.routingIface()
	if i.RIP == nil {
		i.RIP = &RIPIface{}
	}
	return i.RIP
}

func (b *iosB) ripngIf(process string) *RIPngIface {
	i := b.routingIface()
	k := slices.IndexFunc(i.RIPng, func(x RIPngIface) bool { return x.Process == process })
	if k < 0 {
		i.RIPng = append(i.RIPng, RIPngIface{Process: process})
		k = len(i.RIPng) - 1
	}
	return &i.RIPng[k]
}

// parseNetMask reads "A.B.C.D M.M.M.M" (a mask, or a wildcard with wild).
func parseNetMask(addr, mask string, wild bool) (netip.Prefix, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bad address %q", addr)
	}
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return netip.Prefix{}, fmt.Errorf("bad mask %q", mask)
	}
	if wild {
		m = u32ToAddr(^addrToU32(m))
	}
	bits := maskBits(m)
	if maskOf(bits) != m {
		return netip.Prefix{}, fmt.Errorf("mask %s is not contiguous", mask)
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

// dvRedistNodes is "redistribute PROTO [metric N] [route-map NAME]" of a distance vector
// protocol with a plain metric.
func dvRedistNodes(self string, maxMetric int, conf func(b *iosB) (*[]string, *map[string]IGPRedist)) *cliNode {
	red := kw("redistribute", "Redistribute information from another routing protocol")
	for _, proto := range redistProtos {
		if proto == self {
			continue
		}
		f := func(b *iosB, t []string) error {
			metric, _, rm, _, err := parseIGPOptions(t[2:])
			if err != nil {
				return err
			}
			list, opts := conf(b)
			*list = appendUnique(*list, proto)
			delete(*opts, proto)
			if metric != nil || rm != "" {
				if *opts == nil {
					*opts = map[string]IGPRedist{}
				}
				(*opts)[proto] = IGPRedist{Metric: metric, RouteMap: rm}
			}
			return nil
		}
		val := param(fmt.Sprintf("<0-%d>", maxMetric), "Default metric").set(f).key(2)
		name := param("WORD", "Pointer to route-map entries").set(f).key(2)
		opts := []*cliNode{kw("metric", "Metric for redistributed routes", val), kw("route-map", "Route map reference", name)}
		val.with(opts...)
		name.with(opts...)
		red.with(kw(proto, "Redistribute "+proto+" routes", opts...).set(f).key(2))
	}
	return red
}

// dvPassiveNode is "passive-interface IF|default" with its "no" form.
func dvPassiveNode(dflt func(b *iosB) *bool, lists func(b *iosB) (passive, active *[]string)) *cliNode {
	return kw("passive-interface", "Suppress routing updates on an interface",
		interfaceParam("Interface name").negatable().many().set(func(b *iosB, t []string) error {
			passive, active := lists(b)
			if t[0] == "no" {
				*active = appendUnique(*active, t[2])
				return nil
			}
			*active = slices.DeleteFunc(*active, func(s string) bool { return s == t[1] })
			*passive = appendUnique(*passive, t[1])
			return nil
		}),
		kw("default", "Suppress routing updates on all interfaces").set(func(b *iosB, _ []string) error {
			*dflt(b) = true
			return nil
		}))
}

// distributeListNode is "distribute-list ACL|prefix NAME in|out [IF]"; prefix is the word
// before a prefix list's name. RIP has "[prefix NAME] gateway NAME in [IF]" too.
func distributeListNode(acl, gateway bool, prefix string, conf func(b *iosB) *[]DistributeList) *cliNode {
	f := func(b *iosB, t []string) error {
		var l DistributeList
		for t = t[1:]; t[0] != "in" && t[0] != "out"; {
			switch {
			case t[0] == prefix && len(t) > 2: // more follows than a direction: the keyword
				l.Prefix, t = t[1], t[2:]
			case gateway && t[0] == "gateway" && len(t) > 2:
				l.Gateway, t = t[1], t[2:]
			default:
				l.List, t = t[0], t[1:]
			}
		}
		l.Out = t[0] == "out"
		if len(t) > 1 {
			l.Interface = t[1]
		}
		if at := conf(b); !slices.Contains(*at, l) {
			*at = append(*at, l)
		}
		return nil
	}
	dir := func(d, help string) *cliNode {
		return kw(d, help, interfaceParam("Interface name").set(f).many()).set(f).many()
	}
	dirs := func() []*cliNode {
		return []*cliNode{dir("in", "Filter incoming routing updates"), dir("out", "Filter outgoing routing updates")}
	}
	gw := func() *cliNode {
		return kw("gateway", "Filter incoming updates by the neighbor that sends them", param("WORD", "Name of a prefix list for the neighbor's address",
			dir("in", "Filter incoming routing updates")))
	}
	pl := param("WORD", "Name of a prefix list", dirs()...)
	n := kw("distribute-list", "Filter networks in routing updates", kw(prefix, "Filter by a prefix list", pl))
	if gateway {
		pl.with(gw())
		n.with(gw())
	}
	if acl {
		n.with(param("WORD", "Standard access list number or name", dirs()...))
	}
	return n
}

func addRIPGrammar(g map[string]*cliNode) {
	modePrompt[modeRIP], modePrompt[modeRIPVRF], modePrompt[modeRIPng] = "config-router", "config-router-af", "config-rtr"
	childNamed(g[modeGlobal], "router").with(kw("rip", "Routing Information Protocol (RIP)").enter(modeRIP).set(func(b *iosB, _ []string) error {
		b.dv.ripVRF = ""
		b.rip()
		return nil
	}))
	ngEnter := func(b *iosB, t []string) error {
		b.dv.ngVRF = tokenVRF(t[4:])
		at := b.c.RIPng
		if b.dv.ngVRF != "" {
			at = b.curVRFNamed(b.dv.ngVRF).RIPng
		}
		if at != nil && at.Name != t[3] {
			return fmt.Errorf("RIPng process %s is already running here; one process per routing table", at.Name)
		}
		b.ripng().Name = t[3]
		return nil
	}
	childNamed(childNamed(g[modeGlobal], "ipv6"), "router").with(kw("rip", "IPv6 Routing Information Protocol (RIPng)",
		param("WORD", "Process name",
			kw("vrf", "Run the process in a VRF", param("WORD", "VRF name").enter(modeRIPng).set(ngEnter))).enter(modeRIPng).set(ngEnter)))

	common := func(conf func(b *iosB) *RIPConfig, self string) []*cliNode {
		return []*cliNode{
			dvRedistNodes(self, ripInfinity, func(b *iosB) (*[]string, *map[string]IGPRedist) {
				return &conf(b).Redistribute, &conf(b).RedistOptions
			}),
			kw("maximum-paths", "Forward packets over multiple paths",
				param(fmt.Sprintf("<1-%d>", ospfMaxPaths), "Number of paths").set(func(b *iosB, t []string) error {
					conf(b).MaximumPaths = atoi(t[1])
					return nil
				})),
			kw("bfd", "BFD configuration commands",
				kw("all-interfaces", "Enable BFD on all interfaces").set(func(b *iosB, _ []string) error { conf(b).BFD = true; return nil })),
		}
	}
	rip := func() []*cliNode {
		conf := (*iosB).rip
		network := func(b *iosB, t []string) error {
			var p netip.Prefix
			if strings.Contains(t[1], "/") {
				p = netip.MustParsePrefix(t[1]).Masked()
			} else {
				p = classfulNet(netip.MustParseAddr(t[1]))
				if t[1] == "0.0.0.0" {
					p = netip.PrefixFrom(p.Addr(), 0)
				}
			}
			b.rip().Networks = appendUnique(b.rip().Networks, p.String())
			return nil
		}
		dist := func(b *iosB, t []string) error {
			if len(t) == 2 {
				b.rip().Distance = atoi(t[1])
				return nil
			}
			p, err := parseNetMask(t[2], t[3], true)
			if err != nil {
				return err
			}
			d := RIPDistance{Distance: atoi(t[1]), Source: p.String()}
			if len(t) > 4 {
				d.List = t[4]
			}
			if !slices.Contains(b.rip().Distances, d) {
				b.rip().Distances = append(b.rip().Distances, d)
			}
			return nil
		}
		offset := func(b *iosB, t []string) error {
			o := OffsetList{List: t[1], Out: t[2] == "out", Offset: atoi(t[3])}
			if len(t) > 4 {
				o.Interface = t[4]
			}
			if !slices.Contains(b.rip().OffsetLists, o) {
				b.rip().OffsetLists = append(b.rip().OffsetLists, o)
			}
			return nil
		}
		offDir := func(d, help string) *cliNode {
			return kw(d, help, param("<0-16>", "Offset",
				interfaceParam("Interface name").set(offset).many()).set(offset).many())
		}
		seconds := func(help string, next ...*cliNode) *cliNode { return param("<0-2147483647>", help, next...) }
		return append(common(conf, "rip"),
			kw("version", "Set routing protocol version",
				param("<1-2>", "Version").set(func(b *iosB, t []string) error { b.rip().Version = atoi(t[1]); return nil })),
			kw("network", "Enable routing on an IP network",
				param("A.B.C.D", "Network number (its class A, B or C network)").set(network).many(),
				param("A.B.C.D/M", "Network prefix").set(network).many()),
			dvPassiveNode(func(b *iosB) *bool { return &b.rip().PassiveDefault },
				func(b *iosB) (*[]string, *[]string) { return &b.rip().Passive, &b.rip().NonPassive }),
			kw("neighbor", "Specify a neighbor router",
				param("A.B.C.D", "Neighbor address").set(func(b *iosB, t []string) error {
					b.rip().Neighbors = appendUnique(b.rip().Neighbors, t[1])
					return nil
				}).many()),
			kw("default-information", "Control distribution of default information",
				kw("originate", "Distribute a default route",
					kw("route-map", "Route-map reference", param("WORD", "Pointer to route-map entries").set(func(b *iosB, t []string) error {
						b.rip().DefaultInfo = &RIPDefaultInfo{RouteMap: t[3]}
						return nil
					}).key(2))).set(func(b *iosB, _ []string) error { b.rip().DefaultInfo = &RIPDefaultInfo{}; return nil }).key(2)),
			kw("default-metric", "Set metric of redistributed routes",
				param("<1-16>", "Default metric").set(func(b *iosB, t []string) error { b.rip().DefaultMetric = atoi(t[1]); return nil })),
			kw("distance", "Define an administrative distance",
				param("<1-255>", "Administrative distance",
					param("A.B.C.D", "IP source address",
						param("A.B.C.D", "Wildcard bits",
							param("WORD", "Standard access list number or name").set(dist).many()).set(dist).many())).set(dist)),
			distributeListNode(true, true, "prefix", func(b *iosB) *[]DistributeList { return &b.rip().DistributeLists }),
			kw("offset-list", "Add or subtract offset from RIP metrics",
				param("WORD", "Standard access list number or name; 0 is every network",
					offDir("in", "Offset incoming updates"), offDir("out", "Offset outgoing updates"))),
			kw("timers", "Adjust routing timers",
				kw("basic", "Basic routing protocol update timers",
					seconds("Interval between updates in seconds", seconds("Invalid", seconds("Holddown",
						seconds("Flush").set(func(b *iosB, t []string) error {
							b.rip().Timers = &RIPTimers{atoi(t[2]), atoi(t[3]), atoi(t[4]), atoi(t[5])}
							return nil
						}).key(2)))))),
			kw("auto-summary", "Enable automatic network number summarization").negatable().set(func(b *iosB, t []string) error {
				b.rip().AutoSummary = t[0] != "no"
				return nil
			}),
			kw("validate-update-source", "Perform sanity checks against source address of routing updates (the default)").negatable().set(func(b *iosB, t []string) error {
				b.rip().NoValidateSource = t[0] == "no"
				return nil
			}))
	}
	g[modeRIP] = kw("", "", rip()...)
	g[modeRIPVRF] = kw("", "", rip()...)
	g[modeRIP].with(kw("address-family", "Enter address family command mode",
		kw("ipv4", "Address family IPv4",
			kw("vrf", "Specify a VRF", param("WORD", "VRF name").enter(modeRIPVRF).set(func(b *iosB, t []string) error {
				b.dv.ripVRF = t[3]
				b.rip()
				return nil
			})))))

	conf := (*iosB).ripng
	flag := func(at func(r *RIPConfig) *bool, on bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { *at(b.ripng()) = (t[0] != "no") == on; return nil }
	}
	sec := func(help string, next ...*cliNode) *cliNode { return param("<0-2147483647>", help, next...) }
	g[modeRIPng] = kw("", "", append(common(conf, "ripng"),
		kw("distance", "Administrative distance",
			param("<1-255>", "Administrative distance").set(func(b *iosB, t []string) error { b.ripng().Distance = atoi(t[1]); return nil })),
		distributeListNode(false, false, "prefix-list", func(b *iosB) *[]DistributeList { return &b.ripng().DistributeLists }),
		kw("default-metric", "Set metric of redistributed routes",
			param("<1-16>", "Default metric").set(func(b *iosB, t []string) error { b.ripng().DefaultMetric = atoi(t[1]); return nil })),
		kw("poison-reverse", "Poison reverse updates").set(flag(func(r *RIPConfig) *bool { return &r.PoisonReverse }, true)),
		kw("split-horizon", "Split horizon updates (the default)").negatable().set(flag(func(r *RIPConfig) *bool { return &r.NoSplitHorizon }, false)),
		kw("timers", "Adjust routing timers",
			sec("Update interval in seconds", sec("Timeout", sec("Holddown", sec("Garbage-collect").set(func(b *iosB, t []string) error {
				b.ripng().Timers = &RIPTimers{atoi(t[1]), atoi(t[2]), atoi(t[3]), atoi(t[4])}
				return nil
			}).key(1))))))...)

	// ---- interface
	versions := func(at func(i *RIPIface) *[]int) *cliNode {
		f := func(b *iosB, t []string) error {
			l := []int{atoi(t[4])}
			if len(t) > 5 && t[5] != t[4] {
				l = append(l, atoi(t[5]))
			}
			slices.Sort(l)
			*at(b.ripIf()) = l
			return nil
		}
		return kw("version", "Version control",
			kw("1", "RIP version 1", kw("2", "RIP version 2").set(f).key(4)).set(f).key(4),
			kw("2", "RIP version 2", kw("1", "RIP version 1").set(f).key(4)).set(f).key(4))
	}
	ip := childNamed(g[modeIf], "ip")
	ip.with(
		kw("rip", "Router Information Protocol",
			kw("send", "Advertisement transmission", versions(func(i *RIPIface) *[]int { return &i.Send })),
			kw("receive", "Advertisement reception", versions(func(i *RIPIface) *[]int { return &i.Receive })),
			kw("v2-broadcast", "Send version 2 updates to the broadcast address").set(func(b *iosB, _ []string) error { b.ripIf().V2Broadcast = true; return nil }),
			kw("authentication", "Authentication control",
				kw("mode", "Authentication mode",
					kw("text", "Clear text authentication").set(func(b *iosB, _ []string) error { b.ripIf().AuthMode = "text"; return nil }).key(4),
					kw("md5", "Keyed message digest").set(func(b *iosB, _ []string) error { b.ripIf().AuthMode = "md5"; return nil }).key(4)),
				kw("key-chain", "Authentication key-chain",
					param("LINE", "Name of key-chain").set(func(b *iosB, t []string) error { b.ripIf().KeyChain = t[4]; return nil }))),
			kw("split-horizon", "Split horizon control",
				kw("poisoned-reverse", "Advertise learned routes back as unreachable").set(func(b *iosB, _ []string) error { b.ripIf().PoisonReverse = true; return nil })),
			kw("bfd", "Bidirectional Forwarding Detection",
				kw("disable", "Not on this interface, in spite of \"bfd all-interfaces\"").set(func(b *iosB, _ []string) error { b.ripIf().BFD = "disable"; return nil }).key(3),
			).set(func(b *iosB, _ []string) error { b.ripIf().BFD = "enable"; return nil }).key(3)),
		kw("split-horizon", "Perform split horizon (the default)").negatable().set(func(b *iosB, t []string) error {
			if t[0] == "no" || b.routingIface().RIP != nil {
				b.ripIf().NoSplitHorizon = t[0] == "no"
			}
			return nil
		}))
	sum := childNamed(ip, "summary-address")
	if sum == nil {
		sum = kw("summary-address", "Perform address summarization")
		ip.with(sum)
	}
	sum.with(kw("rip", "Routing Information Protocol (RIP)",
		param("A.B.C.D", "IP address", param("A.B.C.D", "IP network mask").set(func(b *iosB, t []string) error {
			p, err := parseNetMask(t[3], t[4], false)
			if err != nil {
				return err
			}
			b.ripIf().Summaries = appendUnique(b.ripIf().Summaries, p.String())
			return nil
		}).many())))
	ng := func(f func(i *RIPngIface, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.ripngIf(t[2]), t); return nil }
	}
	dflt := func(word, help string, at func(i *RIPngIface) *bool) *cliNode {
		f := ng(func(i *RIPngIface, t []string) {
			i.DefaultOriginate, i.DefaultOnly, i.DefaultMetric = false, false, 0
			*at(i) = true
			if len(t) > 6 {
				i.DefaultMetric = atoi(t[6])
			}
		})
		return kw(word, help, kw("metric", "Default route metric", param("<1-15>", "Metric").set(f).key(4))).set(f).key(4)
	}
	childNamed(g[modeIf], "ipv6").with(kw("rip", "Configure RIP routing protocol",
		param("WORD", "User selected string identifying this RIP process",
			kw("enable", "Enable/disable RIP routing").set(ng(func(i *RIPngIface, _ []string) { i.Enable = true })).many().key(4),
			kw("metric-offset", "Adjust default metric increment",
				param("<1-16>", "Metric offset").set(ng(func(i *RIPngIface, t []string) { i.MetricOffset = atoi(t[4]) }))),
			kw("summary-address", "Configure address summarization",
				param("X:X::X/M", "IPv6 summary prefix").set(ng(func(i *RIPngIface, t []string) {
					i.Summaries = appendUnique(i.Summaries, netip.MustParsePrefix(t[4]).Masked().String())
				})).many()),
			kw("default-information", "Configure handling of default route",
				dflt("originate", "Originate default route, with the other routes", func(i *RIPngIface) *bool { return &i.DefaultOriginate }),
				dflt("only", "Advertise only the default route", func(i *RIPngIface) *bool { return &i.DefaultOnly })))))
}

// ---- rendering

func dirWord(out bool) string {
	if out {
		return "out"
	}
	return "in"
}

func versionWords(l []int) string {
	var s []string
	for _, v := range l {
		s = append(s, strconv.Itoa(v))
	}
	return strings.Join(s, " ")
}

func optWord(s string) string {
	if s == "" {
		return ""
	}
	return " " + s
}

// netMask renders a prefix as "A.B.C.D M.M.M.M".
func netMask(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return s
	}
	return p.Addr().String() + " " + maskString(p.Bits())
}

func distributeListLines(l []DistributeList, prefix string) []string {
	var out []string
	for _, d := range l {
		what := d.List
		if d.Prefix != "" {
			what = prefix + " " + d.Prefix
		}
		if d.Gateway != "" {
			what = strings.TrimSpace(what + " gateway " + d.Gateway)
		}
		out = append(out, "distribute-list "+what+" "+dirWord(d.Out)+optWord(d.Interface))
	}
	return out
}

// ripLines are the router mode lines of an instance.
func ripLines(r *RIPConfig, ng bool) []string {
	var out []string
	w := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if r.Version != 0 {
		w("version %d", r.Version)
	}
	if t := r.Timers; t != nil {
		w("%s %d %d %d %d", map[bool]string{false: "timers basic", true: "timers"}[ng], t.Update, t.Invalid, t.Holddown, t.Flush)
	}
	if r.PassiveDefault {
		w("passive-interface default")
	}
	for _, n := range r.Passive {
		w("passive-interface %s", n)
	}
	for _, n := range r.NonPassive {
		w("no passive-interface %s", n)
	}
	for _, n := range r.Networks {
		if p, err := netip.ParsePrefix(n); err == nil && (p == classfulNet(p.Addr()) || p.Bits() == 0) {
			n = p.Addr().String()
		}
		w("network %s", n)
	}
	for _, n := range r.Neighbors {
		w("neighbor %s", n)
	}
	for _, p := range r.Redistribute {
		w("%s", igpRedistLine(p, r.RedistOptions[p]))
	}
	if d := r.DefaultInfo; d != nil {
		w("default-information originate%s", renderIGPOptionWords(nil, 0, d.RouteMap))
	}
	if r.DefaultMetric != 0 {
		w("default-metric %d", r.DefaultMetric)
	}
	if r.Distance != 0 {
		w("distance %d", r.Distance)
	}
	for _, d := range r.Distances {
		if p, err := netip.ParsePrefix(d.Source); err == nil {
			w("distance %d %s %s%s", d.Distance, p.Masked().Addr(), wildcardOf(p), optWord(d.List))
		}
	}
	for _, l := range distributeListLines(r.DistributeLists, map[bool]string{false: "prefix", true: "prefix-list"}[ng]) {
		w("%s", l)
	}
	for _, o := range r.OffsetLists {
		w("offset-list %s %s %d%s", o.List, dirWord(o.Out), o.Offset, optWord(o.Interface))
	}
	if r.MaximumPaths != 0 {
		w("maximum-paths %d", r.MaximumPaths)
	}
	if r.AutoSummary {
		w("auto-summary")
	}
	if r.NoValidateSource {
		w("no validate-update-source")
	}
	if r.PoisonReverse {
		w("poison-reverse")
	}
	if r.NoSplitHorizon {
		w("no split-horizon")
	}
	if r.BFD {
		w("bfd all-interfaces")
	}
	return out
}

// renderRIP writes "router rip" and the "ipv6 router rip" blocks.
func renderRIP(c *Config, w func(depth int, f string, a ...any), sep func()) {
	vrfRIP := slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.RIP != nil })
	if c.RIP != nil || vrfRIP {
		w(0, "router rip")
		if c.RIP != nil {
			for _, l := range ripLines(c.RIP, false) {
				w(1, "%s", l)
			}
		}
		for _, v := range c.VRFs {
			if v.RIP == nil {
				continue
			}
			sep()
			w(1, "address-family ipv4 vrf %s", v.Name)
			for _, l := range ripLines(v.RIP, false) {
				w(2, "%s", l)
			}
			w(1, "exit-address-family")
		}
		sep()
	}
	ng := func(r *RIPConfig, vrf string) {
		if r == nil {
			return
		}
		if vrf != "" {
			vrf = " vrf " + vrf
		}
		w(0, "ipv6 router rip %s%s", r.Name, vrf)
		for _, l := range ripLines(r, true) {
			w(1, "%s", l)
		}
		sep()
	}
	ng(c.RIPng, "")
	for _, v := range c.VRFs {
		ng(v.RIPng, v.Name)
	}
}

// routingIfaceLines are the interface mode lines of the distance vector protocols.
func routingIfaceLines(i *RoutingIface) []string {
	var out []string
	w := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if i.Bandwidth != 0 {
		w("bandwidth %d", i.Bandwidth)
	}
	if i.Delay != 0 {
		w("delay %d", i.Delay)
	}
	if r := i.RIP; r != nil {
		if len(r.Send) > 0 {
			w("ip rip send version %s", versionWords(r.Send))
		}
		if len(r.Receive) > 0 {
			w("ip rip receive version %s", versionWords(r.Receive))
		}
		if r.V2Broadcast {
			w("ip rip v2-broadcast")
		}
		if r.AuthMode != "" {
			w("ip rip authentication mode %s", r.AuthMode)
		}
		if r.KeyChain != "" {
			w("ip rip authentication key-chain %s", r.KeyChain)
		}
		if r.PoisonReverse {
			w("ip rip split-horizon poisoned-reverse")
		}
		if r.NoSplitHorizon {
			w("no ip split-horizon")
		}
		for _, s := range r.Summaries {
			w("ip summary-address rip %s", netMask(s))
		}
		switch r.BFD {
		case "enable":
			w("ip rip bfd")
		case "disable":
			w("ip rip bfd disable")
		}
	}
	for _, n := range i.RIPng {
		p := "ipv6 rip " + n.Process + " "
		if n.Enable {
			w("%senable", p)
		}
		if n.MetricOffset != 0 {
			w("%smetric-offset %d", p, n.MetricOffset)
		}
		for _, s := range n.Summaries {
			w("%ssummary-address %s", p, s)
		}
		word := ""
		if n.DefaultOriginate {
			word = "originate"
		} else if n.DefaultOnly {
			word = "only"
		}
		if word != "" {
			m := ""
			if n.DefaultMetric != 0 {
				m = fmt.Sprintf(" metric %d", n.DefaultMetric)
			}
			w("%sdefault-information %s%s", p, word, m)
		}
	}
	for k := range i.EIGRP {
		out = append(out, eigrpIfaceLines(&i.EIGRP[k])...)
	}
	return out
}

// settleRoutingIfaces drops entries that say nothing and orders the rest, so that the
// text and the JSON form of a configuration agree.
func (c *Config) settleRoutingIfaces() {
	for k := range c.RoutingIfaces {
		i := &c.RoutingIfaces[k]
		for n := range i.EIGRP {
			i.EIGRP[n].settle(EIGRPIface{})
		}
		i.EIGRP = slices.DeleteFunc(i.EIGRP, func(x EIGRPIface) bool { return len(eigrpIfaceLines(&x)) == 0 })
		if len(i.EIGRP) == 0 {
			i.EIGRP = nil
		}
	}
	c.RoutingIfaces = slices.DeleteFunc(c.RoutingIfaces, func(i RoutingIface) bool { return len(routingIfaceLines(&i)) == 0 })
	for k := range c.RoutingIfaces {
		i := &c.RoutingIfaces[k]
		if i.RIP != nil && len(routingIfaceLines(&RoutingIface{RIP: i.RIP})) == 0 {
			i.RIP = nil
		}
		slices.SortStableFunc(i.EIGRP, func(a, b EIGRPIface) int { return cmp.Or(cmp.Compare(btou(a.V6), btou(b.V6)), cmp.Compare(a.AS, b.AS)) })
	}
	slices.SortStableFunc(c.RoutingIfaces, func(a, b RoutingIface) int {
		if ifaceLess(a.Name, b.Name) {
			return -1
		}
		return cmp.Compare(btoi(ifaceLess(b.Name, a.Name)), 0)
	})
	if len(c.RoutingIfaces) == 0 {
		c.RoutingIfaces = nil
	}
}
