package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// IOS grammar and rendering of EIGRP (eigrp_config.go), classic and named mode.

const (
	modeEIGRP      = "config-router-eigrp"      // router eigrp AS
	modeEIGRPVRF   = "config-router-eigrp-vrf"  // its address-family ipv4 vrf NAME autonomous-system AS
	modeEIGRP6     = "config-rtr-eigrp"         // ipv6 router eigrp AS
	modeEIGRPNamed = "config-router-eigrp-name" // router eigrp NAME
	modeEIGRPAF    = "config-router-eigrp-af"
	modeEIGRPIf    = "config-router-eigrp-af-if"
	modeEIGRPTopo  = "config-router-eigrp-af-topo"
)

// iosEIGRP is the parser state: which process, address family and af-interface.
type iosEIGRP struct {
	proc, af int
	iface    string
}

func (b *iosB) eigrpProc(name string, v6 bool) *EIGRPProcess {
	k := slices.IndexFunc(b.c.EIGRP, func(p EIGRPProcess) bool { return p.Name == name && p.V6 == v6 })
	if k < 0 {
		k = len(b.c.EIGRP)
		b.c.EIGRP = append(b.c.EIGRP, EIGRPProcess{Name: name, V6: v6})
	}
	b.dv.e = iosEIGRP{proc: k}
	return &b.c.EIGRP[k]
}

func (b *iosB) eaf() *EIGRPAF { return &b.c.EIGRP[b.dv.e.proc].AFs[b.dv.e.af] }

// enterEAF selects an address family of the current process, creating it.
func (b *iosB) enterEAF(v6 bool, vrf string, as int) error {
	p := &b.c.EIGRP[b.dv.e.proc]
	k := slices.IndexFunc(p.AFs, func(a EIGRPAF) bool { return a.V6 == v6 && a.VRF == vrf })
	if k < 0 {
		k = len(p.AFs)
		p.AFs = append(p.AFs, EIGRPAF{V6: v6, VRF: vrf, AS: as})
	} else if p.AFs[k].AS != as {
		return fmt.Errorf("eigrp %s: this address family already has autonomous system %d", p.Name, p.AFs[k].AS)
	}
	b.dv.e.af = k
	return nil
}

func (b *iosB) eafIf() *EIGRPIface {
	a := b.eaf()
	k := slices.IndexFunc(a.Ifaces, func(i EIGRPIface) bool { return i.Name == b.dv.e.iface })
	if k < 0 {
		k = len(a.Ifaces)
		a.Ifaces = append(a.Ifaces, EIGRPIface{Name: b.dv.e.iface})
	}
	return &a.Ifaces[k]
}

// eigrpIf is the current interface's entry for an AS (classic mode).
func (b *iosB) eigrpIf(as int, v6 bool) *EIGRPIface {
	i := b.routingIface()
	k := slices.IndexFunc(i.EIGRP, func(x EIGRPIface) bool { return x.AS == as && x.V6 == v6 })
	if k < 0 {
		k = len(i.EIGRP)
		i.EIGRP = append(i.EIGRP, EIGRPIface{AS: as, V6: v6})
	}
	return &i.EIGRP[k]
}

// eigrpMetricNode is "BANDWIDTH DELAY RELIABILITY LOAD MTU"; last is the node of the MTU.
func eigrpMetricNode(last func(*cliNode) *cliNode) *cliNode {
	return param("<1-4294967295>", "Bandwidth in kbit/s",
		param("<0-4294967295>", "Delay in tens of microseconds",
			param("<0-255>", "Reliability, 255 is 100%",
				param("<1-255>", "Load, 255 is 100%", last(param("<1-65535>", "MTU"))))))
}

func eigrpMetricOf(t []string) *EIGRPMetric {
	return &EIGRPMetric{atoi(t[0]), atoi(t[1]), atoi(t[2]), atoi(t[3]), atoi(t[4])}
}

func addEIGRPGrammar(g map[string]*cliNode) {
	modePrompt[modeEIGRP], modePrompt[modeEIGRPNamed], modePrompt[modeEIGRPVRF], modePrompt[modeEIGRPAF] = "config-router", "config-router", "config-router-af", "config-router-af"
	modePrompt[modeEIGRP6], modePrompt[modeEIGRPIf], modePrompt[modeEIGRPTopo] = "config-rtr", "config-router-af-interface", "config-router-af-topology"

	classic := func(v6 bool, at int) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			p := b.eigrpProc(t[at], v6)
			if len(p.AFs) == 0 {
				p.AFs = []EIGRPAF{{V6: v6, AS: atoi(t[at])}}
			}
			return nil
		}
	}
	childNamed(g[modeGlobal], "router").with(kw("eigrp", "Enhanced Interior Gateway Routing Protocol (EIGRP)",
		param("<1-65535>", "Autonomous system (classic mode)").enter(modeEIGRP).set(classic(false, 2)),
		param("EIGRP-NAME", "Name of the process (named mode)").enter(modeEIGRPNamed).set(func(b *iosB, t []string) error {
			b.eigrpProc(t[2], false)
			return nil
		})))
	childNamed(childNamed(g[modeGlobal], "ipv6"), "router").with(kw("eigrp", "Enhanced Interior Gateway Routing Protocol (EIGRP)",
		param("<1-65535>", "Autonomous system").enter(modeEIGRP6).set(classic(true, 3))))

	number := func(word, help, arg, what string, at func(a *EIGRPAF) *int) *cliNode {
		return kw(word, help, param(arg, what).set(func(b *iosB, t []string) error { *at(b.eaf()) = atoi(t[len(t)-1]); return nil }))
	}
	paths := number("maximum-paths", "Forward packets over multiple paths", fmt.Sprintf("<1-%d>", ospfMaxPaths), "Number of paths", func(a *EIGRPAF) *int { return &a.MaximumPaths })
	hops := number("maximum-hops", "Advertise routes farther away as unreachable", "<1-255>", "Hop count", func(a *EIGRPAF) *int { return &a.MaximumHops })

	// what named mode has in "topology base"
	topo := func(v6 bool) []*cliNode {
		self := map[bool]string{false: "eigrp", true: "eigrp6"}[v6]
		red := kw("redistribute", "Redistribute information from another routing protocol")
		for _, proto := range redistProtos {
			if proto == self {
				continue
			}
			f := func(b *iosB, t []string) error {
				a := b.eaf()
				var o EIGRPRedist
				for k := 2; k < len(t); k += 2 {
					if t[k] == "metric" {
						o.Metric = eigrpMetricOf(t[k+1:])
						k += 4
					} else {
						o.RouteMap = t[k+1]
					}
				}
				a.Redistribute = appendUnique(a.Redistribute, proto)
				delete(a.RedistOptions, proto)
				if o != (EIGRPRedist{}) {
					if a.RedistOptions == nil {
						a.RedistOptions = map[string]EIGRPRedist{}
					}
					a.RedistOptions[proto] = o
				}
				return nil
			}
			name := func(next ...*cliNode) *cliNode {
				return kw("route-map", "Route map reference", param("WORD", "Pointer to route-map entries", next...).set(f).key(2))
			}
			metric := func(next ...*cliNode) *cliNode {
				return kw("metric", "Metric for redistributed routes", eigrpMetricNode(func(n *cliNode) *cliNode { return n.set(f).key(2).with(next...) }))
			}
			red.with(kw(proto, "Redistribute "+proto+" routes", metric(name()), name(metric())).set(f).key(2))
		}
		out := []*cliNode{red, paths,
			kw("default-metric", "Set metric of redistributed routes", eigrpMetricNode(func(n *cliNode) *cliNode {
				return n.set(func(b *iosB, t []string) error { b.eaf().DefaultMetric = eigrpMetricOf(t[1:]); return nil }).key(1)
			})),
			kw("distance", "Define an administrative distance", kw("eigrp", "Set distance for internal and external routes",
				param("<1-255>", "Distance for internal routes", param("<1-255>", "Distance for external routes").set(func(b *iosB, t []string) error {
					b.eaf().Distance, b.eaf().DistanceExt = atoi(t[2]), atoi(t[3])
					return nil
				}).key(2)))),
			number("variance", "Control load balancing variance", "<1-128>", "Metric variance multiplier", func(a *EIGRPAF) *int { return &a.Variance }),
			distributeListNode(!v6, false, map[bool]string{false: "prefix", true: "prefix-list"}[v6], func(b *iosB) *[]DistributeList { return &b.eaf().DistributeLists }),
			kw("timers", "Adjust routing timers", kw("active-time", "How long a route may stay active before a neighbor is reset",
				param("<1-65535>", "Minutes").set(func(b *iosB, t []string) error { n := atoi(t[2]); b.eaf().ActiveTime = &n; return nil }).key(2),
				kw("disabled", "No limit").set(func(b *iosB, _ []string) error { n := 0; b.eaf().ActiveTime = &n; return nil }).key(2)))}
		if !v6 {
			offset := func(b *iosB, t []string) error {
				o := OffsetList{List: t[1], Out: t[2] == "out", Offset: atoi(t[3])}
				if len(t) > 4 {
					o.Interface = t[4]
				}
				if a := b.eaf(); !slices.Contains(a.OffsetLists, o) {
					a.OffsetLists = append(a.OffsetLists, o)
				}
				return nil
			}
			dir := func(d, help string) *cliNode {
				return kw(d, help, param("<0-2147483647>", "Offset", interfaceParam("Interface name").set(offset).many()).set(offset).many())
			}
			out = append(out,
				kw("offset-list", "Add an offset to EIGRP metrics",
					param("WORD", "Standard access list number or name; 0 is every network", dir("in", "Offset incoming updates"), dir("out", "Offset outgoing updates"))),
				kw("auto-summary", "Enable automatic network number summarization").set(func(b *iosB, _ []string) error { b.eaf().AutoSummary = true; return nil }))
		}
		return out
	}
	// what named mode has in the address family itself
	family := func(v6 bool) []*cliNode {
		stub := kw("stub", "Set address-family as a stub")
		setStub := func(b *iosB, t []string) error {
			if b.eaf().Stub = t[2:]; len(t) == 2 {
				b.eaf().Stub = []string{"connected", "summary"}
			}
			for k, w := range b.eaf().Stub {
				if slices.Contains(b.eaf().Stub[:k], w) {
					return fmt.Errorf("eigrp stub: %s is given twice", w)
				}
			}
			return nil
		}
		stub.set(setStub).key(2)
		var words []*cliNode
		for k, h := range []string{"Advertise nothing", "Advertise connected routes", "Advertise redistributed static routes", "Advertise summary routes", "Advertise redistributed routes"} {
			words = append(words, kw(eigrpStubWords[k], h).set(setStub).key(2))
		}
		for _, w := range words[1:] {
			w.with(words[1:]...)
		}
		stub.with(words...)
		weights := func(b *iosB, t []string) error {
			b.eaf().Weights = nil
			for _, k := range t[3:] {
				b.eaf().Weights = append(b.eaf().Weights, atoi(k))
			}
			if slices.Equal(b.eaf().Weights, []int{1, 0, 1, 0, 0}) || slices.Equal(b.eaf().Weights, []int{1, 0, 1, 0, 0, 0}) {
				b.eaf().Weights = nil // the default
			}
			return nil
		}
		k5 := param("<0-254>", "K5", param("<0-254>", "K6").set(weights).key(2)).set(weights).key(2)
		out := []*cliNode{
			kw("eigrp", "EIGRP specific commands",
				kw("router-id", "Router ID for this EIGRP process", param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.eaf().RouterID = t[2]; return nil })),
				stub),
			kw("metric", "Modify metrics and parameters for advertisement",
				kw("weights", "Modify metric coefficients", param("<0-0>", "Type of service: 0",
					param("<0-254>", "K1", param("<0-254>", "K2", param("<0-254>", "K3", param("<0-254>", "K4", k5))))))),
		}
		addr := "A.B.C.D"
		if v6 {
			addr = "X:X::X"
		}
		out = append(out, kw("neighbor", "Specify a neighbor router", param(addr, "Neighbor address", interfaceParam("Interface name").set(func(b *iosB, t []string) error {
			n := EIGRPNeighbor{netip.MustParseAddr(t[1]).String(), t[2]}
			if a := b.eaf(); !slices.Contains(a.Neighbors, n) {
				a.Neighbors = append(a.Neighbors, n)
			}
			return nil
		}).many())))
		if !v6 {
			network := func(b *iosB, t []string) error {
				p := classfulNet(netip.MustParseAddr(t[1]))
				if t[1] == "0.0.0.0" {
					p = netip.PrefixFrom(p.Addr(), 0)
				}
				if len(t) > 2 {
					var err error
					if p, err = parseNetMask(t[1], t[2], true); err != nil {
						return err
					}
				}
				b.eaf().Networks = appendUnique(b.eaf().Networks, p.String())
				return nil
			}
			out = append(out, kw("network", "Enable routing on an IP network",
				param("A.B.C.D", "Network number", param("A.B.C.D", "EIGRP wild card bits").set(network).many()).set(network).many()))
		}
		return out
	}
	down := func(at func(b *iosB) *bool) *cliNode {
		return kw("shutdown", "Shut down the protocol").set(func(b *iosB, _ []string) error { *at(b) = true; return nil })
	}
	afDown := func(b *iosB) *bool { return &b.eaf().Shutdown }
	router := func(v6 bool) *cliNode {
		n := kw("", "", append(topo(v6), family(v6)...)...)
		childNamed(n, "metric").with(hops)
		return n.with(
			dvPassiveNode(func(b *iosB) *bool { return &b.eaf().PassiveDefault },
				func(b *iosB) (*[]string, *[]string) { return &b.eaf().Passive, &b.eaf().NonPassive }),
			kw("bfd", "BFD configuration commands",
				kw("all-interfaces", "Enable BFD on all interfaces").set(func(b *iosB, _ []string) error { b.eaf().BFD = true; return nil })),
			down(afDown))
	}
	g[modeEIGRP], g[modeEIGRPVRF], g[modeEIGRP6] = router(false), router(false), router(true)

	enter := func(b *iosB, t []string) error {
		return b.enterEAF(t[1] == "ipv6", tokenVRF(t), atoi(t[len(t)-1]))
	}
	as := func(mode string) *cliNode {
		return kw("autonomous-system", "Specify the autonomous system", param("<1-65535>", "Autonomous system").enter(mode).set(enter))
	}
	vrf := func(mode string) *cliNode {
		return kw("vrf", "Specify a VRF", param("WORD", "VRF name", as(mode)))
	}
	g[modeEIGRP].with(kw("address-family", "Enter address family command mode",
		kw("ipv4", "Address family IPv4", vrf(modeEIGRPVRF), kw("unicast", "Unicast", vrf(modeEIGRPVRF)))))
	g[modeEIGRPNamed] = kw("", "", down(func(b *iosB) *bool { return &b.c.EIGRP[b.dv.e.proc].Shutdown }),
		kw("address-family", "Enter address family command mode",
			kw("ipv4", "Address family IPv4", as(modeEIGRPAF), vrf(modeEIGRPAF), kw("unicast", "Unicast", as(modeEIGRPAF), vrf(modeEIGRPAF))),
			kw("ipv6", "Address family IPv6", as(modeEIGRPAF), vrf(modeEIGRPAF), kw("unicast", "Unicast", as(modeEIGRPAF), vrf(modeEIGRPAF)))))

	// one mode serves both families; what does not fit is refused by the validation
	both := func(f func(bool) []*cliNode) []*cliNode {
		out, done := f(false), map[[2]*cliNode]bool{}
		for _, n := range f(true) {
			mergeNode(&out, n, done)
		}
		return out
	}
	afIf := func(b *iosB, t []string) error { b.dv.e.iface = t[1]; b.eafIf(); return nil }
	g[modeEIGRPAF] = kw("", "", append(both(family), down(afDown),
		kw("af-interface", "Enter address family interface configuration",
			interfaceParam("Interface name").enter(modeEIGRPIf).set(afIf),
			kw("default", "Defaults for all interfaces").enter(modeEIGRPIf).set(afIf)),
		kw("topology", "Topology configuration mode", kw("base", "The base topology").enter(modeEIGRPTopo).set(func(*iosB, []string) error { return nil })))...)
	childNamed(g[modeEIGRPAF], "metric").with(
		number("rib-scale", "What wide metrics are divided by for the routing table", "<1-255>", "Factor", func(a *EIGRPAF) *int { return &a.RIBScale }))
	g[modeEIGRPTopo] = kw("", "", append(both(topo), kw("metric", "Modify metrics", hops))...)

	addEIGRPIfGrammar(g)
}

// mergeNode adds n to a list of nodes, or its children to the node of the same word.
// done holds the pairs under way: options that may follow each other make a circle.
func mergeNode(l *[]*cliNode, n *cliNode, done map[[2]*cliNode]bool) {
	for _, have := range *l {
		if have.word == n.word && have.param == n.param {
			if k := [2]*cliNode{have, n}; !done[k] {
				done[k] = true
				for _, c := range n.children {
					mergeNode(&have.children, c, done)
				}
			}
			return
		}
	}
	*l = append(*l, n)
}

func addEIGRPIfGrammar(g map[string]*cliNode) {
	set := func(f func(i *EIGRPIface, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.eafIf(), t) }
	}
	// a setting that is on or off, with a "no" form that is kept
	flag := func(word, help string, at func(i *EIGRPIface) **bool) *cliNode {
		return kw(word, help).negatable().set(set(func(i *EIGRPIface, t []string) error {
			v := t[0] != "no"
			*at(i) = &v
			return nil
		}))
	}
	summary := func(p netip.Prefix, i *EIGRPIface, t []string) error {
		s := EIGRPSummary{Prefix: p.String()}
		if len(t) > 0 {
			if s.Distance = atoi(t[0]); s.Distance == 5 {
				s.Distance = 0
			}
		}
		i.Summaries = slices.DeleteFunc(i.Summaries, func(x EIGRPSummary) bool { return x.Prefix == s.Prefix })
		i.Summaries = append(i.Summaries, s)
		return nil
	}
	ad := func() *cliNode { return param("<1-255>", "Distance of the discard route") }
	sum4 := set(func(i *EIGRPIface, t []string) error {
		p, err := parseNetMask(t[1], t[2], false)
		if err != nil {
			return err
		}
		return summary(p, i, t[3:])
	})
	sum6 := set(func(i *EIGRPIface, t []string) error { return summary(netip.MustParsePrefix(t[1]).Masked(), i, t[2:]) })
	seconds := func(word, help string, at func(i *EIGRPIface) *int) *cliNode {
		return kw(word, help, param("<1-65535>", "Seconds").set(set(func(i *EIGRPIface, t []string) error { *at(i) = atoi(t[1]); return nil })))
	}
	g[modeEIGRPIf] = kw("", "",
		seconds("hello-interval", "Configure the hello interval", func(i *EIGRPIface) *int { return &i.Hello }),
		seconds("hold-time", "Configure the hold time", func(i *EIGRPIface) *int { return &i.Hold }),
		flag("split-horizon", "Perform split horizon (the default)", func(i *EIGRPIface) **bool { return &i.SplitHorizon }),
		flag("next-hop-self", "Advertise this router as the next hop (the default)", func(i *EIGRPIface) **bool { return &i.NextHopSelf }),
		flag("passive-interface", "Advertise the interface, but form no adjacencies on it", func(i *EIGRPIface) **bool { return &i.Passive }),
		flag("shutdown", "Disable EIGRP on the interface", func(i *EIGRPIface) **bool { return &i.Shutdown }),
		flag("bfd", "Bidirectional Forwarding Detection", func(i *EIGRPIface) **bool { return &i.BFD }),
		kw("authentication", "Authentication subcommands",
			kw("mode", "Authentication mode",
				kw("md5", "Keyed message digest, with a key chain").set(set(func(i *EIGRPIface, _ []string) error { i.AuthMode, i.Key = "md5", ""; return nil })).key(2),
				kw("hmac-sha-256", "HMAC-SHA-256 with a password", param("LINE", "Password").set(set(func(i *EIGRPIface, t []string) error {
					i.AuthMode, i.Key = "hmac-sha-256", strings.TrimPrefix(t[3], "0 ")
					if strings.HasPrefix(t[3], "7 ") {
						return fmt.Errorf("encrypted passwords (type 7) are not supported")
					}
					return nil
				})).key(2))),
			kw("key-chain", "Authentication key-chain", param("LINE", "Name of key-chain").set(set(func(i *EIGRPIface, t []string) error { i.KeyChain = t[2]; return nil })))),
		kw("summary-address", "Perform address summarization",
			param("A.B.C.D", "Summary network", param("A.B.C.D", "Network mask", ad().set(sum4).many().key(3)).set(sum4).many().key(3)),
			param("X:X::X/M", "Summary prefix", ad().set(sum6).many().key(2)).set(sum6).many().key(2)))

	// ---- classic mode: interface commands that name the autonomous system
	i := g[modeIf]
	i.with(
		kw("bandwidth", "Bandwidth for the EIGRP metric (the interface is not limited)", param("<1-2147483647>", "Bandwidth in kbit/s").set(func(b *iosB, t []string) error {
			b.routingIface().Bandwidth = atoi(t[1])
			return nil
		})),
		kw("delay", "Delay for the EIGRP metric", param("<1-16777215>", "Tens of microseconds").set(func(b *iosB, t []string) error {
			b.routingIface().Delay = atoi(t[1])
			return nil
		})))
	for _, v6 := range []bool{false, true} {
		fam, words := childNamed(i, "ip"), "IPv4"
		if v6 {
			fam, words = childNamed(i, "ipv6"), "IPv6"
		}
		child := func(n *cliNode, word, help string) *cliNode {
			c := childNamed(n, word)
			if c == nil {
				c = kw(word, help)
				n.with(c)
			}
			return c
		}
		as := func(help string, next ...*cliNode) *cliNode {
			return kw("eigrp", help, param("<1-65535>", "Autonomous system", next...))
		}
		// after "ip WORD eigrp AS"
		in := func(at int, f func(e *EIGRPIface, t []string) error) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				off := int(btou(t[0] == "no"))
				return f(b.eigrpIf(atoi(t[at+off]), v6), t[at+off+1:])
			}
		}
		if v6 {
			fam.with(as("Enable EIGRP for IPv6 on the interface"))
			childNamed(fam, "eigrp").children[0].set(in(2, func(e *EIGRPIface, _ []string) error { e.Enable = true; return nil })).many()
		}
		child(fam, "hello-interval", "Configures the EIGRP hello interval").with(as("EIGRP for "+words,
			param("<1-65535>", "Seconds").set(in(3, func(e *EIGRPIface, t []string) error { e.Hello = atoi(t[0]); return nil })).many().key(4)))
		child(fam, "hold-time", "Configures the EIGRP hold time").with(as("EIGRP for "+words,
			param("<1-65535>", "Seconds").set(in(3, func(e *EIGRPIface, t []string) error { e.Hold = atoi(t[0]); return nil })).many().key(4)))
		auth := child(fam, "authentication", "Authentication subcommands")
		child(auth, "mode", "Mode").with(as("EIGRP for "+words,
			kw("md5", "Keyed message digest").set(in(4, func(e *EIGRPIface, _ []string) error { e.AuthMode = "md5"; return nil })).many()))
		child(auth, "key-chain", "Key-chain").with(as("EIGRP for "+words,
			param("LINE", "Name of key-chain").set(in(4, func(e *EIGRPIface, t []string) error { e.KeyChain = t[0]; return nil })).many().key(5)))
		onoff := func(word, help string, at func(e *EIGRPIface) **bool) {
			n := as("EIGRP for " + words)
			n.children[0].negatable().many().set(func(b *iosB, t []string) error {
				off := int(btou(t[0] == "no"))
				v := off == 0
				*at(b.eigrpIf(atoi(t[3+off]), v6)) = &v
				return nil
			})
			child(fam, word, help).with(n)
		}
		onoff("split-horizon", "Perform split horizon (the default)", func(e *EIGRPIface) **bool { return &e.SplitHorizon })
		onoff("next-hop-self", "Advertise this router as the next hop (the default)", func(e *EIGRPIface) **bool { return &e.NextHopSelf })
		var s *cliNode
		if v6 {
			f := in(3, func(e *EIGRPIface, t []string) error { return summary(netip.MustParsePrefix(t[0]).Masked(), e, t[1:]) })
			s = param("X:X::X/M", "Summary prefix", ad().set(f).many().key(5)).set(f).many().key(5)
		} else {
			f := in(3, func(e *EIGRPIface, t []string) error {
				p, err := parseNetMask(t[0], t[1], false)
				if err != nil {
					return err
				}
				return summary(p, e, t[2:])
			})
			s = param("A.B.C.D", "IP address", param("A.B.C.D", "IP network mask", ad().set(f).many().key(6)).set(f).many().key(6))
		}
		child(fam, "summary-address", "Perform address summarization").with(as("EIGRP for "+words, s))
	}
}

// ---- rendering

func eigrpTopoLines(a *EIGRPAF) []string {
	var out []string
	w := func(f string, x ...any) { out = append(out, fmt.Sprintf(f, x...)) }
	for _, p := range a.Redistribute {
		o, l := a.RedistOptions[p], ""
		if o.Metric != nil {
			l = " metric " + o.Metric.words()
		}
		if o.RouteMap != "" {
			l += " route-map " + o.RouteMap
		}
		w("redistribute %s%s", p, l)
	}
	if a.DefaultMetric != nil {
		w("default-metric %s", a.DefaultMetric.words())
	}
	if a.Distance != 0 {
		w("distance eigrp %d %d", a.Distance, a.DistanceExt)
	}
	out = append(out, distributeListLines(a.DistributeLists, map[bool]string{false: "prefix", true: "prefix-list"}[a.V6])...)
	for _, o := range a.OffsetLists {
		w("offset-list %s %s %d%s", o.List, dirWord(o.Out), o.Offset, optWord(o.Interface))
	}
	if a.Variance != 0 {
		w("variance %d", a.Variance)
	}
	if a.MaximumPaths != 0 {
		w("maximum-paths %d", a.MaximumPaths)
	}
	if a.MaximumHops != 0 {
		w("metric maximum-hops %d", a.MaximumHops)
	}
	if t := a.ActiveTime; t != nil && *t == 0 {
		w("timers active-time disabled")
	} else if t != nil {
		w("timers active-time %d", *t)
	}
	if a.AutoSummary {
		w("auto-summary")
	}
	return out
}

func eigrpFamilyLines(a *EIGRPAF) []string {
	var out []string
	w := func(f string, x ...any) { out = append(out, fmt.Sprintf(f, x...)) }
	for _, n := range a.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			continue
		}
		if p == classfulNet(p.Addr()) && p.Addr() != netip.IPv4Unspecified() || p.Bits() == 0 {
			w("network %s", p.Addr())
		} else {
			w("network %s %s", p.Addr(), wildcardOf(p))
		}
	}
	for _, n := range a.Neighbors {
		w("neighbor %s %s", n.Address, n.Interface)
	}
	if a.RouterID != "" {
		w("eigrp router-id %s", a.RouterID)
	}
	if len(a.Stub) > 0 {
		w("eigrp stub %s", strings.Join(a.Stub, " "))
	}
	if len(a.Weights) > 0 {
		w("metric weights 0 %s", versionWords(a.Weights))
	}
	if a.RIBScale != 0 {
		w("metric rib-scale %d", a.RIBScale)
	}
	if a.Shutdown {
		w("shutdown")
	}
	return out
}

func eigrpClassicLines(a *EIGRPAF) []string {
	var out []string
	if a.PassiveDefault {
		out = append(out, "passive-interface default")
	}
	for _, n := range a.Passive {
		out = append(out, "passive-interface "+n)
	}
	for _, n := range a.NonPassive {
		out = append(out, "no passive-interface "+n)
	}
	if a.BFD {
		out = append(out, "bfd all-interfaces")
	}
	return slices.Concat(out, eigrpTopoLines(a), eigrpFamilyLines(a))
}

func renderEIGRP(c *Config, w func(depth int, f string, a ...any), sep func()) {
	for k := range c.EIGRP {
		p := &c.EIGRP[k]
		if p.V6 {
			w(0, "ipv6 router eigrp %s", p.Name)
		} else {
			w(0, "router eigrp %s", p.Name)
		}
		if p.Shutdown {
			w(1, "shutdown")
		}
		for n := range p.AFs {
			a := &p.AFs[n]
			vrf := ""
			if a.VRF != "" {
				vrf = " vrf " + a.VRF
			}
			if p.classic() {
				d := 1
				if vrf != "" {
					sep()
					w(1, "address-family ipv4%s autonomous-system %d", vrf, a.AS)
					d = 2
				}
				for _, l := range eigrpClassicLines(a) {
					w(d, "%s", l)
				}
				if vrf != "" {
					w(1, "exit-address-family")
				}
				continue
			}
			sep()
			w(1, "address-family %s unicast%s autonomous-system %d", map[bool]string{false: "ipv4", true: "ipv6"}[a.V6], vrf, a.AS)
			for i := range a.Ifaces {
				w(2, "af-interface %s", a.Ifaces[i].Name)
				for _, l := range eigrpIfLines(&a.Ifaces[i]) {
					w(3, "%s", l)
				}
				w(2, "exit-af-interface")
			}
			if l := eigrpTopoLines(a); len(l) > 0 {
				w(2, "topology base")
				for _, x := range l {
					w(3, "%s", x)
				}
				w(2, "exit-af-topology")
			}
			for _, l := range eigrpFamilyLines(a) {
				w(2, "%s", l)
			}
			w(1, "exit-address-family")
		}
		sep()
	}
}

func onOffLine(v *bool, l string) []string {
	switch {
	case v == nil:
		return nil
	case *v:
		return []string{l}
	}
	return []string{"no " + l}
}

func eigrpSummaryWords(s EIGRPSummary) string {
	l := s.Prefix
	if p, err := netip.ParsePrefix(s.Prefix); err == nil && p.Addr().Is4() {
		l = netMask(s.Prefix)
	}
	if s.Distance != 0 {
		l += fmt.Sprintf(" %d", s.Distance)
	}
	return l
}

// eigrpIfLines are the lines of an af-interface.
func eigrpIfLines(i *EIGRPIface) []string {
	var out []string
	if i.Hello != 0 {
		out = append(out, fmt.Sprintf("hello-interval %d", i.Hello))
	}
	if i.Hold != 0 {
		out = append(out, fmt.Sprintf("hold-time %d", i.Hold))
	}
	if i.AuthMode != "" {
		out = append(out, strings.TrimSpace("authentication mode "+i.AuthMode+" "+i.Key))
	}
	if i.KeyChain != "" {
		out = append(out, "authentication key-chain "+i.KeyChain)
	}
	out = slices.Concat(out, onOffLine(i.SplitHorizon, "split-horizon"), onOffLine(i.NextHopSelf, "next-hop-self"),
		onOffLine(i.Passive, "passive-interface"), onOffLine(i.Shutdown, "shutdown"), onOffLine(i.BFD, "bfd"))
	for _, s := range i.Summaries {
		out = append(out, "summary-address "+eigrpSummaryWords(s))
	}
	return out
}

// eigrpIfaceLines are the interface mode lines of classic mode.
func eigrpIfaceLines(i *EIGRPIface) []string {
	var out []string
	ip := "ip"
	if i.V6 {
		ip = "ipv6"
	}
	w := func(f string, a ...any) { out = append(out, ip+" "+fmt.Sprintf(f, a...)) }
	if i.Enable {
		w("eigrp %d", i.AS)
	}
	if i.Hello != 0 {
		w("hello-interval eigrp %d %d", i.AS, i.Hello)
	}
	if i.Hold != 0 {
		w("hold-time eigrp %d %d", i.AS, i.Hold)
	}
	if i.AuthMode != "" {
		w("authentication mode eigrp %d %s", i.AS, i.AuthMode)
	}
	if i.KeyChain != "" {
		w("authentication key-chain eigrp %d %s", i.AS, i.KeyChain)
	}
	out = append(out, onOffLine(i.SplitHorizon, fmt.Sprintf("%s split-horizon eigrp %d", ip, i.AS))...)
	out = append(out, onOffLine(i.NextHopSelf, fmt.Sprintf("%s next-hop-self eigrp %d", ip, i.AS))...)
	for _, s := range i.Summaries {
		w("summary-address eigrp %d %s", i.AS, eigrpSummaryWords(s))
	}
	return out
}

// settleEIGRP drops what repeats a default, so that the text and the JSON form agree.
func (i *EIGRPIface) settle(d EIGRPIface) {
	drop := func(v **bool, dflt *bool, base bool) {
		if dflt != nil {
			base = *dflt
		}
		if *v != nil && **v == base {
			*v = nil
		}
	}
	drop(&i.SplitHorizon, d.SplitHorizon, true)
	drop(&i.NextHopSelf, d.NextHopSelf, true)
	drop(&i.Passive, d.Passive, false)
	drop(&i.Shutdown, d.Shutdown, false)
	drop(&i.BFD, d.BFD, false)
	slices.SortFunc(i.Summaries, func(a, b EIGRPSummary) int { return cmp.Compare(a.Prefix, b.Prefix) })
}
