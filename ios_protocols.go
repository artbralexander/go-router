package main

// IOS grammar and rendering of the protocols area (igp_policy.go, bgp_qol.go):
//
//	router ospf 1 / ipv6 router ospf 1
//	  redistribute PROTO [metric N] [metric-type 1|2] [route-map NAME] [subnets]
//	  default-information originate [always] [metric N] [metric-type 1|2] [route-map NAME]
//	  passive-interface default / no passive-interface NAME
//	  distance <1-255>
//	  max-metric router-lsa [on-startup <5-86400>]      (OSPFv2)
//	route-map NAME permit N
//	  match source-protocol PROTO / match tag N
//	  set tag N / set metric-type type-1|type-2
//	  continue [N]                                         (= on-match next / goto N)

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// igpOptionLoop builds keyword nodes that may follow each other in any order;
// every one of them applies the whole line with f.
func igpOptionLoop(f func(b *iosB, t []string) error, withAlways, withSubnets bool) []*cliNode {
	metricVal := param("<0-16777214>", "OSPF metric").set(f).key(2)
	metric := kw("metric", "Metric for redistributed routes", metricVal)
	one := kw("1", "Set OSPF External Type 1 metrics").set(f).key(2)
	two := kw("2", "Set OSPF External Type 2 metrics").set(f).key(2)
	mtype := kw("metric-type", "OSPF exterior metric type for redistributed routes", one, two)
	rmName := param("WORD", "Pointer to route-map entries").set(f).key(2)
	rm := kw("route-map", "Route map reference", rmName)
	opts := []*cliNode{metric, mtype, rm}
	ends := []*cliNode{metricVal, one, two, rmName}
	if withAlways {
		always := kw("always", "Always advertise default route").set(f).key(2)
		opts, ends = append(opts, always), append(ends, always)
	}
	if withSubnets {
		sub := kw("subnets", "Consider subnets for redistribution into OSPF (always on)").set(f).key(2)
		opts, ends = append(opts, sub), append(ends, sub)
	}
	for _, e := range ends {
		e.children = append(e.children, opts...)
	}
	return opts
}

// parseIGPOptions reads "metric N", "metric-type T", "route-map NAME", "always"
// and "subnets" from toks.
func parseIGPOptions(toks []string) (metric *uint32, mtype int, rm string, always bool, err error) {
	for i := 0; i < len(toks); i++ {
		switch toks[i] {
		case "metric", "metric-type", "route-map":
			if i+1 >= len(toks) {
				return nil, 0, "", false, fmt.Errorf("%s needs a value", toks[i])
			}
			v := toks[i+1]
			switch toks[i] {
			case "metric":
				x, e := strconv.ParseUint(v, 10, 32)
				if e != nil || x > 16777214 {
					return nil, 0, "", false, fmt.Errorf("bad metric %q", v)
				}
				m := uint32(x)
				metric = &m
			case "metric-type":
				mtype = atoi(v)
			case "route-map":
				rm = v
			}
			i++
		case "always":
			always = true
		case "subnets":
		}
	}
	return
}

func renderIGPOptionWords(metric *uint32, mtype int, rm string) string {
	var b strings.Builder
	if metric != nil {
		fmt.Fprintf(&b, " metric %d", *metric)
	}
	if mtype != 0 {
		fmt.Fprintf(&b, " metric-type %d", mtype)
	}
	if rm != "" {
		b.WriteString(" route-map " + rm)
	}
	return b.String()
}

// igpRedistLine renders one "redistribute PROTO ..." line.
func igpRedistLine(proto string, o IGPRedist) string {
	return "redistribute " + proto + renderIGPOptionWords(o.Metric, o.MetricType, o.RouteMap)
}

// renderIGPOptions renders the router-mode lines of IGPOptions (besides the
// redistribute lines).
func renderIGPOptions(w func(depth int, f string, a ...any), o *IGPOptions) {
	if o.PassiveDefault {
		w(1, "passive-interface default")
	}
	for _, n := range o.NonPassive {
		w(1, "no passive-interface %s", n)
	}
	if d := o.DefaultInfo; d != nil {
		l := "default-information originate"
		if d.Always {
			l += " always"
		}
		w(1, "%s%s", l, renderIGPOptionWords(d.Metric, d.MetricType, d.RouteMap))
	}
	if o.Distance != 0 {
		w(1, "distance %d", o.Distance)
	}
	renderOSPFDistance(w, o.DistanceOSPF) // ospf_distance.go
	if o.RefBandwidth != 0 {
		w(1, "auto-cost reference-bandwidth %d", o.RefBandwidth)
	}
	renderThrottle(w, o) // ospf_throttle.go
	if o.MaximumPaths != 0 {
		w(1, "maximum-paths %d", o.MaximumPaths)
	}
	renderOSPFPE(w, o.PE) // ospf_pe.go
	if o.LinkState != nil {
		w(1, "%s", o.LinkState.line()) // bgp_ls.go
	}
}

// renderOSPFv2 renders the OSPFv2-only lines of this area.
func renderOSPFv2(w func(depth int, f string, a ...any), o *OSPFConfig) {
	for _, n := range o.Networks {
		p := netip.MustParsePrefix(n.Prefix)
		w(1, "network %s %s area %s", p.Addr(), wildcardOf(p), n.Area)
	}
	renderOSPFRedistOpts(w, "ospf", &o.IGPOptions)
	renderOSPFNeighbors(w, o) // ospf_p2mp.go
	renderOSPFSummaries(w, o) // ospf_summary.go
	switch m := o.MaxMetric; {
	case m == nil:
	case m.OnStartup > 0:
		w(1, "max-metric router-lsa on-startup %d", m.OnStartup)
	default:
		w(1, "max-metric router-lsa")
	}
}

// addProtocolGrammar extends the OSPF, OSPFv3 and route-map modes.
func addProtocolGrammar(g map[string]*cliNode) {
	igp := func(mode string, opts func(b *iosB) *IGPOptions, redist func(b *iosB, proto string)) {
		root := g[mode]
		red := childNamed(root, "redistribute")
		for _, p := range red.children {
			proto := p.word
			f := func(b *iosB, t []string) error {
				metric, mtype, rm, _, err := parseIGPOptions(t[2:])
				if err != nil {
					return err
				}
				redist(b, proto)
				o := opts(b)
				if metric == nil && mtype == 0 && rm == "" {
					delete(o.RedistOptions, proto)
					return nil
				}
				if o.RedistOptions == nil {
					o.RedistOptions = map[string]IGPRedist{}
				}
				o.RedistOptions[proto] = IGPRedist{Metric: metric, MetricType: mtype, RouteMap: rm}
				return nil
			}
			p.set(f).key(2)
			p.children = append(p.children, igpOptionLoop(f, false, mode == modeOSPF)...)
		}
		defInfo := func(b *iosB, t []string) error {
			metric, mtype, rm, always, err := parseIGPOptions(t[2:])
			if err != nil {
				return err
			}
			opts(b).DefaultInfo = &IGPDefaultInfo{Always: always, Metric: metric, MetricType: mtype, RouteMap: rm}
			return nil
		}
		root.children = append(root.children,
			kw("default-information", "Control distribution of default information",
				kw("originate", "Distribute a default route", igpOptionLoop(defInfo, true, false)...).set(defInfo).key(2)),
			kw("distance", "Define an administrative distance",
				param("<1-255>", "Administrative distance of OSPF routes").set(func(b *iosB, t []string) error {
					opts(b).Distance = atoi(t[1])
					return nil
				})))
		root.children = append(root.children, autoCostGrammar(opts))                                                        // ospf_autocost.go
		root.children = append(root.children, throttleGrammar(opts))                                                        // ospf_throttle.go
		root.children = append(root.children, maxPathsGrammar(opts))                                                        // ospf_ifopts.go
		root.children = append(root.children, ospfPEGrammar(opts, mode == modeOSPF)...)                                     // ospf_pe.go
		root.children = append(root.children, lsDistributeNode(func(b *iosB) **LSDistribute { return &opts(b).LinkState })) // bgp_ls.go
		dist := childNamed(root, "distance")
		dist.children = append(dist.children, ospfDistanceGrammar(opts)) // ospf_distance.go
		if mode == modeOSPF {
			root.children = append(root.children, ospfLDPSyncNode()) // ldp_igp_sync.go
		}
		pi := childNamed(root, "passive-interface")
		for _, p := range pi.children {
			apply := p.apply
			p.negatable().set(func(b *iosB, t []string) error {
				o := opts(b)
				if t[0] == "no" {
					if !slices.Contains(o.NonPassive, t[2]) {
						o.NonPassive = append(o.NonPassive, t[2])
					}
					return nil
				}
				o.NonPassive = slices.DeleteFunc(o.NonPassive, func(s string) bool { return s == t[1] })
				return apply(b, t)
			})
		}
		pi.children = append(pi.children, kw("default", "Suppress routing updates on all interfaces").set(func(b *iosB, _ []string) error {
			opts(b).PassiveDefault = true
			return nil
		}))
	}
	igp(modeOSPF, func(b *iosB) *IGPOptions { return &b.ospf().IGPOptions },
		func(b *iosB, p string) { b.ospf().Redistribute = appendUnique(b.ospf().Redistribute, p) })
	igp(modeOSPF6, func(b *iosB) *IGPOptions { return &b.ospf6().IGPOptions },
		func(b *iosB, p string) { b.ospf6().Redistribute = appendUnique(b.ospf6().Redistribute, p) })

	netw := func(b *iosB, t []string) error {
		wild := ""
		if !strings.Contains(t[1], "/") {
			wild = t[2]
		}
		p, err := parseOSPFNetwork(t[1], wild)
		if err != nil {
			return err
		}
		area := t[len(t)-1]
		if v, err := strconv.ParseUint(area, 10, 32); err == nil {
			area = u32ToAddr(uint32(v)).String()
		}
		o := b.ospf()
		if o.Area == "" {
			o.Area = area
		}
		for i := range o.Networks {
			if o.Networks[i].Prefix == p.String() {
				o.Networks[i].Area = area
				return nil
			}
		}
		o.Networks = append(o.Networks, OSPFNetwork{Prefix: p.String(), Area: area})
		return nil
	}
	areaNodes := func() *cliNode {
		return kw("area", "Set the OSPF area ID",
			param("A.B.C.D", "OSPF area ID in IP address format").set(netw).many(),
			param("<0-4294967295>", "OSPF area ID as a decimal value").set(netw).many())
	}
	g[modeOSPF].children = append(g[modeOSPF].children,
		kw("network", "Enable routing on an IP network",
			param("A.B.C.D", "Network number", param("A.B.C.D", "OSPF wild card bits", areaNodes())),
			param("A.B.C.D/M", "OSPF network prefix", areaNodes())))

	g[modeBGP].children = append(g[modeBGP].children, bgpDistanceGrammar())
	bgpGshutGrammar(g)          // bgp_gshut.go
	addOSPFRedistOptsGrammar(g) // ospf_redistopts.go
	addOSPF6OptsGrammar(g)      // ios_ospf6opts.go
	isisRedistGrammar(g)        // isis_redist.go
	isisLevelGrammar(g)         // isis_levels.go
	ospfFilterGrammar(g)        // ospf_filter.go
	g[modeISIS].children = append(g[modeISIS].children, lsDistributeNode(func(b *iosB) **LSDistribute { return &b.isis().LinkState }))
	addOSPFAreaGrammar(g)    // ospf_areaopts.go
	addOSPFSummaryGrammar(g) // ospf_summary.go
	addOSPFIfaceGrammar(g)   // ospf_ifopts.go
	addFRRGrammar(g)         // igp_frr.go
	addShamGrammar(g)        // ospf_sham.go
	g[modeBGPAF].children = append(g[modeBGPAF].children, bgpDistanceGrammar())
	g[modeBGPVRF].children = append(g[modeBGPVRF].children, bgpDistanceGrammar()) // the VRF's own (inVRFBGP)

	g[modeOSPF6].children = append(g[modeOSPF6].children, ospf6MaxMetricGrammar()) // ospf6_maxmetric.go
	g[modeOSPF].children = append(g[modeOSPF].children,
		kw("max-metric", "Set maximum metric",
			kw("router-lsa", "Maximum metric in self-originated router-LSAs",
				kw("on-startup", "Set maximum metric temporarily after reboot",
					param("<5-86400>", "Time, in seconds, router-LSAs are originated with max-metric").set(func(b *iosB, t []string) error {
						b.ospf().MaxMetric = &OSPFMaxMetric{OnStartup: atoi(t[3])}
						return nil
					}).key(2)),
			).set(func(b *iosB, _ []string) error {
				b.ospf().MaxMetric = &OSPFMaxMetric{Administrative: true}
				return nil
			}).key(2)))

	// route-map additions
	rm := func(f func(e *RouteMapEntry, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.rmEntry(), t) }
	}
	root := g[modeRouteMap]
	match, set := childNamed(root, "match"), childNamed(root, "set")
	var protos []*cliNode
	for _, p := range routeSourceProtocols {
		protos = append(protos, kw(p, "Routes from "+p).set(rm(func(e *RouteMapEntry, t []string) error {
			e.Match.SourceProtocol = t[2]
			return nil
		})).key(2))
	}
	match.children = append(match.children, matchValidationNodes(rm)...) // aspa.go
	match.children = append(match.children,
		kw("source-protocol", "Match the protocol a route comes from", protos...),
		kw("tag", "Match tag of route",
			param("<0-4294967295>", "Tag value").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Match.Tag = u32p(t[2])
				return nil
			}))))
	set.children = append(set.children,
		kw("tag", "Tag value for routing protocol",
			param("<0-4294967295>", "Tag value").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Set.Tag = u32p(t[2])
				return nil
			}))),
		kw("metric-type", "Type of metric for destination routing protocol",
			kw("type-1", "OSPF external type 1 metric").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Set.MetricType = t[2]
				return nil
			})).key(2),
			kw("type-2", "OSPF external type 2 metric").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Set.MetricType = t[2]
				return nil
			})).key(2)))
	root.children = append(root.children,
		kw("continue", "Continue on a different entry within the route-map (shown as on-match)",
			param("<1-65535>", "Route-map entry sequence number").set(rm(func(e *RouteMapEntry, t []string) error {
				e.OnMatch = "goto " + t[1]
				return nil
			})).key(1)).set(rm(func(e *RouteMapEntry, _ []string) error {
			e.OnMatch = "next"
			return nil
		})).key(1))
}

// protoRouteMapLines renders the route-map lines of this area.
func protoRouteMapLines(e RouteMapEntry) []string {
	var out []string
	if e.Match.SourceProtocol != "" {
		out = append(out, "match source-protocol "+e.Match.SourceProtocol)
	}
	if e.Match.RPKI != "" {
		out = append(out, "match rpki "+e.Match.RPKI)
	}
	if e.Match.ASPA != "" {
		out = append(out, "match aspa "+e.Match.ASPA)
	}
	if e.Match.Tag != nil {
		out = append(out, fmt.Sprintf("match tag %d", *e.Match.Tag))
	}
	if e.Set.Tag != nil {
		out = append(out, fmt.Sprintf("set tag %d", *e.Set.Tag))
	}
	if e.Set.MetricType != "" {
		out = append(out, "set metric-type "+e.Set.MetricType)
	}
	return out
}

// ospfQoLLines adds the state of this area to "show ip ospf" / "show ipv6 ospf".
func ospfQoLLines(w io.Writer, defOrig, maxMetric bool) {
	if defOrig {
		fmt.Fprintln(w, " Originating a default route (default-information originate)")
	}
	if maxMetric {
		fmt.Fprintln(w, " Originating router-LSAs with maximum metric (max-metric router-lsa)")
	}
}
