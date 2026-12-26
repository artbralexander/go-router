package main

// "fast-reroute per-prefix" of OSPFv2, OSPFv3 and IS-IS: configuration, grammar and show
// commands. The computation is in igp_lfa.go, what each protocol adds in igp_lfa_proto.go.
//
//	router ospf 1 | ipv6 router ospf 1 | router ospfv3 1 / address-family
//	 fast-reroute per-prefix enable [area A] prefix-priority low|high
//	 fast-reroute per-prefix tie-break ATTRIBUTE [required] index N
//	 fast-reroute per-prefix ti-lfa [area A [disable]]          (OSPFv2)
//	 prefix-priority high route-map NAME
//	router isis
//	 fast-reroute per-prefix level-1|level-2 all|route-map NAME
//	 fast-reroute tie-break level-1|level-2 ATTRIBUTE N
//	 fast-reroute ti-lfa level-1|level-2 [maximum-metric N]
//	interface eth0
//	 ip ospf | ipv6 ospf | ospfv3 fast-reroute per-prefix candidate|protection disable
//	 ip ospf fast-reroute per-prefix ti-lfa disable
//	 isis fast-reroute candidate|protection level-1|level-2 disable
//	 isis fast-reroute ti-lfa protection level-1|level-2 disable
//
// "ti-lfa" changes how the protected prefixes are repaired (igp_tilfa.go), not which.
// Priority high protects host routes, or what the route-map permits; low protects every
// route. IS-IS says so by level, OSPF by area.

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// FRRConfig is the fast-reroute configuration of an IGP instance.
type FRRConfig struct {
	// Areas is OSPF's: the priority by area ID, "" for every area.
	Areas map[string]string `json:"areas,omitempty"`
	// HighRouteMap says which prefixes have priority high (OSPF).
	HighRouteMap string `json:"high_priority_route_map,omitempty"`
	// Levels is IS-IS's: level-1, level-2 to "all" or "route-map NAME".
	Levels map[string]string `json:"levels,omitempty"`
	Ties   []FRRTie          `json:"tie_break,omitempty"`
	// TILFA has the IS-IS levels that repair along the path after convergence.
	TILFA map[string]*FRRTILFA `json:"ti_lfa_levels,omitempty"`
	// TIAreas is OSPF's: by area ID, "" for every area; false takes an area out.
	TIAreas map[string]bool `json:"ti_lfa_areas,omitempty"`
	// Microloop is "microloop avoidance protected", the delay in milliseconds (0: 5 s)
	// "microloop avoidance rib-update-delay" (igp_microloop.go).
	Microloop      bool `json:"microloop_avoidance,omitempty"`
	MicroloopDelay int  `json:"microloop_delay_ms,omitempty"`
}

// FRRTILFA is "fast-reroute ti-lfa" for a level.
type FRRTILFA struct {
	MaxMetric uint32 `json:"maximum_metric,omitempty"`
}

// tiArea reports whether an area uses TI-LFA.
func (f *FRRConfig) tiArea(id uint32) bool {
	if f == nil {
		return false
	}
	if on, ok := f.TIAreas[u32ToAddr(id).String()]; ok {
		return on
	}
	return f.TIAreas[""]
}

// FRRTie is one "tie-break" line; a lower index is looked at first.
type FRRTie struct {
	Level    string `json:"level,omitempty"` // IS-IS
	Attr     string `json:"attribute"`
	Required bool   `json:"required,omitempty"`
	Index    int    `json:"index"`
}

// FRRIface is what an interface says about fast-reroute.
type FRRIface struct {
	NoCandidate  bool `json:"fast_reroute_candidate_disable,omitempty"`  // never a repair path
	NoProtection bool `json:"fast_reroute_protection_disable,omitempty"` // routes over it get none
	NoTILFA      bool `json:"fast_reroute_ti_lfa_disable,omitempty"`     // routes over it get no TI-LFA
}

func (f FRRIface) lines() (out []string) {
	if f.NoCandidate {
		out = append(out, "fast-reroute per-prefix candidate disable")
	}
	if f.NoProtection {
		out = append(out, "fast-reroute per-prefix protection disable")
	}
	if f.NoTILFA {
		out = append(out, "fast-reroute per-prefix ti-lfa disable")
	}
	return out
}

// ISISFRR holds the levels an IS-IS circuit is no repair path in, and those whose routes
// over it get none.
type ISISFRR struct {
	NoCandidate  []string `json:"candidate_disable,omitempty"`
	NoProtection []string `json:"protection_disable,omitempty"`
	NoTILFA      []string `json:"ti_lfa_protection_disable,omitempty"`
}

func (f *ISISFRR) lines() (out []string) {
	if f == nil {
		return nil
	}
	for _, l := range f.NoCandidate {
		out = append(out, "isis fast-reroute candidate "+l+" disable")
	}
	for _, l := range f.NoProtection {
		out = append(out, "isis fast-reroute protection "+l+" disable")
	}
	for _, l := range f.NoTILFA {
		out = append(out, "isis fast-reroute ti-lfa protection "+l+" disable")
	}
	return out
}

// level is the interface's word for a level.
func (f *ISISFRR) level(n int) FRRIface {
	if f == nil {
		return FRRIface{}
	}
	l := fmt.Sprintf("level-%d", n)
	return FRRIface{slices.Contains(f.NoCandidate, l), slices.Contains(f.NoProtection, l), slices.Contains(f.NoTILFA, l)}
}

var ospfFRRAttrs = []string{"broadcast-interface-disjoint", "downstream", "interface-disjoint", "lowest-metric", "node-protecting", "primary-path", "secondary-path"}

// isisFRRAttrs: IS-IS has another word for the metric.
var isisFRRAttrs = []string{"downstream", "lowest-backup-path-metric", "node-protecting", "primary-path", "secondary-path"}

func (f *FRRConfig) empty() bool {
	return f == nil || len(f.Areas) == 0 && len(f.Levels) == 0 && f.HighRouteMap == "" && len(f.Ties) == 0 && len(f.TILFA) == 0 && len(f.TIAreas) == 0 && !f.Microloop && f.MicroloopDelay == 0
}

func (f *FRRConfig) routeMaps() (out []string) {
	if f == nil {
		return nil
	}
	if f.HighRouteMap != "" {
		out = append(out, f.HighRouteMap)
	}
	for _, l := range f.Levels {
		if rm, ok := strings.CutPrefix(l, "route-map "); ok {
			out = append(out, rm)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (f *FRRConfig) validate(c *Config, proto string) error {
	if f == nil {
		return nil
	}
	for a, p := range f.Areas {
		if ad, err := netip.ParseAddr(a); a != "" && (err != nil || !ad.Is4()) {
			return fmt.Errorf("fast-reroute: bad area %q", a)
		}
		if p != "low" && p != "high" {
			return fmt.Errorf("fast-reroute: prefix-priority must be low or high")
		}
	}
	for l, what := range f.Levels {
		if l != "level-1" && l != "level-2" || what != "all" && !strings.HasPrefix(what, "route-map ") {
			return fmt.Errorf("fast-reroute: bad level %q %q", l, what)
		}
	}
	for l, t := range f.TILFA {
		if proto != "isis" || l != "level-1" && l != "level-2" || t == nil || t.MaxMetric > 0xffffff {
			return fmt.Errorf("fast-reroute ti-lfa: bad level %q", l)
		}
	}
	for a, on := range f.TIAreas {
		if ad, err := netip.ParseAddr(a); proto != "ospf" || a != "" && (err != nil || !ad.Is4()) || a == "" && !on {
			return fmt.Errorf("fast-reroute per-prefix ti-lfa: bad area %q", a)
		}
	}
	for _, rm := range f.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("fast-reroute: route-map %q is not defined", rm)
		}
	}
	if f.MicroloopDelay < 0 || f.MicroloopDelay > 60000 {
		return fmt.Errorf("microloop avoidance rib-update-delay must be 1-60000 ms")
	}
	attrs := ospfFRRAttrs
	if proto == "isis" {
		attrs = isisFRRAttrs
	}
	seen := map[string]bool{}
	for _, t := range f.Ties {
		if !slices.Contains(attrs, t.Attr) || t.Index < 1 || t.Index > 255 || (t.Level != "") != (proto == "isis") {
			return fmt.Errorf("fast-reroute tie-break: bad attribute %q or index %d", t.Attr, t.Index)
		}
		k := fmt.Sprintf("%s %d", t.Level, t.Index)
		if seen[k] {
			return fmt.Errorf("fast-reroute tie-break: index %d is used twice", t.Index)
		}
		seen[k] = true
	}
	return nil
}

// setTie adds or replaces the line of an attribute.
func (f *FRRConfig) setTie(t FRRTie) {
	f.Ties = slices.DeleteFunc(f.Ties, func(x FRRTie) bool { return x.Level == t.Level && x.Attr == t.Attr })
	f.Ties = append(f.Ties, t)
	slices.SortFunc(f.Ties, func(a, b FRRTie) int {
		return cmp.Or(strings.Compare(a.Level, b.Level), a.Index-b.Index, strings.Compare(a.Attr, b.Attr))
	})
}

func (f *FRRConfig) ties(level string) (out []lfaTie) {
	if f == nil {
		return nil
	}
	ts := slices.Clone(f.Ties)
	slices.SortFunc(ts, func(a, b FRRTie) int { return a.Index - b.Index })
	for _, t := range ts {
		if t.Level == level {
			out = append(out, lfaTie{strings.Replace(t.Attr, "lowest-backup-path-metric", "lowest-metric", 1), t.Required})
		}
	}
	return out
}

// area is the priority for an area: "", "low" or "high".
func (f *FRRConfig) area(id uint32) string {
	if f == nil {
		return ""
	}
	return cmp.Or(f.Areas[u32ToAddr(id).String()], f.Areas[""])
}

// frrPermits asks a route-map about a prefix.
func frrPermits(pol *routePolicy, rm string, p netip.Prefix, metric uint32, proto string) bool {
	return pol != nil && pol.Apply(rm, &polRoute{n: prefixNLRI(p), a: &pathAttrs{Origin: originIncomplete, MED: metric, HasMED: true}, proto: proto})
}

// wants reports whether an OSPF route is protected, and whether it has priority high.
func (f *FRRConfig) wants(area uint32, r *Route, pol *routePolicy) (on, high bool) {
	p := f.area(area)
	if p == "" {
		return false, false
	}
	if f.HighRouteMap != "" {
		high = frrPermits(pol, f.HighRouteMap, r.Prefix, r.Metric, r.Proto)
	} else {
		high = r.Prefix.IsSingleIP()
	}
	return p == "low" || high, high
}

// wantsISIS is wants for a level.
func (f *FRRConfig) wantsISIS(level int, r *Route, pol *routePolicy) bool {
	switch what := f.Levels[fmt.Sprintf("level-%d", level)]; {
	case what == "all":
		return true
	case what != "":
		return frrPermits(pol, strings.TrimPrefix(what, "route-map "), r.Prefix, r.Metric, r.Proto)
	}
	return false
}

// permitsHop reports whether "distribute-list ... in" lets p use a next hop.
func (o *IGPOptions) permitsHop(p netip.Prefix, h PathNH, pol *routePolicy, name func(int) string) bool {
	m := map[netip.Prefix]*Route{p: {Prefix: p, NextHop: h.Addr, Ifindex: h.Ifindex}}
	o.distributeIn(m, pol, name)
	return len(m) == 1
}

// ---- rendering

func (f *FRRConfig) lines() (out []string) {
	if f == nil {
		return nil
	}
	for _, a := range sortedKeys(f.Areas) {
		l := "fast-reroute per-prefix enable "
		if a != "" {
			l += "area " + a + " "
		}
		out = append(out, l+"prefix-priority "+f.Areas[a])
	}
	for _, l := range sortedKeys(f.Levels) {
		out = append(out, "fast-reroute per-prefix "+l+" "+f.Levels[l])
	}
	for _, l := range sortedKeys(f.TILFA) {
		s := "fast-reroute ti-lfa " + l
		if m := f.TILFA[l].MaxMetric; m > 0 {
			s += fmt.Sprintf(" maximum-metric %d", m)
		}
		out = append(out, s)
	}
	for _, a := range sortedKeys(f.TIAreas) {
		s := "fast-reroute per-prefix ti-lfa"
		if a != "" {
			s += " area " + a
		}
		if !f.TIAreas[a] {
			s += " disable"
		}
		out = append(out, s)
	}
	for _, t := range f.Ties {
		if t.Level != "" {
			out = append(out, fmt.Sprintf("fast-reroute tie-break %s %s %d", t.Level, t.Attr, t.Index))
			continue
		}
		req := ""
		if t.Required {
			req = "required "
		}
		out = append(out, fmt.Sprintf("fast-reroute per-prefix tie-break %s %sindex %d", t.Attr, req, t.Index))
	}
	if f.Microloop {
		out = append(out, "microloop avoidance protected")
	}
	if f.MicroloopDelay > 0 {
		out = append(out, fmt.Sprintf("microloop avoidance rib-update-delay %d", f.MicroloopDelay))
	}
	if f.HighRouteMap != "" {
		out = append(out, "prefix-priority high route-map "+f.HighRouteMap)
	}
	return out
}

// ---- grammar

var frrAttrHelp = map[string]string{
	"broadcast-interface-disjoint": "Prefer a repair path that avoids the LAN of the route",
	"downstream":                   "Prefer a neighbor closer to the destination than this router",
	"interface-disjoint":           "Prefer a repair path through another interface",
	"lowest-metric":                "Prefer the repair path with the lowest metric",
	"lowest-backup-path-metric":    "Prefer the repair path with the lowest metric",
	"node-protecting":              "Prefer a repair path that avoids the next hop router",
	"primary-path":                 "Prefer a repair path that is a shortest path too",
	"secondary-path":               "Prefer a repair path that is not a shortest path",
}

func addFRRGrammar(g map[string]*cliNode) {
	for _, m := range []struct {
		mode string
		frr  func(b *iosB) **FRRConfig
	}{
		{modeOSPF, func(b *iosB) **FRRConfig { return &b.ospf().FastReroute }},
		{modeOSPF6, func(b *iosB) **FRRConfig { return &b.ospf6().FastReroute }},
	} {
		conf := frrConf(m.frr)
		prio := func(at int) *cliNode {
			set := func(b *iosB, t []string) error {
				area := ""
				if at == 6 {
					a, err := frrArea(t[4])
					if err != nil {
						return err
					}
					area = a
				}
				f := conf(b)
				if f.Areas == nil {
					f.Areas = map[string]string{}
				}
				f.Areas[area] = t[at]
				return nil
			}
			return kw("prefix-priority", "Which prefixes are protected",
				kw("high", "Host routes, or what \"prefix-priority high route-map\" permits").set(set).key(at),
				kw("low", "Every prefix").set(set).key(at))
		}
		var ties []*cliNode
		for _, a := range ospfFRRAttrs {
			index := func(at int) *cliNode {
				return kw("index", "Order of the policies", param("<1-255>", "Lower is looked at first").set(func(b *iosB, t []string) error {
					conf(b).setTie(FRRTie{Attr: a, Required: at == 6, Index: atoi(t[at])})
					return nil
				}).key(4))
			}
			ties = append(ties, kw(a, frrAttrHelp[a], kw("required", "Only such a repair path will do", index(6)), index(5)))
		}
		var ti []*cliNode
		if m.mode == modeOSPF {
			ti = append(ti, frrTINode(conf))
		}
		g[m.mode].children = append(g[m.mode].children,
			kw("fast-reroute", "Loop-free alternates",
				kw("per-prefix", "Repair path for each prefix", append(ti,
					kw("enable", "Compute repair paths",
						kw("area", "One area", param("A.B.C.D", "OSPF area ID in IP address format", prio(6)),
							param("<0-4294967295>", "OSPF area ID as a decimal value", prio(6))),
						prio(4)),
					kw("tie-break", "How to choose among several repair paths", ties...))...)),
			frrMicroloopNode(conf),
			kw("prefix-priority", "Priority of prefixes",
				kw("high", "High priority", kw("route-map", "Prefixes a route-map permits",
					param("WORD", "Route-map name").set(func(b *iosB, t []string) error { conf(b).HighRouteMap = t[3]; return nil }).key(3)))))
	}

	conf := frrConf(func(b *iosB) **FRRConfig { return &b.isis().FastReroute })
	var per, ties, tis []*cliNode
	for _, l := range isisLevelWords[:2] {
		set := func(b *iosB, t []string) error {
			f := conf(b)
			if f.Levels == nil {
				f.Levels = map[string]string{}
			}
			f.Levels[l] = strings.Join(t[3:], " ")
			return nil
		}
		help := "Level-" + l[len(l)-1:] + " routes"
		per = append(per, kw(l, help, kw("all", "Every prefix").set(set).key(3),
			kw("route-map", "Prefixes a route-map permits", param("WORD", "Route-map name").set(set).key(3))))
		var as []*cliNode
		for _, a := range isisFRRAttrs {
			as = append(as, kw(a, frrAttrHelp[a], param("<1-255>", "Lower is looked at first").set(func(b *iosB, t []string) error {
				conf(b).setTie(FRRTie{Level: l, Attr: a, Index: atoi(t[4])})
				return nil
			}).key(4)))
		}
		ties = append(ties, kw(l, help, as...))
		tilfa := func(b *iosB, t []string) error {
			f := conf(b)
			if f.TILFA == nil {
				f.TILFA = map[string]*FRRTILFA{}
			}
			f.TILFA[l] = &FRRTILFA{}
			if len(t) > 4 {
				f.TILFA[l].MaxMetric = uint32(atoi(t[4]))
			}
			return nil
		}
		tis = append(tis, kw(l, help, kw("maximum-metric", "Leave out repair paths with a higher metric",
			param("<1-16777215>", "Metric").set(tilfa).key(3))).set(tilfa).key(3))
	}
	g[modeISIS].children = append(g[modeISIS].children, kw("fast-reroute", "Loop-free alternates",
		kw("per-prefix", "Repair path for each prefix", per...),
		kw("ti-lfa", "Repair along the path after convergence, with segment routing", tis...),
		kw("tie-break", "How to choose among several repair paths", ties...)), frrMicroloopNode(conf))
}

func frrMicroloopNode(conf func(b *iosB) *FRRConfig) *cliNode {
	return kw("microloop", "Loops while the network converges", kw("avoidance", "Stay on the repair path until the neighbors have converged",
		kw("protected", "Prefixes with a repair path").set(func(b *iosB, _ []string) error { conf(b).Microloop = true; return nil }),
		kw("rib-update-delay", "How long",
			param("<1-60000>", "Milliseconds (5000)").set(func(b *iosB, t []string) error { conf(b).MicroloopDelay = atoi(t[3]); return nil }).key(3))))
}

// frrTINode is OSPFv2's "ti-lfa [area A [disable]]" under "fast-reroute per-prefix".
func frrTINode(conf func(b *iosB) *FRRConfig) *cliNode {
	set := func(b *iosB, t []string) error {
		area := ""
		if len(t) > 4 {
			a, err := frrArea(t[4])
			if err != nil {
				return err
			}
			area = a
		}
		f := conf(b)
		if f.TIAreas == nil {
			f.TIAreas = map[string]bool{}
		}
		f.TIAreas[area] = len(t) < 6
		return nil
	}
	area := func(name, help string) *cliNode {
		return param(name, help, kw("disable", "Not in this area").set(set).key(5)).set(set).key(5)
	}
	return kw("ti-lfa", "Repair along the path after convergence, with segment routing",
		kw("area", "One area", area("A.B.C.D", "OSPF area ID in IP address format"), area("<0-4294967295>", "OSPF area ID as a decimal value"))).set(set).key(3)
}

func frrConf(p func(b *iosB) **FRRConfig) func(b *iosB) *FRRConfig {
	return func(b *iosB) *FRRConfig {
		f := p(b)
		if *f == nil {
			*f = &FRRConfig{}
		}
		return *f
	}
}

func frrArea(s string) (string, error) {
	if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		return u32ToAddr(uint32(v)).String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return "", fmt.Errorf("bad area %q", s)
	}
	return a.String(), nil
}

// frrIfNode is "fast-reroute" under the interface commands of OSPF.
func frrIfNode(conf func(b *iosB, t []string) *FRRIface, more ...*cliNode) *cliNode {
	off := func(help string, f func(i *FRRIface)) *cliNode {
		return kw("disable", help).set(func(b *iosB, t []string) error { f(conf(b, t)); return nil })
	}
	return kw("fast-reroute", "Loop-free alternates", kw("per-prefix", "Repair path for each prefix", append(more,
		kw("candidate", "As a repair path", off("The interface is no repair path", func(i *FRRIface) { i.NoCandidate = true })),
		kw("protection", "Of routes over the interface", off("Routes over the interface get no repair path", func(i *FRRIface) { i.NoProtection = true })))...))
}

func isisFRRIfNode(ic func(b *iosB) *ISISIfaceConf) *cliNode {
	levels := func(list func(f *ISISFRR) *[]string, help string) (out []*cliNode) {
		for _, l := range isisLevelWords[:2] {
			out = append(out, kw(l, "Level-"+l[len(l)-1:]+" routes", kw("disable", help).set(func(b *iosB, _ []string) error {
				i := ic(b)
				if i.FRR == nil {
					i.FRR = &ISISFRR{}
				}
				if p := list(i.FRR); !slices.Contains(*p, l) {
					*p = append(*p, l)
					slices.Sort(*p)
				}
				return nil
			})))
		}
		return out
	}
	return kw("fast-reroute", "Loop-free alternates",
		kw("candidate", "As a repair path", levels(func(f *ISISFRR) *[]string { return &f.NoCandidate }, "The interface is no repair path")...),
		kw("protection", "Of routes over the interface", levels(func(f *ISISFRR) *[]string { return &f.NoProtection }, "Routes over the interface get no repair path")...),
		kw("ti-lfa", "Repair with segment routing", kw("protection", "Of routes over the interface",
			levels(func(f *ISISFRR) *[]string { return &f.NoTILFA }, "Routes over the interface get no TI-LFA repair path")...)))
}
