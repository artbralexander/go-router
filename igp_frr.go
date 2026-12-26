package main

// "fast-reroute per-prefix" of OSPFv2, OSPFv3 and IS-IS: configuration, grammar and show
// commands. The computation is in igp_lfa.go, what each protocol adds in igp_lfa_proto.go.
//
//	router ospf 1 | ipv6 router ospf 1 | router ospfv3 1 / address-family
//	 fast-reroute per-prefix enable [area A] prefix-priority low|high
//	 fast-reroute per-prefix tie-break ATTRIBUTE [required] index N
//	 prefix-priority high route-map NAME
//	router isis
//	 fast-reroute per-prefix level-1|level-2 all|route-map NAME
//	 fast-reroute tie-break level-1|level-2 ATTRIBUTE N
//	interface eth0
//	 ip ospf | ipv6 ospf | ospfv3 fast-reroute per-prefix candidate|protection disable
//	 isis fast-reroute candidate|protection level-1|level-2 disable
//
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
}

func (f FRRIface) lines() (out []string) {
	if f.NoCandidate {
		out = append(out, "fast-reroute per-prefix candidate disable")
	}
	if f.NoProtection {
		out = append(out, "fast-reroute per-prefix protection disable")
	}
	return out
}

// ISISFRR holds the levels an IS-IS circuit is no repair path in, and those whose routes
// over it get none.
type ISISFRR struct {
	NoCandidate  []string `json:"candidate_disable,omitempty"`
	NoProtection []string `json:"protection_disable,omitempty"`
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
	return out
}

// level is the interface's word for a level.
func (f *ISISFRR) level(n int) FRRIface {
	if f == nil {
		return FRRIface{}
	}
	l := fmt.Sprintf("level-%d", n)
	return FRRIface{slices.Contains(f.NoCandidate, l), slices.Contains(f.NoProtection, l)}
}

var ospfFRRAttrs = []string{"broadcast-interface-disjoint", "downstream", "interface-disjoint", "lowest-metric", "node-protecting", "primary-path", "secondary-path"}

// isisFRRAttrs: IS-IS has another word for the metric.
var isisFRRAttrs = []string{"downstream", "lowest-backup-path-metric", "node-protecting", "primary-path", "secondary-path"}

func (f *FRRConfig) empty() bool {
	return f == nil || len(f.Areas) == 0 && len(f.Levels) == 0 && f.HighRouteMap == "" && len(f.Ties) == 0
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
	for _, rm := range f.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("fast-reroute: route-map %q is not defined", rm)
		}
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
		g[m.mode].children = append(g[m.mode].children,
			kw("fast-reroute", "Loop-free alternates",
				kw("per-prefix", "Repair path for each prefix",
					kw("enable", "Compute repair paths",
						kw("area", "One area", param("A.B.C.D", "OSPF area ID in IP address format", prio(6)),
							param("<0-4294967295>", "OSPF area ID as a decimal value", prio(6))),
						prio(4)),
					kw("tie-break", "How to choose among several repair paths", ties...))),
			kw("prefix-priority", "Priority of prefixes",
				kw("high", "High priority", kw("route-map", "Prefixes a route-map permits",
					param("WORD", "Route-map name").set(func(b *iosB, t []string) error { conf(b).HighRouteMap = t[3]; return nil }).key(3)))))
	}

	conf := frrConf(func(b *iosB) **FRRConfig { return &b.isis().FastReroute })
	var per, ties []*cliNode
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
	}
	g[modeISIS].children = append(g[modeISIS].children, kw("fast-reroute", "Loop-free alternates",
		kw("per-prefix", "Repair path for each prefix", per...),
		kw("tie-break", "How to choose among several repair paths", ties...)))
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
func frrIfNode(conf func(b *iosB, t []string) *FRRIface) *cliNode {
	off := func(help string, f func(i *FRRIface)) *cliNode {
		return kw("disable", help).set(func(b *iosB, t []string) error { f(conf(b, t)); return nil })
	}
	return kw("fast-reroute", "Loop-free alternates", kw("per-prefix", "Repair path for each prefix",
		kw("candidate", "As a repair path", off("The interface is no repair path", func(i *FRRIface) { i.NoCandidate = true })),
		kw("protection", "Of routes over the interface", off("Routes over the interface get no repair path", func(i *FRRIface) { i.NoProtection = true }))))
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
		kw("protection", "Of routes over the interface", levels(func(f *ISISFRR) *[]string { return &f.NoProtection }, "Routes over the interface get no repair path")...))
}
