package main

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Flexible algorithms and the link attributes they use: model, validation, IOS XE grammar.
//
//	segment-routing mpls
//	 connected-prefix-sid-map
//	  address-family ipv4 algorithm 128
//	   192.0.2.1/32 index 801 range 1
//	router isis | router ospf 1 | ipv6 router ospf 1 | router ospfv3 1 (and its address families)
//	 affinity-map RED bit-position 0
//	 flex-algo 128
//	  advertise-definition
//	  metric-type delay
//	  priority 200
//	  prefix-metric
//	  affinity
//	   exclude-any
//	    name RED
//	  srlg exclude-any 100
//	interface Ethernet1
//	 isis affinity flex-algo          | ip ospf affinity flex-algo
//	  name RED
//	 isis te-metric flex-algo 10      | ip ospf te-metric flex-algo 10
//	 (OSPFv3: ipv6 ospf affinity ..., ospfv3 [1 [ipv4|ipv6]] affinity ...)
//	 srlg gid 100
//	performance-measurement
//	 interface Ethernet1
//	  delay-measurement
//	   advertise-delay 1500

// FlexAlgoIGP is the part of the IGPs' router modes.
type FlexAlgoIGP struct {
	// Affinities name the colours of links: "affinity-map NAME bit-position N".
	Affinities []AffinityBit `json:"affinity_map,omitempty"`
	// FlexAlgos are the algorithms this router takes part in.
	FlexAlgos []FlexAlgoConfig `json:"flex_algo,omitempty"`
}

type AffinityBit struct {
	Name string `json:"name"`
	Bit  int    `json:"bit_position"`
}

// FlexAlgoConfig is "flex-algo N". The definition is only used by others, and by this
// router's own election, when Advertise is set.
type FlexAlgoConfig struct {
	Algorithm    int      `json:"algorithm"`
	Advertise    bool     `json:"advertise_definition,omitempty"`
	Metric       string   `json:"metric_type,omitempty"` // "" (IGP), delay, te
	Priority     *int     `json:"priority,omitempty"`    // default 128
	PrefixMetric bool     `json:"prefix_metric,omitempty"`
	ExcludeAny   []string `json:"exclude_any,omitempty"`
	IncludeAny   []string `json:"include_any,omitempty"`
	IncludeAll   []string `json:"include_all,omitempty"`
	ExcludeSRLG  []uint32 `json:"exclude_srlg,omitempty"`
}

// FlexAlgoIface is what an interface advertises for flexible algorithms.
type FlexAlgoIface struct {
	Affinity []string `json:"flex_algo_affinity,omitempty"`
	TEMetric uint32   `json:"flex_algo_te_metric,omitempty"` // 0: none
}

// SRFlexMap holds the prefix SIDs of one algorithm.
type SRFlexMap struct {
	Algorithm int     `json:"algorithm"`
	Connected []SRMap `json:"connected_prefix_sid_map"`
}

// PerfMeasureConfig is "performance-measurement". Nothing is measured: it holds the delays
// the operator sets.
type PerfMeasureConfig struct {
	Interfaces []PerfMeasureIface `json:"interfaces,omitempty"`
}

type PerfMeasureIface struct {
	Interface string `json:"interface"`
	// Delay is "delay-measurement"; AdvertiseDelay its "advertise-delay N", in microseconds.
	Delay          bool    `json:"delay_measurement,omitempty"`
	AdvertiseDelay *uint32 `json:"advertise_delay,omitempty"`
}

// LinkSRLG lists the shared risk link groups of an interface ("srlg gid N").
type LinkSRLG struct {
	Interface string   `json:"interface"`
	Groups    []uint32 `json:"groups"`
}

var affinityNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

const flexDelayMax = 0xffffff

// under lays the settings of an address family over those of its process: a name or an
// algorithm that is in both is as the address family says.
func (c FlexAlgoIGP) under(a FlexAlgoIGP) (out FlexAlgoIGP) {
	out.Affinities = append(out.Affinities, a.Affinities...)
	for _, x := range c.Affinities {
		if _, dup := a.affinityBit(x.Name); !dup {
			out.Affinities = append(out.Affinities, x)
		}
	}
	slices.SortFunc(out.Affinities, func(a, b AffinityBit) int { return cmp.Compare(a.Name, b.Name) })
	out.FlexAlgos = append(out.FlexAlgos, a.FlexAlgos...)
	for _, x := range c.FlexAlgos {
		if !slices.ContainsFunc(a.FlexAlgos, func(y FlexAlgoConfig) bool { return y.Algorithm == x.Algorithm }) {
			out.FlexAlgos = append(out.FlexAlgos, x)
		}
	}
	slices.SortFunc(out.FlexAlgos, func(a, b FlexAlgoConfig) int { return a.Algorithm - b.Algorithm })
	return out
}

// definition is the definition a block describes. why says why it is not advertised: a rule
// with an unknown colour would let traffic onto links it should stay off.
func (c *FlexAlgoIGP) definition(f *FlexAlgoConfig) (d flexDef, why string) {
	d = flexDef{Algo: uint8(f.Algorithm), Priority: flexPriorityDefault, PrefixMetric: f.PrefixMetric, ExcludeSRLG: f.ExcludeSRLG}
	switch f.Metric {
	case "delay":
		d.Metric = flexMetricDelay
	case "te":
		d.Metric = flexMetricTE
	}
	if f.Priority != nil {
		d.Priority = uint8(*f.Priority)
	}
	group := func(rule string, names []string) (g flexGroup) {
		for _, n := range names {
			b, ok := c.affinityBit(n)
			if !ok {
				why = cmp.Or(why, fmt.Sprintf("affinity %s: no affinity-map gives %s a bit position", rule, n))
				continue
			}
			g = g.with(b)
		}
		return g
	}
	d.ExcludeAny = group("exclude-any", f.ExcludeAny)
	d.IncludeAny = group("include-any", f.IncludeAny)
	d.IncludeAll = group("include-all", f.IncludeAll)
	return d, why
}

func (c *FlexAlgoIGP) affinityBit(name string) (int, bool) {
	i := slices.IndexFunc(c.Affinities, func(a AffinityBit) bool { return a.Name == name })
	if i < 0 {
		return 0, false
	}
	return c.Affinities[i].Bit, true
}

// definitions are the ones to advertise.
func (c *FlexAlgoIGP) definitions() (out []flexDef) {
	for i := range c.FlexAlgos {
		if d, why := c.definition(&c.FlexAlgos[i]); why == "" && c.FlexAlgos[i].Advertise {
			out = append(out, d)
		}
	}
	return out
}

// attrs are the attributes of an interface's link. Without an algorithm nothing is
// advertised for them.
func (c *FlexAlgoIGP) attrs(ps *srParams, i *FlexAlgoIface, ifname string) (a flexAttr) {
	if ps == nil || len(c.FlexAlgos) == 0 {
		return a
	}
	for _, n := range i.Affinity {
		if b, ok := c.affinityBit(n); ok {
			a.Group = a.Group.with(b)
		}
	}
	a.TE, a.HasTE = i.TEMetric, i.TEMetric != 0
	if d, ok := ps.Delay[ifname]; ok {
		a.Delay, a.HasDelay = max(d, 1), true // a link without cost would allow loops
	}
	a.SRLG = ps.SRLG[ifname]
	return a
}

// problems lists lines that have no effect, and why.
func (c *FlexAlgoIGP) problems(ifs map[string]*FlexAlgoIface) (out []string) {
	for _, n := range slices.Sorted(maps.Keys(ifs)) {
		for _, a := range ifs[n].Affinity {
			if _, ok := c.affinityBit(a); !ok {
				out = append(out, fmt.Sprintf("%s: no affinity-map gives affinity %s a bit position", n, a))
			}
		}
	}
	return out
}

func (c *FlexAlgoIGP) validate(what string) error {
	seen := map[string]bool{}
	for _, a := range c.Affinities {
		if !affinityNameRE.MatchString(a.Name) {
			return fmt.Errorf("%s affinity-map: bad name %q", what, a.Name)
		}
		if a.Bit < 0 || a.Bit > 255 {
			return fmt.Errorf("%s affinity-map %s: bit-position must be 0-255", what, a.Name)
		}
		if seen[a.Name] {
			return fmt.Errorf("%s affinity-map %s is there twice", what, a.Name)
		}
		seen[a.Name] = true
	}
	algos := map[int]bool{}
	for _, f := range c.FlexAlgos {
		if f.Algorithm < flexAlgoMin || f.Algorithm > flexAlgoMax || algos[f.Algorithm] {
			return fmt.Errorf("%s flex-algo %d: want one block per number of 128-255", what, f.Algorithm)
		}
		algos[f.Algorithm] = true
		if f.Metric != "" && f.Metric != "delay" && f.Metric != "te" {
			return fmt.Errorf("%s flex-algo %d: metric-type must be delay or te", what, f.Algorithm)
		}
		if f.Priority != nil && (*f.Priority < 0 || *f.Priority > 255) {
			return fmt.Errorf("%s flex-algo %d: priority must be 0-255", what, f.Algorithm)
		}
		if len(f.ExcludeSRLG) > 16 {
			return fmt.Errorf("%s flex-algo %d: at most 16 shared risk link groups", what, f.Algorithm)
		}
		for _, l := range [][]string{f.ExcludeAny, f.IncludeAny, f.IncludeAll} {
			for _, n := range l {
				if !affinityNameRE.MatchString(n) {
					return fmt.Errorf("%s flex-algo %d: bad affinity name %q", what, f.Algorithm, n)
				}
			}
		}
	}
	return nil
}

func (i *FlexAlgoIface) validate(what string, teMax uint32) error {
	for _, n := range i.Affinity {
		if !affinityNameRE.MatchString(n) {
			return fmt.Errorf("%s: bad affinity name %q", what, n)
		}
	}
	if i.TEMetric > teMax {
		return fmt.Errorf("%s: te-metric must be 1-%d", what, teMax)
	}
	return nil
}

func (c *Config) validateFlexAlgo() error {
	for _, in := range c.igpInstances() {
		if o := in.OSPF; o != nil {
			if in.VRF != "" && len(o.FlexAlgos) > 0 {
				return fmt.Errorf("vrf %s: flexible algorithms run in the default table's IGPs only", in.VRF)
			}
			if err := o.FlexAlgoIGP.validate("router ospf"); err != nil {
				return err
			}
			for i := range o.Interfaces {
				if err := o.Interfaces[i].FlexAlgoIface.validate("ospf interface "+ifLabel(o.Interfaces[i].Name, o.Interfaces[i].Address), 1<<32-1); err != nil {
					return err
				}
			}
		}
		if o := in.OSPF6; o != nil {
			if in.VRF != "" && len(o.FlexAlgos) > 0 {
				return fmt.Errorf("vrf %s: flexible algorithms run in the default table's IGPs only", in.VRF)
			}
			if err := o.FlexAlgoIGP.validate("ospfv3"); err != nil {
				return err
			}
			for i := range o.Interfaces {
				if err := o.Interfaces[i].FlexAlgoIface.validate("ospfv3 interface "+o.Interfaces[i].Name, 1<<32-1); err != nil {
					return err
				}
			}
		}
		if s := in.ISIS; s != nil {
			if in.VRF != "" && len(s.FlexAlgos) > 0 {
				return fmt.Errorf("vrf %s: flexible algorithms run in the default table's IGPs only", in.VRF)
			}
			if err := s.FlexAlgoIGP.validate("router isis"); err != nil {
				return err
			}
			for i := range s.Interfaces {
				if err := s.Interfaces[i].FlexAlgoIface.validate("isis interface "+ifLabel(s.Interfaces[i].Name, s.Interfaces[i].Address), 1<<24-1); err != nil {
					return err
				}
			}
		}
	}
	if m := c.srMPLS(); m != nil {
		for _, v6 := range []bool{false, true} {
			algos := map[int]bool{}
			for _, f := range m.af(v6).Flex {
				if f.Algorithm < flexAlgoMin || f.Algorithm > flexAlgoMax || algos[f.Algorithm] {
					return fmt.Errorf("segment-routing mpls connected-prefix-sid-map: want one block per algorithm of 128-255, not %d", f.Algorithm)
				}
				algos[f.Algorithm] = true
				seen := map[string]bool{}
				for _, e := range f.Connected {
					if err := e.validate(fmt.Sprintf("connected-prefix-sid-map algorithm %d", f.Algorithm), v6); err != nil {
						return err
					}
					if seen[e.Prefix] {
						return fmt.Errorf("segment-routing mpls connected-prefix-sid-map algorithm %d: %s is there twice", f.Algorithm, e.Prefix)
					}
					seen[e.Prefix] = true
				}
			}
		}
	}
	ifs := map[string]bool{}
	if p := c.PerfMeasure; p != nil {
		for _, i := range p.Interfaces {
			if i.Interface == "" || ifs[i.Interface] {
				return fmt.Errorf("performance-measurement: interface %q is missing or there twice", i.Interface)
			}
			ifs[i.Interface] = true
			if i.AdvertiseDelay != nil && *i.AdvertiseDelay > flexDelayMax {
				return fmt.Errorf("performance-measurement interface %s: advertise-delay must be 0-%d microseconds", i.Interface, flexDelayMax)
			}
		}
	}
	srlg := map[string]bool{}
	for _, l := range c.SRLG {
		if l.Interface == "" || srlg[l.Interface] {
			return fmt.Errorf("srlg: interface %q is missing or there twice", l.Interface)
		}
		srlg[l.Interface] = true
		if len(l.Groups) > 16 {
			return fmt.Errorf("interface %s: at most 16 shared risk link groups", l.Interface)
		}
	}
	return nil
}

// flexUnmapped lists the interfaces' affinities without a bit.
func (c *Config) flexUnmapped() (out []string) {
	if c.ISIS != nil {
		ifs := map[string]*FlexAlgoIface{}
		for i := range c.ISIS.Interfaces {
			ifs["isis "+ifLabel(c.ISIS.Interfaces[i].Name, c.ISIS.Interfaces[i].Address)] = &c.ISIS.Interfaces[i].FlexAlgoIface
		}
		out = append(out, c.ISIS.problems(ifs)...)
	}
	if c.OSPF != nil {
		ifs := map[string]*FlexAlgoIface{}
		for i := range c.OSPF.Interfaces {
			ifs["ospf "+ifLabel(c.OSPF.Interfaces[i].Name, c.OSPF.Interfaces[i].Address)] = &c.OSPF.Interfaces[i].FlexAlgoIface
		}
		out = append(out, c.OSPF.problems(ifs)...)
	}
	for _, v4 := range []bool{true, false} {
		if o := c.ospf6In("", v4); o != nil {
			ifs := map[string]*FlexAlgoIface{}
			for i := range o.Interfaces {
				ifs["ospfv3 "+familyWord(v4)+" "+o.Interfaces[i].Name] = &o.Interfaces[i].FlexAlgoIface
			}
			out = append(out, o.problems(ifs)...)
		}
	}
	return out
}

// flexParams adds to the parameters of segment routing what flexible algorithms need: the
// SIDs per algorithm and the attributes that are not an IGP's.
func (c *Config) flexParams(p *srParams) {
	l := c.flexLinks()
	p.Delay, p.SRLG = l.Delay, l.SRLG
	m := c.srMPLS()
	if m == nil {
		return
	}
	for _, v6 := range []bool{false, true} {
		for _, f := range m.af(v6).Flex {
			for _, e := range f.Connected {
				if x, ok := p.conv(fmt.Sprintf("connected-prefix-sid-map algorithm %d", f.Algorithm), e); ok {
					if p.Flex == nil {
						p.Flex = map[uint8][]srMapping{}
					}
					p.Flex[uint8(f.Algorithm)] = append(p.Flex[uint8(f.Algorithm)], x)
				}
			}
		}
	}
	p.Dropped = append(p.Dropped, c.flexUnmapped()...)
}

// flexLinks are the attributes of links, by interface, that are configured outside the
// IGPs. Both data planes of segment routing hand them to the IGPs.
type flexLinks struct {
	Delay map[string]uint32
	SRLG  map[string][]uint32
}

func (l flexLinks) equal(o flexLinks) bool {
	return maps.Equal(l.Delay, o.Delay) && maps.EqualFunc(l.SRLG, o.SRLG, slices.Equal[[]uint32])
}

func (c *Config) flexLinks() (l flexLinks) {
	if c.PerfMeasure != nil {
		for _, i := range c.PerfMeasure.Interfaces {
			if i.Delay && i.AdvertiseDelay != nil {
				if l.Delay == nil {
					l.Delay = map[string]uint32{}
				}
				l.Delay[i.Interface] = *i.AdvertiseDelay
			}
		}
	}
	for _, x := range c.SRLG {
		if l.SRLG == nil {
			l.SRLG = map[string][]uint32{}
		}
		l.SRLG[x.Interface] = x.Groups
	}
	return l
}

// flexStatus lists the SIDs per algorithm, IPv4's before IPv6's.
func (p *srParams) flexStatus() (out []SRFlexSIDs) {
	for _, a := range slices.Sorted(maps.Keys(p.Flex)) {
		for _, v6 := range []bool{false, true} {
			ms := slices.DeleteFunc(slices.Clone(p.Flex[a]), func(m srMapping) bool { return m.Prefix.Addr().Is6() != v6 })
			if len(ms) > 0 {
				out = append(out, SRFlexSIDs{a, srMapEntries(ms)})
			}
		}
	}
	return out
}

// forAlgo returns the parameters with the SIDs of one flexible algorithm in the place of
// the ordinary ones.
func (p *srParams) forAlgo(algo uint8) *srParams {
	q := *p
	q.Connected = p.Flex[algo]
	return &q
}

// ---------------------------------------------------------------- grammar

const (
	modeFlexISIS   = "config-isis-flex-algo"
	modeFlexOSPF   = "config-ospf-flex-algo"
	modeFlexOSPF6  = "config-ospfv3-flex-algo"
	modeFlexIfISIS = "config-if-isis-affinity"
	modeFlexIfOSPF = "config-if-ospf-affinity"
	modeFlexIfOSP6 = "config-if-ospfv3-affinity"
	modeSRConnAlgo = "config-srmpls-conn-af-algo"
	modePM         = "config-perf-meas"
	modePMIf       = "config-pm-intf"
	modePMDelay    = "config-pm-intf-dm"

	flexAffinitySuffix = "-affinity" // of a flex-algo mode; the rule's mode adds its name
)

// iosFlex is the current block while lines are read.
type iosFlex struct {
	algo int                    // flex-algo N, and the algorithm of an address family's SIDs
	v6   bool                   // that address family
	pmIf string                 // performance-measurement interface
	of6  func() *OSPF6IfaceOpts // the scope of "ospfv3 ... affinity flex-algo"
}

var flexRules = []struct {
	word, help string
	list       func(f *FlexAlgoConfig) *[]string
}{
	{"exclude-any", "Leave out links with any of these affinities", func(f *FlexAlgoConfig) *[]string { return &f.ExcludeAny }},
	{"include-all", "Use only links with all of these affinities", func(f *FlexAlgoConfig) *[]string { return &f.IncludeAll }},
	{"include-any", "Use only links with one of these affinities", func(f *FlexAlgoConfig) *[]string { return &f.IncludeAny }},
}

// addSorted adds v once and keeps the list sorted: the order of typing does not matter.
func addSorted[T cmp.Ordered](l *[]T, v T) {
	if !slices.Contains(*l, v) {
		*l = append(*l, v)
		slices.Sort(*l)
	}
}

func (c *FlexAlgoIGP) algo(n int) *FlexAlgoConfig {
	i, ok := slices.BinarySearchFunc(c.FlexAlgos, n, func(f FlexAlgoConfig, n int) int { return f.Algorithm - n })
	if !ok {
		c.FlexAlgos = slices.Insert(c.FlexAlgos, i, FlexAlgoConfig{Algorithm: n})
	}
	return &c.FlexAlgos[i]
}

func (a *SRAF) flex(n int) *SRFlexMap {
	i, ok := slices.BinarySearchFunc(a.Flex, n, func(f SRFlexMap, n int) int { return f.Algorithm - n })
	if !ok {
		a.Flex = slices.Insert(a.Flex, i, SRFlexMap{Algorithm: n})
	}
	return &a.Flex[i]
}

func (b *iosB) perfMeasure() *PerfMeasureConfig {
	if b.c.PerfMeasure == nil {
		b.c.PerfMeasure = &PerfMeasureConfig{}
	}
	return b.c.PerfMeasure
}

func (b *iosB) perfIface() *PerfMeasureIface {
	p := b.perfMeasure()
	i := slices.IndexFunc(p.Interfaces, func(x PerfMeasureIface) bool { return x.Interface == b.flexst.pmIf })
	if i < 0 {
		p.Interfaces = append(p.Interfaces, PerfMeasureIface{Interface: b.flexst.pmIf})
		i = len(p.Interfaces) - 1
	}
	return &p.Interfaces[i]
}

func addFlexAlgoGrammar(g map[string]*cliNode) {
	nop := func(*iosB, []string) error { return nil }
	affinity := func() *cliNode { return param("WORD", "Name of an affinity-map") }

	for _, x := range []struct {
		router, mode, ifMode string
		te, teHelp           string // the word of the TE metric
		teMax                string
		igp                  func(b *iosB) *FlexAlgoIGP
		iface                func(b *iosB) *FlexAlgoIface
		ifNode               *cliNode
	}{
		{modeISIS, modeFlexISIS, modeFlexIfISIS, "te", "Traffic engineering metric", "<1-16777215>",
			func(b *iosB) *FlexAlgoIGP { return &b.isis().FlexAlgoIGP },
			func(b *iosB) *FlexAlgoIface { return &b.isisIf(b.iface).FlexAlgoIface }, childNamed(g[modeIf], "isis")},
		{modeOSPF, modeFlexOSPF, modeFlexIfOSPF, "te-metric", "Traffic engineering metric", "<1-4294967295>",
			func(b *iosB) *FlexAlgoIGP { return &b.ospf().FlexAlgoIGP },
			func(b *iosB) *FlexAlgoIface { return &b.ospfIf(b.iface).FlexAlgoIface }, childNamed(childNamed(g[modeIf], "ip"), "ospf")},
		{modeOSPF6, modeFlexOSPF6, modeFlexIfOSP6, "te-metric", "Traffic engineering metric", "<1-4294967295>",
			func(b *iosB) *FlexAlgoIGP { return &b.ospf6().FlexAlgoIGP },
			func(b *iosB) *FlexAlgoIface { return &b.flexst.of6().FlexAlgoIface }, nil}, // its interface commands: flexIf6Nodes
	} {
		f := func(b *iosB) *FlexAlgoConfig { return x.igp(b).algo(b.flexst.algo) }
		g[x.router].children = append(g[x.router].children,
			kw("affinity-map", "Give a link affinity (colour) a bit", param("WORD", "Name of the affinity",
				kw("bit-position", "Its bit in the extended administrative group", param("<0-255>", "Bit").set(func(b *iosB, t []string) error {
					c := x.igp(b)
					c.Affinities = slices.DeleteFunc(c.Affinities, func(a AffinityBit) bool { return a.Name == t[1] })
					c.Affinities = append(c.Affinities, AffinityBit{t[1], atoi(t[3])})
					slices.SortFunc(c.Affinities, func(a, b AffinityBit) int { return cmp.Compare(a.Name, b.Name) })
					return nil
				}).key(2)))),
			kw("flex-algo", "Take part in a flexible algorithm (RFC 9350)", param("<128-255>", "Algorithm").enter(x.mode).set(func(b *iosB, t []string) error {
				b.flexst.algo = atoi(t[1])
				f(b)
				return nil
			})))
		metric := func(v string) func(*iosB, []string) error {
			return func(b *iosB, _ []string) error { f(b).Metric = v; return nil }
		}
		igpWord := "igp"
		if x.router != modeISIS {
			igpWord = "igp-metric"
		}
		g[x.mode] = kw("", "",
			kw("advertise-definition", "Advertise this block as the algorithm's definition").set(func(b *iosB, _ []string) error { f(b).Advertise = true; return nil }),
			kw("metric-type", "The metric that paths of the algorithm minimise",
				kw("delay", "Minimum link delay").set(metric("delay")),
				kw(x.te, x.teHelp).set(metric("te")),
				kw(igpWord, "The IGP's metric (the default)").set(metric(""))),
			kw("priority", "Priority of the definition in the election", param("<0-255>", "The highest wins (default 128)").set(func(b *iosB, t []string) error {
				if v := atoi(t[1]); v != flexPriorityDefault {
					f(b).Priority = &v
				} else {
					f(b).Priority = nil
				}
				return nil
			})),
			kw("prefix-metric", "Prefixes of other areas need a metric of the algorithm (the M flag)").set(func(b *iosB, _ []string) error { f(b).PrefixMetric = true; return nil }),
			kw("affinity", "Rules on the affinities of links").enter(x.mode+flexAffinitySuffix).set(nop),
			kw("srlg", "Rules on shared risk link groups", kw("exclude-any", "Leave out links of this group", param("<0-4294967295>", "Group").set(func(b *iosB, t []string) error {
				addSorted(&f(b).ExcludeSRLG, asnArg(t[2]))
				return nil
			}).many())))
		modePrompt[x.mode] = x.mode
		aff := kw("", "")
		for _, r := range flexRules {
			m := x.mode + flexAffinitySuffix + "-" + r.word
			aff.children = append(aff.children, kw(r.word, r.help).enter(m).set(nop))
			name := affinity()
			g[m] = kw("", "", kw("name", "Add an affinity", name.set(func(b *iosB, t []string) error {
				addSorted(r.list(f(b)), t[1])
				return nil
			}).many()))
			modePrompt[m] = x.mode + "-affinity"
		}
		g[x.mode+flexAffinitySuffix] = aff
		modePrompt[x.mode+flexAffinitySuffix] = x.mode + "-affinity"

		if x.ifNode != nil {
			x.ifNode.children = append(x.ifNode.children,
				kw("affinity", "Affinities (colours) of the link", kw("flex-algo", "For flexible algorithms").enter(x.ifMode).set(nop)),
				kw("te-metric", "Traffic engineering metric of the link", kw("flex-algo", "For flexible algorithms", param(x.teMax, "Metric").set(func(b *iosB, t []string) error {
					x.iface(b).TEMetric = asnArg(t[len(t)-1])
					return nil
				}))))
		}
		g[x.ifMode] = kw("", "", kw("name", "Add an affinity", affinity().set(func(b *iosB, t []string) error {
			addSorted(&x.iface(b).Affinity, t[1])
			return nil
		}).many()))
		modePrompt[x.ifMode] = "config-if-affinity"
	}

	// the SIDs of an algorithm: a variant of the connected map's address families
	for _, v6 := range []bool{false, true} {
		m := srAFMode(modeSRConnAlgo, v6)
		fam := childNamed(childNamed(g[modeSRConn], "address-family"), map[bool]string{false: "ipv4", true: "ipv6"}[v6])
		fam.children = append(fam.children, kw("algorithm", "SIDs for a flexible algorithm", param("<128-255>", "Algorithm").enter(m).set(func(b *iosB, t []string) error {
			b.flexst.algo = atoi(t[3])
			return nil
		})))
		g[m] = kw("", "", srMapNode(v6, func(b *iosB) *[]SRMap { return &b.srAF(v6).flex(b.flexst.algo).Connected }))
		modePrompt[m] = modeSRConn + "-af"
	}

	g[modeIf].children = append(g[modeIf].children, kw("srlg", "Shared risk link groups of the link", kw("gid", "Add the interface to a group",
		param("<0-4294967295>", "Group").set(func(b *iosB, t []string) error {
			i := slices.IndexFunc(b.c.SRLG, func(l LinkSRLG) bool { return l.Interface == b.iface })
			if i < 0 {
				b.c.SRLG = append(b.c.SRLG, LinkSRLG{Interface: b.iface})
				i = len(b.c.SRLG) - 1
			}
			addSorted(&b.c.SRLG[i].Groups, asnArg(t[2]))
			return nil
		}).many())))

	g[modeGlobal].children = append(g[modeGlobal].children, kw("performance-measurement", "Delays of links").enter(modePM).set(func(b *iosB, _ []string) error {
		b.perfMeasure()
		return nil
	}))
	g[modePM] = kw("", "", kw("interface", "Delay of an interface's link", interfaceParam("Interface name").enter(modePMIf).set(func(b *iosB, t []string) error {
		b.flexst.pmIf = t[1]
		b.perfIface()
		return nil
	})))
	g[modePMIf] = kw("", "", kw("delay-measurement", "The delay of the link").enter(modePMDelay).set(func(b *iosB, _ []string) error {
		b.perfIface().Delay = true
		return nil
	}))
	g[modePMDelay] = kw("", "", kw("advertise-delay", "Advertise this delay", param("<0-16777215>", "Microseconds").set(func(b *iosB, t []string) error {
		v := asnArg(t[1])
		b.perfIface().AdvertiseDelay = &v
		return nil
	})))
	for _, m := range []string{modePM, modePMIf, modePMDelay} {
		modePrompt[m] = m
	}
}

// flexIf6Nodes are OSPFv3's interface commands, for each scope they can be given in
// (ospf6IfOptNodes).
func flexIf6Nodes(of func(b *iosB, t []string) *OSPF6IfaceOpts) []*cliNode {
	return []*cliNode{
		kw("affinity", "Affinities (colours) of the link", kw("flex-algo", "For flexible algorithms").enter(modeFlexIfOSP6).set(func(b *iosB, t []string) error {
			t = slices.Clone(t)
			b.flexst.of6 = func() *OSPF6IfaceOpts { return of(b, t) }
			return nil
		})),
		kw("te-metric", "Traffic engineering metric of the link", kw("flex-algo", "For flexible algorithms", param("<1-4294967295>", "Metric").set(func(b *iosB, t []string) error {
			of(b, t).TEMetric = asnArg(t[len(t)-1])
			return nil
		}))),
	}
}

// ---------------------------------------------------------------- rendering

// lines are the lines of an IGP's router mode, with the indentation of sub-modes.
func (c *FlexAlgoIGP) lines(ospf bool) (l []string) {
	for _, a := range c.Affinities {
		l = append(l, fmt.Sprintf("affinity-map %s bit-position %d", a.Name, a.Bit))
	}
	for i := range c.FlexAlgos {
		f := &c.FlexAlgos[i]
		l = append(l, fmt.Sprintf("flex-algo %d", f.Algorithm))
		if f.Advertise {
			l = append(l, " advertise-definition")
		}
		switch {
		case f.Metric == "te" && ospf:
			l = append(l, " metric-type te-metric")
		case f.Metric != "":
			l = append(l, " metric-type "+f.Metric)
		}
		if f.Priority != nil {
			l = append(l, fmt.Sprintf(" priority %d", *f.Priority))
		}
		if f.PrefixMetric {
			l = append(l, " prefix-metric")
		}
		head := false
		for _, r := range flexRules {
			names := *r.list(f)
			if len(names) == 0 {
				continue
			}
			if !head {
				l, head = append(l, " affinity"), true
			}
			l = append(l, "  "+r.word)
			for _, n := range names {
				l = append(l, "   name "+n)
			}
		}
		for _, g := range f.ExcludeSRLG {
			l = append(l, fmt.Sprintf(" srlg exclude-any %d", g))
		}
	}
	return l
}

// lines are the interface's lines; proto is "isis", "ip ospf" and the like.
func (i *FlexAlgoIface) lines(proto string) (l []string) {
	if len(i.Affinity) > 0 {
		l = append(l, proto+" affinity flex-algo")
		for _, n := range i.Affinity {
			l = append(l, " name "+n)
		}
	}
	if i.TEMetric != 0 {
		l = append(l, fmt.Sprintf("%s te-metric flex-algo %d", proto, i.TEMetric))
	}
	return l
}

func renderPerfMeasure(w func(int, string, ...any), sep func(), p *PerfMeasureConfig) {
	if p == nil {
		return
	}
	w(0, "performance-measurement")
	for _, i := range p.Interfaces {
		w(1, "interface %s", i.Interface)
		if i.Delay {
			w(2, "delay-measurement")
			if i.AdvertiseDelay != nil {
				w(3, "advertise-delay %d", *i.AdvertiseDelay)
			}
		}
	}
	sep()
}

// isFlexMode reports whether a mode belongs to flexible algorithms' affinities, which IOS
// leaves with exit-fa-affinity and exit-fa-affinity-attr as well as exit.
func isFlexExit(mode, word string) bool {
	return strings.Contains(mode, "affinity") && strings.HasPrefix(strings.ToLower(word), "exit-fa-affinity")
}
