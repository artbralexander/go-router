package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// Segment routing policies (RFC 9256): the configuration model of "segment-routing
// traffic-eng". See docs/segment-routing.md. What a policy does is in srte.go.

// SRTEConfig is "segment-routing traffic-eng".
type SRTEConfig struct {
	SegmentLists []SRTESegmentList `json:"segment_lists,omitempty"`
	Policies     []SRTEPolicy      `json:"policies,omitempty"`
}

// SRTESegmentList is "segment-list name NAME": the way a packet takes, segment by segment.
type SRTESegmentList struct {
	Name     string        `json:"name"`
	Segments []SRTESegment `json:"segments,omitempty"`
	// NoTopologyCheck: SIDs of no locator that this router knows are used all the same
	NoTopologyCheck bool `json:"no_topology_check,omitempty"`
}

// SRTESegment is a label, the link to the neighbor with an address, or an SRv6 SID.
type SRTESegment struct {
	Index     int    `json:"index"`
	Label     uint32 `json:"label,omitempty"`
	Adjacency string `json:"adjacency,omitempty"`
	SID       string `json:"sid,omitempty"`
}

// SRTEPolicy is "policy NAME".
type SRTEPolicy struct {
	Name       string `json:"name"`
	Shutdown   bool   `json:"shutdown,omitempty"`
	Color      uint32 `json:"color,omitempty"`
	Endpoint   string `json:"end_point,omitempty"`
	BindingSID uint32 `json:"binding_sid,omitempty"` // 0: a dynamic label
	// BindingSID6 is the binding SID of a policy over SRv6
	BindingSID6 string `json:"binding_sid_srv6,omitempty"`
	// SRv6 makes it a policy over SRv6 whatever its segments are ("srv6")
	SRv6 *SRTEPolicySRv6 `json:"srv6,omitempty"`
	// Paths are the candidate paths, the highest preference first.
	Paths []SRTEPath `json:"candidate_paths,omitempty"`
}

// SRTEPolicySRv6 is the block "srv6" of a policy.
type SRTEPolicySRv6 struct {
	Locator string `json:"locator,omitempty"` // of a dynamic binding SID
}

// SRTEPath is "preference N": explicit segment lists, or a dynamic path.
type SRTEPath struct {
	Preference uint32        `json:"preference"`
	Lists      []SRTEListRef `json:"explicit,omitempty"`
	Dynamic    bool          `json:"dynamic,omitempty"`
	Metric     string        `json:"metric,omitempty"`    // igp (the default), te or delay
	Algorithm  uint8         `json:"algorithm,omitempty"` // a flexible algorithm's SID of the end point
}

// SRTEListRef is a segment list with its share of the traffic.
type SRTEListRef struct {
	List   string `json:"segment_list"`
	Weight uint32 `json:"weight,omitempty"` // 0 = 1
}

// srteMaxLabels is the longest segment list. VPP takes 16 labels for a path, and a route
// may bring its own under the policy's (a VPN label over labeled unicast, an entropy
// label); Linux takes 30.
const srteMaxLabels = 12

// srTE is the "segment-routing traffic-eng" block, or nil.
func (c *Config) srTE() *SRTEConfig {
	if c.SegmentRouting == nil {
		return nil
	}
	return c.SegmentRouting.TE
}

func (t *SRTEConfig) list(name string) *SRTESegmentList {
	i := slices.IndexFunc(t.SegmentLists, func(l SRTESegmentList) bool { return l.Name == name })
	if i < 0 {
		return nil
	}
	return &t.SegmentLists[i]
}

func (t *SRTEConfig) validate() error {
	if t == nil {
		return nil
	}
	names := map[string]bool{}
	for _, l := range t.SegmentLists {
		what := "segment-routing traffic-eng segment-list name " + l.Name
		if l.Name == "" || names[l.Name] {
			return fmt.Errorf("%s: want a name of its own", what)
		}
		names[l.Name] = true
		last := 0
		for _, s := range l.Segments {
			if s.Index <= last || s.Index > 65535 {
				return fmt.Errorf("%s: index %d: want 1-65535, in order and each once", what, s.Index)
			}
			last = s.Index
			if a, err := netip.ParseAddr(s.SID); s.SID != "" {
				if err != nil || !sidAddr(a) || s.Adjacency != "" || s.Label != 0 {
					return fmt.Errorf("%s: index %d: %q cannot be an SRv6 SID", what, s.Index, s.SID)
				}
				continue
			}
			if (s.Adjacency != "") == (s.Label != 0) || s.Label > mplsLabelMax || s.Label != 0 && s.Label < mplsLabelMin {
				return fmt.Errorf("%s: index %d: want a label of %d-%d, an adjacency or an SRv6 SID", what, s.Index, mplsLabelMin, mplsLabelMax)
			}
			if a, err := netip.ParseAddr(s.Adjacency); s.Adjacency != "" && (err != nil || a.Zone() != "" || a.Is4In6()) {
				return fmt.Errorf("%s: index %d: %q is not an address", what, s.Index, s.Adjacency)
			}
		}
		if len(l.Segments) > srteMaxLabels {
			return fmt.Errorf("%s: %d segments, at most %d are possible", what, len(l.Segments), srteMaxLabels)
		}
	}
	names = map[string]bool{}
	ends := map[string]string{}
	for _, p := range t.Policies {
		what := "segment-routing traffic-eng policy " + p.Name
		if p.Name == "" || names[p.Name] {
			return fmt.Errorf("%s: want a name of its own", what)
		}
		names[p.Name] = true
		if (p.Color != 0) != (p.Endpoint != "") {
			return fmt.Errorf("%s: a policy has a colour of 1-4294967295 and an end point", what)
		}
		if p.Endpoint != "" {
			a, err := netip.ParseAddr(p.Endpoint)
			if err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
				return fmt.Errorf("%s: %q cannot be an end point", what, p.Endpoint)
			}
			k := fmt.Sprintf("color %d end-point %s", p.Color, a)
			if o := ends[k]; o != "" {
				return fmt.Errorf("%s: policy %s has %s already", what, o, k)
			}
			ends[k] = p.Name
		}
		if p.BindingSID != 0 && (p.BindingSID < mplsLabelMin || p.BindingSID > mplsLabelMax) {
			return fmt.Errorf("%s: binding-sid must be %d-%d", what, mplsLabelMin, mplsLabelMax)
		}
		if k := fmt.Sprint("binding-sid ", p.BindingSID); p.BindingSID != 0 {
			if o := ends[k]; o != "" {
				return fmt.Errorf("%s: policy %s has %s already", what, o, k)
			}
			ends[k] = p.Name
		}
		if p.BindingSID6 != "" {
			a, err := netip.ParseAddr(p.BindingSID6)
			if err != nil || !sidAddr(a) {
				return fmt.Errorf("%s: binding-sid srv6: %q cannot be a SID", what, p.BindingSID6)
			}
			k := fmt.Sprint("binding-sid srv6 ", a)
			if o := ends[k]; o != "" {
				return fmt.Errorf("%s: policy %s has %s already", what, o, k)
			}
			ends[k] = p.Name
		}
		if p.SRv6 != nil && p.SRv6.Locator != "" && validObjName(p.SRv6.Locator) != nil {
			return fmt.Errorf("%s: srv6: bad locator name %q", what, p.SRv6.Locator)
		}
		prefs := map[uint32]bool{}
		for _, c := range p.Paths {
			what := fmt.Sprintf("%s preference %d", what, c.Preference)
			switch {
			case c.Preference < 1 || c.Preference > 65535 || prefs[c.Preference]:
				return fmt.Errorf("%s: want 1-65535, each once", what)
			case c.Dynamic && len(c.Lists) > 0:
				return fmt.Errorf("%s: a path is explicit or dynamic, not both", what)
			case !slices.Contains([]string{"", "igp", "te", "delay"}, c.Metric):
				return fmt.Errorf("%s: metric type %q: want igp, te or delay", what, c.Metric)
			case c.Metric != "" && !c.Dynamic:
				return fmt.Errorf("%s: a metric belongs to a dynamic path", what)
			case c.Algorithm != 0 && c.Algorithm < 128:
				return fmt.Errorf("%s: algorithm must be 128-255", what)
			}
			prefs[c.Preference] = true
			seen := map[string]bool{}
			for _, l := range c.Lists {
				if l.List == "" || seen[l.List] {
					return fmt.Errorf("%s: segment-list %q: want a name, once", what, l.List)
				}
				seen[l.List] = true
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- grammar

//	segment-routing traffic-eng
//	 segment-list name VIA-P2
//	  index 10 mpls label 16004
//	  index 20 mpls adjacency 192.0.2.9
//	 segment-list name OVER-P3
//	  no topology-check
//	  index 10 srv6 sid 2001:db8:3:1::
//	 policy TO-PE2
//	  color 10 end-point ipv4 203.0.113.2
//	  binding-sid mpls 15001
//	  candidate-paths
//	   preference 200
//	    explicit segment-list VIA-P2 weight 2
//	   preference 100
//	    constraints
//	     segments
//	      algorithm 128
//	    dynamic
//	     metric
//	      type igp
//	 policy TO-PE3
//	  color 20 end-point ipv6 2001:db8::3
//	  binding-sid srv6 2001:db8:1:f::
//	  srv6
//	   locator MAIN binding-sid dynamic

const (
	modeSRTE       = "config-srte"
	modeSRTEList   = "config-srte-sl"
	modeSRTEPol    = "config-srte-policy"
	modeSRTESRv6   = "config-srte-policy-srv6"
	modeSRTEPaths  = "config-srte-policy-path"
	modeSRTEPref   = "config-srte-policy-path-pref"
	modeSRTEDyn    = "config-srte-policy-path-pref-dyn"
	modeSRTEMetric = "config-srte-policy-path-pref-dyn-metric"
	modeSRTECons   = "config-srte-policy-path-pref-cons"
	modeSRTESeg    = "config-srte-policy-path-pref-cons-seg"
)

// iosSRTE is where the reader is in the block.
type iosSRTE struct {
	list, policy string
	pref         uint32
}

func (b *iosB) srTE() *SRTEConfig {
	if b.c.SegmentRouting == nil {
		b.c.SegmentRouting = &SegmentRoutingConfig{}
	}
	if b.c.SegmentRouting.TE == nil {
		b.c.SegmentRouting.TE = &SRTEConfig{}
	}
	return b.c.SegmentRouting.TE
}

func (b *iosB) srteList() *SRTESegmentList {
	t := b.srTE()
	if t.list(b.srtest.list) == nil {
		t.SegmentLists = append(t.SegmentLists, SRTESegmentList{Name: b.srtest.list})
		slices.SortStableFunc(t.SegmentLists, func(x, y SRTESegmentList) int { return cmp.Compare(x.Name, y.Name) })
	}
	return t.list(b.srtest.list)
}

func (b *iosB) srtePolicy() *SRTEPolicy {
	t := b.srTE()
	at := func() int {
		return slices.IndexFunc(t.Policies, func(p SRTEPolicy) bool { return p.Name == b.srtest.policy })
	}
	if at() < 0 {
		t.Policies = append(t.Policies, SRTEPolicy{Name: b.srtest.policy})
		slices.SortStableFunc(t.Policies, func(x, y SRTEPolicy) int { return cmp.Compare(x.Name, y.Name) })
	}
	return &t.Policies[at()]
}

func (b *iosB) srtePolicySRv6() *SRTEPolicySRv6 {
	p := b.srtePolicy()
	if p.SRv6 == nil {
		p.SRv6 = &SRTEPolicySRv6{}
	}
	return p.SRv6
}

func (b *iosB) srtePath() *SRTEPath {
	p := b.srtePolicy()
	at := func() int {
		return slices.IndexFunc(p.Paths, func(x SRTEPath) bool { return x.Preference == b.srtest.pref })
	}
	if at() < 0 {
		p.Paths = append(p.Paths, SRTEPath{Preference: b.srtest.pref})
		slices.SortStableFunc(p.Paths, func(x, y SRTEPath) int { return cmp.Compare(y.Preference, x.Preference) })
	}
	return &p.Paths[at()]
}

// srteConfigNode is the child of the global "segment-routing" keyword.
func srteConfigNode() *cliNode {
	return kw("traffic-eng", "Segment routing policies").enter(modeSRTE).set(func(b *iosB, _ []string) error { b.srTE(); return nil })
}

func addSRTEGrammar(g map[string]*cliNode) {
	nop := func(*iosB, []string) error { return nil }
	g[modeSRTE] = kw("", "",
		kw("segment-list", "A way through the network, segment by segment", kw("name", "Name it", param("WORD", "Name").enter(modeSRTEList).set(func(b *iosB, t []string) error {
			b.srtest.list = t[2]
			b.srteList()
			return nil
		}))),
		kw("policy", "A segment routing policy", param("WORD", "Name").enter(modeSRTEPol).set(func(b *iosB, t []string) error {
			b.srtest.policy = t[1]
			b.srtePolicy()
			return nil
		})))
	seg := func(b *iosB, s SRTESegment) error {
		l := b.srteList()
		l.Segments = slices.DeleteFunc(l.Segments, func(x SRTESegment) bool { return x.Index == s.Index })
		l.Segments = append(l.Segments, s)
		slices.SortFunc(l.Segments, func(x, y SRTESegment) int { return cmp.Compare(x.Index, y.Index) })
		return nil
	}
	g[modeSRTEList] = kw("", "", kw("index", "A segment", param("<1-65535>", "Its place in the list", kw("mpls", "MPLS data plane",
		kw("label", "A label: a prefix, adjacency or binding SID", param("<16-1048575>", "Label").set(func(b *iosB, t []string) error {
			return seg(b, SRTESegment{Index: atoi(t[1]), Label: uint32(atoi(t[4]))})
		}).key(2)),
		kw("adjacency", "The link to a neighbor", param("ADDRESS", "The neighbor's IPv4 or IPv6 address on the link").set(func(b *iosB, t []string) error {
			a, err := netip.ParseAddr(t[4])
			if err != nil {
				return fmt.Errorf("%q is not an address", t[4])
			}
			return seg(b, SRTESegment{Index: atoi(t[1]), Adjacency: a.String()})
		}).key(2))),
		kw("srv6", "SRv6 data plane", kw("sid", "A SID of any router", param("X:X::X", "SID").set(func(b *iosB, t []string) error {
			a, err := netip.ParseAddr(t[4])
			if err != nil {
				return fmt.Errorf("%q is not an IPv6 address", t[4])
			}
			return seg(b, SRTESegment{Index: atoi(t[1]), SID: a.String()})
		}).key(2))))),
		kw("topology-check", "SRv6 SIDs must be in a locator that this router knows (the default)").negatable().set(func(b *iosB, t []string) error {
			b.srteList().NoTopologyCheck = t[0] == "no"
			return nil
		}))
	end := func(v6 bool) *cliNode {
		word, name := "ipv4", "A.B.C.D"
		if v6 {
			word, name = "ipv6", "X:X:X:X::X"
		}
		return kw(word, "End point address", param(name, "End point: the BGP next hop of the routes to steer").set(func(b *iosB, t []string) error {
			a, err := netip.ParseAddr(t[4])
			if err != nil || a.Is6() != v6 {
				return fmt.Errorf("%q is not an %s address", t[4], word)
			}
			p := b.srtePolicy()
			p.Color, p.Endpoint = asnArg(t[1]), a.String()
			return nil
		}).key(1))
	}
	g[modeSRTEPol] = kw("", "",
		kw("color", "Which routes the policy is for", param("<1-4294967295>", "The routes' colour community", kw("end-point", "And their next hop", end(false), end(true)))),
		kw("binding-sid", "A label or SID that stands for the policy", kw("mpls", "MPLS data plane", param("<16-1048575>", "Label (default: a dynamic one)").set(func(b *iosB, t []string) error {
			b.srtePolicy().BindingSID = uint32(atoi(t[2]))
			return nil
		}).key(2)), kw("srv6", "SRv6 data plane", param("X:X::X", "SID in a locator of this router").set(func(b *iosB, t []string) error {
			a, err := netip.ParseAddr(t[2])
			if err != nil {
				return fmt.Errorf("%q is not an IPv6 address", t[2])
			}
			b.srtePolicy().BindingSID6 = a.String()
			return nil
		}).key(2))),
		kw("srv6", "The policy's segments are SRv6 SIDs").enter(modeSRTESRv6).set(func(b *iosB, _ []string) error {
			b.srtePolicySRv6()
			return nil
		}),
		kw("shutdown", "Take the policy out of use").set(func(b *iosB, _ []string) error { b.srtePolicy().Shutdown = true; return nil }),
		kw("candidate-paths", "The paths to choose from").enter(modeSRTEPaths).set(nop))
	g[modeSRTESRv6] = kw("", "", kw("locator", "Where the policy's binding SID comes from", param("WORD", "Locator name",
		kw("binding-sid", "A SID that stands for the policy", kw("dynamic", "One that the router chooses").set(func(b *iosB, t []string) error {
			b.srtePolicySRv6().Locator = t[1]
			return nil
		}).key(1)))))
	g[modeSRTEPaths] = kw("", "", kw("preference", "A candidate path", param("<1-65535>", "The valid path with the highest preference is used").enter(modeSRTEPref).set(func(b *iosB, t []string) error {
		b.srtest.pref = uint32(atoi(t[1]))
		b.srtePath()
		return nil
	})))
	explicit := func(b *iosB, t []string) error {
		p := b.srtePath()
		p.Lists = slices.DeleteFunc(p.Lists, func(l SRTEListRef) bool { return l.List == t[2] })
		r := SRTEListRef{List: t[2]}
		if len(t) > 4 && atoi(t[4]) != 1 {
			r.Weight = uint32(atoi(t[4]))
		}
		p.Lists = append(p.Lists, r)
		slices.SortFunc(p.Lists, func(x, y SRTEListRef) int { return cmp.Compare(x.List, y.List) })
		return nil
	}
	g[modeSRTEPref] = kw("", "",
		kw("explicit", "A configured path", kw("segment-list", "Traffic is shared between the lists of a path", param("WORD", "Name of the segment list",
			kw("weight", "Its share of the traffic", param("<1-65535>", "Weight").set(explicit).key(3))).set(explicit).key(3))),
		kw("dynamic", "The end point's own prefix SID").enter(modeSRTEDyn).set(func(b *iosB, _ []string) error { b.srtePath().Dynamic = true; return nil }),
		kw("constraints", "What the path must keep to").enter(modeSRTECons).set(nop))
	g[modeSRTEDyn] = kw("", "", kw("metric", "What the path minimises").enter(modeSRTEMetric).set(nop))
	typ := func(v string) func(*iosB, []string) error {
		return func(b *iosB, _ []string) error { b.srtePath().Metric = v; return nil }
	}
	g[modeSRTEMetric] = kw("", "", kw("type", "Type of metric",
		kw("igp", "The IGP's metric (the default)").set(typ("igp")).key(1),
		kw("te", "Traffic engineering metric").set(typ("te")).key(1),
		kw("delay", "Link delay").set(typ("delay")).key(1)))
	g[modeSRTECons] = kw("", "", kw("segments", "What kind of segments").enter(modeSRTESeg).set(nop))
	g[modeSRTESeg] = kw("", "", kw("algorithm", "Use SIDs of a flexible algorithm", param("<128-255>", "Algorithm").set(func(b *iosB, t []string) error {
		b.srtePath().Algorithm = uint8(atoi(t[1]))
		return nil
	}).key(1)))
	for _, m := range []string{modeSRTE, modeSRTEList, modeSRTEPol, modeSRTESRv6, modeSRTEPaths, modeSRTEPref, modeSRTEDyn, modeSRTEMetric, modeSRTECons, modeSRTESeg} {
		modePrompt[m] = m
	}
}

func renderSRTE(w func(int, string, ...any), t *SRTEConfig) {
	w(0, "segment-routing traffic-eng")
	for _, l := range t.SegmentLists {
		w(1, "segment-list name %s", l.Name)
		if l.NoTopologyCheck {
			w(2, "no topology-check")
		}
		for _, s := range l.Segments {
			if s.SID != "" {
				w(2, "index %d srv6 sid %s", s.Index, s.SID)
			} else if s.Adjacency != "" {
				w(2, "index %d mpls adjacency %s", s.Index, s.Adjacency)
			} else {
				w(2, "index %d mpls label %d", s.Index, s.Label)
			}
		}
	}
	for _, p := range t.Policies {
		w(1, "policy %s", p.Name)
		if p.Shutdown {
			w(2, "shutdown")
		}
		if p.Endpoint != "" {
			af := "ipv4"
			if a, err := netip.ParseAddr(p.Endpoint); err == nil && a.Is6() {
				af = "ipv6"
			}
			w(2, "color %d end-point %s %s", p.Color, af, p.Endpoint)
		}
		if p.BindingSID != 0 {
			w(2, "binding-sid mpls %d", p.BindingSID)
		}
		if p.BindingSID6 != "" {
			w(2, "binding-sid srv6 %s", p.BindingSID6)
		}
		if p.SRv6 != nil {
			w(2, "srv6")
			if p.SRv6.Locator != "" {
				w(3, "locator %s binding-sid dynamic", p.SRv6.Locator)
			}
		}
		if len(p.Paths) > 0 {
			w(2, "candidate-paths")
		}
		for _, c := range p.Paths {
			w(3, "preference %d", c.Preference)
			if c.Algorithm != 0 {
				w(4, "constraints")
				w(5, "segments")
				w(6, "algorithm %d", c.Algorithm)
			}
			for _, l := range c.Lists {
				if l.Weight > 1 {
					w(4, "explicit segment-list %s weight %d", l.List, l.Weight)
				} else {
					w(4, "explicit segment-list %s", l.List)
				}
			}
			if c.Dynamic {
				w(4, "dynamic")
				if c.Metric != "" {
					w(5, "metric")
					w(6, "type %s", c.Metric)
				}
			}
		}
	}
}
