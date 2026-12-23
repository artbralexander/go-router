package main

// Summarising OSPFv2 routes, beyond "area ID range" itself (ospf_area.go):
//
//	router ospf 1
//	 summary-address 198.51.100.0 255.255.255.0 [not-advertise | tag N]
//	 area 1 nssa range 203.0.113.0/24 [not-advertise | cost N]
//	 discard-route internal [DISTANCE]        (opt-in)
//	 no discard-route external | discard-route external DISTANCE
//
// summary-address (IOS and FRR) replaces the externals this router originates that lie
// inside the prefix, redistributed ones and type 7 LSAs it translates, by one external.
// "nssa range" (FRR; RFC 3101 section 3.2) does so for the translated LSAs of one area.
//
// The summary has metric type 2 when one of its components has, and then the highest type
// 2 metric, else the highest type 1 metric. A translated type 2 summary adds one
// (RFC 3101 3.2), so that it never looks closer than a component on the border.
//
// A router that advertises a summary attracts traffic for destinations inside it that it
// has no route to. Without a discard route that traffic follows a less specific route,
// possibly back to where it came from: a loop. The summaries of externals therefore
// install a Null0 route (distance 254, as IOS). For "area range" the discard route is
// opt-in, because routers that have been running without one must not change.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	ospfDiscardExternal = 254 // IOS default distances of the discard routes
	ospfDiscardInternal = 110
)

// OSPFSummaryAddr is one "summary-address" line.
type OSPFSummaryAddr struct {
	Prefix       string `json:"prefix"`
	NotAdvertise bool   `json:"not_advertise,omitempty"`
	Tag          uint32 `json:"tag,omitempty"`
}

// OSPFDiscard is "discard-route". The zero value is the default: discard routes for
// summary-address and nssa range, none for area range.
type OSPFDiscard struct {
	Internal         bool `json:"internal,omitempty"`
	InternalDistance int  `json:"internal_distance,omitempty"`
	NoExternal       bool `json:"no_external,omitempty"`
	ExternalDistance int  `json:"external_distance,omitempty"`
}

func validateOSPFSummaries(o *OSPFConfig) error {
	seen := map[string]bool{}
	for _, s := range o.Summaries {
		p, err := netip.ParsePrefix(s.Prefix)
		if err != nil || !p.Addr().Is4() || p.Masked() != p || p.Bits() == 0 {
			return fmt.Errorf("ospf: summary-address %q is not an IPv4 prefix", s.Prefix)
		}
		if seen[s.Prefix] {
			return fmt.Errorf("ospf: summary-address %s configured twice", s.Prefix)
		}
		seen[s.Prefix] = true
	}
	if d := o.Discard; d != nil && (d.InternalDistance < 0 || d.InternalDistance > 255 || d.ExternalDistance < 0 || d.ExternalDistance > 255) {
		return fmt.Errorf("ospf: discard-route distance must be 1-255")
	}
	return nil
}

// extMetric is the metric of one external.
type extMetric struct {
	metric uint32
	e2     bool
}

// add makes m the metric of a summary of m and x.
func (m extMetric) add(x extMetric) extMetric {
	if m.e2 != x.e2 {
		if x.e2 {
			return x
		}
		return m
	}
	m.metric = max(m.metric, x.metric)
	return m
}

// matchRange is the most specific range that contains p.
func matchRange(rs []areaRange, p netip.Prefix) *areaRange {
	var best *areaRange
	for i := range rs {
		r := &rs[i]
		if r.pfx.Bits() <= p.Bits() && r.pfx.Contains(p.Addr()) && (best == nil || r.pfx.Bits() > best.pfx.Bits()) {
			best = r
		}
	}
	return best
}

// ospfSumState counts the components of an active summary.
type ospfSumState struct {
	n      int
	noAdv  bool
	metric extMetric
	dn     bool // a component came from the VPN (ospf_pe.go)
}

// summarise replaces the externals that a summary-address covers. The default route is
// never part of one. Caller holds o.mu.
func (o *OSPF) summarise(ext map[netip.Prefix]igpExternal) map[netip.Prefix]igpExternal {
	old := o.extSums
	if o.extSums = summariseExt(ext, o.sumAddrs, o.pe.tag()); !sameSums(old, o.extSums) {
		o.spfDirty = true // the discard routes follow
	}
	return ext
}

// summariseExt replaces the externals in ext that a summary covers and returns the
// summaries that are active. OSPFv3 uses it too (summary-prefix, ospf6_opts.go).
// A summary of routes from the VPN has the tag dnTag.
func summariseExt(ext map[netip.Prefix]igpExternal, addrs []areaRange, dnTag uint32) map[netip.Prefix]ospfSumState {
	sums := map[netip.Prefix]ospfSumState{}
	for p, x := range ext {
		r := matchRange(addrs, p)
		if r == nil || p.Bits() == 0 {
			continue
		}
		m := extMetric{x.Metric, !x.e1}
		if s, ok := sums[r.pfx]; ok {
			m = s.metric.add(m)
		}
		sums[r.pfx] = ospfSumState{sums[r.pfx].n + 1, r.noAdv, m, sums[r.pfx].dn || x.dn}
		if p != r.pfx || r.noAdv {
			delete(ext, p)
		}
	}
	for p, s := range sums {
		if s.noAdv {
			continue
		}
		r := matchRange(addrs, p)
		x := igpExternal{Route: Route{Prefix: p, Metric: s.metric.metric, Tag: r.tag}, e1: !s.metric.e2, dn: s.dn}
		if s.dn && x.Tag == 0 {
			x.Tag = dnTag
		}
		if own, ok := ext[p]; ok && s.n == 1 && r.tag == 0 {
			x = own // the summary is a route of its own and nothing else
		}
		ext[p] = x
	}
	return sums
}

// sameSums reports whether the two sets need the same discard routes.
func sameSums(a, b map[netip.Prefix]ospfSumState) bool {
	if len(a) != len(b) {
		return false
	}
	for p, s := range a {
		if t, ok := b[p]; !ok || t.noAdv != s.noAdv {
			return false
		}
	}
	return true
}

// xlatSource is a type 7 LSA an NSSA border router translates.
type xlatSource struct {
	e    externalLSA
	cost uint32
	adv  uint32
	area *ospfArea
}

// summariseXlat turns the selected type 7 LSAs into the externals to originate: the
// area's own ranges first, then summary-address. Caller holds o.mu.
func (o *OSPF) summariseXlat(src map[netip.Prefix]xlatSource) map[netip.Prefix]externalLSA {
	out := map[netip.Prefix]externalLSA{}
	sums := map[netip.Prefix]ospfSumState{}
	tags, costs := map[netip.Prefix]uint32{}, map[netip.Prefix]uint32{}
	for p, s := range src {
		if s.area.suppressFA {
			s.e.FwdAddr = 0
		}
		r := matchRange(s.area.nssaRanges, p)
		if r == nil {
			r = matchRange(o.sumAddrs, p)
		}
		if r == nil {
			out[p] = s.e
			continue
		}
		m := extMetric{s.e.Metric, s.e.E2}
		if have, ok := sums[r.pfx]; ok {
			m = have.metric.add(m)
		}
		sums[r.pfx] = ospfSumState{sums[r.pfx].n + 1, r.noAdv, m, sums[r.pfx].dn || s.e.DN}
		tags[r.pfx], costs[r.pfx] = r.tag, r.cost
	}
	for p, s := range sums {
		if s.noAdv {
			continue
		}
		if own, ok := src[p]; ok && s.n == 1 && tags[p] == 0 && costs[p] == 0 {
			if own.area.suppressFA {
				own.e.FwdAddr = 0
			}
			out[p] = own.e
			continue
		}
		if _, own := o.redist[p]; own {
			continue // our own external for the same summary covers it
		}
		e := externalLSA{Mask: addrToU32(maskOf(p.Bits())), E2: s.metric.e2, Metric: s.metric.metric, Tag: tags[p], DN: s.dn}
		if e.E2 {
			e.Metric = min(e.Metric+1, 0xfffffe)
		}
		if costs[p] > 0 {
			e.Metric = costs[p]
		}
		s.metric.metric = e.Metric // as advertised, for "show"
		sums[p] = s
		out[p] = e
	}
	if !sameSums(o.xlatSums, sums) {
		o.spfDirty = true // the discard routes follow
	}
	o.xlatSums = sums
	return out
}

// discardRoutes adds the Null0 routes of the active summaries to routes. A real OSPF
// route for the same prefix stays. Caller holds o.mu.
func (o *OSPF) discardRoutes(tbl map[netip.Prefix]*areaRoute, routes map[netip.Prefix]*Route) {
	var d OSPFDiscard
	if o.cfg.Discard != nil {
		d = *o.cfg.Discard
	}
	add := func(p netip.Prefix, dist, def int) {
		if dist == 0 {
			dist = def
		}
		if routes[p] == nil && p.Bits() > 0 {
			routes[p] = &Route{Prefix: p, Proto: "ospf", Type: "blackhole", Distance: uint8(dist)}
		}
	}
	if d.Internal && o.isABR() {
		for p, r := range tbl {
			if r.kind != routeIntra || o.areas[r.area] == nil {
				continue
			}
			if rg := matchRange(o.areas[r.area].ranges, p); rg != nil && !rg.noAdv {
				add(rg.pfx, d.InternalDistance, ospfDiscardInternal)
			}
		}
	}
	if d.NoExternal {
		return
	}
	for _, sums := range []map[netip.Prefix]ospfSumState{o.extSums, o.xlatSums} {
		for p, s := range sums {
			if !s.noAdv {
				add(p, d.ExternalDistance, ospfDiscardExternal)
			}
		}
	}
}

// ---- grammar

func addOSPFSummaryGrammar(g map[string]*cliNode) {
	set := func(b *iosB, t []string) error {
		p, rest, err := prefixArgs(t[1:])
		if err != nil {
			return err
		}
		s := OSPFSummaryAddr{Prefix: p.String()}
		if len(rest) > 0 {
			switch rest[0] {
			case "not-advertise", "no-advertise":
				s.NotAdvertise = true
			case "tag":
				s.Tag = asnArg(rest[1])
			}
		}
		o := b.ospf()
		if i := slices.IndexFunc(o.Summaries, func(x OSPFSummaryAddr) bool { return x.Prefix == s.Prefix }); i >= 0 {
			o.Summaries[i] = s
			return nil
		}
		o.Summaries = append(o.Summaries, s)
		return nil
	}
	opts := func(k int) []*cliNode {
		return []*cliNode{
			kw("not-advertise", "Suppress the externals the prefix covers, advertise nothing").set(set).many().key(k),
			kw("no-advertise", "The same, as FRR spells it").set(set).many().key(k),
			kw("tag", "Set the tag of the summary", param("<0-4294967295>", "Tag value").set(set).many().key(k)),
		}
	}
	g[modeOSPF].children = append(g[modeOSPF].children,
		kw("summary-address", "Summarize the external routes this router originates",
			param("A.B.C.D", "IP summary address", param("A.B.C.D", "Summary mask", opts(3)...).set(set).many().key(3)),
			param("A.B.C.D/M", "IP summary prefix", opts(2)...).set(set).many().key(2)),
		discardGrammar(func(b *iosB) **OSPFDiscard { return &b.ospf().Discard }))
}

// prefixArgs reads "A.B.C.D/M" or "A.B.C.D MASK" and returns what follows it.
func prefixArgs(t []string) (netip.Prefix, []string, error) {
	if strings.Contains(t[0], "/") {
		p, err := netip.ParsePrefix(t[0])
		return p.Masked(), t[1:], err
	}
	a, err := netip.ParseAddr(t[0])
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	bits, err := maskToBits(t[1])
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	return netip.PrefixFrom(a, bits).Masked(), t[2:], nil
}

func discardGrammar(of func(b *iosB) **OSPFDiscard) *cliNode {
	conf := func(b *iosB) *OSPFDiscard {
		d := of(b)
		if *d == nil {
			*d = &OSPFDiscard{}
		}
		return *d
	}
	internal := func(b *iosB, t []string) error {
		d := conf(b)
		d.Internal, d.InternalDistance = true, 0
		if len(t) > 2 {
			d.InternalDistance = atoi(t[2])
		}
		return nil
	}
	external := func(b *iosB, t []string) error {
		if t[0] == "no" {
			conf(b).NoExternal = true
			return nil
		}
		d := conf(b)
		d.NoExternal, d.ExternalDistance = false, 0
		if len(t) > 2 {
			d.ExternalDistance = atoi(t[2])
		}
		if *d == (OSPFDiscard{}) {
			*of(b) = nil // the default
		}
		return nil
	}
	return kw("discard-route", "Discard (Null0) routes for the summaries this router advertises",
		kw("internal", "For area range (off by default)", param("<1-255>", "Administrative distance (default 110)").set(internal)).set(internal),
		kw("external", "For summary-address and nssa range (on by default)", param("<1-255>", "Administrative distance (default 254)").set(external)).negatable().set(external))
}

func renderOSPFSummaries(w func(depth int, f string, a ...any), o *OSPFConfig) {
	for _, s := range o.Summaries {
		p := netip.MustParsePrefix(s.Prefix)
		l := "summary-address " + p.Addr().String() + " " + maskString(p.Bits())
		switch {
		case s.NotAdvertise:
			l += " not-advertise"
		case s.Tag != 0:
			l += " tag " + strconv.FormatUint(uint64(s.Tag), 10)
		}
		w(1, "%s", l)
	}
	renderDiscard(w, o.Discard)
}

func renderDiscard(w func(depth int, f string, a ...any), d *OSPFDiscard) {
	if d == nil {
		return
	}
	if d.Internal {
		w(1, "discard-route internal%s", numOr(d.InternalDistance))
	}
	switch {
	case d.NoExternal:
		w(1, "no discard-route external")
	case d.ExternalDistance > 0:
		w(1, "discard-route external%s", numOr(d.ExternalDistance))
	}
}

// numOr is " N", or nothing for 0.
func numOr(n int) string {
	if n == 0 {
		return ""
	}
	return " " + strconv.Itoa(n)
}
