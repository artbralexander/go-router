package main

// OSPFv3 options for areas and externals, the counterparts of what OSPFv2 has in
// ospf_summary.go, ospf_filter.go and ospf_areaopts.go:
//
//	summary-prefix 2001:db8:a::/48 [not-advertise | tag N]
//	discard-route internal [DISTANCE] | [no] discard-route external [DISTANCE]
//	area A filter-list prefix NAME in|out
//	area A nssa [no-summary] [no-redistribution] [no-default-information]
//	       [default-information-originate [metric N] [metric-type 1|2]]
//	area A nssa translate type7 always|never|suppress-fa
//	area A nssa range PREFIX [not-advertise | cost N]
//	area A authentication key-chain NAME        (router ospfv3)
//	prefix-suppression
//
// All of them change in place (applyAreas); only the type of an area restarts the
// instance, because it is in every hello.
//
// Prefix suppression (RFC 6860): the prefixes of links between routers are left out of the
// LSAs, so the other routers have no route to them. In OSPFv3 the topology does not need
// them. Loopbacks and passive interfaces are what one wants to reach and stay; "ospfv3
// prefix-suppression" on an interface decides for itself.

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// OSPF6Options are the settings of an OSPFv3 instance that "ipv6 router ospf" and "router
// ospfv3" share and OSPFv2 has elsewhere.
type OSPF6Options struct {
	Summaries         []OSPFSummaryAddr `json:"summary_prefixes,omitempty"`
	Discard           *OSPFDiscard      `json:"discard_route,omitempty"`
	PrefixSuppression bool              `json:"prefix_suppression,omitempty"`
	SR                *SRIGPConfig      `json:"segment_routing,omitempty"`   // sr_ospf6.go
	SRv6Locators      []string          `json:"srv6_locators,omitempty"`     // announced locators (srv6_ospf6.go)
	ExtendedOnly      bool              `json:"extended_lsa_only,omitempty"` // ospf6_ext.go
	FlexAlgoIGP                         // flexalgo_config.go
}

func (o OSPF6Options) under(a OSPF6Options) OSPF6Options {
	if a.Summaries != nil {
		o.Summaries = a.Summaries // offered in address families only
	}
	if a.Discard != nil {
		o.Discard = a.Discard
	}
	o.PrefixSuppression = o.PrefixSuppression || a.PrefixSuppression
	o.ExtendedOnly = o.ExtendedOnly || a.ExtendedOnly
	o.FlexAlgoIGP = o.FlexAlgoIGP.under(a.FlexAlgoIGP)
	o.SRv6Locators = slices.Clone(o.SRv6Locators)
	for _, n := range a.SRv6Locators {
		o.SRv6Locators = appendUnique(o.SRv6Locators, n)
	}
	if o.SR == nil || a.SR == nil {
		o.SR = cmp.Or(o.SR, a.SR)
	} else {
		o.SR = &SRIGPConfig{MPLS: o.SR.MPLS || a.SR.MPLS, AdvertiseMap: o.SR.AdvertiseMap || a.SR.AdvertiseMap, IgnoreMap: o.SR.IgnoreMap || a.SR.IgnoreMap}
	}
	return o
}

// validateOSPF6Opts checks the options of this file and of ospf6_ifopts.go. The settings
// of the instance have their defaults already.
func validateOSPF6Opts(c *Config, o *OSPF6Config) error {
	fam := familyWord(o.v4)
	seen := map[string]bool{}
	for _, s := range o.Summaries {
		p, err := netip.ParsePrefix(s.Prefix)
		if err != nil || p.Addr().Is4() != o.v4 || p.Masked() != p || p.Bits() == 0 {
			return fmt.Errorf("ospf6: summary-prefix %q is not an %s prefix", s.Prefix, fam)
		}
		if seen[s.Prefix] {
			return fmt.Errorf("ospf6: summary-prefix %s configured twice", s.Prefix)
		}
		seen[s.Prefix] = true
	}
	if d := o.Discard; d != nil && (d.InternalDistance < 0 || d.InternalDistance > 255 || d.ExternalDistance < 0 || d.ExternalDistance > 255) {
		return fmt.Errorf("ospf6: discard-route distance must be 1-255")
	}
	for _, n := range o.Distribute.lists() {
		if !c.hasPrefixList(n, o.v4) {
			return fmt.Errorf("ospf6: distribute-list: %s prefix-list %q is not defined", fam, n)
		}
	}
	for _, a := range o.Areas {
		where := "ospf6 area " + a.ID
		for _, n := range []string{a.FilterIn, a.FilterOut} {
			if n != "" && !c.hasPrefixList(n, o.v4) {
				return fmt.Errorf("%s filter-list: %s prefix-list %q is not defined", where, fam, n)
			}
		}
		if err := a.validateVLinks(o); err != nil { // ospf6_vlink.go
			return err
		}
		n := a.NSSA
		if n == nil {
			continue
		}
		if a.Type != "nssa" {
			return fmt.Errorf("%s: nssa options need \"area %s nssa\"", where, a.ID)
		}
		if n.Translate != "" && n.Translate != "always" && n.Translate != "never" {
			return fmt.Errorf("%s: nssa translate type7 must be always or never", where)
		}
		if n.DefaultMetric < 0 || n.DefaultMetric > 16777214 {
			return fmt.Errorf("%s: default-information-originate metric must be 0-16777214", where)
		}
		if err := checkMetricType(n.DefaultMetricType); err != nil {
			return fmt.Errorf("%s: default-information-originate: %w", where, err)
		}
		for _, r := range n.Ranges {
			if p, err := netip.ParsePrefix(r.Prefix); err != nil || p.Addr().Is4() != o.v4 || p.Bits() == 0 || r.Substitute != "" {
				return fmt.Errorf("%s: bad nssa range %q", where, r.Prefix)
			}
		}
	}
	for i := range o.Interfaces {
		if err := o.Interfaces[i].validateOpts(); err != nil { // ospf6_ifopts.go
			return err
		}
	}
	return validateOSPF6KeyChains(c, o)
}

// filterLists lists the prefix lists the areas use.
func (c *OSPF6Config) filterLists() (out []string) {
	for _, a := range c.Areas {
		for _, n := range []string{a.FilterIn, a.FilterOut} {
			if n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

// ospf6AreasFixed is the part of the area configuration a running instance cannot change.
func ospf6AreasFixed(as []OSPF6AreaConf) map[string]string {
	out := map[string]string{}
	for _, a := range as {
		if a.Type != "" {
			out[a.ID] = a.Type
		}
	}
	return out
}

// applyAreas copies the area settings of cfg to the running areas. Caller holds o.mu.
func (o *OSPF6) applyAreas(cfg *OSPF6Config) {
	for _, a := range o.areas {
		*a = ospf6Area{id: a.id, ifaces: a.ifaces, tree: a.tree}
	}
	for _, ac := range cfg.Areas {
		id, err := netip.ParseAddr(ac.ID)
		if err != nil {
			continue
		}
		a := o.areaFor(addrToU32(id))
		a.stub, a.nssa = ac.Type == "stub", ac.Type == "nssa"
		a.noSummary, a.defCost, a.defOrig = (a.stub || a.nssa) && ac.NoSummary, uint32(ac.DefaultCost), ac.DefaultOriginate
		a.ranges, a.filter = toAreaRanges(ac.Ranges), ospfAreaFilters{in: ac.FilterIn, out: ac.FilterOut}
		if ac.NSSA != nil {
			a.opt = *ac.NSSA
			a.nssaRanges = toAreaRanges(ac.NSSA.Ranges)
		}
	}
	o.applyVLinks(cfg) // ospf6_vlink.go
	o.sumPfxs = nil
	for _, s := range cfg.Summaries {
		if p, err := netip.ParsePrefix(s.Prefix); err == nil {
			o.sumPfxs = append(o.sumPfxs, areaRange{pfx: p.Masked(), noAdv: s.NotAdvertise, tag: s.Tag})
		}
	}
}

// nssaDefault is the type 7 default route sent into NSSA a: its metric and whether it has
// metric type 2.
func (a *ospf6Area) nssaDefault() (cost uint32, e2 bool) {
	if a.opt.DefaultMetric > 0 {
		return uint32(a.opt.DefaultMetric), a.opt.DefaultMetricType == 2
	}
	return max(a.defCost, 1), a.opt.DefaultMetricType == 2
}

// summaryAllowed: may an area border router announce p, of area src, into area dst?
func (o *OSPF6) summaryAllowed(p netip.Prefix, src, dst *ospf6Area) bool {
	ok := func(list string) bool {
		return list == "" || o.qol.pol != nil && o.qol.pol.PrefixListPermits(list, p)
	}
	return (dst == nil || ok(dst.filter.in)) && (src == nil || ok(src.filter.out))
}

// summarise applies summary-prefix to the externals of this router. Caller holds o.mu.
func (o *OSPF6) summarise(ext map[netip.Prefix]igpExternal) map[netip.Prefix]igpExternal {
	old := o.extSums
	if o.extSums = summariseExt(ext, o.sumPfxs, 0); !sameSums(old, o.extSums) { // ospf_summary.go
		o.spfDirty = true // the discard routes follow
	}
	return ext
}

// xlat6 is a type 7 LSA this router translates.
type xlat6 struct {
	e    external6
	adv  uint32
	area *ospf6Area
}

// summariseXlat turns the selected type 7 LSAs into the externals to originate: the
// area's own ranges first, then summary-prefix (as OSPF.summariseXlat). Caller holds o.mu.
func (o *OSPF6) summariseXlat(src map[netip.Prefix]xlat6) map[netip.Prefix]external6 {
	out := map[netip.Prefix]external6{}
	sums := map[netip.Prefix]ospfSumState{}
	from := map[netip.Prefix]*areaRange{}
	for p, s := range src {
		if s.area.opt.SuppressFA {
			s.e.Fwd = netip.Addr{}
			src[p] = s
		}
		r := matchRange(s.area.nssaRanges, p)
		if r == nil {
			r = matchRange(o.sumPfxs, p)
		}
		if r == nil {
			out[p] = s.e
			continue
		}
		m := extMetric{s.e.Metric, s.e.E2}
		if have, ok := sums[r.pfx]; ok {
			m = have.metric.add(m)
		}
		sums[r.pfx], from[r.pfx] = ospfSumState{sums[r.pfx].n + 1, r.noAdv, m, sums[r.pfx].dn || s.e.DN}, r
	}
	for p, s := range sums {
		r := from[p]
		if s.noAdv {
			continue
		}
		if own, ok := src[p]; ok && s.n == 1 && r.tag == 0 && r.cost == 0 {
			out[p] = own.e
			continue
		}
		if _, own := o.redist[p]; own {
			continue // our own external for the same summary covers it
		}
		e := external6{Prefix: p, E2: s.metric.e2, Metric: s.metric.metric, Tag: r.tag, DN: s.dn}
		if e.E2 {
			e.Metric = min(e.Metric+1, 0xfffffe) // RFC 3101 3.2
		}
		if r.cost > 0 {
			e.Metric = r.cost
		}
		s.metric.metric = e.Metric
		sums[p], out[p] = s, e
	}
	if !sameSums(o.xlatSums, sums) {
		o.spfDirty = true
	}
	o.xlatSums = sums
	return out
}

// discardRoutes adds the Null0 routes of the active summaries. Caller holds o.mu.
func (o *OSPF6) discardRoutes(tbl map[netip.Prefix]*route6, routes map[netip.Prefix]*Route) {
	var d OSPFDiscard
	if o.cfg.Discard != nil {
		d = *o.cfg.Discard
	}
	add := func(p netip.Prefix, dist, def int) {
		if dist == 0 {
			dist = def
		}
		if t := tbl[p]; t != nil && t.direct {
			return // connected
		}
		if routes[p] == nil && p.Bits() > 0 {
			routes[p] = &Route{Prefix: p, Proto: "ospf6", Type: "blackhole", Distance: uint8(dist)}
		}
	}
	if d.Internal && o.isABR() {
		for p, r := range tbl {
			if r.kind != r6Intra || o.areas[r.area] == nil {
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

// suppressed reports whether the prefixes of interface i stay out of the LSAs.
func (o *OSPF6) suppressed(i *ospf6Iface) bool {
	if v := i.cfg.PrefixSuppression; v != nil {
		return *v
	}
	return o.cfg.PrefixSuppression && !i.passive && !i.ifc.Loop
}
