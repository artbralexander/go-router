package main

// Routing protocol quality of life for OSPFv2 and OSPFv3: redistribution with a
// metric, metric type and route-map, "default-information originate", "passive-interface
// default" and "distance". The options are embedded in OSPFConfig and OSPF6Config
// (IGPOptions), so their JSON fields sit next to the protocol's own.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// IGPRedist holds the options of one "redistribute PROTO" line.
type IGPRedist struct {
	Metric     *uint32 `json:"metric,omitempty"`      // external metric; default: OSPFv2 20, OSPFv3 the route's metric
	MetricType int     `json:"metric_type,omitempty"` // 1 or 2; 0 means 2
	RouteMap   string  `json:"route_map,omitempty"`   // routes it denies are not redistributed
}

// IGPDefaultInfo is "default-information originate [always] [metric N]
// [metric-type 1|2] [route-map NAME]".
type IGPDefaultInfo struct {
	Always     bool    `json:"always,omitempty"`
	Metric     *uint32 `json:"metric,omitempty"` // default 1, as on IOS and FRR
	MetricType int     `json:"metric_type,omitempty"`
	RouteMap   string  `json:"route_map,omitempty"`
}

// IGPOptions are the settings OSPFv2 and OSPFv3 share.
type IGPOptions struct {
	RedistOptions  map[string]IGPRedist `json:"redistribute_options,omitempty"`
	DefaultInfo    *IGPDefaultInfo      `json:"default_information,omitempty"`
	PassiveDefault bool                 `json:"passive_interface_default,omitempty"`
	// NonPassive lists the interfaces "no passive-interface NAME" keeps active
	// under "passive-interface default".
	NonPassive []string `json:"no_passive_interfaces,omitempty"`
	// Distance is the administrative distance of the protocol's routes (0 = 110).
	Distance int `json:"distance,omitempty"`
	// DistanceOSPF is "distance ospf intra-area|inter-area|external N" (ospf_distance.go).
	DistanceOSPF *OSPFDistance `json:"distance_ospf,omitempty"`
	// RefBandwidth is "auto-cost reference-bandwidth" in Mbit/s (0: cost 10; ospf_autocost.go).
	RefBandwidth uint32 `json:"auto_cost_reference_bandwidth,omitempty"`
	// timers throttle spf|lsa, timers lsa arrival (milliseconds; ospf_throttle.go)
	SPFThrottle *OSPFThrottleTimers `json:"timers_throttle_spf,omitempty"`
	LSAThrottle *OSPFThrottleTimers `json:"timers_throttle_lsa,omitempty"`
	LSAArrival  *int                `json:"timers_lsa_arrival,omitempty"`
	// MaximumPaths is "maximum-paths" (0 = 8; ospf_ifopts.go)
	MaximumPaths int `json:"maximum_paths,omitempty"`
	// ospf_redistopts.go
	DefaultMetric *uint32         `json:"default_metric,omitempty"`
	Distribute    *OSPFDistribute `json:"distribute_list,omitempty"`
	LogAdjacency  string          `json:"log_adjacency_changes,omitempty"` // "" or detail: all; brief; off
	// PE holds domain-id, domain-tag and capability vrf-lite (ospf_pe.go)
	PE *OSPFPEConf `json:"pe_ce,omitempty"`
	// LinkState is "distribute link-state" (bgp_ls.go)
	LinkState *LSDistribute `json:"distribute_link_state,omitempty"`
	// FastReroute is "fast-reroute per-prefix" (igp_frr.go)
	FastReroute *FRRConfig `json:"fast_reroute,omitempty"`
}

// passiveByDefault reports whether "passive-interface default" makes the
// interface passive. "no passive-interface" names it or its address.
func (o *IGPOptions) passiveByDefault(name, addr string) bool {
	return o.PassiveDefault && !slices.Contains(o.NonPassive, name) && (addr == "" || !slices.Contains(o.NonPassive, addr))
}

func (o *IGPOptions) distance() uint8 {
	if o.Distance > 0 {
		return uint8(o.Distance)
	}
	return distOSPF
}

// routeMaps lists the route-maps the options reference.
func (o *IGPOptions) routeMaps() []string {
	var out []string
	for _, r := range o.RedistOptions {
		if r.RouteMap != "" {
			out = append(out, r.RouteMap)
		}
	}
	if o.DefaultInfo != nil && o.DefaultInfo.RouteMap != "" {
		out = append(out, o.DefaultInfo.RouteMap)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// OSPFMaxMetric is "max-metric router-lsa [on-startup SECONDS]" (RFC 6987): the
// router advertises its transit links with the maximum metric, so that traffic
// avoids it while it stays reachable.
type OSPFMaxMetric struct {
	Administrative bool `json:"administrative,omitempty"` // until removed
	OnStartup      int  `json:"on_startup,omitempty"`     // seconds after the process starts
	// OSPFv2 only (ospf2_opts.go)
	IncludeStub bool    `json:"include_stub,omitempty"`
	External    *uint32 `json:"external_lsa,omitempty"`
	Summary     *uint32 `json:"summary_lsa,omitempty"`
}

const ospfMaxLinkMetric = 0xffff

func (o *IGPOptions) validate(proto string, c *Config) error {
	if o.MaximumPaths < 0 || o.MaximumPaths > ospfMaxPaths {
		return fmt.Errorf("%s: maximum-paths must be 1-%d", proto, ospfMaxPaths)
	}
	if err := o.validatePE(proto); err != nil { // ospf_pe.go
		return err
	}
	if err := o.validateThrottle(); err != nil { // ospf_throttle.go
		return fmt.Errorf("%s: %v", proto, err)
	}
	if err := o.validateRedistOpts(c, proto); err != nil { // ospf_redistopts.go
		return fmt.Errorf("%s: %w", proto, err)
	}
	if err := o.FastReroute.validate(c, proto); err != nil { // igp_frr.go
		return fmt.Errorf("%s: %w", proto, err)
	}
	for p, r := range o.RedistOptions {
		if !slices.Contains(redistProtos, p) || p == proto {
			return fmt.Errorf("%s: redistribute %s: unknown protocol", proto, p)
		}
		if err := checkMetricType(r.MetricType); err != nil {
			return fmt.Errorf("%s: redistribute %s: %v", proto, p, err)
		}
		if r.Metric != nil && *r.Metric > 16777214 {
			return fmt.Errorf("%s: redistribute %s: metric must be 0-16777214", proto, p)
		}
	}
	if d := o.DefaultInfo; d != nil {
		if err := checkMetricType(d.MetricType); err != nil {
			return fmt.Errorf("%s: default-information: %v", proto, err)
		}
		if d.Metric != nil && *d.Metric > 16777214 {
			return fmt.Errorf("%s: default-information: metric must be 0-16777214", proto)
		}
	}
	for _, rm := range o.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("%s: route-map %q is not defined", proto, rm)
		}
	}
	if o.Distance < 0 || o.Distance > 255 {
		return fmt.Errorf("%s: distance must be 1-255", proto)
	}
	if err := o.DistanceOSPF.validate(); err != nil { // ospf_distance.go
		return fmt.Errorf("%s: %w", proto, err)
	}
	if o.RefBandwidth > 4294967 {
		return fmt.Errorf("%s: %w", proto, errBadRefBandwidth)
	}
	for _, n := range o.NonPassive {
		if n == "" || strings.ContainsAny(n, " \t") {
			return fmt.Errorf("%s: bad interface name %q in no passive-interface", proto, n)
		}
	}
	return nil
}

var errBadRefBandwidth = fmt.Errorf("auto-cost reference-bandwidth must be 1-4294967 Mbit/s")

func checkMetricType(t int) error {
	if t != 0 && t != 1 && t != 2 {
		return fmt.Errorf("metric-type must be 1 or 2")
	}
	return nil
}

// validateIGPOptions checks the OSPF options of this file (called by parseConfig).
func validateIGPOptions(c *Config) error {
	if c.OSPF != nil {
		if err := c.OSPF.IGPOptions.validate("ospf", c); err != nil {
			return err
		}
		if err := validateOSPFSummaries(c.OSPF); err != nil { // ospf_summary.go
			return err
		}
		if err := validateOSPFNetworks(c.OSPF); err != nil {
			return err
		}
		if err := validateOSPFFilters(c); err != nil { // ospf_filter.go
			return err
		}
		if m := c.OSPF.MaxMetric; m != nil && (m.OnStartup != 0 && (m.OnStartup < 5 || m.OnStartup > 86400) || !m.Administrative && m.OnStartup == 0) {
			return fmt.Errorf("ospf: max-metric router-lsa on-startup must be 5-86400 seconds")
		} else if m != nil {
			if err := m.validate(); err != nil { // ospf2_opts.go
				return fmt.Errorf("ospf: %w", err)
			}
		}
	}
	if c.OSPF6 != nil {
		if err := c.OSPF6.IGPOptions.validate("ospf6", c); err != nil {
			return err
		}
		if err := validateOSPF6Opts(c, c.OSPF6); err != nil { // ospf6_opts.go
			return err
		}
		if m := c.OSPF6.MaxMetric; m != nil && (m.OnStartup != 0 && (m.OnStartup < 5 || m.OnStartup > 86400) || !m.Administrative && m.OnStartup == 0) {
			return fmt.Errorf("ospf6: max-metric router-lsa on-startup must be 5-86400 seconds")
		}
	}
	if c.BGP != nil {
		if err := c.BGP.Distance.validate(); err != nil {
			return err
		}
	}
	return nil
}

// igpPolicySpec is the part of the policy an IGP depends on: all of it when the
// IGP uses a route-map (route-maps reference prefix-lists and other lists), so
// that editing a referenced list updates the IGP; nothing otherwise.
func igpPolicySpec(c *Config, maps []string) string {
	if len(maps) == 0 || c.Policy == nil {
		return ""
	}
	b, _ := json.Marshal(c.Policy)
	return string(b)
}

// igpExternal is one route an OSPF instance redistributes.
type igpExternal struct {
	Route
	e1    bool         // metric type 1
	dn    bool         // from the VPN: its LSA carries the DN bit (ospf_pe.go)
	eigrp *EIGRPMetric // "set metric" of the route-map with EIGRP's five values
}

func (x igpExternal) sameExt(y igpExternal) bool {
	return x.e1 == y.e1 && x.dn == y.dn && x.Route.same(&y.Route)
}

// igpExternals turns the RIB routes selected for redistribution into the
// externals to originate: the options of the route's protocol set the metric and
// type, and its route-map may deny the route or set metric, metric-type and tag.
// defMetric gives the metric of a route without "metric N".
func igpExternals(set map[netip.Prefix]Route, opts *IGPOptions, pol *routePolicy, defMetric func(Route) uint32) map[netip.Prefix]igpExternal {
	out := make(map[netip.Prefix]igpExternal, len(set))
	for p, r := range set {
		if !opts.redistributes(r.Proto, p, pol) { // distribute-list out (ospf_redistopts.go)
			continue
		}
		def := defMetric(r)
		if opts.DefaultMetric != nil {
			def = *opts.DefaultMetric
		}
		o := opts.RedistOptions[r.Proto]
		x, ok := igpApply(r, o.Metric, o.MetricType, o.RouteMap, pol, def)
		if ok {
			out[p] = x
		}
	}
	return out
}

// igpApply applies the metric, metric type and route-map of a redistribute or
// default-information line to one route.
func igpApply(r Route, metric *uint32, mtype int, rm string, pol *routePolicy, def uint32) (igpExternal, bool) {
	x := igpExternal{Route: r, e1: mtype == 1 || mtype == 0 && r.ospf.type1()}
	x.Metric = def
	if metric != nil {
		x.Metric = *metric
	}
	if rm != "" {
		pr := &polRoute{n: prefixNLRI(r.Prefix), a: &pathAttrs{Origin: originIncomplete, MED: x.Metric, HasMED: true, NextHop: r.NextHop},
			proto: r.Proto, tag: r.Tag}
		if !pol.Apply(rm, pr) {
			return x, false
		}
		x.Metric, x.Tag, x.eigrp = min(pr.a.MED, 16777214), pr.tag, pr.eigrp
		switch pr.metricType {
		case "type-1":
			x.e1 = true
		case "type-2":
			x.e1 = false
		}
	}
	return x, true
}

// igpDefault is the default route "default-information originate" asks for,
// given the RIB's selected default (if any, and not from the protocol itself).
func igpDefault(d *IGPDefaultInfo, have *Route, pfx netip.Prefix, pol *routePolicy) (igpExternal, bool) {
	if d == nil || (have == nil && !d.Always) {
		return igpExternal{}, false
	}
	r := Route{Prefix: pfx}
	if have != nil {
		r = *have
	}
	x, ok := igpApply(r, d.Metric, d.MetricType, d.RouteMap, pol, 1)
	x.Prefix = pfx
	return x, ok
}

// selectedExact returns the selected route for exactly p, a PPPoE default included.
func (m *MainRIB) selectedExact(p netip.Prefix) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.table[p]; e != nil && e.sel != nil {
		return *e.sel, true
	}
	return Route{}, false
}

// ribDefault is the RIB's default route for redistribution by proto, or nil
// if there is none or it is proto's own.
func ribDefault(m *MainRIB, pfx netip.Prefix, proto string) *Route {
	r, ok := m.selectedBehindPPPoE(pfx) // pppoe_route.go
	if !ok {
		if h := m.heldDefault(pfx); h != nil { // live_redist.go
			r, ok = *h, true
		}
	}
	if !ok || r.Proto == proto {
		return nil
	}
	return &r
}

// routeSourceProtocols are the values of "match source-protocol".
var routeSourceProtocols = []string{"bgp", "connected", "static", "ospf", "ospf6", "isis", "rip", "ripng", "eigrp", "eigrp6", "babel", "dhcp", "kernel", "leak"}

// ospfQoL is the OSPFv2 state of this file. It is guarded by OSPF.mu.
type ospfQoL struct {
	pol       *routePolicy
	user      *OSPFConfig     // the configuration before network statements are expanded
	scan      func() []ifAddr // the interface addresses network statements match
	started   time.Time
	defOrig   bool // the default route of default-information originate is in redist
	maxMetric bool // max-metric router-lsa is in effect
}

func (o *OSPF) setPolicy(p *routePolicy) {
	o.mu.Lock()
	o.qol.pol = p
	o.mu.Unlock()
}

// externals applies the redistribute options and adds the default route of
// default-information originate. Caller holds o.mu.
func (o *OSPF) externals(set map[netip.Prefix]Route) map[netip.Prefix]igpExternal {
	o.pe.prepare(set) // ospf_pe.go
	ext := igpExternals(set, &o.cfg.IGPOptions, o.qol.pol, func(r Route) uint32 {
		if r.ospf != nil {
			return r.Metric // the MED, which is the OSPF metric at the other end
		}
		return externalMetric
	})
	dflt := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	x, ok := igpDefault(o.cfg.DefaultInfo, ribDefault(o.mrib, dflt, "ospf"), dflt, o.qol.pol)
	o.qol.defOrig = ok
	if ok {
		ext[dflt] = x
	}
	o.peExternals(ext)
	return o.limitRedist(o.summarise(ext)) // summary-address (ospf_summary.go), maximum-prefix (ospf2_opts.go)
}

func (o *OSPF) maxMetricWanted() bool {
	m := o.cfg.MaxMetric
	return m != nil && (m.Administrative || time.Since(o.qol.started) < time.Duration(m.OnStartup)*time.Second)
}

// maxMetricTick re-originates the router LSAs when max-metric starts or ends.
// Caller holds o.mu.
func (o *OSPF) maxMetricTick() {
	if on := o.maxMetricWanted(); on != o.qol.maxMetric {
		o.qol.maxMetric = on
		o.dirty, o.spfDirty = true, true // SPF for the summaries
		o.log.Info("max-metric router-lsa", "active", on)
	}
}

// maxMetricLinks gives transit, point-to-point and virtual links the maximum
// metric while max-metric is in effect (RFC 6987); stub links keep theirs.
func (o *OSPF) maxMetricLinks(links []routerLink) []routerLink {
	o.qol.maxMetric = o.maxMetricWanted()
	if !o.qol.maxMetric {
		return links
	}
	for i := range links {
		if links[i].Type != linkStub || o.cfg.MaxMetric.IncludeStub {
			links[i].Metric = ospfMaxLinkMetric
		}
	}
	return links
}

// encodeExternalLSATag encodes the body of a type 5 or type 7 LSA.
func encodeExternalLSATag(mask, metric uint32, e2 bool, fwd, tag uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, mask)
	e := byte(0)
	if e2 {
		e = 0x80
	}
	b = append(b, e, byte(metric>>16), byte(metric>>8), byte(metric))
	b = binary.BigEndian.AppendUint32(b, fwd)
	return binary.BigEndian.AppendUint32(b, tag)
}

// ospf6QoL is the OSPFv3 state of this file, guarded by OSPF6.mu.
type ospf6QoL struct {
	pol     *routePolicy
	defOrig bool
}

func (o *OSPF6) setPolicy(p *routePolicy) {
	o.mu.Lock()
	o.qol.pol = p
	o.mu.Unlock()
}

// externals: as OSPF.externals; OSPFv3 keeps the route's own metric by default.
func (o *OSPF6) externals(set map[netip.Prefix]Route) map[netip.Prefix]igpExternal {
	o.pe.prepare(set) // ospf_pe.go
	ext := igpExternals(set, &o.cfg.IGPOptions, o.qol.pol, func(r Route) uint32 { return r.Metric })
	dflt := o.defaultPfx()
	x, ok := igpDefault(o.cfg.DefaultInfo, ribDefault(o.mrib, dflt, "ospf6"), dflt, o.qol.pol)
	o.qol.defOrig = ok
	if ok {
		ext[dflt] = x
	}
	o.peExternals(ext)      // ospf6_pe.go
	return o.summarise(ext) // summary-prefix (ospf6_opts.go)
}

// setPolicy: IS-IS has no route-maps; it satisfies igpUnit.
func (s *ISIS) setPolicy(p *routePolicy) {
	s.mu.Lock()
	s.pol = p
	s.mu.Unlock()
}
