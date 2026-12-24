package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// IS-IS "redistribute PROTO [metric N] [route-map NAME]" (IOS and FRR): the
// metric of the redistributed prefixes (default 10, as before; narrow metrics
// are capped at 63) and a route-map that denies routes or changes the metric
// with "set metric [+|-]N". "match source-protocol" and "match tag" select by
// origin. The options live in ISISConfig.RedistOptions (IGPRedist, without
// metric-type).

const isisRedistMetric = 10

// isisRedistMaxMetric is the largest wide metric of an IP prefix (RFC 5305: 32
// bits, but a value above 0xFE000000 is never used; IOS and FRR stop at 16777215).
const isisRedistMaxMetric = 16777215

// isisRedistRoutes applies the options to the routes selected for
// redistribution: the result holds each route with its IS-IS metric.
func isisRedistRoutes(set map[netip.Prefix]Route, opts map[string]IGPRedist, pol *routePolicy) map[netip.Prefix]Route {
	out := make(map[netip.Prefix]Route, len(set))
	for p, r := range set {
		o := opts[r.Proto]
		x, ok := igpApply(r, o.Metric, 0, o.RouteMap, pol, isisRedistMetric)
		if !ok {
			continue
		}
		x.Route.Metric = min(x.Route.Metric, isisRedistMaxMetric)
		out[p] = x.Route
	}
	return out
}

func (c *Config) validateISISRedist() error {
	is := c.ISIS
	if is == nil {
		return nil
	}
	for _, p := range slices.Sorted(maps.Keys(is.RedistOptions)) {
		o := is.RedistOptions[p]
		if !slices.Contains(redistProtos, p) || p == "isis" {
			return fmt.Errorf("isis: redistribute %s: unknown protocol", p)
		}
		if o.MetricType != 0 {
			return fmt.Errorf("isis: redistribute %s: metric-type is not supported", p)
		}
		if o.Metric != nil && *o.Metric > isisRedistMaxMetric {
			return fmt.Errorf("isis: redistribute %s: metric must be 0-%d", p, isisRedistMaxMetric)
		}
		if o.RouteMap != "" && (c.Policy == nil || c.Policy.RouteMaps[o.RouteMap] == nil) {
			return fmt.Errorf("isis: redistribute %s: route-map %q is not defined", p, o.RouteMap)
		}
	}
	return nil
}

// isisRouteMaps lists the route-maps IS-IS uses (so that changing one updates it).
func isisRouteMaps(is *ISISConfig) []string {
	var out []string
	for _, o := range is.RedistOptions {
		if o.RouteMap != "" {
			out = append(out, o.RouteMap)
		}
	}
	if is.LeakRouteMap != "" { // isis_levels.go
		out = append(out, is.LeakRouteMap)
	}
	out = append(out, is.FastReroute.routeMaps()...) // igp_frr.go
	slices.Sort(out)
	return out
}

// isisRedistGrammar adds "metric N" and "route-map NAME" to the redistribute
// lines of router isis.
func isisRedistGrammar(g map[string]*cliNode) {
	red := childNamed(g[modeISIS], "redistribute")
	if red == nil {
		return
	}
	for _, p := range red.children {
		if p.word == "isis" {
			continue
		}
		proto := p.word
		f := func(b *iosB, t []string) error {
			metric, _, rm, _, err := parseIGPOptions(t[2:])
			if err != nil {
				return err
			}
			if metric != nil && *metric > isisRedistMaxMetric {
				return fmt.Errorf("metric must be 0-%d", isisRedistMaxMetric)
			}
			is := b.isis()
			is.Redistribute = appendUnique(is.Redistribute, proto)
			if metric == nil && rm == "" {
				delete(is.RedistOptions, proto)
				return nil
			}
			if is.RedistOptions == nil {
				is.RedistOptions = map[string]IGPRedist{}
			}
			is.RedistOptions[proto] = IGPRedist{Metric: metric, RouteMap: rm}
			return nil
		}
		p.set(f).key(2)
		metricVal := param("<0-16777215>", "IS-IS default metric").set(f).key(2)
		rmName := param("WORD", "Pointer to route-map entries").set(f).key(2)
		opts := []*cliNode{kw("metric", "Metric for redistributed routes", metricVal), kw("route-map", "Route map reference", rmName)}
		metricVal.children = append(metricVal.children, opts...)
		rmName.children = append(rmName.children, opts...)
		p.children = append(p.children, opts...)
	}
}
