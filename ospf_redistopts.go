package main

// Options "router ospf", "ipv6 router ospf" and "router ospfv3" share, besides those of
// igp_policy.go:
//
//	default-metric N                                  metric of redistributed routes
//	distribute-list prefix[-list] NAME in [IFNAME]    which OSPF routes enter the routing table
//	distribute-list prefix[-list] NAME out [PROTO]    which routes are redistributed
//	log-adjacency-changes [detail]                    which neighbor changes are logged
//
// The word is "prefix" for OSPFv2 and "prefix-list" for OSPFv3, as on IOS.
//
// "in" keeps routes out of this router's table only. The LSAs are flooded as ever, so the
// other routers of the area still compute their paths through this one. It works on what
// SPF found: next hops over an interface with a list of its own are checked against that
// list, and a route without any next hop left is not installed. An area border router
// still announces the routes to its other areas ("area N filter-list" is for that).
//
// "out" runs before the route-map of "redistribute" and before the summaries. The default
// route of default-information originate has its own route-map and is not filtered.

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// OSPFDistribute holds the distribute-lists: prefix list names by interface ("" for every
// one) and by redistributed protocol ("" for every one).
type OSPFDistribute struct {
	In  map[string]string `json:"in,omitempty"`
	Out map[string]string `json:"out,omitempty"`
}

const (
	ospfLogBrief  = "brief"  // log-adjacency-changes: up and down only
	ospfLogDetail = "detail" // every change of state, as without the command
	ospfLogOff    = "off"    // no log-adjacency-changes
)

func (d *OSPFDistribute) lists() []string {
	if d == nil {
		return nil
	}
	l := append(slices.Collect(maps.Values(d.In)), slices.Collect(maps.Values(d.Out))...)
	slices.Sort(l)
	return slices.Compact(l)
}

// policyRefs lists everything of the routing policy the options use.
// hasPrefixList: is there an "ip prefix-list" (v4) or "ipv6 prefix-list" of that name?
func (c *Config) hasPrefixList(name string, v4 bool) bool {
	if c.Policy == nil {
		return false
	}
	if v4 {
		return c.Policy.PrefixLists[name] != nil
	}
	return c.Policy.PrefixLists6[name] != nil
}

func (o *IGPOptions) policyRefs() []string {
	return append(append(o.routeMaps(), o.Distribute.lists()...), o.FastReroute.routeMaps()...)
}

func (o *IGPOptions) validateRedistOpts(c *Config, proto string) error {
	if o.DefaultMetric != nil && *o.DefaultMetric > 16777214 {
		return fmt.Errorf("default-metric must be 0-16777214")
	}
	switch o.LogAdjacency {
	case "", ospfLogBrief, ospfLogDetail, ospfLogOff:
	default:
		return fmt.Errorf("log-adjacency-changes must be brief, detail or off")
	}
	for _, n := range o.Distribute.lists() {
		if proto != "ospf6" && !c.hasPrefixList(n, true) { // OSPFv3 knows its family: validateOSPF6Opts
			return fmt.Errorf("distribute-list: prefix-list %q is not defined", n)
		}
	}
	if o.Distribute != nil {
		for p := range o.Distribute.Out {
			if p != "" && !slices.Contains(redistProtos, p) {
				return fmt.Errorf("distribute-list out: unknown protocol %s", p)
			}
		}
	}
	return nil
}

// redistributes reports whether the distribute-lists let a route of proto become an external.
func (o *IGPOptions) redistributes(proto string, p netip.Prefix, pol *routePolicy) bool {
	if o.Distribute == nil {
		return true
	}
	for _, k := range []string{"", proto} {
		if n := o.Distribute.Out[k]; n != "" && (pol == nil || !pol.PrefixListPermits(n, p)) {
			return false
		}
	}
	return true
}

// distributeIn drops the routes and next hops the distribute-lists keep out of the
// routing table. name gives the interface of a next hop.
func (o *IGPOptions) distributeIn(routes map[netip.Prefix]*Route, pol *routePolicy, name func(ifindex int) string) {
	if o.Distribute == nil || len(o.Distribute.In) == 0 {
		return
	}
	ok := func(key string, p netip.Prefix) bool {
		n := o.Distribute.In[key]
		return n == "" || pol != nil && pol.PrefixListPermits(n, p)
	}
	for p, r := range routes {
		if r.Type != "" {
			continue // the discard route of a summary of our own
		}
		if !ok("", p) {
			delete(routes, p)
			continue
		}
		if len(o.Distribute.In) == 1 && o.Distribute.In[""] != "" {
			continue
		}
		hops := slices.DeleteFunc(append([]PathNH{{Addr: r.NextHop, Ifindex: r.Ifindex}}, r.Alt...), func(h PathNH) bool {
			n := name(h.Ifindex)
			return n != "" && !ok(n, p)
		})
		if len(hops) == 0 {
			delete(routes, p)
			continue
		}
		r.NextHop, r.Ifindex, r.Alt = hops[0].Addr, hops[0].Ifindex, hops[1:]
	}
}

// adjLog is the level a change of a neighbor's state is logged at.
func (o *IGPOptions) adjLog(from, to int) slog.Level {
	switch {
	case o.LogAdjacency == ospfLogOff, o.LogAdjacency == ospfLogBrief && from != nbrFull && to != nbrFull:
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// under merges the lists of an address family over those of the process.
func (d *OSPFDistribute) under(a *OSPFDistribute) *OSPFDistribute {
	if d == nil || a == nil {
		if a != nil {
			return a
		}
		return d
	}
	out := &OSPFDistribute{In: maps.Clone(d.In), Out: maps.Clone(d.Out)}
	if out.In == nil {
		out.In = map[string]string{}
	}
	if out.Out == nil {
		out.Out = map[string]string{}
	}
	maps.Copy(out.In, a.In)
	maps.Copy(out.Out, a.Out)
	return out
}

// ---- grammar

func addOSPFRedistOptsGrammar(g map[string]*cliNode) {
	for _, m := range []struct {
		mode, self string
		opts       func(b *iosB) *IGPOptions
	}{
		{modeOSPF, "ospf", func(b *iosB) *IGPOptions { return &b.ospf().IGPOptions }},
		{modeOSPF6, "ospf6", func(b *iosB) *IGPOptions { return &b.ospf6().IGPOptions }},
	} {
		opts := m.opts
		word := ospfDistWord(m.self)
		dist := func(b *iosB) *OSPFDistribute {
			o := opts(b)
			if o.Distribute == nil {
				o.Distribute = &OSPFDistribute{}
			}
			return o.Distribute
		}
		put := func(into *map[string]string, t []string) {
			if *into == nil {
				*into = map[string]string{}
			}
			k := ""
			if len(t) > 4 {
				k = t[4]
			}
			(*into)[k] = t[2]
		}
		in := func(b *iosB, t []string) error { put(&dist(b).In, t); return nil }
		out := func(b *iosB, t []string) error { put(&dist(b).Out, t); return nil }
		var protos []*cliNode
		for _, p := range redistProtos {
			if p != m.self {
				protos = append(protos, kw(p, "Routes redistributed from "+p).set(out).key(5))
			}
		}
		log := func(v string) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				opts(b).LogAdjacency = v
				if t[0] == "no" {
					opts(b).LogAdjacency = ospfLogOff
				}
				return nil
			}
		}
		g[m.mode].children = append(g[m.mode].children,
			kw("default-metric", "Set metric of redistributed routes",
				param("<0-16777214>", "Default metric").set(func(b *iosB, t []string) error {
					v := uint32(atoi(t[1]))
					opts(b).DefaultMetric = &v
					return nil
				})),
			kw("distribute-list", "Filter networks in routing updates",
				kw(word, "Filter prefixes with a prefix list",
					param("WORD", "Name of a prefix list",
						kw("in", "Filter the routes OSPF puts into the routing table",
							interfaceParam("Only next hops over this interface").set(in).key(5)).set(in).key(4),
						kw("out", "Filter the routes OSPF redistributes", protos...).set(out).key(4)))),
			kw("log-adjacency-changes", "Log changes in adjacency state",
				kw("detail", "Log all state changes (default)").set(log(ospfLogDetail)).key(1)).negatable().set(log(ospfLogBrief)).key(1))
	}
}

func ospfDistWord(proto string) string {
	if proto == "ospf" {
		return "prefix"
	}
	return "prefix-list"
}

func renderOSPFRedistOpts(w func(depth int, f string, a ...any), proto string, o *IGPOptions) {
	if o.DefaultMetric != nil {
		w(1, "default-metric %d", *o.DefaultMetric)
	}
	if d := o.Distribute; d != nil {
		for _, x := range []struct {
			dir string
			m   map[string]string
		}{{"in", d.In}, {"out", d.Out}} {
			for _, k := range slices.Sorted(maps.Keys(x.m)) {
				w(1, "%s", strings.TrimSpace(fmt.Sprintf("distribute-list %s %s %s %s", ospfDistWord(proto), x.m[k], x.dir, k)))
			}
		}
	}
	for _, l := range o.FastReroute.lines() { // igp_frr.go
		w(1, "%s", l)
	}
	switch o.LogAdjacency {
	case ospfLogBrief:
		w(1, "log-adjacency-changes")
	case ospfLogDetail:
		w(1, "log-adjacency-changes detail")
	case ospfLogOff:
		w(1, "no log-adjacency-changes")
	}
}

// ifaceName is the name of one of the instance's interfaces. Caller holds o.mu.
func (o *OSPF) ifaceName(ifindex int) string {
	for _, i := range o.ifaces {
		if i.ifc != nil && i.ifc.Index == ifindex {
			return i.ifc.Name
		}
	}
	return ""
}

func (o *OSPF6) ifaceName(ifindex int) string {
	for _, i := range o.ifaces {
		if i.ifc.Index == ifindex {
			return i.ifc.Name
		}
	}
	return ""
}
