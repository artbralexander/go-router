package main

// IS-IS redistribution per level and filtered route leaking (IOS syntax):
//
//	router isis
//	 redistribute static level-1|level-2|level-1-2 [metric N] [route-map NAME]
//	 redistribute isis [ip] level-2 into level-1 [route-map NAME]
//
// Without a level a redistributed protocol goes into Level 2 when the router runs
// Level 2, else into Level 1, as before. With one, its prefixes go into exactly the
// levels named; a level the router does not run is rejected by validation.
//
// Leaking Level-2 routes into Level 1 (RFC 5302 up/down bit set) leaks every
// Level-2 route without a route-map, as before. With one, only the routes it
// permits are leaked; "set metric" changes the metric the Level-1 LSP carries.
// The route-map sees the prefix (match ip/ipv6 address prefix-list), the metric
// (match metric), and source protocol "isis".

import (
	"fmt"
	"net/netip"
	"slices"
)

var isisLevelWords = []string{"level-1", "level-2", "level-1-2"}

// isisLevelMask is the set of levels a level word names (bit 0: L1, bit 1: L2).
func isisLevelMask(l string) uint8 {
	switch l {
	case "level-1":
		return 1
	case "level-2":
		return 2
	case "level-1-2":
		return 3
	}
	return 0
}

// isisRunMask is the set of levels the configuration runs.
func isisRunMask(isType string) uint8 {
	switch isType {
	case "level-1":
		return 1
	case "level-1-2":
		return 3
	}
	return 2
}

// validateISISLevels checks redistribute levels and the leak route-map.
func (c *Config) validateISISLevels() error {
	is := c.ISIS
	if is == nil {
		return nil
	}
	run := isisRunMask(is.IsType)
	for _, p := range sortedKeys(is.RedistLevels) {
		l := is.RedistLevels[p]
		m := isisLevelMask(l)
		switch {
		case !slices.Contains(is.Redistribute, p):
			return fmt.Errorf("isis: redistribute %s %s: the protocol is not redistributed", p, l)
		case m == 0:
			return fmt.Errorf("isis: redistribute %s: the level must be level-1, level-2 or level-1-2", p)
		case m&run != m:
			return fmt.Errorf("isis: redistribute %s %s: the router does not run that level (is-type %s)", p, l, orStr(is.IsType, "level-2-only"))
		}
	}
	if rm := is.LeakRouteMap; rm != "" {
		if !is.LeakL2L1 {
			return fmt.Errorf("isis: a leak route-map needs redistribute isis level-2 into level-1")
		}
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("isis: redistribute isis level-2 into level-1: route-map %q is not defined", rm)
		}
	}
	return nil
}

// isisRedistLine renders one redistribute line with its level.
func isisRedistLine(is *ISISConfig, proto string) string {
	o := is.RedistOptions[proto]
	l := "redistribute " + proto
	if lv := is.RedistLevels[proto]; lv != "" {
		l += " " + lv
	}
	return l + renderIGPOptionWords(o.Metric, o.MetricType, o.RouteMap)
}

// isisLeakLine renders the L2-into-L1 leak line.
func isisLeakLine(is *ISISConfig) string {
	if is.LeakRouteMap != "" {
		return "redistribute isis level-2 into level-1 route-map " + is.LeakRouteMap
	}
	return "redistribute isis level-2 into level-1"
}

// stripISISLevel removes a level word from redistribute options.
func stripISISLevel(t []string) ([]string, string) {
	var out []string
	lv := ""
	for _, w := range t {
		if slices.Contains(isisLevelWords, w) && lv == "" {
			lv = w
			continue
		}
		out = append(out, w)
	}
	return out, lv
}

// isisLevelGrammar adds the level words to "redistribute PROTO" and the route-map
// to "redistribute isis [ip] level-2 into level-1". Called after isisRedistGrammar.
func isisLevelGrammar(g map[string]*cliNode) {
	red := childNamed(g[modeISIS], "redistribute")
	if red == nil {
		return
	}
	for _, p := range red.children {
		if p.word == "isis" {
			addISISLeakGrammar(p)
			continue
		}
		apply := p.apply
		proto := p.word
		f := func(b *iosB, t []string) error {
			rest, lv := stripISISLevel(t[2:])
			if err := apply(b, append(slices.Clone(t[:2]), rest...)); err != nil {
				return err
			}
			is := b.isis()
			if lv == "" {
				delete(is.RedistLevels, proto)
				return nil
			}
			if is.RedistLevels == nil {
				is.RedistLevels = map[string]string{}
			}
			is.RedistLevels[proto] = lv
			return nil
		}
		opts := slices.Clone(p.children)
		for _, w := range isisLevelWords {
			help := map[string]string{"level-1": "IS-IS level-1 routes only", "level-2": "IS-IS level-2 routes only", "level-1-2": "IS-IS level-1 and level-2 routes"}[w]
			p.children = append(p.children, kw(w, help, opts...).set(apply).key(2))
		}
		// every node of the line applies it through f
		seen := map[*cliNode]bool{}
		var walk func(n *cliNode)
		walk = func(n *cliNode) {
			if seen[n] {
				return
			}
			seen[n] = true
			if n.apply != nil {
				n.set(f)
			}
			for _, c := range n.children {
				walk(c)
			}
		}
		walk(p)
	}
}

func addISISLeakGrammar(isisNode *cliNode) {
	leaf := childNamed(childNamed(childNamed(isisNode, "level-2"), "into"), "level-1")
	if leaf == nil {
		return
	}
	plain := leaf.apply
	leaf.set(func(b *iosB, t []string) error {
		if err := plain(b, t); err != nil {
			return err
		}
		if t[0] == "no" {
			b.isis().LeakRouteMap = ""
			return nil
		}
		b.isis().LeakRouteMap = ""
		if i := slices.Index(t, "route-map"); i >= 0 && i+1 < len(t) {
			b.isis().LeakRouteMap = t[i+1]
		}
		return nil
	})
	leaf.children = append(leaf.children, kw("route-map", "Route-map to filter the leaked routes",
		param("WORD", "Route-map name").set(leaf.apply)))
	// IOS: "redistribute isis ip level-2 into level-1"
	isisNode.children = append(isisNode.children, kw("ip", "IPv4 and IPv6 routes", childNamed(isisNode, "level-2")))
}

// isisLeakPermits applies the leak route-map to a Level-2 route; it returns the
// metric to advertise into Level 1.
func (s *ISIS) isisLeakPermits(p netip.Prefix, metric uint32) (uint32, bool) {
	rm := s.cfg.LeakRouteMap
	if rm == "" {
		return metric, true
	}
	if s.pol == nil {
		return 0, false
	}
	r := &polRoute{n: prefixNLRI(p), a: &pathAttrs{Origin: originIncomplete, MED: metric, HasMED: true}, proto: "isis"}
	if !s.pol.Apply(rm, r) {
		return 0, false
	}
	return min(r.a.MED, isisRedistMaxMetric), true
}

// redistMaskFor is the set of levels a redistributed prefix goes into.
func (s *ISIS) redistMaskFor(p netip.Prefix) uint8 {
	if m, ok := s.redistLv[p]; ok && m != 0 {
		return m
	}
	return 1 << (s.redistLevel() - 1)
}

// computeRedistLevels works out, for each redistributed prefix, the levels its
// protocols name. Caller holds s.mu.
func (s *ISIS) computeRedistLevels() map[netip.Prefix]uint8 {
	if len(s.cfg.RedistLevels) == 0 {
		return nil
	}
	out := map[netip.Prefix]uint8{}
	for _, proto := range s.cfg.Redistribute {
		m := isisLevelMask(s.cfg.RedistLevels[proto])
		if m == 0 {
			m = 1 << (s.redistLevel() - 1)
		}
		for p := range s.mrib.RedistSet("isis", []string{proto}) {
			out[p] |= m
		}
	}
	return out
}
