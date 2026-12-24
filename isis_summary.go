package main

// IS-IS summaries (IOS syntax):
//
//	router isis
//	 summary-address 10.1.0.0 255.255.0.0 [level-1|level-1-2|level-2] [metric N]
//	 address-family ipv6
//	  summary-prefix 2001:db8:1::/48 [level-1|level-1-2|level-2] [metric N]
//
// This router's LSP of the level (Level 2 without a word) then has the summary instead of
// the prefixes inside it, whatever they come from: Level-1 routes, redistribution, its own
// interfaces. It is there only while one of them is, with the lowest metric among them, or
// the one configured. A Null0 route for the summary keeps traffic for a missing part of it
// from following a less specific route back.

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

type ISISSummary struct {
	Prefix string `json:"prefix"`
	Level  string `json:"level,omitempty"` // level-1, level-1-2, or "" for level-2
	Metric int    `json:"metric,omitempty"`
}

func (x ISISSummary) mask() uint8 {
	if x.Level == "" {
		return 2
	}
	return isisLevelMask(x.Level)
}

func (i *ISISConfig) validateSummaries() error {
	seen := map[string]bool{}
	for _, x := range i.Summaries {
		p, err := netip.ParsePrefix(x.Prefix)
		if err != nil || p != p.Masked() || p.Bits() == 0 {
			return fmt.Errorf("isis summary %q: want a prefix without host bits", x.Prefix)
		}
		if x.mask() == 0 {
			return fmt.Errorf("isis summary %s: unknown level %q", x.Prefix, x.Level)
		}
		if x.Metric < 0 || x.Metric > 16777214 {
			return fmt.Errorf("isis summary %s: metric 1-16777214", x.Prefix)
		}
		if seen[x.Prefix] {
			return fmt.Errorf("isis summary %s is there twice", x.Prefix)
		}
		seen[x.Prefix] = true
	}
	return nil
}

// summarize replaces what the summaries of a level cover in r, the prefixes of its LSP.
func (s *ISIS) summarize(level int, r map[netip.Prefix]reachInfo) {
	active := map[netip.Prefix]bool{}
	for _, x := range s.cfg.Summaries {
		sum, err := netip.ParsePrefix(x.Prefix)
		if err != nil || x.mask()&(1<<(level-1)) == 0 {
			continue
		}
		var got reachInfo
		any := false
		for p, ri := range r {
			if p.Bits() < sum.Bits() || !sum.Contains(p.Addr()) {
				continue
			}
			if !any || ri.metric < got.metric {
				got.metric = ri.metric
			}
			got.down = ri.down && (got.down || !any) // one route from this level is enough
			any = true
			delete(r, p)
		}
		if any {
			if x.Metric > 0 {
				got.metric = uint32(x.Metric)
			}
			r[sum], active[sum] = got, true
		}
	}
	if !maps.Equal(active, s.sums[level]) {
		s.sums[level] = active
		s.lv[level].spfDirty = true // the discard routes follow
	}
}

// summaryDiscards adds the Null0 routes; a route for the same prefix stays.
func (s *ISIS) summaryDiscards(routes map[netip.Prefix]*Route) {
	for _, sums := range s.sums {
		for p := range sums {
			if routes[p] == nil {
				routes[p] = &Route{Prefix: p, Proto: "isis", Type: "blackhole", Distance: s.distance(p)}
			}
		}
	}
}

// distance is the administrative distance of the route to p ("distance N").
func (s *ISIS) distance(p netip.Prefix) uint8 {
	d := s.cfg.Distance
	if p.Addr().Is6() {
		d = s.cfg.Distance6
	}
	if d == 0 {
		return distISIS
	}
	return uint8(d)
}

func isisSummaryNodes(word, help string, v6 bool) *cliNode {
	set := func(b *iosB, t []string) error {
		p, rest, err := prefixArgs(t[1:])
		if err != nil {
			return err
		}
		if p.Addr().Is6() != v6 || p.Bits() == 0 {
			return fmt.Errorf("%s: %s is not a prefix it can summarize", word, p)
		}
		x := ISISSummary{Prefix: p.String()}
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "metric":
				i++
				x.Metric = atoi(rest[i])
			case "level-2":
			default:
				x.Level = rest[i]
			}
		}
		is := b.isis()
		if i := slices.IndexFunc(is.Summaries, func(o ISISSummary) bool { return o.Prefix == x.Prefix }); i >= 0 {
			is.Summaries[i] = x
			return nil
		}
		is.Summaries = append(is.Summaries, x)
		return nil
	}
	opts := func(k int) []*cliNode {
		metric := func() *cliNode {
			return kw("metric", "Metric of the summary (default: the lowest of the routes in it)",
				param("<1-16777214>", "Metric").set(set).many().key(k))
		}
		out := []*cliNode{metric()}
		for _, l := range isisLevelWords {
			out = append(out, kw(l, "Into "+l, metric()).set(set).many().key(k))
		}
		return out
	}
	if v6 {
		return kw(word, help, param("X:X::X/M", "Summary prefix", opts(2)...).set(set).many().key(2))
	}
	return kw(word, help,
		param("A.B.C.D/M", "Summary prefix", opts(2)...).set(set).many().key(2),
		param("A.B.C.D", "Summary address", param("A.B.C.D", "Summary mask", opts(3)...).set(set).many().key(3)))
}

func isisSummaryLine(x ISISSummary) string {
	p := netip.MustParsePrefix(x.Prefix)
	l := "summary-prefix " + x.Prefix
	if p.Addr().Is4() {
		l = fmt.Sprintf("summary-address %s %s", p.Addr(), maskString(p.Bits()))
	}
	if x.Level != "" {
		l += " " + x.Level
	}
	if x.Metric != 0 {
		l += fmt.Sprintf(" metric %d", x.Metric)
	}
	return l
}
