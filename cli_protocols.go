package main

// Show commands of the protocols area: BGP table filters.
//
//	show ip bgp [ipv4 unicast|ipv6 unicast|...] regexp LINE
//	show ip bgp ... community COMMUNITY...
//	show ip bgp ... PREFIX longer-prefixes

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// showBGPWhere shows the BGP table of fam, keeping the paths keep accepts.
func (c *cliCtx) showBGPWhere(fam string, keep func(BGPRouteStatus) bool) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	rib = slices.DeleteFunc(rib, func(r BGPRouteStatus) bool { return r.Family != fam || !keep(r) })
	return c.showBGPTable(fam, "", rib, false)
}

func bgpShowFilters(fam string) []*cliNode {
	return append([]*cliNode{
		kw("regexp", "Display routes matching the AS path regular expression",
			param("LINE", "A regular-expression (1234567890_^|[,{}() ]$*+.?-\\) to match the BGP AS paths").do(func(c *cliCtx, a []string) error {
				re, err := asPathRegexp(a[0])
				if err != nil {
					fmt.Fprintf(c.out, "%% Invalid regular expression: %v\n", err)
					return nil
				}
				return c.showBGPWhere(fam, func(r BGPRouteStatus) bool { return re.MatchString(r.ASPath) })
			})),
		kw("community", "Display routes matching the communities",
			param("LINE", "Communities: AA:NN, AA:BB:CC (large) or a well-known name, all must match").do(func(c *cliCtx, a []string) error {
				want, err := bgpCommunityFilter(a[0])
				if err != nil {
					fmt.Fprintf(c.out, "%% %v\n", err)
					return nil
				}
				return c.showBGPWhere(fam, want)
			})),
	}, bgpPolicyShowFilters(fam)...) // bgp_filterlist.go
}

// bgpCommunityFilter accepts paths carrying every community in line.
func bgpCommunityFilter(line string) (func(BGPRouteStatus) bool, error) {
	var std []string
	var large []string
	for _, w := range strings.Fields(line) {
		if strings.Count(w, ":") == 2 {
			x, err := parseLargeCommunity(w)
			if err != nil {
				return nil, err
			}
			large = append(large, x.String())
			continue
		}
		v, err := parseCommunity(w)
		if err != nil {
			return nil, err
		}
		std = append(std, communityString(v))
	}
	if len(std)+len(large) == 0 {
		return nil, fmt.Errorf("no community given")
	}
	return func(r BGPRouteStatus) bool {
		have, haveL := strings.Fields(r.Comm), strings.Fields(r.LargeComm)
		for _, s := range std {
			if !slices.Contains(have, s) {
				return false
			}
		}
		for _, s := range large {
			if !slices.Contains(haveL, s) {
				return false
			}
		}
		return true
	}, nil
}

func bgpLongerPrefixes(fam string) *cliNode {
	return kw("longer-prefixes", "Display the prefix and the more specific routes it covers").do(func(c *cliCtx, a []string) error {
		p, err := netip.ParsePrefix(a[0])
		if err != nil {
			fmt.Fprintf(c.out, "%% Bad prefix %s\n", a[0])
			return nil
		}
		p = p.Masked()
		return c.showBGPWhere(fam, func(r BGPRouteStatus) bool {
			q, err := netip.ParsePrefix(r.Prefix)
			return err == nil && q.Bits() >= p.Bits() && p.Contains(q.Addr())
		})
	})
}
