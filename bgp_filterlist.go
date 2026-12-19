package main

// BGP neighbor filter-lists and the policy filters of "show ip bgp".
//
//	neighbor X filter-list NAME in|out   (IOS: an AS-path access list per neighbor)
//	show ip bgp [FAMILY] filter-list NAME
//	show ip bgp [FAMILY] prefix-list NAME
//	show ip bgp [FAMILY] route-map NAME
//
// A filter-list names a "bgp as-path access-list" (ios_policy.go). Inbound it is
// applied after the prefix-list and before the route-map, outbound likewise, as on
// IOS. A list that permits nothing (no permit entry matches) denies the route; an
// undefined list is rejected by validation.

import (
	"fmt"
	"net/url"
	"sort"
)

// filterListNode is the "filter-list NAME in|out" neighbor command; dir builds the
// in/out keywords (addBGPPolicyGrammar).
func filterListNode(dir func(set func(n *NeighborConfig, in bool, name string)) []*cliNode) *cliNode {
	return kw("filter-list", "Establish BGP filters",
		param("WORD", "AS path access-list name", dir(func(n *NeighborConfig, in bool, name string) {
			if in {
				n.FilterListIn = name
			} else {
				n.FilterListOut = name
			}
		})...))
}

// renderFilterLists writes a neighbor's filter-list lines.
func renderFilterLists(w func(depth int, f string, a ...any), n NeighborConfig) {
	if n.FilterListIn != "" {
		w(1, "neighbor %s filter-list %s in", n.Address, n.FilterListIn)
	}
	if n.FilterListOut != "" {
		w(1, "neighbor %s filter-list %s out", n.Address, n.FilterListOut)
	}
}

// validateFilterLists checks that every filter-list names a defined as-path list.
func (c *Config) validateFilterLists(p *routePolicy) error {
	check := func(where string, n NeighborConfig) error {
		for _, name := range []string{n.FilterListIn, n.FilterListOut} {
			if _, ok := p.ap[name]; name != "" && !ok {
				return fmt.Errorf("%s: filter-list: as-path access-list %q is not defined", where, name)
			}
		}
		return nil
	}
	for _, v := range c.VRFs {
		if v.BGP == nil {
			continue
		}
		for _, n := range v.BGP.Neighbors {
			if err := check("vrf "+v.Name+" neighbor "+n.Address, n); err != nil {
				return err
			}
		}
	}
	if c.BGP == nil {
		return nil
	}
	for name, g := range c.BGP.PeerGroups {
		if err := check("peer-group "+name, g); err != nil {
			return err
		}
	}
	for _, n := range c.BGP.Neighbors {
		if err := check("neighbor "+n.Address, n); err != nil {
			return err
		}
	}
	return nil
}

// filterListPermits applies an as-path access list as a neighbor filter-list:
// "" permits everything.
func (p *routePolicy) filterListPermits(name string, a *pathAttrs) bool {
	return name == "" || p.asPathMatch(name, a)
}

// ribFiltered is the BGP table reduced to the paths a policy object permits:
// q has one of filter_list, prefix_list or route_map. A route-map's set actions
// are applied to the paths shown, as FRR does.
func (b *BGP) ribFiltered(q url.Values) ([]BGPRouteStatus, error) {
	fl, pl, rm := q.Get("filter_list"), q.Get("prefix_list"), q.Get("route_map")
	b.mu.Lock()
	defer b.mu.Unlock()
	pol := b.pol
	switch {
	case pol == nil:
		return nil, fmt.Errorf("no routing policy")
	case fl != "":
		if _, ok := pol.ap[fl]; !ok {
			return nil, fmt.Errorf("as-path access-list %s is not defined", fl)
		}
	case pl != "":
		_, a := pol.pl[pl]
		_, b6 := pol.pl6[pl]
		if !a && !b6 {
			return nil, fmt.Errorf("prefix-list %s is not defined", pl)
		}
	case rm != "":
		if _, ok := pol.rm[rm]; !ok {
			return nil, fmt.Errorf("route-map %s is not defined", rm)
		}
	default:
		return nil, fmt.Errorf("give filter_list, prefix_list or route_map")
	}
	out := []BGPRouteStatus{}
	for _, n := range sortedNLRIs(b.dests) {
		d := b.dests[n]
		for _, x := range d.paths {
			y := x
			switch {
			case fl != "":
				if !pol.asPathMatch(fl, x.Attrs) {
					continue
				}
			case pl != "":
				if !n.Fam.isPrefix() || !pol.PrefixListPermits(pl, n.Prefix) {
					continue
				}
			default:
				r := &polRoute{n: n, a: x.Attrs.clone(), weight: x.weight}
				if x.src != nil {
					r.peer = x.src.peer.addr
				}
				if !pol.Apply(rm, r) {
					continue
				}
				c := *x
				c.Attrs, c.weight = r.a, r.weight
				y = &c
			}
			out = append(out, routeStatus(n, y, x == d.best))
		}
	}
	return out, nil
}

// sortedNLRIs lists the destinations in table order.
func sortedNLRIs(m map[nlri]*bgpDest) []nlri {
	ns := make([]nlri, 0, len(m))
	for n := range m {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return nlriLess(ns[i], ns[j]) })
	return ns
}

// bgpPolicyShowFilters are "show ip bgp ... filter-list|prefix-list|route-map NAME".
func bgpPolicyShowFilters(fam string) []*cliNode {
	f := func(word, help, key string) *cliNode {
		return kw(word, help, param("WORD", "Name of the list or map").do(func(c *cliCtx, a []string) error {
			var rib []BGPRouteStatus
			if err := c.get("/api/bgp/rib/filtered?"+url.Values{key: {a[0]}}.Encode(), &rib); err != nil {
				return err
			}
			var keep []BGPRouteStatus
			for _, r := range rib {
				if r.Family == fam {
					keep = append(keep, r)
				}
			}
			return c.showBGPTable(fam, "", keep)
		}))
	}
	out := []*cliNode{
		f("filter-list", "Display routes conforming to the filter-list", "filter_list"),
		f("prefix-list", "Display routes conforming to the prefix-list", "prefix_list"),
		f("route-map", "Display routes matching the route-map (with its set actions applied)", "route_map"),
	}
	if fam == "ipv4-unicast" {
		out = append(out, rpkiShowNode())        // bgp_rpki_multi.go
		out = append(out, bgpTemplateShowNode()) // bgp_template.go
	}
	return out
}
