package main

// Neighbor filters per address family: "neighbor X prefix-list|route-map|filter-list
// NAME in|out" inside "address-family ..." apply to that family only, as on IOS and
// FRR (docs/routing.md, "Policy per address family").
//
//   - Under router bgp (no address family) the six filters are stored on the neighbor
//     itself (RouteMapIn ... FilterListOut) and apply to every family, as they always
//     have. Configurations saved by older releases wrote every filter there, so they
//     keep their meaning without any conversion.
//   - Inside an address family they are stored in NeighborConfig.AFPolicy, keyed by the
//     family's configuration name (afConfName), and override the neighbor-level value
//     of the same filter for that family only. Before this, the last line won for every
//     family: an IPv6-only prefix-list given in address-family ipv6 also denied every
//     IPv4 route.
//   - Precedence for one filter of one family: the neighbor's own per-family value, the
//     neighbor's own value for all families, the peer group's per-family value, the
//     peer group's value for all families, then a peer-policy template's value.
//   - A VRF neighbor has no place outside its "address-family ipv4|ipv6 vrf NAME"
//     blocks, so settleAFPolicy keeps its filters in one canonical form: a filter that
//     is the same in every block the neighbor is written in is kept on the neighbor,
//     one that differs only per family. That keeps parseIOS(renderIOS(c)) == c.

import (
	"fmt"
	"slices"
)

// NeighborAFPolicy is the set of filters a neighbor has in one address family (or,
// through levelPolicy, in all of them). An empty field means "not set here".
type NeighborAFPolicy struct {
	RouteMapIn    string `json:"route_map_in,omitempty"`
	RouteMapOut   string `json:"route_map_out,omitempty"`
	PrefixListIn  string `json:"prefix_list_in,omitempty"`
	PrefixListOut string `json:"prefix_list_out,omitempty"`
	FilterListIn  string `json:"filter_list_in,omitempty"`
	FilterListOut string `json:"filter_list_out,omitempty"`
}

// fields returns pointers to the six filters, in the order they are rendered.
func (p *NeighborAFPolicy) fields() []*string {
	return []*string{&p.PrefixListIn, &p.PrefixListOut, &p.FilterListIn, &p.FilterListOut, &p.RouteMapIn, &p.RouteMapOut}
}

// afPolicyWords names the fields() in IOS terms: command and direction.
var afPolicyWords = [][2]string{{"prefix-list", "in"}, {"prefix-list", "out"}, {"filter-list", "in"}, {"filter-list", "out"}, {"route-map", "in"}, {"route-map", "out"}}

// pickAFPolicy returns the field a "WORD in|out" command sets.
func pickAFPolicy(p *NeighborAFPolicy, word string, in bool) *string {
	dir := "out"
	if in {
		dir = "in"
	}
	for i, w := range afPolicyWords {
		if w[0] == word && w[1] == dir {
			return p.fields()[i]
		}
	}
	return nil
}

func (p NeighborAFPolicy) empty() bool { return p == NeighborAFPolicy{} }

// levelPolicy is the neighbor's filters for every family.
func (n *NeighborConfig) levelPolicy() NeighborAFPolicy {
	return NeighborAFPolicy{RouteMapIn: n.RouteMapIn, RouteMapOut: n.RouteMapOut, PrefixListIn: n.PrefixListIn,
		PrefixListOut: n.PrefixListOut, FilterListIn: n.FilterListIn, FilterListOut: n.FilterListOut}
}

func (n *NeighborConfig) setLevelPolicy(p NeighborAFPolicy) {
	n.RouteMapIn, n.RouteMapOut, n.PrefixListIn, n.PrefixListOut = p.RouteMapIn, p.RouteMapOut, p.PrefixListIn, p.PrefixListOut
	n.FilterListIn, n.FilterListOut = p.FilterListIn, p.FilterListOut
}

// setPolicy changes one filter: for every family when fam is "", else for fam only.
func (n *NeighborConfig) setPolicy(fam string, change func(p *NeighborAFPolicy)) {
	if fam == "" {
		p := n.levelPolicy()
		change(&p)
		n.setLevelPolicy(p)
		return
	}
	fam = canonFamily(fam)
	m := make(map[string]NeighborAFPolicy, len(n.AFPolicy)+1)
	for k, v := range n.AFPolicy { // a copy: NeighborConfig values share their maps
		m[k] = v
	}
	p := m[fam]
	change(&p)
	if p.empty() {
		delete(m, fam)
	} else {
		m[fam] = p
	}
	n.AFPolicy = m
	if len(m) == 0 {
		n.AFPolicy = nil
	}
}

// familyPolicy is the filters that apply to routes of the wire family f: the
// per-family value where one is set, the neighbor-level one otherwise. Labeled
// unicast is configured (and filtered) under its unicast family.
func (n *NeighborConfig) familyPolicy(f afiSafi) NeighborAFPolicy {
	p := n.levelPolicy()
	fp, ok := n.AFPolicy[afConfName[f.ribFamily()]]
	if !ok {
		return p
	}
	dst, src := p.fields(), fp.fields()
	for i := range dst {
		if *src[i] != "" {
			*dst[i] = *src[i]
		}
	}
	return p
}

// mergeAFPolicy returns n's per-family filters with the group's added where n sets
// that filter neither for the family nor for all families (the neighbor's own
// setting wins over anything from its group).
func mergeAFPolicy(n, g NeighborConfig) map[string]NeighborAFPolicy {
	if len(g.AFPolicy) == 0 {
		return n.AFPolicy
	}
	out := make(map[string]NeighborAFPolicy, len(n.AFPolicy)+len(g.AFPolicy))
	for k, v := range n.AFPolicy {
		out[k] = v
	}
	own := n.levelPolicy()
	for fam, gp := range g.AFPolicy {
		p := out[fam]
		dst, src, lvl := p.fields(), gp.fields(), own.fields()
		for i := range dst {
			if *dst[i] == "" && *lvl[i] == "" {
				*dst[i] = *src[i]
			}
		}
		if !p.empty() {
			out[fam] = p
		}
	}
	return out
}

// afPolicyName is one filter a neighbor names: fam is "" for all families.
type afPolicyName struct{ fam, dir, name string }

// policyNames returns every filter of one kind (prefix-list, filter-list or
// route-map) a neighbor names, for all families and per family.
func (n *NeighborConfig) policyNames(word string) []afPolicyName {
	var out []afPolicyName
	add := func(fam string, p NeighborAFPolicy) {
		for _, dir := range []string{"in", "out"} {
			if v := *pickAFPolicy(&p, word, dir == "in"); v != "" {
				out = append(out, afPolicyName{fam, dir, v})
			}
		}
	}
	add("", n.levelPolicy())
	for _, fam := range afOrder {
		if p, ok := n.AFPolicy[fam]; ok {
			add(fam, p)
		}
	}
	return out
}

// renderAFPolicy returns the per-family filter lines of a neighbor or group for an
// address-family block.
func renderAFPolicy(name string, p NeighborAFPolicy) []string {
	var lines []string
	for i, f := range p.fields() {
		if *f != "" {
			lines = append(lines, fmt.Sprintf("neighbor %s %s %s %s", name, afPolicyWords[i][0], *f, afPolicyWords[i][1]))
		}
	}
	return lines
}

// vrfBlockFamilies is the address-family blocks a VRF neighbor is written in
// (renderVRFBGP): those it is active in, and those it is deactivated in.
func vrfBlockFamilies(n NeighborConfig) []string {
	var out []string
	for _, fam := range []string{"ipv4", "ipv6"} {
		if hasFamily(vrfFamilies(n), fam) || hasFamily(n.Deactivated, fam) {
			out = append(out, fam)
		}
	}
	return out
}

// settleAFPolicy checks the per-family filters and brings them into their canonical
// form: family names canonical, empty entries dropped, and VRF neighbors as the
// package comment describes.
func (c *Config) settleAFPolicy() error {
	canon := func(where string, n *NeighborConfig, vrf bool) error {
		if len(n.AFPolicy) == 0 {
			n.AFPolicy = nil
			return nil
		}
		m := map[string]NeighborAFPolicy{}
		for k, p := range n.AFPolicy {
			fam := canonFamily(k)
			if _, err := parseFamily(fam); err != nil || !slices.Contains(afOrder, fam) {
				return fmt.Errorf("%s: af_policy: unknown address family %q", where, k)
			}
			if vrf && fam != "ipv4" && fam != "ipv6" {
				return fmt.Errorf("%s: af_policy: a VRF neighbor has ipv4 and ipv6 only, not %q", where, k)
			}
			if _, dup := m[fam]; dup {
				return fmt.Errorf("%s: af_policy: address family %q given twice", where, fam)
			}
			if !p.empty() {
				m[fam] = p
			}
		}
		n.AFPolicy = m
		if vrf {
			af, lvl := canonVRFPolicy(*n), vrfLevelPolicy(*n)
			n.AFPolicy = af
			n.setLevelPolicy(lvl)
		}
		if len(n.AFPolicy) == 0 {
			n.AFPolicy = nil
		}
		return nil
	}
	if bg := c.BGP; bg != nil {
		for i := range bg.Neighbors {
			if err := canon("neighbor "+bg.Neighbors[i].Address, &bg.Neighbors[i], false); err != nil {
				return err
			}
		}
		for name, g := range bg.PeerGroups {
			if err := canon("peer-group "+name, &g, false); err != nil {
				return err
			}
			bg.PeerGroups[name] = g
		}
	}
	for vi := range c.VRFs {
		vb := c.VRFs[vi].BGP
		if vb == nil {
			continue
		}
		for i := range vb.Neighbors {
			if err := canon("vrf "+c.VRFs[vi].Name+" neighbor "+vb.Neighbors[i].Address, &vb.Neighbors[i], true); err != nil {
				return err
			}
		}
		for name, g := range vb.PeerGroups { // bgp_vrfgroup.go: per family, so that none leaks to a member's other family
			if err := canon("vrf "+c.VRFs[vi].Name+" peer-group "+name, &g, true); err != nil {
				return err
			}
			for _, fam := range vrfBlockFamilies(g) {
				f, _ := parseFamily(fam)
				eff := g.familyPolicy(f)
				g.setPolicy(fam, func(p *NeighborAFPolicy) { *p = eff })
			}
			g.setLevelPolicy(NeighborAFPolicy{})
			vb.PeerGroups[name] = g
		}
	}
	return nil
}

// vrfLevelPolicy and canonVRFPolicy split a VRF neighbor's effective filters per
// block family: a filter with one value in every block is kept on the neighbor, the
// others per family. A neighbor written in no block keeps what it has.
func vrfLevelPolicy(n NeighborConfig) NeighborAFPolicy {
	fams := vrfBlockFamilies(n)
	if len(fams) == 0 {
		return n.levelPolicy()
	}
	var out NeighborAFPolicy
	dst := out.fields()
	for i := range dst {
		if v, same := vrfSame(n, fams, i); same {
			*dst[i] = v
		}
	}
	return out
}

func canonVRFPolicy(n NeighborConfig) map[string]NeighborAFPolicy {
	fams := vrfBlockFamilies(n)
	if len(fams) == 0 {
		return n.AFPolicy
	}
	out := map[string]NeighborAFPolicy{}
	for _, fam := range fams {
		f, _ := parseFamily(fam)
		eff := n.familyPolicy(f)
		var p NeighborAFPolicy
		dst, src := p.fields(), eff.fields()
		for i := range dst {
			if _, same := vrfSame(n, fams, i); !same {
				*dst[i] = *src[i]
			}
		}
		if !p.empty() {
			out[fam] = p
		}
	}
	return out
}

// vrfSame reports whether filter i has one value in every family of fams.
func vrfSame(n NeighborConfig, fams []string, i int) (string, bool) {
	var v string
	for k, fam := range fams {
		f, _ := parseFamily(fam)
		p := n.familyPolicy(f)
		x := *p.fields()[i]
		if k > 0 && x != v {
			return "", false
		}
		v = x
	}
	return v, true
}

// checkNeighborFilters checks that every route-map and prefix-list a neighbor or
// group names, for all families and per family, is defined (validatePolicy).
func checkNeighborFilters(where string, n NeighborConfig, rm, pl func(where, name string) error) error {
	check := func(w string, p NeighborAFPolicy) error {
		for _, err := range []error{rm(w, p.RouteMapIn), rm(w, p.RouteMapOut), pl(w, p.PrefixListIn), pl(w, p.PrefixListOut)} {
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(where, n.levelPolicy()); err != nil {
		return err
	}
	for _, fam := range afOrder {
		if p, ok := n.AFPolicy[fam]; ok {
			if err := check(where+" address-family "+fam, p); err != nil {
				return err
			}
		}
	}
	return nil
}
