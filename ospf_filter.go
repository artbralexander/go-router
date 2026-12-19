package main

import (
	"fmt"
	"net/netip"
	"strconv"
)

// "area ID filter-list prefix NAME in|out" (OSPFv2, IOS and FRR): an area border
// router filters the type 3 summary LSAs it originates. "in" filters what it
// advertises into the area, "out" what it advertises out of it (summaries of the
// area's own routes, ranges included, into the other areas). The prefix list sees
// the summarized prefix and must exist; a prefix it does not permit is not
// advertised (implicit deny). The default route of a stub area is not filtered. Changing a filter re-originates the summaries in place.

// ospfAreaFilters is the filter state of one area (ospfArea.filter).
type ospfAreaFilters struct{ in, out string }

// ospfSummaryAllowed reports whether a summary of p, from area src into area dst,
// passes the filters. Caller holds o.mu.
func (o *OSPF) ospfSummaryAllowed(p netip.Prefix, src, dst *ospfArea) bool {
	pol := o.qol.pol
	if dst != nil && dst.filter.in != "" && (pol == nil || !pol.PrefixListPermits(dst.filter.in, p)) {
		return false
	}
	if src != nil && src.filter.out != "" && (pol == nil || !pol.PrefixListPermits(src.filter.out, p)) {
		return false
	}
	return true
}

// ospfApplyFilters copies the configured filters to the running areas. Caller holds o.mu.
func (o *OSPF) ospfApplyFilters(cfg *OSPFConfig) {
	for _, a := range o.areas {
		a.filter = ospfAreaFilters{}
	}
	for _, ac := range cfg.Areas {
		if id, err := netip.ParseAddr(ac.ID); err == nil && (ac.FilterIn != "" || ac.FilterOut != "") {
			o.areaFor(addrToU32(id)).filter = ospfAreaFilters{in: ac.FilterIn, out: ac.FilterOut}
		}
	}
}

// ospfAreasFixed is the area configuration without the filters (they change in place).
func ospfAreasFixed(as []OSPFAreaConf) []OSPFAreaConf {
	// An entry that only carried filters is a plain area: adding the first filter
	// to an area must not look like a new area setting.
	var out []OSPFAreaConf
	for _, a := range as {
		a.FilterIn, a.FilterOut = "", ""
		if jsonEqual(a, OSPFAreaConf{ID: a.ID}) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// ospfFilterLists lists the prefix lists the filters use.
func ospfFilterLists(c *OSPFConfig) []string {
	var out []string
	for _, a := range c.Areas {
		for _, n := range []string{a.FilterIn, a.FilterOut} {
			if n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func validateOSPFFilters(c *Config) error {
	if c.OSPF == nil {
		return nil
	}
	for _, a := range c.OSPF.Areas {
		for _, n := range []string{a.FilterIn, a.FilterOut} {
			if n != "" && (c.Policy == nil || c.Policy.PrefixLists[n] == nil) {
				return fmt.Errorf("ospf: area %s filter-list: prefix-list %q is not defined", a.ID, n)
			}
		}
	}
	return nil
}

// ospfFilterLines renders the filter-list lines of an area.
func ospfFilterLines(a OSPFAreaConf) []string {
	var out []string
	if a.FilterIn != "" {
		out = append(out, "area "+a.ID+" filter-list prefix "+a.FilterIn+" in")
	}
	if a.FilterOut != "" {
		out = append(out, "area "+a.ID+" filter-list prefix "+a.FilterOut+" out")
	}
	return out
}

// ospfFilterGrammar adds "filter-list prefix NAME in|out" to "area ID" in router ospf.
func ospfFilterGrammar(g map[string]*cliNode) {
	area := childNamed(g[modeOSPF], "area")
	if area == nil {
		return
	}
	f := func(b *iosB, t []string) error {
		id := t[1]
		if v, err := strconv.ParseUint(id, 10, 32); err == nil {
			id = u32ToAddr(uint32(v)).String()
		}
		o := b.ospf()
		i := 0
		for i = range o.Areas {
			if o.Areas[i].ID == id {
				break
			}
		}
		if len(o.Areas) == 0 || o.Areas[i].ID != id {
			o.Areas = append(o.Areas, OSPFAreaConf{ID: id})
			i = len(o.Areas) - 1
		}
		if t[5] == "in" {
			o.Areas[i].FilterIn = t[4]
		} else {
			o.Areas[i].FilterOut = t[4]
		}
		return nil
	}
	for _, p := range area.children {
		p.children = append(p.children, kw("filter-list", "Filter networks between OSPF areas",
			kw("prefix", "Filter networks by a prefix-list",
				param("WORD", "Name of an IP prefix-list",
					kw("in", "Filter networks sent to this area").set(f),
					kw("out", "Filter networks sent from this area").set(f)))))
	}
}
