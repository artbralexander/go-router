package main

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// OSPFv2 externals: forwarding addresses (RFC 2328 section 16.4, RFC 3101 section 2.5),
// the translation of type 7 into type 5 LSAs, the link state IDs both share with this
// router's own externals, and the summary pass that runs without a new SPF.

// fwdNextHops are the next hops toward a forwarding address with routing table entry rt:
// the entry's own or, when the address is on a network attached to this router, the
// address itself. It returns nil when the address is this router's.
func (o *OSPF) fwdNextHops(rt *areaRoute, fa netip.Addr) []ospfNH {
	var out []ospfNH
	for _, n := range rt.nhs {
		if n.ifc == nil {
			continue
		}
		if !n.addr.IsValid() {
			if n.ifc.ifc.Loop || n.ifc.virt != nil || n.ifc.ifc.Addr == fa ||
				slices.ContainsFunc(n.ifc.ifc.Secondary, func(p netip.Prefix) bool { return p.Addr() == fa }) {
				continue
			}
			n.addr = fa
		}
		out = append(out, n)
	}
	return out
}

// viaForwarding turns r, computed toward the ASBR, into a route toward the LSA's
// forwarding address. It reports false when that address is unreachable: the LSA is then
// not used at all. The forwarding address of a type 7 LSA must be inside its NSSA.
func (o *OSPF) viaForwarding(tbl map[netip.Prefix]*areaRoute, r *areaRoute, k lsaKey, e externalLSA) bool {
	if e.FwdAddr == 0 {
		return true
	}
	fa := u32ToAddr(e.FwdAddr)
	rt := o.lookupTable(tbl, fa)
	if rt == nil || k.Type == lsaNSSA && (rt.kind != routeIntra || rt.area != k.Area) {
		return false
	}
	r.nhs, r.cost, r.pref, r.lfa = o.fwdNextHops(rt, fa), rt.cost, o.pathClass(rt.kind, rt.area), rt.lfa
	if !e.E2 {
		r.cost += e.Metric
	}
	return true
}

// extIDs assigns the link state IDs of every type 5 LSA this router originates: its own
// externals and the ones it translates share the ID space. Caller holds o.mu.
func (o *OSPF) extIDs() map[netip.Prefix]uint32 {
	ps := slices.Collect(maps.Keys(o.redist))
	return o.idsFor(lsaExternal, 0, append(ps, o.xlatPfx...))
}

// translateNSSA adds the type 5 LSAs an NSSA border router originates from the type 7
// LSAs of its NSSA areas (RFC 3101 section 3.2). When several type 7 LSAs name one
// prefix, the one routing prefers is translated, so the result is always the same.
func (o *OSPF) translateNSSA(want map[lsaKey][]byte) {
	best := map[netip.Prefix]xlatSource{}
	for _, t := range o.areas {
		if t.kind != "nssa" || len(t.ifaces) == 0 || !o.isABR() || !o.isTranslator(t) {
			continue
		}
		for k, l := range o.lsdb {
			if k.Type != lsaNSSA || k.Area != t.id || l.Age() == maxAge || k.Adv == o.rid {
				continue
			}
			e, ok := decodeExternalLSA(l.body())
			e.DN = l.Options&optDN != 0
			if !ok || l.Options&optNP == 0 || e.Metric == 0xffffff || o.pe.looped(e.DN, e.Tag) {
				continue // the P-bit says whether the LSA may be translated
			}
			p := netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))
			if p.Bits() == 0 {
				continue // never translate a default route
			}
			if _, own := o.redist[p]; own {
				continue // our own type 5 LSA covers it
			}
			v := t.tree.routerVertex(k.Adv)
			if v == nil {
				continue // its originator is unreachable
			}
			s := xlatSource{e, v.dist, k.Adv, t}
			if !e.E2 {
				s.cost += e.Metric
			}
			old, dup := best[p]
			if !dup || cmp.Or(cmpBool(s.e.E2, old.e.E2), cmpE2(s.e, old.e), cmp.Compare(s.cost, old.cost), cmp.Compare(old.adv, s.adv)) < 0 {
				best[p] = s
			}
		}
	}
	out := o.summariseXlat(best) // nssa range and summary-address (ospf_summary.go)
	ps := slices.SortedFunc(maps.Keys(out), func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	})
	if !slices.Equal(ps, o.xlatPfx) {
		o.dirty = true // the E bit, and the IDs of our own externals, may follow
		o.xlatPfx = ps
	}
	ids := o.extIDs()
	o.pe.xlatDN = map[lsaKey]bool{}
	for _, p := range ps {
		id, ok := ids[p]
		if !ok {
			continue
		}
		k, e := lsaKey{lsaExternal, id, o.rid, 0}, out[p]
		want[k] = encodeExternalLSATag(e.Mask, e.Metric, e.E2, e.FwdAddr, e.Tag)
		o.xlat[k] = true
		if e.DN {
			o.pe.xlatDN[k] = true
		}
	}
}

func cmpBool(a, b bool) int { // false first
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// cmpE2 compares the type 2 metrics of two type 2 externals.
func cmpE2(a, b externalLSA) int {
	if a.E2 && b.E2 {
		return cmp.Compare(a.Metric, b.Metric)
	}
	return 0
}

// isTranslator reports whether this router translates for NSSA area t: no other
// reachable border router of the area has a higher router ID or asserts that it always
// translates (the Nt bit; RFC 3101 section 3.1).
func (o *OSPF) isTranslator(t *ospfArea) bool {
	if t.translate != "" { // area ID nssa translate type7 always|never (ospf_areaopts.go)
		return t.translate == "always"
	}
	for k, l := range o.lsdb {
		if k.Type != lsaRouter || k.Area != t.id || l.Age() == maxAge || k.Adv == o.rid {
			continue
		}
		fl, _ := decodeRouterLSA(l.body())
		if fl&0x01 != 0 && (k.Adv > o.rid || fl&0x10 != 0) && t.tree.routerVertex(k.Adv) != nil {
			return false
		}
	}
	return true
}

// wantSummaries asks for a summary pass at time at, unless an earlier one is due.
func (th *ospfThrottler) wantSummaries(at time.Time) {
	if th.sumDue.IsZero() || at.Before(th.sumDue) {
		th.sumDue = at
	}
}

// summariesLimited schedules the next summary pass after one that could not originate
// every LSA because of the minimum interval between two instances.
func (th *ospfThrottler) summariesLimited(now time.Time) {
	at := th.retry
	if at.IsZero() {
		at = now.Add(ospfTick)
	}
	th.retry = time.Time{}
	th.wantSummaries(at)
}

// summariesReady reports whether a summary pass is due.
func (th *ospfThrottler) summariesReady(now time.Time) bool {
	return !th.sumDue.IsZero() && !now.Before(th.sumDue)
}
