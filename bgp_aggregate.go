package main

import (
	"net/netip"
	"sort"
)

// aggState is one aggregate-address statement and its current state.
type aggState struct {
	pfx    netip.Prefix
	cfg    AggregateConfig
	count  int // more-specific best paths currently in the RIB
	active bool
}

func (b *BGP) initAggregates() {
	for _, ag := range b.cfg.Aggregates {
		if p, err := netip.ParsePrefix(ag.Prefix); err == nil {
			b.aggs = append(b.aggs, &aggState{pfx: p.Masked(), cfg: ag})
		}
	}
}

func (a *aggState) covers(p netip.Prefix) bool {
	return p.Bits() > a.pfx.Bits() && p.Addr().Is4() == a.pfx.Addr().Is4() && a.pfx.Contains(p.Addr())
}

// aggAdjust is called from recompute when n gained or lost its best path.
// Caller holds mu.
func (b *BGP) aggAdjust(n nlri, has bool) {
	if len(b.aggs) == 0 || (n.Fam != famIPv4 && n.Fam != famIPv6) {
		return
	}
	for _, a := range b.aggs {
		if !a.covers(n.Prefix) {
			continue
		}
		if has {
			a.count++
		} else if a.count > 0 {
			a.count--
		}
		b.syncAggregate(a)
	}
}

// syncAggregate originates or withdraws the aggregate to match its contributors.
func (b *BGP) syncAggregate(a *aggState) {
	n := prefixNLRI(a.pfx)
	if a.count == 0 {
		if a.active {
			a.active = false
			b.removePath(n, nil)
			b.reexportCovered(a)
		}
		return
	}
	attrs := &pathAttrs{Origin: originIGP}
	if a.cfg.ASSet {
		attrs.ASPath = b.aggregateASSet(a)
	} else {
		attrs.AtomicAggregate = true
	}
	was := a.active
	a.active = true
	b.originate(n, attrs, a.cfg.RouteMap)
	if !was && a.cfg.SummaryOnly {
		b.reexportCovered(a)
	}
}

// aggregateASSet collects every AS from the contributing paths into one AS_SET.
func (b *BGP) aggregateASSet(a *aggState) []asSegment {
	set := map[uint32]bool{}
	for n, d := range b.dests {
		if d.best == nil || (n.Fam != famIPv4 && n.Fam != famIPv6) || !a.covers(n.Prefix) {
			continue
		}
		for _, sg := range d.best.Attrs.ASPath {
			for _, x := range sg.ASNs {
				set[x] = true
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	asns := make([]uint32, 0, len(set))
	for x := range set {
		asns = append(asns, x)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	return []asSegment{{Type: asSet, ASNs: asns}}
}

// suppressed reports whether n is hidden by an active summary-only aggregate.
func (b *BGP) suppressed(n nlri) bool {
	if len(b.aggs) == 0 || (n.Fam != famIPv4 && n.Fam != famIPv6) {
		return false
	}
	for _, a := range b.aggs {
		if a.active && a.cfg.SummaryOnly && a.covers(n.Prefix) {
			return true
		}
	}
	return false
}

// reexportCovered re-evaluates what every session is told about the prefixes
// an aggregate covers, after summary-only suppression changed.
func (b *BGP) reexportCovered(a *aggState) {
	if !a.cfg.SummaryOnly {
		return
	}
	for n, d := range b.dests {
		if d.best == nil || (n.Fam != famIPv4 && n.Fam != famIPv6) || !a.covers(n.Prefix) {
			continue
		}
		for s := range b.sessions {
			b.exportTo(s, n, d.best)
		}
	}
}
