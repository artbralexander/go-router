package main

// BGP quality of life (protocols area): redistribution that keeps the source
// protocol and tag for route-maps, administrative distances.

// originateRedist originates a redistributed RIB route through the redistribute
// route-map of its protocol; "match source-protocol" and "match tag" see the
// route's protocol and tag. Caller holds b.mu.
func (b *BGP) originateRedist(r Route) {
	n := prefixNLRI(r.Prefix)
	a := &pathAttrs{Origin: originIncomplete, MED: r.Metric, HasMED: true}
	rm := b.cfg.RedistRouteMap[r.Proto]
	if rm == "" {
		b.setLocal(n, a, nil)
		return
	}
	pr := &polRoute{n: n, a: a, weight: weightLocal, proto: r.Proto, tag: r.Tag}
	if !b.pol.Apply(rm, pr) {
		b.removePath(n, nil)
		return
	}
	b.setLocalWeight(n, pr.a, nil, pr.weight)
}
