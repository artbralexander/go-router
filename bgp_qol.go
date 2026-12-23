package main

// BGP quality of life (protocols area): redistribution that keeps the source
// protocol and tag for route-maps, administrative distances.

import (
	"fmt"
	"reflect"
)

// originateRedist originates a redistributed RIB route through the redistribute
// route-map of its protocol; "match source-protocol" and "match tag" see the
// route's protocol and tag. Caller holds b.mu.
func (b *BGP) originateRedist(r Route) {
	n := prefixNLRI(r.Prefix)
	a := &pathAttrs{Origin: originIncomplete, MED: r.Metric, HasMED: true, ospf: r.ospfOrigin()}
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

// BGPDistance is "distance bgp EXTERNAL INTERNAL LOCAL": the administrative
// distances of eBGP and iBGP routes in the RIB. Local routes (network,
// redistribute, aggregate) are never installed from BGP, so LOCAL is kept for
// IOS compatibility only.
type BGPDistance struct {
	External int `json:"external"`
	Internal int `json:"internal"`
	Local    int `json:"local"`
}

func (d *BGPDistance) validate() error {
	if d == nil {
		return nil
	}
	for _, v := range []int{d.External, d.Internal, d.Local} {
		if v < 1 || v > 255 {
			return fmt.Errorf("bgp: distance must be 1-255")
		}
	}
	return nil
}

// distance is the administrative distance of an eBGP or iBGP route.
func (b *BGP) distance(ibgp bool) uint8 {
	var d *BGPDistance
	if b.cfg != nil {
		d = b.cfg.Distance
	}
	switch {
	case d == nil && ibgp:
		return distIBGP
	case d == nil:
		return distEBGP
	case ibgp:
		return uint8(d.Internal)
	}
	return uint8(d.External)
}

// distanceChanged installs every best route again with its new distance.
// Caller holds b.mu.
func (b *BGP) distanceChanged(old, cfg *BGPConfig) {
	if reflect.DeepEqual(old.Distance, cfg.Distance) {
		return
	}
	for n, d := range b.dests {
		if (n.Fam == famIPv4 || n.Fam == famIPv6) && d.best != nil {
			b.syncMainRIB(n.Prefix, d.best, d.multi)
		}
	}
}

// bgpDistanceGrammar is "distance bgp E I L" in router bgp and its address families.
func bgpDistanceGrammar() *cliNode {
	return kw("distance", "Define an administrative distance",
		kw("bgp", "BGP distance",
			param("<1-255>", "Distance for routes external to the AS",
				param("<1-255>", "Distance for routes internal to the AS",
					param("<1-255>", "Distance for local routes").set(func(b *iosB, t []string) error {
						b.c.BGP.Distance = &BGPDistance{External: atoi(t[2]), Internal: atoi(t[3]), Local: atoi(t[4])}
						return nil
					})))))
}
