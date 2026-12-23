package main

// What BGP does to its routes on their way into the routing table, and two related
// commands:
//
//	table-map NAME [filter]    the route-map's "set metric" and "set tag" change the route
//	                           in the RIB, not the one advertised; with "filter", routes
//	                           it denies are not installed (they are still advertised, as
//	                           on a route reflector outside the forwarding path)
//	network ... backdoor       the eBGP route for the prefix gets the local distance (200),
//	                           so that an IGP's route for it is used
//	neighbor X unsuppress-map  advertises routes that a summary-only aggregate hides

import "net/netip"

// applyRIBPolicy applies table-map and backdoor to r, the RIB's route for x. It reports
// false when the route must not be installed. Caller holds mu.
func (b *BGP) applyRIBPolicy(r *Route, x *bgpPath) bool {
	if b.cfg == nil {
		return true
	}
	if len(b.cfg.Backdoor) > 0 && x.external() && b.backdoor(r.Prefix) {
		r.Distance = distIBGP
		if d := b.cfg.Distance; d != nil {
			r.Distance = uint8(d.Local)
		}
	}
	n := prefixNLRI(r.Prefix)
	o := b.cfg.afOptions(n.Fam)
	if o.TableMap == "" {
		return true
	}
	pr := &polRoute{n: n, a: x.Attrs.clone(), weight: x.weight, valid: x.valid()}
	if x.src != nil {
		pr.peer = x.src.peer.addr
	}
	if !b.pol.Apply(o.TableMap, pr) {
		return !o.TableMapFilter
	}
	r.Metric = pr.a.MED
	if pr.tag != 0 {
		r.Tag = pr.tag
	}
	return true
}

func (b *BGP) backdoor(p netip.Prefix) bool {
	for _, s := range b.cfg.Backdoor {
		if q, err := netip.ParsePrefix(s); err == nil && q == p {
			return true
		}
	}
	return false
}

// unsuppress applies the neighbor's unsuppress-map to a route a summary-only aggregate
// hides: the route with the map's changes, or nil. Caller holds mu.
func (b *BGP) unsuppress(s *session, best *bgpPath) *bgpPath {
	name := s.peer.cfg.afOptions(best.NLRI.Fam).UnsuppressMap
	if name == "" {
		return nil
	}
	r := &polRoute{n: best.NLRI, a: best.Attrs.clone(), peer: s.peer.addr, ebgpOut: false, valid: best.valid()}
	if !b.pol.Apply(name, r) {
		return nil
	}
	cp := *best
	cp.Attrs = r.a
	return &cp
}

// tableMapped reports whether a changed policy may change the RIB's routes.
func (bg *BGPConfig) tableMapped() bool {
	for _, o := range bg.AFOptions {
		if o.TableMap != "" {
			return true
		}
	}
	return false
}

// syncRIBRoutes hands every route to the RIB again: the table-map changed. Caller holds mu.
func (b *BGP) syncRIBRoutes() {
	for n, d := range b.dests {
		if d.best != nil && (n.Fam == famIPv4 || n.Fam == famIPv6) {
			b.syncMainRIB(n.Prefix, d.best, d.multi)
			b.fibFollow(n, d)
		}
	}
}
