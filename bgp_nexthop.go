package main

import (
	"context"
	"net/netip"
)

// Next hop tracking. A path learned from a neighbor is usable only while the main RIB
// can reach its next hop through a connected, static or IGP route; BGP routes do not
// count. An unreachable path stays in the table and takes no part in best path
// selection, so it is neither installed nor advertised, and another path for the
// prefix is used instead. The IGP metric to the next hop breaks ties between paths
// that are otherwise equal (RFC 4271 section 9.1.2.2 e).
//
// The main RIB signals every change of its selected routes. nextHopLoop then asks
// again about each next hop in use and selects the best path again for the prefixes
// whose next hop changed.

// nhState is what the main RIB said about one next hop.
type nhState struct {
	ok     bool
	metric uint32
}

// pathUsable records the next hop state of x and reports whether x may be selected.
// Only IPv4 and IPv6 unicast paths from neighbors are checked: the other families
// are forwarded by their own means (a VPN label, a VXLAN tunnel). Caller holds mu.
func (b *BGP) pathUsable(n nlri, x *bgpPath) bool {
	x.nh, x.unreach, x.igp = netip.Addr{}, false, 0
	if !b.nhTrack || b.mrib == nil || x.src == nil || (n.Fam != famIPv4 && n.Fam != famIPv6) {
		return true
	}
	r := b.pathRoute(n.Prefix, x)
	if r == nil { // no next hop that a route could use
		x.unreach = true
		return false
	}
	if !r.needsResolve() { // link-local on the session's interface, for one
		if r.Ifindex != 0 && b.linkDown[r.Ifindex] { // bgp_unnum.go
			x.unreach = true
			return false
		}
		return true
	}
	st, ok := b.nh[r.NextHop]
	if !ok {
		if b.nh == nil {
			b.nh = map[netip.Addr]nhState{}
		}
		st.ok, st.metric = b.mrib.NextHopState(r.NextHop)
		b.nh[r.NextHop] = st
	}
	x.nh, x.unreach = r.NextHop, !st.ok
	if st.ok {
		x.igp = st.metric
	}
	return st.ok
}

// nextHopLoop follows the main RIB until ctx ends.
func (b *BGP) nextHopLoop(ctx context.Context) {
	if !b.nhTrack || b.mrib == nil {
		return
	}
	ch := b.mrib.Subscribe()
	defer b.mrib.Unsubscribe(ch)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			b.nextHopScan()
		}
	}
}

// nextHopScan asks the main RIB about every tracked next hop and selects again where
// the answer changed. It returns how many destinations it looked at again.
func (b *BGP) nextHopScan() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.originScan() // bgp_labels.go
	changed := map[netip.Addr]bool{}
	for a, old := range b.nh {
		var st nhState
		st.ok, st.metric = b.mrib.NextHopState(a)
		if st != old {
			b.nh[a] = st
			changed[a] = true
			b.log.Info("next hop changed", "nexthop", a, "reachable", st.ok, "igp_metric", st.metric)
		}
	}
	// Without a change, next hops no path uses any more are forgotten only once the
	// table has doubled: the scan over every destination is too much for each signal.
	if len(changed) == 0 && len(b.nh) < max(1024, 2*b.nhKept) {
		return 0
	}
	used := map[netip.Addr]bool{}
	var again []nlri
	for n, d := range b.dests {
		hit := false
		for _, x := range d.paths {
			if x.nh.IsValid() {
				used[x.nh] = true
				hit = hit || changed[x.nh]
			}
		}
		if hit {
			again = append(again, n)
		}
	}
	for a := range b.nh {
		if !used[a] {
			delete(b.nh, a)
		}
	}
	b.nhKept = len(b.nh)
	for _, n := range again {
		b.recompute(n)
	}
	return len(again)
}
