package main

import (
	"context"
	"net/netip"
	"slices"
)

// Next hop tracking. A path learned from a neighbor is usable only while the main RIB
// can reach its next hop, through a route of any protocol (rib_resolve.go), and never
// through the path's own prefix. An unreachable path stays in the table and takes no
// part in best path selection, so it is neither installed nor advertised, and another
// path for the prefix is used instead. The IGP metric to the next hop breaks ties
// between paths that are otherwise equal (RFC 4271 section 9.1.2.2 e); when the next hop
// is reached through another BGP route, it is the metric to that route's next hop.
//
// The main RIB signals every change of its selected routes. nextHopLoop then asks
// again about each next hop in use and selects the best path again for the prefixes
// whose next hop changed.

// The RIB contains what BGP itself selects, so one selection can change the state of the
// next hop of another. Each path is therefore judged by the RIB as it is at that moment,
// not by what a scan found before it changed other prefixes: two prefixes whose next
// hops lie in each other would otherwise keep switching together.

// nhKey is a tracked next hop. Labeled unicast paths resolve by other rules.
type nhKey struct {
	addr    netip.Addr
	lu      bool
	overlay bool // evpn_gwip.go
}

func (x *bgpPath) labeled() bool { return len(x.extra) == 3 }

func (st nhState) same(o nhState) bool { return st.ok == o.ok && st.metric == o.metric }

// pathUsable records the next hop state of x and reports whether x may be selected.
// Only IPv4 and IPv6 unicast paths from neighbors are checked: the other families
// are forwarded by their own means (a VPN label, a VXLAN tunnel). Caller holds mu.
func (b *BGP) pathUsable(n nlri, x *bgpPath) bool {
	x.nh, x.unreach, x.igp = netip.Addr{}, false, 0
	if !b.nhTrack || b.mrib == nil || x.src == nil && !x.overlay() || (n.Fam != famIPv4 && n.Fam != famIPv6) {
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
	all, st := b.mrib.PathState(r)
	k := nhKey{r.NextHop, r.lu, r.overlay}
	if old, ok := b.nh[k]; !ok {
		if b.nh == nil {
			b.nh = map[nhKey]nhState{}
		}
		b.nh[k] = all
	} else {
		if !old.same(all) {
			// The RIB has changed since the last scan. The next one must look at every
			// path through this next hop, even if the state is back to old by then.
			if b.nhDirty == nil {
				b.nhDirty = map[nhKey]bool{}
			}
			b.nhDirty[k] = true
		}
		if !slices.Equal(old.chain, all.chain) {
			old.chain = append(slices.Clone(old.chain), all.chain...)
			b.nh[k] = old
		}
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
	changed := b.nhDirty
	b.nhDirty = nil
	if changed == nil {
		changed = map[nhKey]bool{}
	}
	again := map[nlri]bool{}
	for k, old := range b.nh {
		st := b.mrib.nextHopState(k)
		b.nh[k] = st
		if !st.same(old) {
			changed[k] = true
			b.log.Info("next hop changed", "nexthop", k.addr, "reachable", st.ok, "igp_metric", st.metric)
		}
		// A path whose own prefix is on the way to its next hop has a state of its own.
		chain := st.chain
		if !slices.Equal(old.chain, chain) {
			chain = append(slices.Clone(chain), old.chain...)
		}
		for _, p := range chain {
			n := prefixNLRI(p)
			d := b.dests[n]
			if d == nil || again[n] {
				continue
			}
			for _, x := range d.paths {
				if x.nh != k.addr || x.labeled() != k.lu || x.overlay() != k.overlay {
					continue
				}
				if r := b.pathRoute(p, x); r != nil {
					if _, own := b.mrib.PathState(r); own.ok == x.unreach || own.ok && own.metric != x.igp {
						again[n] = true
					}
				}
			}
		}
	}
	// Without a change, next hops no path uses any more are forgotten only once the
	// table has doubled: the scan over every destination is too much for each signal.
	if len(changed) == 0 && len(again) == 0 && len(b.nh) < max(1024, 2*b.nhKept) {
		return 0
	}
	used := map[nhKey]bool{}
	for n, d := range b.dests {
		for _, x := range d.paths {
			if x.nh.IsValid() {
				k := nhKey{x.nh, x.labeled(), x.overlay()}
				used[k] = true
				if changed[k] {
					again[n] = true
				}
			}
		}
	}
	for k := range b.nh {
		if !used[k] {
			delete(b.nh, k)
		}
	}
	b.nhKept = len(b.nh)
	for n := range again {
		b.recompute(n)
	}
	return len(again)
}
