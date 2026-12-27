package main

// Microloop avoidance by a local delay (RFC 8333), for OSPFv2, OSPFv3 and IS-IS:
//
//	microloop avoidance protected
//	microloop avoidance rib-update-delay MILLISECONDS
//
// After a link of its own fails, this router converges before its neighbors do. The new
// next hop may still send the packets back, and what the repair path saved is lost in the
// loop. With the delay the routes that forward over their repair path stay there until the
// neighbors have converged. The repair must be the path after convergence, or the wait is
// not safe: a route whose new cost is another than that of the repair is installed at once,
// which is also what ends the wait when something else fails meanwhile.
//
// Often the other end of the link notices first: only its side lost the carrier, or its BFD
// timer ran out before ours. Its link state then takes the link out of the shortest paths
// here while nothing on this router has failed yet, and the routes would move to the new
// next hop without a repair and without the wait. The same happens when an adjacency ends
// and neither BFD nor the link says why. farEnd makes both a failure of the link.

import (
	"net/netip"
	"slices"
	"time"
)

const frrHoldDefault = 5 * time.Second // as on IOS

func (f *FRRConfig) hold() time.Duration {
	if f == nil || !f.Microloop {
		return 0
	}
	if f.MicroloopDelay > 0 {
		return time.Duration(f.MicroloopDelay) * time.Millisecond
	}
	return frrHoldDefault
}

// frrHold is the wait of one protocol instance.
type frrHold struct {
	until time.Time
	// next hops of the neighbors that list the link to us in their link state, and of those
	// that did and stopped while the adjacency still stands (reported to the RIB as failed)
	listed, left map[PathKey]bool
	// next hops of the adjacencies that ended, also reported as failed, and until when
	ended map[PathKey]time.Time
}

// farEnd compares what the neighbors say with what they said before the last SPF run. now
// has the next hop of every neighbor with a full adjacency, true if its link state lists
// the link to us. A neighbor that never did is only starting. One that did and is not in
// now has lost its adjacency: BFD or the link may have said so already, but not when the
// dead timer ran out, the neighbor does not hear us any more or the databases are exchanged
// again.
func (h *frrHold) farEnd(delay time.Duration, m *MainRIB, now map[PathKey]bool, at time.Time) {
	listed, left := map[PathKey]bool{}, map[PathKey]bool{}
	for k, ok := range now {
		delete(h.ended, k) // the adjacency has told the RIB that it is back
		switch {
		case ok:
			listed[k] = true
			if h.left[k] {
				m.FailNeighbor(k.Ifindex, k.Addr, false)
			}
		case h.left[k]:
			left[k] = true
		case h.listed[k] && delay > 0:
			left[k] = true
			m.FailNeighbor(k.Ifindex, k.Addr, true)
		}
	}
	for k := range h.left {
		if _, ok := now[k]; !ok {
			h.end(k, delay, at)
		}
	}
	for k := range h.listed {
		if _, ok := now[k]; !ok {
			h.lost(k, delay, m, at)
		}
	}
	h.listed, h.left = listed, left
}

func (h *frrHold) end(k PathKey, delay time.Duration, at time.Time) {
	if h.ended == nil {
		h.ended = map[PathKey]time.Time{}
	}
	h.ended[k] = at.Add(2 * delay)
}

// lost reports an adjacency that ends. The protocols call it at that moment: farEnd would
// find out with the next SPF run only, up to a second later, and the traffic is lost until then.
func (h *frrHold) lost(k PathKey, delay time.Duration, m *MainRIB, at time.Time) {
	if delay <= 0 || !h.listed[k] || m.failures().has(k.Addr, k.Ifindex) {
		return
	}
	h.end(k, delay, at)
	m.FailNeighbor(k.Ifindex, k.Addr, true)
}

// release takes back what farEnd said of adjacencies that ended, once nothing here goes that
// way any more: the interface may be another protocol's by now, whose neighbor is well.
func (h *frrHold) release(m *MainRIB, now time.Time) {
	for k, t := range h.ended {
		if h.until.IsZero() && !now.Before(t) {
			delete(h.ended, k)
			m.FailNeighbor(k.Ifindex, k.Addr, false)
		}
	}
}

// farEnds is what farEnd needs from OSPFv2. On a network with a designated router the
// neighbor lists the network, by an address that is on it whoever that router is, and the
// network LSA has to name both of us: a designated router that loses the link flushes it
// before its router LSA changes.
func (o *OSPF) farEnds() map[PathKey]bool {
	out := map[PathKey]bool{}
	for _, a := range o.areas {
		for _, i := range a.ifaces {
			if i.virtual() {
				continue
			}
			for _, n := range i.nbrs {
				if !n.full() {
					if n.state == nbrTwoWay && !o.shouldAdj(n) {
						// another router is the designated one now: nothing has failed
						delete(o.hold.listed, PathKey{n.addr, i.ifc.Index})
					}
					continue
				}
				ok := false
				if l := o.findLSA(a.id, lsaRouter, n.rid); l != nil {
					_, links := decodeRouterLSA(l.body())
					ok = slices.ContainsFunc(links, func(x routerLink) bool {
						if x.Type == linkP2P {
							return x.ID == o.rid && (x.Data == addrToU32(n.addr) || !i.ifc.Prefix.Contains(n.addr))
						}
						if x.Type != linkTransit || !i.ifc.Prefix.Contains(u32ToAddr(x.ID)) {
							return false
						}
						net := o.findLSA(a.id, lsaNetwork, x.ID)
						if net == nil {
							return false
						}
						_, on := decodeNetworkLSA(net.body())
						return slices.Contains(on, n.rid) && slices.Contains(on, o.rid)
					})
				}
				out[PathKey{n.addr, i.ifc.Index}] = ok
			}
		}
	}
	return out
}

// farEnds of OSPFv3 and IS-IS leave out broadcast networks: a neighbor there names the
// designated router or the pseudonode, which can change without a failure.
func (o *OSPF6) farEnds() map[PathKey]bool {
	out := map[PathKey]bool{}
	for _, a := range o.areaList() {
		var rtrs map[uint32]*router6
		for _, i := range a.ifaces {
			if i.virtual() || !i.p2p && !i.p2mp {
				continue
			}
			for _, n := range i.nbrs {
				if !n.full() {
					continue
				}
				if rtrs == nil {
					rtrs = o.routers6(a)
				}
				r := rtrs[n.rid]
				out[PathKey{o.nextHopOf(n), i.ifc.Index}] = r != nil && slices.ContainsFunc(r.links, func(x router6Link) bool {
					return x.Type == link6P2P && x.NbrRouterID == o.rid && x.NbrIfaceID == i.id
				})
			}
		}
	}
	return out
}

func (s *ISIS) farEnds() map[PathKey]bool {
	out, root := map[PathKey]bool{}, nodeOf(s.sys, 0)
	s.eachLevel(func(lv *isisLevel) {
		var nodes map[isisNode]*isisNodeInfo
		for _, c := range s.circuits {
			if c.lan {
				continue
			}
			for _, a := range c.adjs {
				if a.state != adjUp || a.mask&(1<<(lv.n-1)) == 0 {
					continue
				}
				if nodes == nil {
					nodes = s.parseNodes(lv)
				}
				ok := false
				if n := nodes[nodeOf(a.sys, 0)]; n != nil {
					_, four := n.nbrs[root]
					_, six := n.mt.nbrs[root]
					ok = four || six
				}
				for _, h := range append(slices.Clone(a.ipv4), a.ipv6...) {
					k := PathKey{h, c.ifc.Index}
					out[k] = out[k] || ok
				}
			}
		}
	})
	return out
}

// due reports whether the wait is over and the routes have to be computed again.
func (h *frrHold) due(now time.Time) bool { return !h.until.IsZero() && !now.Before(h.until) }

// keep puts the installed route back into next wherever it is to stay on its repair path,
// and returns how many. cost is that of the path of a route in next.
func (h *frrHold) keep(delay time.Duration, dead *failedPaths, installed, next map[netip.Prefix]*Route, cost func(p netip.Prefix, r *Route) uint32, now time.Time) int {
	n := 0
	failed := func(r *Route) bool {
		return !slices.ContainsFunc(r.paths(), func(x PathNH) bool { return !dead.has(x.Addr, x.Ifindex) })
	}
	if delay > 0 && dead != nil && !h.due(now) {
		for p, r := range next {
			o := installed[p]
			if o == nil || o == r && h.until.IsZero() || !o.repair || o.Backup == nil || dead.has(o.Backup.NextHop, o.Backup.Ifindex) {
				continue
			}
			// our own link state may not be out yet (MinLSInterval): then the new path is still
			// the failed one, and nothing repairs it any more
			if !failed(o) || cost(p, r) != o.Backup.Metric && !failed(r) {
				continue
			}
			next[p] = o
			n++
		}
	}
	switch {
	case n == 0:
		h.until = time.Time{}
	case h.until.IsZero():
		h.until = now.Add(delay)
	}
	return n
}
