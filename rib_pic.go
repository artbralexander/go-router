package main

// Backup next hops in the main RIB: prefix independent convergence ("bgp additional-paths
// install"), and "fast-reroute" of OSPF and IS-IS (igp_lfa.go). A route may bring a second
// route for the same prefix, Route.Backup, through another exit. The RIB selects the route
// as always, and forwards through the backup while the route itself cannot forward:
//
//   - its next hop no longer resolves (the IGP or a connected network went away);
//   - every gateway toward it leaves through a link reported down (FailLink), which the
//     kernel tells long before the subnet or the BGP session goes;
//   - BFD says the neighbor that sent it is gone (Peer.dead, FailPaths);
//   - BFD says so of the IGP neighbor that is its next hop (FailNeighbor);
//   - for a VPN route in a VRF, no label switched path or VTEP route to the remote PE is
//     left in the default table (reach).
//
// The switch needs no best path selection, no session teardown and no message: one pass
// over the routes with a backup, each an atomic replace in the kernel. BGP converges
// afterwards at its own speed and usually finds the kernel already right.
//
// The pass writes each prefix, so its time grows with their number. The kernel has
// nexthop objects that many routes can share, but it deletes such an object together
// with every route that uses it when the interface goes down, which is the very event
// this is for; so they are not used. VPP gets the same writes, in batches.

import (
	"maps"
	"net/netip"
	"slices"
)

// guarded reports whether the RIB watches the route's paths: additional-paths install, or
// fast-reroute of an IGP.
func (r *Route) guarded() bool { return r.from != nil || r.repair }

// PathKey names a neighbor on a link.
type PathKey struct {
	Addr    netip.Addr
	Ifindex int
}

// failedPaths are the links and IGP neighbors reported gone. It never changes.
type failedPaths struct {
	ifs map[int]bool
	nbs map[PathKey]bool
}

func (f *failedPaths) has(a netip.Addr, ifindex int) bool {
	return f != nil && (f.ifs[ifindex] || f.nbs[PathKey{a, ifindex}])
}

// OnFailure has f called, with the RIB locked, when a link or a neighbor fails or is back:
// for labelled packets, which no route of the RIB forwards. f must not block.
func (m *MainRIB) OnFailure(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onFail = f
}

// failures is what is down now, nil for nothing; it takes no lock.
func (m *MainRIB) failures() *failedPaths {
	if m == nil {
		return nil
	}
	return m.gone.Load()
}

// failing publishes the failures and wakes who follows them. Caller holds mu.
func (m *MainRIB) failing() {
	var f *failedPaths
	if len(m.deadIf)+len(m.deadNb) > 0 {
		f = &failedPaths{maps.Clone(m.deadIf), maps.Clone(m.deadNb)}
	}
	m.gone.Store(f)
	if m.onFail != nil {
		m.onFail()
	}
}

// FailNeighbor says that a neighbor of an IGP is gone, or back, and switches the routes
// with fast-reroute through it. It returns how many prefixes changed.
func (m *MainRIB) FailNeighbor(ifindex int, a netip.Addr, dead bool) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := PathKey{a, ifindex}
	if m.deadNb[k] == dead {
		return 0
	}
	if dead {
		if m.deadNb == nil {
			m.deadNb = map[PathKey]bool{}
		}
		m.deadNb[k] = true
	} else {
		delete(m.deadNb, k)
	}
	m.failing()
	return m.switchover()
}

// forwards reports whether r can carry traffic now. Unlike usable it knows of links and
// neighbors that have just failed. Caller holds mu.
func (m *MainRIB) forwards(r *Route) bool {
	return slices.ContainsFunc(r.paths(), func(h PathNH) bool { return m.pathForwards(r, h) })
}

func (m *MainRIB) pathForwards(r *Route, h PathNH) bool {
	if h.from != nil && h.from.dead.Load() || r.repair && m.deadNb[PathKey{h.Addr, h.Ifindex}] {
		return false
	}
	switch r.Encap {
	case "mpls", "vxlan":
		return m.reach == nil || m.reach(h.Addr, r.Encap == "mpls")
	case "wireguard":
		return true
	case "srv6": // srv6_vrf.go
		return m.reachSID == nil || m.reachSID(h)
	}
	if h.Ifindex != 0 && (m.deadIf[h.Ifindex] || m.teDown(h)) {
		return false
	}
	if !r.needsResolve() || !h.Addr.IsValid() {
		return true
	}
	return m.alive(m.resolvePath(r, h))
}

// alive reports whether a resolution has a gateway over a link that is up.
func (m *MainRIB) alive(rs *resolved) bool {
	if !rs.ok {
		return false
	}
	if len(m.deadIf) == 0 {
		return true
	}
	if rs.direct {
		return !m.deadIf[rs.ifindex]
	}
	return slices.ContainsFunc(rs.hops, func(x resHop) bool { return !m.deadIf[m.hopIfindex(x.PathNH)] })
}

func (m *MainRIB) hopIfindex(h PathNH) int {
	if h.Ifindex == 0 && h.Addr.IsValid() {
		return m.resolve(h.Addr, nil, true).ifindex
	}
	return h.Ifindex
}

// active is the route that forwards for r: r itself, or its backup while only that can.
// Caller holds mu.
func (m *MainRIB) active(r *Route) *Route {
	if r == nil || r.Backup == nil || m.forwards(r) {
		return r
	}
	b := m.active(r.Backup) // an autoroute's own path may have a repair path (te_auto.go)
	if m.forwards(b) || !m.resolves(r) && m.resolves(b) {
		return b
	}
	return r
}

// resolves is usable without the backup.
func (m *MainRIB) resolves(r *Route) bool {
	if !r.needsResolve() {
		return m.teUsable(r)
	}
	return slices.ContainsFunc(r.paths(), func(h PathNH) bool { return m.resolvePath(r, h).ok })
}

// fibRoute is r as the kernel gets it: without what only the RIB needs, so that a new
// backup or another neighbor with the same next hop writes nothing.
func (r *Route) fibRoute() *Route {
	if r == nil || r.Backup == nil && !r.guarded() && r.end == "" && !slices.ContainsFunc(r.Alt, func(h PathNH) bool { return h.from != nil }) {
		return r
	}
	cp := *r
	cp.Backup, cp.from, cp.repair, cp.end = nil, nil, false, ""
	cp.Alt = slices.Clone(r.Alt)
	for i := range cp.Alt {
		cp.Alt[i].from, cp.Alt[i].end = nil, ""
	}
	return &cp
}

// livePaths leaves out the paths of a multipath route that have failed, while others
// have not. Only for routes under the care of additional-paths install or fast-reroute.
func (m *MainRIB) livePaths(r *Route) *Route {
	if !r.guarded() || len(r.Alt) == 0 {
		return r
	}
	var live []PathNH
	hops := r.paths()
	for _, h := range hops {
		if m.pathForwards(r, h) {
			live = append(live, h)
		}
	}
	if len(live) == 0 || len(live) == len(hops) {
		return r
	}
	cp := *r
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Weight, cp.Color, cp.from, cp.end, cp.Alt = live[0].Addr, live[0].Ifindex, live[0].Labels, live[0].Weight, live[0].Color, live[0].from, live[0].end, live[1:]
	cp.SID, cp.pol = live[0].SID, live[0].pol
	return &cp
}

// FailLink marks a link down, or up again, and switches the routes concerned. It returns
// how many prefixes changed.
func (m *MainRIB) FailLink(ifindex int, down bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ifindex <= 0 || m.deadIf[ifindex] == down {
		return 0
	}
	if down {
		if m.deadIf == nil {
			m.deadIf = map[int]bool{}
		}
		m.deadIf[ifindex] = true
	} else {
		delete(m.deadIf, ifindex)
	}
	m.notify() // LiveTransport has changed
	m.failing()
	return m.switchover()
}

// FailPaths looks again at every route with a backup: a neighbor failed (Peer.dead), or
// the default table changed under a VRF.
func (m *MainRIB) FailPaths() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.switchover()
}

func (m *MainRIB) switchover() int {
	if m.npic == 0 {
		return 0
	}
	n := 0
	// the IGPs first: BGP's next hops stand on them
	for _, proto := range []string{"ospf", "ospf6", "isis", "bgp"} {
		var todo []netip.Prefix
		for p, r := range m.selSet[proto] {
			if r.Backup == nil && (!r.guarded() || len(r.Alt) == 0) {
				continue
			}
			e := m.table[p]
			if act := m.livePaths(m.active(r)); !act.same(e.act) || !m.teLabelled(act).same(e.lab) {
				todo = append(todo, p)
			}
		}
		for _, p := range todo {
			m.reselect(p)
			n++
		}
	}
	if n > 0 {
		m.notify()
	}
	return n
}

// Reaches reports whether this (the default) table leads to a, over a label switched
// path for mpls, through a link that is up. The VRF RIBs ask it, holding their own lock.
func (m *MainRIB) Reaches(a netip.Addr, mpls bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !mpls {
		return m.alive(m.resolve(a.Unmap(), nil, false))
	}
	return slices.ContainsFunc(m.transport(a.Unmap(), 0), func(h PathNH) bool { return !m.deadIf[m.hopIfindex(h)] })
}

// BackupActive reports whether p forwards through its backup now.
func (m *MainRIB) BackupActive(p netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p]
	return e != nil && e.sel != nil && e.sel.Backup != nil && m.active(e.sel) != e.sel
}
