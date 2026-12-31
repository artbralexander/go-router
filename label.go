package main

import (
	"errors"
	"net/netip"
	"slices"
)

// MPLS in the RIB: IP routes are programmed with the label their next hop
// advertised for them (or, for recursive next hops such as iBGP loopbacks, for
// the IGP route they resolve through), and VPN routes ask for the transport
// labels toward the remote PE.

// SetLabeler installs LDP's label lookup. It is called with the RIB locked, so
// it must not block on anything that may call into the RIB.
func (m *MainRIB) SetLabeler(f func(fec netip.Prefix, nexthop netip.Addr) (uint32, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.srl.ldp = f
	m.labeler = m.srl.compose() // with segment routing's (sr_rib.go)
}

// labelRoute adds the labels for an IGP or static route's own prefix. Recursive
// routes already carry the labels of the route they resolve through.
func (m *MainRIB) labelRoute(p netip.Prefix, r *Route) *Route {
	if r.Encap != "" || r.Proto == "bgp" || r.Proto == "connected" {
		return r
	}
	hops := r.paths()
	changed := false
	for i := range hops {
		if hops[i].end != "" {
			hops[i], _ = m.repairLabels(p, hops[i])
			changed = true
			continue
		}
		if v, ok := m.labeler(p, srNH(hops[i])); ok {
			var want []uint32
			if v != ldpImplicitNull {
				want = []uint32{v}
			}
			if len(want) != len(hops[i].Labels) || len(want) == 1 && want[0] != hops[i].Labels[0] {
				hops[i].Labels, changed = want, true
			}
		}
	}
	if !changed {
		return r
	}
	cp := *r
	cp.Labels = hops[0].Labels
	if len(hops) > 1 {
		cp.Alt = hops[1:]
	}
	return &cp
}

// repairLabels completes a TI-LFA repair path for prefix p: the router at the end of the
// segments gets the label it expects for p. It returns false when that router has none:
// the packet then arrives there as it is, which only the prefix's own IP packets survive.
func (m *MainRIB) repairLabels(p netip.Prefix, h PathNH) (PathNH, bool) {
	end := h.end
	h.end = ""
	if m.srEnd == nil {
		return h, false
	}
	l, ok := m.srEnd(p, end)
	if ok && l != ldpImplicitNull {
		h.Labels = append(slices.Clone(h.Labels), l)
	}
	return h, ok
}

// Relabel reprograms every route after the label bindings changed, and tells
// subscribers so that VPN routes are reprogrammed too.
func (m *MainRIB) Relabel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnels != nil || m.policies6 != nil {
		m.resGen++ // a tail's labels decide what may use its tunnel (te_rib.go)
	}
	for p, e := range m.table {
		if e.sel != nil && e.sel.Proto != "bgp" {
			m.syncFIB(e, p, e.sel)
		}
	}
	for _, set := range m.deps {
		for p := range set {
			if e := m.table[p]; e != nil && e.sel != nil && e.sel.Proto == "bgp" {
				m.syncFIB(e, p, e.sel)
			}
		}
	}
	m.notify()
}

// pushedLabels copies the labels of the programmed route onto the candidate's
// paths, for display. A recursive route is programmed through other gateways,
// so only its first path's labels are meaningful.
func pushedLabels(cand, inst *Route) ([]uint32, []PathNH) {
	hops := inst.paths()
	labelled := func(a netip.Addr) []uint32 {
		for _, h := range hops {
			if h.Addr == a {
				return h.Labels
			}
		}
		return nil
	}
	if cand.needsResolve() {
		return inst.Labels, cand.Alt
	}
	alt := slices.Clone(cand.Alt)
	for i := range alt {
		alt[i].Labels = labelled(alt[i].Addr)
	}
	return labelled(cand.NextHop), alt
}

// ResyncMPLS programs the MPLS VPN routes again, after their transport may have
// changed: the RIB's own comparison cannot see that.
func (m *MainRIB) ResyncMPLS() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fib == nil {
		return
	}
	var switched []netip.Prefix
	for p, e := range m.table {
		if e.sel == nil {
			continue
		}
		act := e.sel
		if act.guarded() { // may have to change to its backup, or back (rib_pic.go)
			if act = m.livePaths(m.active(act)); !act.same(e.act) {
				switched = append(switched, p)
				continue
			}
			act = act.fibRoute()
		}
		if act.Encap != "mpls" && act.Encap != "srv6" {
			continue
		}
		program := m.fib.Replace
		if f, ok := m.fib.(interface{ Refresh(*Route) error }); ok && e.inst != nil {
			program = f.Refresh
		}
		err := m.program(e, act, program)
		m.fibAnswer(p, errors.Is(err, errFIBPending)) // bgp_fibpending.go
		m.noteFIB(p)
		if err != nil {
			if e.inst != nil {
				_ = m.fib.Delete(e.inst)
				e.inst = nil
			}
			m.logFIB(p, act, err)
			continue
		}
		e.inst = act
	}
	for _, p := range switched {
		m.reselect(p)
	}
	if len(switched) > 0 {
		m.notify()
	}
}

// Forwarded reports whether p's selected route sends packets to another router:
// an IGP or static route with a next hop, not a connected, discard or BGP route.
// A labeled unicast route BGP originates for such a prefix gets a label of its
// own (bgp_labels.go).
func (m *MainRIB) Forwarded(p netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p.Masked()]
	if e == nil || e.sel == nil {
		return false
	}
	r := e.sel
	return r.Proto != "connected" && r.Proto != "bgp" && r.Type == "" && r.NextHop.IsValid()
}

// Transport returns the paths toward a VPN next hop in this table, each with
// the labels of the label switched path to it: none when the next hop is a
// neighbor or an LDP neighbor asked for penultimate hop popping. It returns no
// paths when the next hop is unreachable, or (with LDP running) no neighbor on
// the way has a label for it.
//
// A next hop whose longest match is a BGP labeled unicast route (RFC 8277;
// inter-AS option C) is reached through that route: the paths toward the LU
// route's next hop, with their own transport labels, and the LU label under
// them.
func (m *MainRIB) Transport(nexthop netip.Addr) []PathNH {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transport(nexthop.Unmap(), 0)
}

// LiveTransport is Transport without the paths over links that are down: a link's failure is
// known here before the IGP has other routes. It is for those who ask again after each change,
// and there may be no path for a moment while there will be one: a pseudowire waits for it
// (pwPathHold).
func (m *MainRIB) LiveTransport(nexthop netip.Addr) []PathNH {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(m.transport(nexthop.Unmap(), 0), func(p PathNH) bool { return m.deadIf[m.hopIfindex(p)] })
}

// lookupAny is the longest match among the selected routes of every protocol.
func (m *MainRIB) lookupAny(a netip.Addr) (*Route, bool) {
	fam, maxBits := 0, 32
	if a.Is6() {
		fam, maxBits = 1, 128
	}
	for bits := maxBits; bits >= 0; bits-- {
		if m.nlen[fam][bits] == 0 {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if e := m.table[p]; e != nil && e.sel != nil {
			return e.sel, true
		}
	}
	return nil, false
}

func (m *MainRIB) transport(a netip.Addr, depth int) []PathNH {
	if r, ok := m.lookupAny(a); ok && r.Proto == "bgp" && r.lu && depth < 3 {
		var out []PathNH
		for _, h := range r.paths() {
			if !h.Addr.IsValid() {
				continue
			}
			nh := h.Addr.Unmap()
			sub := m.transportIGP(nh)
			if nh != a {
				sub = m.transportColor(nh, h.Color, depth+1)
			} else if ps := m.policyPaths(h.Color, nh); len(ps) > 0 { // srte_rib.go
				sub = ps
			}
			for _, p := range sub {
				p.Labels = append(slices.Clone(p.Labels), h.Labels...)
				out = appendPath(out, p)
			}
		}
		return out
	}
	return m.transportIGP(a)
}

// transportIGP is the label switched path to a through the IGP (or a
// connected network) and LDP.
func (m *MainRIB) transportIGP(a netip.Addr) []PathNH {
	rs := m.resolve(a, nil, true)
	switch {
	case !rs.ok:
		return nil
	case rs.direct:
		return []PathNH{{Addr: a, Ifindex: rs.ifindex}}
	}
	var out []PathNH
	for _, x := range rs.hops {
		p := x.PathNH
		if x.end != "" {
			var ok bool
			if p, ok = m.repairLabels(x.fec, PathNH{Addr: x.Addr, Ifindex: x.Ifindex, Labels: x.segs, end: x.end}); !ok {
				continue // what is under the labels would come out at the wrong router
			}
		} else if f, ok := m.teTunnel(p.Ifindex); ok { // te_rib.go
			if p.Labels, ok = m.teLabel(x.fec, f); !ok {
				continue
			}
			if p, ok = m.teExpand(p); ok {
				out = append(out, p)
			}
			continue
		} else if m.labeler != nil {
			v, ok := m.labeler(x.fec, srNH(p))
			if !ok {
				continue
			}
			p.Labels = nil
			if v != ldpImplicitNull {
				p.Labels = []uint32{v}
			}
		}
		if p.Ifindex == 0 {
			if c, ok := m.lookupIGP(p.Addr); ok {
				p.Ifindex = c.Ifindex
			}
		}
		out = appendPath(out, p)
	}
	return out
}

// ConnectedIfindex returns the interface of the connected network holding a.
func (m *MainRIB) ConnectedIfindex(a netip.Addr) (int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.lookupIGP(a.Unmap()); ok && r.Proto == "connected" && r.Ifindex != 0 {
		return r.Ifindex, true
	}
	return 0, false
}

// ForwardingRoute is a selected route with its next hops resolved to neighbors.
type ForwardingRoute struct {
	Route
	// Paths have labels only where a static route resolves over a BGP route: the
	// ones that lead to the BGP next hop, and on a TI-LFA repair.
	Paths []PathNH
}

// ForwardingRoutes returns the selected non-BGP routes: LDP's FECs.
func (m *MainRIB) ForwardingRoutes() []ForwardingRoute {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ForwardingRoute
	for proto, set := range m.selSet {
		if proto == "bgp" {
			continue
		}
		for _, r := range set {
			fr := ForwardingRoute{Route: *r}
			hops := r.paths()
			if r.guarded() {
				hops = m.livePaths(m.active(r)).paths() // rib_pic.go: transit traffic follows a repair
				for i := range hops {
					if hops[i].end == "" {
						continue
					}
					var ok bool
					if hops[i], ok = m.repairLabels(r.Prefix, hops[i]); !ok {
						hops = r.paths() // no label switched path: as without a repair
						break
					}
				}
			}
			for _, h := range hops {
				if f, ok := m.teTunnel(h.Ifindex); ok { // te_rib.go
					h.Labels, _ = m.teLabel(r.Prefix, f)
					if h, ok = m.teExpand(h); ok {
						fr.Paths = append(fr.Paths, h)
					}
					continue
				}
				if proto == "connected" || !h.Addr.IsValid() {
					continue
				}
				if h.Ifindex != 0 {
					fr.Paths = appendPath(fr.Paths, PathNH{Addr: h.Addr.Unmap(), Ifindex: h.Ifindex, Labels: h.Labels})
					continue
				}
				switch rs := m.resolvePath(r, h); {
				case !rs.ok:
				case rs.direct:
					fr.Paths = appendPath(fr.Paths, PathNH{Addr: h.Addr.Unmap(), Ifindex: rs.ifindex})
				default:
					for _, x := range rs.hops {
						p := PathNH{Addr: x.Addr.Unmap(), Ifindex: x.Ifindex}
						if f, ok := m.teTunnel(p.Ifindex); ok {
							p.Labels, _ = m.teLabel(x.fec, f)
							if p, ok = m.teExpand(p); ok {
								fr.Paths = append(fr.Paths, p)
							}
							continue
						}
						if x.bgp || x.end != "" {
							// a static route over a BGP route: the labels toward the BGP
							// next hop, as the RIB pushes them
							via, ok := m.labelHop(x)
							if !ok {
								continue
							}
							p.Labels = via.Labels
						}
						fr.Paths = appendPath(fr.Paths, p)
					}
				}
			}
			out = append(out, fr)
		}
	}
	return out
}
