package main

import (
	"net/netip"
	"slices"
)

// Traffic engineering tunnels in the RIB. A route through a tunnel has the tunnel's
// interface and, as its next hop, the tail. That is resolved, compared and shown like any
// other. The last step before the FIB, and before anybody else gets a neighbor to send
// packets to, puts the label switched path in its place: neighbor, interface and labels
// (teExpand). A tunnel that is down forwards nothing, so its routes are not usable.
//
// What is under the tunnel's label is the tail's to understand. An IP packet always is.
// A label is only if the tail owns the address the packet is meant for (then it is the
// router that gave the label), or gave a label for the prefix itself, over a targeted LDP
// session (teLabel).

// SetTunnels installs the lookup of the tunnels by interface index; f must not block.
func (m *MainRIB) SetTunnels(f func() map[int]teForward) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tunnels = f
}

func (m *MainRIB) teTunnel(ifindex int) (teForward, bool) {
	if m.tunnels == nil || ifindex == 0 {
		return teForward{}, false
	}
	f, ok := m.tunnels()[ifindex]
	return f, ok
}

func (f *teForward) up() bool { return f.Path.NextHop.IsValid() }

// teDown reports a path into a tunnel that is down.
func (m *MainRIB) teDown(h PathNH) bool {
	f, ok := m.teTunnel(h.Ifindex)
	return ok && !f.up()
}

// teUsable reports whether a path of r is not into a dead tunnel.
func (m *MainRIB) teUsable(r *Route) bool {
	return m.tunnels == nil || slices.ContainsFunc(r.paths(), func(h PathNH) bool { return !m.teDown(h) })
}

// teExpand replaces a tunnel by its label switched path.
func (m *MainRIB) teExpand(h PathNH) (PathNH, bool) {
	f, ok := m.teTunnel(h.Ifindex)
	if !ok {
		return h, true
	}
	if !f.up() {
		return h, false
	}
	h.Addr, h.Ifindex = f.Path.NextHop, f.Path.Ifindex
	if len(f.Path.Out) > 0 {
		h.Labels = slices.Concat(f.Path.Out, h.Labels)
	}
	return h, true
}

// teLabel returns the labels under the tunnel's own for a packet toward fec, and whether
// a further label may be under those.
func (m *MainRIB) teLabel(fec netip.Prefix, f teForward) ([]uint32, bool) {
	if m.labeler != nil && fec.IsValid() {
		if v, ok := m.labeler(fec, f.Tail); ok {
			if v == ldpImplicitNull {
				return nil, true
			}
			return []uint32{v}, true
		}
	}
	return nil, fec == netip.PrefixFrom(f.Tail, 32)
}

// teLabelled is r for packets with a label: where a tail would not know it, they go the
// way without the tunnel, which an autoroute route has as its backup.
func (m *MainRIB) teLabelled(r *Route) *Route {
	if m.tunnels == nil || r.Backup == nil {
		return r
	}
	for _, h := range r.paths() {
		if f, ok := m.teTunnel(h.Ifindex); ok {
			if _, ok := m.teLabel(r.Prefix, f); !ok {
				return m.livePaths(m.active(r.Backup)) // over its repair path if that is what works
			}
		}
	}
	return r
}

// teTails fills in the tail as next hop of a route that names only the tunnel.
func (m *MainRIB) teTails(r *Route) *Route {
	if m.tunnels == nil {
		return r
	}
	return m.teEach(r, func(h PathNH) (PathNH, bool) {
		if f, ok := m.teTunnel(h.Ifindex); ok && !h.Addr.IsValid() {
			h.Addr = f.Tail
		}
		return h, true
	})
}

// teRoute is r for the FIB; nil when nothing of it can forward.
func (m *MainRIB) teRoute(r *Route) *Route {
	if r == nil || m.tunnels == nil {
		return r
	}
	return m.teEach(r, m.teExpand)
}

func (m *MainRIB) teEach(r *Route, f func(PathNH) (PathNH, bool)) *Route {
	hops := r.paths()
	if !slices.ContainsFunc(hops, func(h PathNH) bool { _, ok := m.teTunnel(h.Ifindex); return ok }) {
		return r
	}
	var out []PathNH
	for _, h := range hops {
		if h, ok := f(h); ok {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	cp := *r
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Weight, cp.from, cp.Alt = out[0].Addr, out[0].Ifindex, out[0].Labels, out[0].Weight, out[0].from, nil
	if len(out) > 1 {
		cp.Alt = out[1:]
	}
	return &cp
}

// TunnelsChanged writes the routes through tunnels again after one came up, went down or
// moved: first the routes that name a tunnel, then what stands on them.
func (m *MainRIB) TunnelsChanged() {
	m.mu.Lock()
	m.resGen++
	var todo []netip.Prefix
	for p, e := range m.table {
		if slices.ContainsFunc(e.cands, func(r *Route) bool {
			return slices.ContainsFunc(r.paths(), func(h PathNH) bool { _, ok := m.teTunnel(h.Ifindex); return ok })
		}) {
			todo = append(todo, p)
		}
	}
	for _, p := range todo {
		m.reselect(p)
	}
	m.mu.Unlock()
	if len(todo) > 0 {
		m.Relabel() // a path that moved changed no selection
	}
}
