package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// Steering into segment routing policies (RFC 9256 section 8). A BGP route carries a
// colour (an extended community, RFC 9012 section 4.3); while a policy with that colour
// and the route's next hop as its end point is up, packets take it. The order of what can
// lead to a next hop is: the policy, then a traffic engineering tunnel (te_rib.go), then
// the label switched path of LDP or segment routing. Without a policy, or with one that
// is down, a coloured route is a route like any other.
//
// The policy does not make a next hop reachable: BGP selects a path only while the IGP
// has a route to its next hop, whatever its colour.

const ecColor = 0x030b // transitive opaque, colour

func colorCommunity(v uint32) uint64 { return ecColor<<48 | uint64(v) }

func colorText(c uint64) string {
	if co := uint16(c>>32) >> 14; co != 0 { // the colour-only bits
		return fmt.Sprintf("Color:%d (CO %02b)", uint32(c), co)
	}
	return fmt.Sprintf("Color:%d", uint32(c))
}

// routeColor is the colour of a route: the highest one, if it has several (RFC 9256
// section 8.4.1). The colour-only bits are not used: a policy needs the next hop too.
func routeColor(cs []uint64) uint32 {
	var out uint32
	for _, c := range cs {
		if c>>48 == ecColor {
			out = max(out, uint32(c))
		}
	}
	return out
}

// setColor is "set extcommunity color": it replaces the colours a route has.
func setColor(a *pathAttrs, v uint32) {
	if v == 0 {
		return
	}
	a.ExtCommunities = slices.DeleteFunc(slices.Clone(a.ExtCommunities), func(c uint64) bool { return c>>48 == ecColor })
	a.ExtCommunities = append(a.ExtCommunities, colorCommunity(v))
}

// SetPolicies installs the lookup of segment routing policies; f must not block.
func (m *MainRIB) SetPolicies(f func(color uint32, end netip.Addr) []PathNH) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies = f
}

// policyPaths returns the paths of the policy for a coloured path of a route, or nothing.
func (m *MainRIB) policyPaths(color uint32, nh netip.Addr) []PathNH {
	if color == 0 || m.policies == nil || !nh.IsValid() {
		return nil
	}
	return m.policies(color, nh.Unmap())
}

// steered is policyPaths for a route to p: an IP packet can only take a policy whose end
// point is of its own family, because the last router but one takes the last label off.
func (m *MainRIB) steered(p netip.Prefix, h PathNH) []PathNH {
	if len(h.Labels) == 0 && p.Addr().Is4() != h.Addr.Unmap().Is4() {
		return nil
	}
	return m.policyPaths(h.Color, h.Addr)
}

// SetPolicies6 installs the lookup of the policies over SRv6; f must not block.
func (m *MainRIB) SetPolicies6(f func(p netip.Prefix, color uint32, end netip.Addr) (PathNH, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies6 = f
}

// steered6 is steered for a policy over SRv6: its last segment takes the outer header off,
// so that packets of either family can take it, but none that needs a label under it.
func (m *MainRIB) steered6(p netip.Prefix, r *Route, h PathNH) (PathNH, bool) {
	if h.Color == 0 || m.policies6 == nil || r.lu || r.Encap != "" || len(h.Labels) > 0 || !h.Addr.IsValid() {
		return PathNH{}, false
	}
	return m.policies6(p, h.Color, h.Addr.Unmap())
}

// TransportColor is Transport for a route with a colour.
func (m *MainRIB) TransportColor(nexthop netip.Addr, color uint32) []PathNH {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.transportColor(nexthop.Unmap(), color, 0)
}

func (m *MainRIB) transportColor(a netip.Addr, color uint32, depth int) []PathNH {
	if ps := m.policyPaths(color, a); len(ps) > 0 {
		out := slices.Clone(ps)
		for i := range out {
			out[i].Labels = slices.Clone(out[i].Labels)
		}
		return out
	}
	return m.transport(a, depth)
}

// plainColor is r for the kernel, which has no colours.
func (r *Route) plainColor() *Route {
	if r == nil || r.Encap != "" || r.Color == 0 && !slices.ContainsFunc(r.Alt, func(h PathNH) bool { return h.Color != 0 }) {
		return r
	}
	cp := *r
	cp.Color, cp.Alt = 0, slices.Clone(r.Alt)
	for i := range cp.Alt {
		cp.Alt[i].Color = 0
	}
	return &cp
}
