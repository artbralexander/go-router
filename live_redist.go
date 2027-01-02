package main

// Redistribution across a live upgrade (igp_live.go).
//
// An IGP that is back before BGP has its routes again would withdraw what it redistributes
// from BGP, and announce it again a moment later. So the old process lists, per table, the
// selected routes of each protocol that somebody redistributes, and the RIB of the new one
// offers them (RedistSet, ribDefault) for every prefix that has no route yet. They are not
// selected and never reach the kernel, which still has the old ones anyway. liveRedistEnd
// drops them.

import (
	"net/netip"
	"time"
)

// liveRoute is a route as far as redistribution looks at it.
type liveRoute struct {
	Prefix   netip.Prefix   `json:"p"`
	Proto    string         `json:"proto"`
	NextHop  netip.Addr     `json:"nh,omitzero"`
	Ifindex  int            `json:"if,omitempty"`
	Distance uint8          `json:"ad,omitempty"`
	Metric   uint32         `json:"m,omitempty"`
	Tag      uint32         `json:"tag,omitempty"`
	Type     string         `json:"type,omitempty"`
	Encap    string         `json:"encap,omitempty"`
	LeakFrom string         `json:"leak,omitempty"`
	OSPF     *ospfRouteInfo `json:"ospf,omitempty"`
}

func liveRouteOf(r *Route) liveRoute {
	return liveRoute{r.Prefix, r.Proto, r.NextHop, r.Ifindex, r.Distance, r.Metric, r.Tag, r.Type, r.Encap, r.LeakFrom, r.ospf}
}

func (l *liveRoute) route() *Route {
	return &Route{Prefix: l.Prefix, Proto: l.Proto, NextHop: l.NextHop, Ifindex: l.Ifindex, Distance: l.Distance, Metric: l.Metric,
		Tag: l.Tag, Type: l.Type, Encap: l.Encap, LeakFrom: l.LeakFrom, ospf: l.OSPF, since: time.Now()}
}

// liveHeld is the RIB's part, guarded by its lock.
type liveHeldRoutes struct {
	asked  map[string]bool // protocols that somebody redistributes
	looked bool
	held   map[string]map[netip.Prefix]*Route // by protocol, of the previous process
}

// takeLiveRedist takes what the previous process had in the table of VRF vrf.
func takeLiveRedist(vrf string) []liveRoute {
	liveIGP.Lock()
	defer liveIGP.Unlock()
	if liveIGP.h == nil {
		return nil
	}
	l := liveIGP.h.Redist[vrf]
	delete(liveIGP.h.Redist, vrf)
	return l
}

// lookHeld fetches them at the first question. Caller holds mu.
func (m *MainRIB) lookHeld() {
	if !m.lived.looked {
		m.lived.looked = true
		m.hold(takeLiveRedist(m.name))
	}
}

func (m *MainRIB) hold(l []liveRoute) {
	for i := range l {
		if m.lived.held == nil {
			m.lived.held = map[string]map[netip.Prefix]*Route{}
		}
		if m.lived.held[l[i].Proto] == nil {
			m.lived.held[l[i].Proto] = map[netip.Prefix]*Route{}
		}
		m.lived.held[l[i].Proto][l[i].Prefix] = l[i].route()
	}
}

// heldRoute is the old route of protocol proto for p, unless the table has one again.
func (m *MainRIB) heldRoute(proto string, p netip.Prefix) *Route {
	if e := m.table[p]; e != nil && e.sel != nil {
		return nil
	}
	return m.lived.held[proto][p]
}

// heldInto adds the old routes of proto to what self redistributes. Caller holds mu.
func (m *MainRIB) heldInto(out map[netip.Prefix]Route, self, proto string) {
	if self == "bgp" {
		return // it withdraws nothing before its own restart is over (bgp_live.go)
	}
	if !m.lived.asked[proto] {
		if m.lived.asked == nil {
			m.lived.asked = map[string]bool{}
		}
		m.lived.asked[proto] = true
	}
	m.lookHeld()
	for p := range m.lived.held[proto] {
		if r := m.heldRoute(proto, p); r != nil {
			out[p] = *r
		}
	}
}

// heldDefault is the old default route pfx when the table has none yet.
func (m *MainRIB) heldDefault(pfx netip.Prefix) *Route {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lookHeld()
	for proto := range m.lived.held {
		if r := m.heldRoute(proto, pfx); r != nil {
			return r
		}
	}
	return nil
}

// dropHeld ends the offer and returns how many of the routes did not come back.
func (m *MainRIB) dropHeld() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for proto, l := range m.lived.held {
		for p := range l {
			if m.heldRoute(proto, p) != nil {
				n++
			}
		}
	}
	m.lived.held, m.lived.looked = nil, true
	if n > 0 {
		m.notify()
	}
	return n
}

// liveRedist lists the routes to hand over. What the process before this one left and no
// protocol has again yet goes on to the next.
func (m *MainRIB) liveRedist() (out []liveRoute) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	add := func(r *Route) {
		if !seen[r.Prefix] && !r.babelHeld() {
			seen[r.Prefix] = true
			out = append(out, liveRouteOf(r))
		}
	}
	for proto := range m.lived.asked {
		for _, r := range m.selSet[proto] {
			add(r)
		}
		if proto == "static" {
			for _, r := range m.selSet[protoPPP] {
				x := *r
				x.Proto = "static"
				add(&x)
			}
		}
	}
	for _, d := range []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)} {
		if e := m.table[d]; e != nil && e.sel != nil && e.sel.Proto != protoPPPoE {
			add(e.sel) // default-information originate
		}
	}
	for proto, l := range m.lived.held {
		for p := range l {
			if r := m.heldRoute(proto, p); r != nil {
				add(r)
			}
		}
	}
	return out
}

func (r *Router) redistHandOver() map[string][]liveRoute {
	out := map[string][]liveRoute{}
	for _, m := range r.ribs() {
		if l := m.liveRedist(); len(l) > 0 {
			out[m.name] = l
		}
	}
	return out
}
