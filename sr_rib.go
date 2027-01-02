package main

import (
	"net/netip"
	"time"
)

// Segment routing in the RIB. LDP and segment routing both answer "which label does
// the neighbor at this next hop want for this prefix"; the RIB asks one function,
// composed here. LDP's label is used where it has one, segment routing's otherwise, or
// the other way round with "sr-label-preferred", as on IOS XE. Everything that asks
// the RIB for labels (IP routes, BGP next hops, the VPNs' transport) follows.

type rlabeler = func(fec netip.Prefix, nexthop netip.Addr) (uint32, bool)

type srLabelers struct {
	ldp, sr rlabeler
	prefer  [2]bool // sr-label-preferred for IPv4, IPv6
	wait    bool    // one of them is configured and has not started yet (awaitLabels)
}

// awaitLabels says whether labels are still to come: LDP and segment routing start after
// BGP. Until then a route to a VPN next hop behind another router waits, instead of being
// written as if no label was needed. That router would drop the packets, or send them to a
// wrong place, and after a restart the route would take the place of a working one.
func (m *MainRIB) awaitLabels(on bool) {
	m.mu.Lock()
	was := m.srl.wait
	m.srl.wait = on
	m.labeler = m.srl.compose()
	m.mu.Unlock()
	if was && !on {
		m.Relabel()
	}
}

// startLabels ends awaitLabels when every unit has started. LDP has given the RIB its labels
// by then; segment routing does when an IGP has published its database.
func (r *Router) startLabels(c *Config) {
	if c.srIGP() && r.mplsOn.Load() {
		time.AfterFunc(time.Minute, func() { r.mrib.awaitLabels(false) })
		return
	}
	r.mrib.awaitLabels(false)
}

func noLabelYet(netip.Prefix, netip.Addr) (uint32, bool) { return 0, false }

func (l srLabelers) compose() rlabeler {
	switch {
	case l.sr == nil && l.ldp == nil && l.wait:
		return noLabelYet
	case l.sr == nil:
		return l.ldp
	case l.ldp == nil:
		return l.sr
	}
	return func(fec netip.Prefix, nh netip.Addr) (uint32, bool) {
		first, second := l.ldp, l.sr
		if l.prefer[famIndex(fec.Addr().Is6())] {
			first, second = second, first
		}
		if v, ok := first(fec, nh); ok {
			return v, true
		}
		return second(fec, nh)
	}
}

// SetSRLabeler installs segment routing's label lookup, or removes it (nil); end is the
// lookup for the router at the end of a TI-LFA repair. As
// SetLabeler's, it is called with the RIB locked and must not block.
func (m *MainRIB) SetSRLabeler(f rlabeler, end func(netip.Prefix, string) (uint32, bool), prefer [2]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.srl.sr, m.srl.prefer, m.srEnd = f, prefer, end
	m.srl.wait = m.srl.wait && f == nil
	m.labeler = m.srl.compose()
}
