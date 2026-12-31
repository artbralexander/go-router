package main

// VPN routes over SRv6 in the VRFs: what a VRF exports carries its SID, what it imports
// is a route through the encapsulation device to the SID of the other router.
//
// A SID is followed through the default table like any other destination: the packets go
// there as ordinary IPv6. Three conditions keep them inside the domain, checked whenever
// the default table changes: there is a route more specific than a default, all its
// gateways are on interfaces of the SR domain, and the SID is not one of this router.
// The nftables border would drop the packets otherwise (srv6_guard.go), so the route is
// left out, and another path or the VRF's default route is used.

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
)

// srv6State is the SRv6 state the VRFs work with, nil without SRv6.
func (m *VRFs) srv6State() *srv6State {
	if m == nil || m.srv6 == nil {
		return nil
	}
	return m.srv6().state()
}

// srv6Export gives the attributes of an exported route the SID of its VRF. A route from a
// customer never brings SIDs along.
func (m *VRFs) srv6Export(v *VRF, fam afiSafi, a *pathAttrs) {
	a.PrefixSID, a.PrefixSIDPartial = nil, false
	if svc, ok := m.srv6State().service(v.name, fam.is6p()); ok {
		a.PrefixSID = encodeSRv6L3(svc)
	}
}

// srv6Import is the SID of a received VPN route. srv6 is true for a route sent with an
// SRv6 service: it is no MPLS route, also when it cannot be used (no valid SID).
func (m *VRFs) srv6Import(n nlri, best *bgpPath) (sid netip.Addr, srv6 bool) {
	sid, srv6, err := srv6RouteSID(best, n.Fam.is6p())
	if !srv6 {
		return netip.Addr{}, false
	}
	if err != nil {
		m.log.Debug("VPN route with an unusable SID", "route", n.String(), "err", err)
		return netip.Addr{}, true
	}
	if !best.src.peer.cfg.srv6VPN(n.Fam) {
		return netip.Addr{}, true // not without "encapsulation-type srv6"
	}
	return sid, true
}

// srv6ImportEVPN is srv6Import for the L3 service of an EVPN route.
func (m *VRFs) srv6ImportEVPN(n nlri, best *bgpPath, field uint32, v6 bool) (sid netip.Addr, srv6 bool) {
	sid, srv6, err := srv6FieldSID(best.Attrs, field, v6)
	if err != nil {
		m.log.Debug("EVPN route with an unusable SID", "route", n.String(), "err", err)
	}
	if err != nil || !srv6 || !best.src.peer.cfg.srv6VPN(famEVPN) {
		return netip.Addr{}, srv6
	}
	return sid, true
}

// srv6Reach says why packets cannot be sent to a SID ("" when they can).
func srv6Reach(global *MainRIB, st *srv6State, sid netip.Addr) string {
	if n, own := st.ownLocator(sid); own {
		return "it is in this router's locator " + n
	}
	r, ok := global.Lookup(sid)
	switch {
	case !ok || r.Prefix.Bits() == 0:
		return "no route to it but a default route"
	case r.Type != "":
		return "its route " + r.Prefix.String() + " discards"
	}
	gws, _ := global.Gateways(sid, ribKey{})
	if len(gws) == 0 {
		return "its route " + r.Prefix.String() + " does not resolve"
	}
	for _, g := range gws {
		if st.Domain[g.Ifindex] == "" {
			return fmt.Sprintf("the route to it leaves the SR domain (%s)", ifNameOr(g.Ifindex))
		}
	}
	return ""
}

func ifNameOr(idx int) string {
	if n, err := kernelIfName(idx); err == nil {
		return n
	}
	return fmt.Sprintf("interface %d", idx)
}

// srv6GW is the gateway of IPv6 routes with several SIDs: the kernel makes a multipath
// route of paths with gateways only. The device has no neighbors and never uses it.
var srv6GW = netip.MustParseAddr("fe80::1")

// prepSRv6 is prep for a route to SIDs.
func (f *vrfFIB) prepSRv6(r *Route) (*Route, error) {
	var st *srv6State
	if f.srv6 != nil {
		st = f.srv6().state()
	}
	if st == nil || !st.Ready {
		why := "segment-routing srv6 is not configured"
		if st != nil {
			why = st.Why
		}
		f.noteOnce(slog.LevelWarn, "srv6", "VPN routes over SRv6 are not installed", "reason", why)
		return nil, fmt.Errorf("%w: SRv6: %s", errFIBPending, why)
	}
	delete(f.warned, "srv6")
	var paths []PathNH
	last := "no SID"
	for _, h := range r.paths() {
		key := "sid " + h.SID.String()
		if x, ok := st.policy(h.Color, h.Addr, h.SID); ok { // srv6_policy.go
			if _, own := st.ownLocator(h.SID); !own && len(paths) < maxNextHops {
				x.Weight = h.Weight
				paths = append(paths, x)
				delete(f.warned, key)
				continue
			}
		}
		if last = srv6Reach(f.global, st, h.SID); last != "" {
			f.noteOnce(slog.LevelInfo, key, "VPN routes are not installed: their SID cannot be reached", "sid", h.SID, "reason", last)
			continue
		}
		delete(f.warned, key)
		if len(paths) < maxNextHops {
			paths = append(paths, PathNH{Ifindex: st.Ifindex, Weight: h.Weight, SID: h.SID})
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: SID %s: %s", errFIBPending, r.SID, last)
	}
	cp := *r
	cp.Onlink = false
	if len(paths) > 1 && r.Prefix.Addr().Is6() {
		for i := range paths {
			paths[i].Addr = srv6GW
		}
	}
	cp.pol, cp.Color = paths[0].pol, 0
	cp.NextHop, cp.Ifindex, cp.SID, cp.SIDSrc, cp.Weight, cp.Labels, cp.Alt = paths[0].Addr, paths[0].Ifindex, paths[0].SID, st.Source, paths[0].Weight, nil, nil
	if len(paths) > 1 {
		cp.Alt = paths[1:]
	}
	return &cp, nil
}

// srv6Follow has the VRFs export and program their routes again after a change of the
// SRv6 state.
func (m *VRFs) srv6Follow() {
	m.mu.Lock()
	m.srv6Border() // a runtime that has just started does not know the SIDs
	m.mu.Unlock()
	m.releak()
	for _, v := range m.list() {
		if v.mrib != nil {
			v.mrib.ResyncMPLS()
		}
	}
}

// srv6VPPModes keeps the kernel in charge of what VPP cannot do: it has no localsid that
// serves IPv4 and IPv6 of a VRF like End.DT46, and packets it decapsulated would have to
// find the VRFs' other routes there.
func srv6VPPModes(c *Config, set func(name, why string)) {
	if c.SRv6 == nil {
		return
	}
	vrfs := map[string]bool{}
	for _, v := range srv6WantOf(c).VRFs {
		vrfs[v.Name] = true
	}
	for _, i := range c.Interfaces {
		if i.SRv6 && i.VRF == "" {
			set(i.Name, "SRv6 domain (segment-routing srv6: the kernel has the SIDs)")
		} else if vrfs[i.VRF] {
			set(i.Name, "VRF "+i.VRF+" uses SRv6")
		}
	}
}

// sidNet is the part of the domain a received SID lies in: its locator, if the sender
// says how long that is, or the SID alone.
func sidNet(sid netip.Addr, a *pathAttrs) netip.Prefix {
	if !sid.IsValid() {
		return netip.Prefix{}
	}
	s, _ := a.srv6L3()
	s.SID = sid
	return s.net()
}

// srv6Ref and srv6Unref count the imported routes per locator, for the border of the SR
// domain. Caller holds mu.
func (m *VRFs) srv6Ref(ir importedRoute) {
	if !ir.sidNet.IsValid() {
		return
	}
	if m.sidNets == nil {
		m.sidNets = map[netip.Prefix]int{}
	}
	if m.sidNets[ir.sidNet]++; m.sidNets[ir.sidNet] == 1 {
		m.srv6Border()
	}
}

func (m *VRFs) srv6Unref(ir importedRoute) {
	if !ir.sidNet.IsValid() {
		return
	}
	if m.sidNets[ir.sidNet]--; m.sidNets[ir.sidNet] <= 0 {
		delete(m.sidNets, ir.sidNet)
		m.srv6Border()
	}
}

func (m *VRFs) srv6Border() {
	if m.srv6 == nil {
		return
	}
	m.srv6().setRemote("bgp", slices.Collect(maps.Keys(m.sidNets)))
}
