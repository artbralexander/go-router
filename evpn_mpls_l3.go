package main

import (
	"net/netip"
	"slices"
)

// Routing with EVPN over MPLS (RFC 9136 section 4.4.2 without an overlay index, and
// symmetric IRB of RFC 9135 with MPLS labels). The label is that of the VRF, which VPNv4
// uses as well (mpls_bgp.go): what arrives with it is routed in the VRF, and what is sent
// goes through the VRF's kernel table with the PE's label under the transport labels.
// Nothing here needs a device of its own.
//
//   - "advertise l2vpn evpn" in a VRF's address family sends its routes as type 5 routes
//     and takes those of others, by the VRF's route targets;
//   - the interface of a bridge domain ("interface BDI10", the bridge l2bd10) is the
//     router's address in an instance. The addresses of the hosts there are advertised
//     with a second label, the VRF's, and the VRFs of the other PEs route to them.

// eviOfBridge is the running instance an interface is the router's side of, or 0.
func (c *Config) eviOfBridge(name string) uint32 {
	if c.EVPN == nil || len(c.EVPN.Instances) == 0 || !isL2VPNDevice(name) {
		return 0
	}
	if p, _ := planEVPNMPLS(c); p != nil {
		for _, x := range p.EVIs {
			if l2BridgeName(x.Bridge) == name {
				return x.ID
			}
		}
	}
	return 0
}

// planIRBMPLS is planIRB for the instances over MPLS.
func planIRBMPLS(c *Config) irbPlan {
	p := irbPlan{MAC: c.gatewayMAC(), VNIs: map[uint32]irbVNI{}}
	ev, _ := planEVPNMPLS(c)
	if ev == nil {
		return p
	}
	for _, x := range ev.EVIs {
		v := irbVNI{Bridge: l2BridgeName(x.Bridge)}
		if ic := c.ifaceByName(v.Bridge); ic != nil {
			v.Gateway, _ = c.anycastGateway(*ic)
			for _, a := range ic.Addresses {
				if a, err := netip.ParsePrefix(a); err == nil {
					v.Addrs = append(v.Addrs, a)
				}
			}
			v.VRF = ic.VRF
			if v.Gateway && c.vrrpOn(ic.Name) {
				p.Idle = append(p.Idle, irbIdle{Interface: ic.Name, Why: "vrrp on an anycast gateway: every PE already answers for the gateway address, remove one of the two"})
			}
			v.Learn = len(v.Addrs) > 0
			v.Neigh = v.Learn || v.Gateway
		}
		if j := slices.IndexFunc(c.VRFs, func(y VRFConfig) bool { return y.Name == v.VRF }); v.VRF != "" && j >= 0 {
			switch vp, err := c.VRFs[j].params(c.BGP.ASN, c.routerID); {
			case err != nil:
			case c.VRFs[j].VNI != 0:
				p.Idle = append(p.Idle, irbIdle{Interface: v.Bridge, VNI: x.ID, Why: "routing over MPLS: vrf " + v.VRF + " has a vni and routes over VXLAN"})
			case !vp.vpn:
				p.Idle = append(p.Idle, irbIdle{Interface: v.Bridge, VNI: x.ID, Why: "routing over MPLS: vrf " + v.VRF + " has no rd"})
			case ev.SRv6 && !c.VRFs[j].srv6Any():
				p.Idle = append(p.Idle, irbIdle{Interface: v.Bridge, VNI: x.ID, Why: "routing over SRv6: vrf " + v.VRF + " has no locator (segment-routing srv6 locator in its address family of router bgp)"})
			default:
				v.L3Label, v.L3RT = vp.label, vp.exportRT
			}
		}
		p.VNIs[x.ID] = v
	}
	return p
}

// evpnType5 reports whether a VRF exchanges the routes of a family as EVPN routes with
// MPLS labels. One with an L3VNI does it over VXLAN.
func (v *VRFConfig) evpnType5(ip4 bool) bool {
	fam := map[bool]string{true: "ipv4", false: "ipv6"}[ip4]
	return v.RD != "" && v.VNI == 0 && v.BGP != nil && v.BGP.AFOptions[fam].AdvertiseEVPN
}

// vrfHostsMPLS: the VRF installs the addresses of hosts at other PEs.
func (c *Config) vrfHostsMPLS(name string) bool {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
	if i < 0 || c.BGP == nil {
		return false
	}
	if v := &c.VRFs[i]; v.evpnType5(true) || v.evpnType5(false) {
		return true
	}
	for _, v := range planIRBMPLS(c).VNIs {
		if v.VRF == name && v.L3Label != 0 && v.Learn {
			return true
		}
	}
	return false
}

// evpnMPLSRouting: some VRF exchanges routes over EVPN with MPLS labels, so labelled
// packets come from the neighbors in that family.
func (c *Config) evpnMPLSRouting() bool {
	return slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.VNI == 0 && c.vrfHostsMPLS(v.Name) })
}

// exportType5 gives the default instance a route of a VRF as a type 5 route with the
// VRF's label, or takes it back (a nil, or the VRF does not do that any more).
func (m *VRFs) exportType5(v *VRF, n nlri, a *pathAttrs) {
	if a == nil && !v.type5s[n] {
		return
	}
	t5, extra := (&evpnRoute{Type: evpnIPPrefix, RD: v.p.rd, Prefix: n.Prefix, Labels: []uint32{v.p.label << 4}}).nlri()
	if a == nil || !v.cfg.evpnType5(n.Prefix.Addr().Is4()) || len(v.p.exportRT) == 0 {
		if v.type5s[n] {
			delete(v.type5s, n)
			m.global.RemoveLocal(t5)
		}
		return
	}
	a = a.clone()
	a.NextHop, a.LinkLocal = netip.Addr{}, netip.Addr{} // not the CE's: exportAttrs sets ours
	setRouteTargets(a, v.p.exportRT)
	m.srv6Export(v, n.Fam, a) // to neighbors with "encapsulation-type srv6"
	v.type5s[n] = true
	m.global.SetLocal(t5, a, extra)
}

// wantsMPLS decides whether a VRF without an L3VNI takes a type 5 route, or the address of
// a type 2 route.
func (m *VRFs) wantsMPLS(v *VRF, best *bgpPath, p netip.Prefix, field uint32, host *hostImport, srv6 bool) bool {
	if !v.p.vpn || !srv6 && fieldLabel(field) < mplsLabelMin || !mplsEncap(best.Attrs.ExtCommunities) || !rtMatch(best.Attrs.ExtCommunities, v.p.importRT) {
		return false
	}
	if host == nil {
		return v.cfg.evpnType5(p.Addr().Is4())
	}
	return v.hostRoutes && !m.local.has(v.name, p.Addr()) && !m.movedSince(v, p.Addr(), host.seq)
}

// movedSince: another PE has a later route for the address. The labels of the PEs differ,
// so the VRF is told by its route targets.
func (m *VRFs) movedSince(v *VRF, a netip.Addr, seq uint32) bool {
	for n, best := range m.hosts[a] {
		if best.src.peer.externalFabric() {
			continue
		}
		if r, err := evpnFromKey(n.EVPN, best.extra); err != nil || len(r.Labels) < 2 || !mplsEncap(best.Attrs.ExtCommunities) || !rtMatch(best.Attrs.ExtCommunities, v.p.importRT) {
			continue
		}
		if s, _ := mobilityFromEC(best.Attrs.ExtCommunities); s > seq {
			return true
		}
	}
	return false
}
