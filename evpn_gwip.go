package main

import (
	"net/netip"
	"slices"
)

// The gateway address in type 5 routes (RFC 9136 section 3.1, "GW IP" overlay index).
//
// A type 5 route usually leads to the VTEP that sent it. When the way to the prefix is a
// host in a VNI, a firewall for example, the route can name that host instead. The other
// VTEPs then look up where the host is, through its MAC/IP route (type 2), and send there
// directly. When the host moves, one type 2 route changes, and every prefix behind it
// follows at once.
//
//   - Sending ("export-gateway-ip" in a VRF's address family): the next hop of a VRF route
//     becomes the gateway if this VTEP advertises the addresses of the hosts in its subnet.
//     Otherwise nobody could find it, and the route is sent as before.
//   - Receiving ("enable-resolve-overlay-index" in address family l2vpn evpn): the VRF's RIB
//     resolves the gateway (Route.overlay), through a connected subnet, a host route or a
//     type 5 route without a gateway. While it cannot, the route is not used.
//
// The VNI and router MAC stay in the route, so that a receiver that does not look at the
// gateway sends to this VTEP. This router did so before it knew gateways, and still does
// without the line. RFC 9136 has a route without a VNI for receivers that must use the
// gateway: that one is always resolved.

// vrfGateways is what a VRF does with gateways.
type vrfGateways struct {
	Subnets []netip.Prefix // whose hosts this VTEP advertises
	Resolve bool
}

func (c *Config) vrfGateways(name string) (g vrfGateways) {
	if c.BGP == nil {
		return g
	}
	g.Resolve = c.BGP.AFOptions["evpn"].ResolveOverlayIndex
	for _, v := range planIRB(c).VNIs {
		if v.VRF == name && v.L3VNI != 0 && v.Learn {
			g.Subnets = append(g.Subnets, v.Addrs...)
		}
	}
	slices.SortFunc(g.Subnets, comparePrefix)
	return g
}

func (v *VRF) type5Via(p netip.Prefix, gw netip.Addr) (nlri, []byte) {
	return (&evpnRoute{Type: evpnIPPrefix, RD: v.p.evpnRD, Prefix: p, GW: gw, Labels: []uint32{v.cfg.VNI}}).nlri()
}

// overlayGateway is the gateway a type 5 route names, invalid without one.
func (r *evpnRoute) overlayGateway() netip.Addr {
	if r.Type != evpnIPPrefix || !r.GW.IsValid() || r.GW.IsUnspecified() {
		return netip.Addr{}
	}
	return r.GW
}

// badOverlay: a route with two overlay indexes, or an address no host has, is treated as
// withdrawn (RFC 9136 section 3.1).
func (r *evpnRoute) badOverlay() bool {
	gw := r.overlayGateway()
	return gw.IsValid() && (r.ESI != [10]byte{} || gw.IsMulticast() || gw.IsLoopback() || gw.IsLinkLocalUnicast() || gw.Is4In6())
}

// byGateway reports whether the VRF uses the gateway of a route.
func (v *VRF) byGateway(gw netip.Addr, vni uint32) bool {
	return gw.IsValid() && (v.gw.Resolve || vni == 0)
}

// overlay: the path leads to a gateway in the VRF.
func (x *bgpPath) overlay() bool { return x.vpn != nil && x.vpn.Gateway.IsValid() }

// gatewayOf is the gateway to name in the type 5 route of a VRF route, invalid for none:
// not configured, no next hop or several, or one the other VTEPs would not find.
// VRFs.mu is held.
func (v *VRF) gatewayOf(n nlri, best *bgpPath) netip.Addr {
	fam := "ipv6"
	if n.Prefix.Addr().Is4() {
		fam = "ipv4"
	}
	if v.cfg.BGP == nil || !v.cfg.BGP.AFOptions[fam].ExportGatewayIP || v.mrib == nil {
		return netip.Addr{}
	}
	var gw netip.Addr
	if best.src != nil {
		if v.bgp.multipath(n) {
			return gw
		}
		gw = best.Attrs.NextHop.Unmap()
	} else if r, ok := v.mrib.selectedRoute(n.Prefix); ok && r.Type == "" && r.Encap == "" && len(r.Alt) == 0 {
		gw = r.NextHop
	}
	if !gw.IsValid() || gw.Is4() != n.Prefix.Addr().Is4() ||
		!slices.ContainsFunc(v.gw.Subnets, func(p netip.Prefix) bool { return p.Contains(gw) && p.Addr() != gw }) {
		return netip.Addr{}
	}
	return gw
}

// multipath: several paths of n are installed.
func (b *BGP) multipath(n nlri) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[n]
	return d != nil && len(d.multi) > 0
}
