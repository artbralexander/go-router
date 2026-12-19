package main

import (
	"log/slog"
	"net"
	"net/netip"
)

// The routes to delegated prefixes, for the DHCPv6 server (its bindings) and the
// relay agent (the delegations it relays): protocol dhcp6-pd in the RIB of the VRF,
// through the requesting router's address on the interface it is reached on.

const protoDHCP6PD = "dhcp6-pd"

func (r *Router) dhcp6PDRoute(b dh6Binding, add bool) {
	r.pdRoute(b.VRF, b.Prefix, b.Via, b.Interface, add)
}

func (r *Router) pdRoute(vrf string, p netip.Prefix, via netip.Addr, ifname string, add bool) {
	m := r.ribOf(vrf)
	if m == nil {
		slog.Warn("delegated prefix: no routing table", "prefix", p, "vrf", vrf)
		return
	}
	if !add {
		m.Delete(protoDHCP6PD, p)
		slog.Info("delegated prefix route removed", "prefix", p, "vrf", vrf)
		return
	}
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		slog.Warn("delegated prefix: interface", "prefix", p, "if", ifname, "err", err)
		return
	}
	m.Set(&Route{Prefix: p, NextHop: via, Ifindex: ifc.Index, Proto: protoDHCP6PD, Distance: 1})
	slog.Info("delegated prefix routed", "prefix", p, "via", via, "if", ifname, "vrf", vrf)
}
