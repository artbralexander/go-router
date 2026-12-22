package main

import (
	"fmt"
	"net"
	"net/netip"
)

// "neighbor X update-source" and "tunnel source" take an address or, as on IOS, an
// interface whose address is used.

// interfaceAddrs lists an interface's addresses, the primary one of each family first.
var interfaceAddrs = func(name string) ([]netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("no interface %s", name)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

// otherFamily reports an update-source address that cannot be the source of a session to
// dest. A peer group with one address may hold neighbors of both families: those of the
// other family use the default source.
func otherFamily(spec string, dest netip.Addr) bool {
	a, err := netip.ParseAddr(spec)
	return err == nil && a.Unmap().Is4() != dest.Unmap().Is4()
}

// sourceAddr is the local address for a session to dest. An empty spec, or an address of
// the other family, leaves the choice to the kernel (the zero address).
func sourceAddr(spec string, dest netip.Addr) (netip.Addr, error) {
	if spec == "" || otherFamily(spec, dest) {
		return netip.Addr{}, nil
	}
	if a, err := netip.ParseAddr(spec); err == nil {
		return a, nil
	}
	addrs, err := interfaceAddrs(spec)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("update-source: %w", err)
	}
	for _, a := range addrs {
		if a.Is4() == dest.Is4() && a.IsLinkLocalUnicast() == dest.IsLinkLocalUnicast() {
			return a, nil
		}
	}
	family := "IPv4"
	if dest.Is6() {
		family = "IPv6"
	}
	return netip.Addr{}, fmt.Errorf("update-source: %s has no %s address", spec, family)
}

// tunnelSource resolves "tunnel source". An interface must have its IPv4 address in the
// configuration: the tunnel is created with it, before DHCP could supply one.
func tunnelSource(interfaces []InterfaceConf, spec string) (string, error) {
	return tunnelSourceFamily(interfaces, spec, false)
}

// tunnelSourceFamily is tunnelSource for a tunnel over IPv4 or, with v6, over IPv6:
// the interface's first global IPv6 address in the configuration.
func tunnelSourceFamily(interfaces []InterfaceConf, spec string, v6 bool) (string, error) {
	if _, err := netip.ParseAddr(spec); err == nil || spec == "" {
		return spec, nil
	}
	for _, ic := range interfaces {
		if ic.Name != spec {
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() != v6 && (!v6 || p.Addr().IsGlobalUnicast()) {
				return p.Addr().String(), nil
			}
		}
	}
	if v6 {
		return "", fmt.Errorf("tunnel source %s: the interface needs a global \"ipv6 address\" in the configuration", spec)
	}
	return "", fmt.Errorf("tunnel source %s: the interface needs an \"ip address\" in the configuration", spec)
}
