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

// sourceAddr is the local address for a session to dest. An empty spec leaves the
// choice to the kernel (the zero address).
func sourceAddr(spec string, dest netip.Addr) (netip.Addr, error) {
	if spec == "" {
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
	if _, err := netip.ParseAddr(spec); err == nil || spec == "" {
		return spec, nil
	}
	for _, ic := range interfaces {
		if ic.Name != spec {
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
				return p.Addr().String(), nil
			}
		}
	}
	return "", fmt.Errorf("tunnel source %s: the interface needs an \"ip address\" in the configuration", spec)
}
