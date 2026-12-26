package main

// The wave B tunnels at the edges of other areas: what the firewall must let in
// (firewall_allow.go), and why VPP leaves them to the kernel (tcp_mss.go, vppPortModes).

import (
	"net/netip"
	"strconv"
)

// tunnelsWaveB opens what the input policy must accept for a tunnel: GRE (with NHRP)
// from anywhere to a multipoint tunnel's source, GRE from a destination given as a
// host name (its address changes), and VXLAN or GENEVE from the remote endpoints.
func (a *allowList) tunnelsWaveB(ic InterfaceConf) {
	g := ic.GRE
	m := g.mode()
	switch {
	case g.Mode == modeMPLSTE: // RSVP is let in per interface (firewall_allow.go)
	case g.access():
		a.accessTunnel(ic) // v6access.go
	case m.multipoint:
		if src, err := g.resolveSource(a.c.Interfaces); err == nil {
			if dm, err := nftPrefixMatch("daddr", src); err == nil {
				a.add("dmvpn multipoint gre", "%s meta l4proto 47", dm)
			}
		}
	case m.udp == 0 && g.hostDestination():
		if src, err := g.resolveSource(a.c.Interfaces); err == nil {
			if dm, err := nftPrefixMatch("daddr", src); err == nil {
				a.add("gre tunnel to a host name", "%s meta l4proto "+m.proto, dm)
			}
		}
	case m.udp != 0:
		port := strconv.Itoa(g.port())
		for _, r := range g.tunnelRemotes() {
			if sm, ok := fromPeer(r); ok {
				a.add(m.words+" interface", "%sudp dport "+port, sm)
			}
		}
		if g.Group != "" {
			a.add(m.words+" interface, multicast flooding", "udp dport %s", port)
		}
	}
}

// ipsecPeer opens IKE and ESP for a protected tunnel: from its peer, or, multipoint, from
// anywhere to its source.
func (a *allowList) ipsecPeer(ic InterfaceConf) {
	m, ok := fromPeer(ic.GRE.Destination)
	if ic.GRE.mode().multipoint {
		src, err := ic.GRE.resolveSource(a.c.Interfaces)
		if err == nil {
			m, err = nftPrefixMatch("daddr", src)
			m += " "
		}
		ok = err == nil
	}
	if isVTemplate(ic.Name) { // clients come from anywhere
		m, ok = "", true
		if src, err := ic.GRE.resolveSource(a.c.Interfaces); err == nil {
			if dm, err := nftPrefixMatch("daddr", src); err == nil {
				m = dm + " "
			}
		}
	}
	if ok && !ic.Shutdown {
		a.add("ipsec ikev2", "%sudp dport { 500, 4500 }", m)
		a.add("ipsec esp", "%smeta l4proto 50", m)
	}
}

// kernelOnly says why VPP cannot carry a GRE over IPv4 tunnel that it otherwise would.
func (g *GREConfig) kernelOnly() string {
	switch {
	case g.greProtected():
		return "tunnel protection (IPsec runs in the kernel)" // ipsec_gre.go
	case g.Keepalive != nil:
		return "keepalive (sent and answered by the kernel's tunnel)"
	case g.NHRP != nil:
		return "ip nhrp (DMVPN runs on a kernel GRE device)"
	case g.hostDestination():
		return "tunnel destination is a host name"
	}
	return ""
}

// geneveVPPPorts puts in kernel mode the ports a GENEVE interface reaches its
// destination through (Linux GENEVE has no source address): those on its subnet.
func geneveVPPPorts(c *Config, ic InterfaceConf, why string, set func(name, why string)) {
	dst, err := netip.ParseAddr(ic.GRE.Destination)
	if err != nil {
		return
	}
	for _, p := range c.Interfaces {
		if p.GRE != nil || p.VRF != "" {
			continue
		}
		for _, a := range p.Addresses {
			if pfx, err := netip.ParsePrefix(a); err == nil && pfx.Masked().Contains(dst) {
				set(p.Name, "towards "+ic.Name+": "+why)
			}
		}
	}
}
