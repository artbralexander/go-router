package main

import (
	"fmt"
	"net/netip"
	"strconv"
)

// IOS grammar and rendering of the interface settings in iface_config.go.

// addIfaceGrammar adds the interface area's commands to the interface and global modes.
func addIfaceGrammar(g map[string]*cliNode) {
	ifc := func(f func(ic *InterfaceConf, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.ifConf(b.iface), t) }
	}
	speed := func(ic *InterfaceConf, t []string) error {
		if t[1] == "auto" {
			ic.Speed = 0
			return nil
		}
		ic.Speed = atoi(t[1])
		return nil
	}
	duplex := func(d string) func(ic *InterfaceConf, t []string) error {
		return func(ic *InterfaceConf, _ []string) error { ic.Duplex = d; return nil }
	}
	g[modeIf].children = append(g[modeIf].children,
		kw("shutdown", "Shutdown the selected interface").set(ifc(func(ic *InterfaceConf, _ []string) error {
			ic.Shutdown = true
			return nil
		})),
		kw("mac-address", "Manually set interface MAC address",
			param("H.H.H", "MAC address").set(ifc(func(ic *InterfaceConf, t []string) error {
				mac, err := parseMACAddr(t[1])
				if err != nil {
					return err
				}
				ic.MACAddress = mac
				return nil
			}))),
		kw("speed", "Configure speed operation",
			param("<10-100000>", "Speed in Mb/s: 10, 100, 1000, 2500, 5000, 10000, 25000, 40000, 50000, 100000").set(ifc(speed)).key(1),
			kw("auto", "Autonegotiate the speed").set(ifc(speed)).key(1)),
		kw("duplex", "Configure duplex operation",
			kw("full", "Force full duplex operation").set(ifc(duplex("full"))).key(1),
			kw("half", "Force half-duplex operation").set(ifc(duplex("half"))).key(1),
			kw("auto", "Autonegotiate the duplex").set(ifc(duplex(""))).key(1)),
		kw("negotiation", "Link autonegotiation",
			kw("auto", "Negotiate speed and duplex with the link partner").negatable().set(ifc(func(ic *InterfaceConf, t []string) error {
				ic.NoNegotiation = t[0] == "no"
				return nil
			}))),
	)
	for _, c := range g[modeIf].children {
		switch c.word {
		case "encapsulation":
			for _, e := range c.children {
				if e.word != "dot1q" {
					continue
				}
				for _, p := range e.children {
					p.keyLen = 1 // one encapsulation per interface: a new one replaces it
					p.children = append(p.children, kw("second-dot1q", "Inner VLAN of a double-tagged (QinQ) subinterface",
						param("<1-4094>", "Inner VLAN id").set(ifc(func(ic *InterfaceConf, t []string) error {
							ic.VLANID, ic.InnerVLAN, ic.VLANProtocol = atoi(t[2]), atoi(t[4]), ""
							return nil
						})).key(1)))
				}
			}
			dot1ad := func(ic *InterfaceConf, t []string) error {
				ic.VLANID, ic.VLANProtocol, ic.InnerVLAN = atoi(t[2]), "802.1ad", 0
				if len(t) == 5 {
					ic.InnerVLAN = atoi(t[4])
				}
				return nil
			}
			c.children = append(c.children, kw("dot1ad", "IEEE 802.1ad service VLAN (outer tag, ethertype 0x88a8)",
				param("<1-4094>", "Service VLAN id",
					kw("dot1q", "Customer VLAN (inner tag)",
						param("<1-4094>", "Customer VLAN id").set(ifc(dot1ad)).key(1)),
				).set(ifc(dot1ad)).key(1)))
		case "ip":
			c.children = append(c.children,
				kw("unnumbered", "Enable IP processing without an explicit address",
					interfaceParam("Interface whose IPv4 address to use").set(ifc(func(ic *InterfaceConf, t []string) error {
						ic.Unnumbered = t[2]
						return nil
					}))),
				kw("proxy-arp", "Enable proxy ARP").set(ifc(func(ic *InterfaceConf, _ []string) error {
					ic.ProxyARP = true
					return nil
				})))
		case "ipv6":
			for _, n := range c.children {
				if n.word != "nd" {
					continue
				}
				n.children = append(n.children, kw("proxy", "Answer neighbor solicitations for an address on another link",
					param("X:X::X", "IPv6 address").set(ifc(func(ic *InterfaceConf, t []string) error {
						a := netip.MustParseAddr(t[3]).String()
						for _, x := range ic.ProxyND {
							if x == a {
								return nil
							}
						}
						ic.ProxyND = append(ic.ProxyND, a)
						return nil
					})).many()))
			}
		}
	}

	// global: IGMP/MLD snooping on the switch and bridge groups
	for _, c := range g[modeGlobal].children {
		if c.word == "ip" {
			c.children = append(c.children, kw("igmp", "Global IGMP configuration", igmpGlobal(), igmpGlobalVRF(), // the latter: ios_pimgroups.go
				kw("snooping", "Snoop IGMP and MLD membership on the switch and bridge groups (on by default)",
					kw("querier", "Send IGMP and MLD queries when no multicast router does").set(func(b *iosB, _ []string) error {
						b.l2().SnoopingQuerier = true
						return nil
					}),
				).negatable().set(func(b *iosB, t []string) error {
					b.l2().NoSnooping = t[0] == "no"
					return nil
				}).many()))
		}
	}

	// global: static ARP and IPv6 neighbor entries
	arp := func(b *iosB, t []string) error {
		i := 1
		n := StaticNeighbor{}
		if t[1] == "vrf" {
			n.VRF, i = t[2], 3
		}
		n.Address = netip.MustParseAddr(t[i]).String()
		mac, err := parseMACAddr(t[i+1])
		if err != nil {
			return err
		}
		n.MAC = mac
		if len(t) > i+3 {
			n.Interface = t[i+3]
		}
		b.setNeighbor(n)
		return nil
	}
	arpEntry := func(key int) *cliNode {
		return param("A.B.C.D", "IP address of ARP entry",
			param("H.H.H", "48-bit hardware address of ARP entry",
				kw("arpa", "ARPA type ARP",
					interfaceParam("Interface the address is on").set(arp).key(key),
				).set(arp).key(key)))
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("arp", "Set a static ARP entry",
			kw("vrf", "Configure static ARP for a VPN Routing/Forwarding instance",
				param("WORD", "VRF name", arpEntry(4))),
			arpEntry(2)))
	for _, c := range g[modeGlobal].children {
		if c.word != "ipv6" {
			continue
		}
		c.children = append(c.children, kw("neighbor", "Neighbor",
			param("X:X::X", "IPv6 address",
				interfaceParam("Interface",
					param("H.H.H", "48-bit hardware address").set(func(b *iosB, t []string) error {
						mac, err := parseMACAddr(t[4])
						if err != nil {
							return err
						}
						b.setNeighbor(StaticNeighbor{Address: netip.MustParseAddr(t[2]).String(), Interface: t[3], MAC: mac})
						return nil
					}).key(4)))))
	}
}

// setNeighbor adds a static neighbor, replacing one for the same address and table.
func (b *iosB) setNeighbor(n StaticNeighbor) {
	for i, x := range b.c.Neighbors {
		if x.Address == n.Address && x.VRF == n.VRF && (x.Interface == n.Interface || x.Interface == "" || n.Interface == "") {
			b.c.Neighbors[i] = n
			return
		}
	}
	b.c.Neighbors = append(b.c.Neighbors, n)
}

// encapLine is the "encapsulation" line of a subinterface, or "".
func (ic InterfaceConf) encapLine() string {
	switch {
	case ic.VLANProtocol == "802.1ad" && ic.InnerVLAN != 0:
		return fmt.Sprintf("encapsulation dot1ad %d dot1q %d", ic.vlan(), ic.InnerVLAN)
	case ic.VLANProtocol == "802.1ad":
		return fmt.Sprintf("encapsulation dot1ad %d", ic.vlan())
	case ic.InnerVLAN != 0:
		return fmt.Sprintf("encapsulation dot1q %d second-dot1q %d", ic.vlan(), ic.InnerVLAN)
	case ic.VLANID != 0:
		return fmt.Sprintf("encapsulation dot1q %d", ic.VLANID)
	}
	return ""
}

// ifaceSettingLines are the per-interface lines of this area, in the order IOS shows them.
func ifaceSettingLines(ic InterfaceConf) []string {
	var out []string
	if ic.MACAddress != "" {
		out = append(out, "mac-address "+ciscoMAC(ic.MACAddress))
	}
	if ic.AnycastGateway { // evpn_irb_config.go
		out = append(out, "fabric forwarding mode anycast-gateway")
	}
	if ic.Unnumbered != "" {
		out = append(out, "ip unnumbered "+ic.Unnumbered)
	}
	if ic.ProxyARP {
		out = append(out, "ip proxy-arp")
	}
	for _, a := range ic.ProxyND {
		out = append(out, "ipv6 nd proxy "+a)
	}
	if ic.Speed != 0 {
		out = append(out, "speed "+strconv.Itoa(ic.Speed))
	}
	if ic.Duplex != "" {
		out = append(out, "duplex "+ic.Duplex)
	}
	if ic.NoNegotiation {
		out = append(out, "no negotiation auto")
	}
	if ic.Shutdown {
		out = append(out, "shutdown")
	}
	return out
}

// renderNeighbors writes the static ARP and IPv6 neighbor entries.
func renderNeighbors(w func(int, string, ...any), sep func(), c *Config) {
	if len(c.Neighbors) == 0 {
		return
	}
	for _, n := range c.Neighbors {
		a := netip.MustParseAddr(n.Address)
		switch {
		case a.Is6():
			w(0, "ipv6 neighbor %s %s %s", n.Address, n.Interface, ciscoMAC(n.MAC))
		default:
			line := "arp "
			if n.VRF != "" {
				line += "vrf " + n.VRF + " "
			}
			line += n.Address + " " + ciscoMAC(n.MAC) + " arpa"
			if n.Interface != "" {
				line += " " + n.Interface
			}
			w(0, "%s", line)
		}
	}
	sep()
}
