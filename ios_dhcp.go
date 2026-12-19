package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ============================================================================
// IOS grammar and rendering of the DHCPv4 server ("ip dhcp pool", "ip dhcp
// excluded-address", "ip dhcp database") and the relay agents ("ip
// helper-address", "ip dhcp relay information ...", "ipv6 dhcp relay
// destination").
// ============================================================================

func (b *iosB) dhcp() *DHCPConfig {
	if b.c.DHCP == nil {
		b.c.DHCP = &DHCPConfig{}
	}
	return b.c.DHCP
}

func (b *iosB) dhcpPool() *DHCPIfaceConf { return &b.c.DHCP.Interfaces[b.pool] }

func (b *iosB) relay() *DHCPRelayConfig {
	if b.c.DHCPRelay == nil {
		b.c.DHCPRelay = &DHCPRelayConfig{}
	}
	return b.c.DHCPRelay
}

func dhcpGlobal() *cliNode {
	excl := func(vrfAt int) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			x := DHCPExcludeConf{Start: t[vrfAt+3]}
			if vrfAt > 0 {
				x.VRF = t[4]
			}
			if len(t) > vrfAt+4 {
				x.End = t[vrfAt+4]
			}
			b.dhcp().Excluded = append(b.dhcp().Excluded, x)
			return nil
		}
	}
	exclRange := func(vrfAt int) *cliNode {
		return param("A.B.C.D", "Low IP address",
			param("A.B.C.D", "High IP address").set(excl(vrfAt)).many()).set(excl(vrfAt)).many()
	}
	policy := func(p string) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error { b.relay().Policy = p; return nil }
	}
	return kw("dhcp", "Configure DHCP server and relay agent",
		kw("database", "Lease database file",
			param("WORD", "File path").set(func(b *iosB, t []string) error {
				b.dhcp().LeasesFile = t[3]
				return nil
			})),
		kw("pool", "Configure DHCP address pools",
			interfaceParam("Pool name: a LAN interface, or any name for a pool with a network statement").enter(modeDHCPPool).set(func(b *iosB, t []string) error {
				d := b.dhcp()
				name, addr := ifRef(t[3])
				for i, p := range d.Interfaces {
					if p.Name == name && p.Address == addr {
						b.pool = i
						return nil
					}
				}
				d.Interfaces = append(d.Interfaces, DHCPIfaceConf{Name: name, Address: addr})
				b.pool = len(d.Interfaces) - 1
				return nil
			})),
		kw("excluded-address", "Prevent DHCP from assigning certain addresses",
			exclRange(0),
			kw("vrf", "Exclude addresses of a VRF's pools",
				param("WORD", "VRF name", exclRange(2)))),
		kw("relay", "DHCP relay agent",
			kw("information", "Relay agent information option (option 82)",
				kw("option", "Insert relay agent information in relayed requests").set(func(b *iosB, _ []string) error {
					b.relay().Information = true
					return nil
				}),
				kw("policy", "What to do with requests that already carry the option",
					kw("drop", "Drop the request").set(policy("drop")),
					kw("keep", "Forward it unchanged").set(policy("keep")),
					kw("replace", "Replace it with this agent's (default)").set(policy("replace"))),
				kw("check", "Check the option in replies (default)").negatable().set(func(b *iosB, t []string) error {
					b.relay().NoCheck = t[0] == "no"
					return nil
				}))),
	)
}

func dhcpPoolMode() *cliNode {
	network := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[1])
		if err != nil {
			a, err1 := netip.ParseAddr(t[1])
			m, err2 := netip.ParseAddr(t[2])
			if err1 != nil || err2 != nil {
				return fmt.Errorf("bad network %s", strings.Join(t[1:], " "))
			}
			bits := maskBits(m)
			if maskOf(bits) != m {
				return fmt.Errorf("bad mask %s", t[2])
			}
			p = netip.PrefixFrom(a, bits)
		}
		b.dhcpPool().Network = p.String()
		return nil
	}
	option := func(b *iosB, t []string) error {
		o := DHCPOptionConf{Code: atoi(t[1])}
		switch t[2] {
		case "ip":
			o.IP = t[3:]
		case "hex":
			o.Hex = t[3]
		default:
			o.ASCII = strings.Join(t[3:], " ")
		}
		p := b.dhcpPool()
		for i := range p.Options {
			if p.Options[i].Code == o.Code {
				p.Options[i] = o
				return nil
			}
		}
		p.Options = append(p.Options, o)
		return nil
	}
	ipList := func() *cliNode {
		return param("A.B.C.D", "IP address").set(option).many().key(2).repeat()
	}
	return kw("", "",
		kw("network", "Network served by the pool (directly or through relay agents)",
			param("A.B.C.D", "Network number",
				param("A.B.C.D", "Network mask").set(network)),
			param("A.B.C.D/M", "Network and prefix length").set(network)),
		kw("vrf", "VRF of the pool's clients (pools with a network statement)",
			param("WORD", "VRF name").set(func(b *iosB, t []string) error { b.dhcpPool().VRF = t[1]; return nil })),
		kw("address", "Pool addresses",
			kw("range", "Dynamic address range (several may be given)",
				param("A.B.C.D", "First address",
					param("A.B.C.D", "Last address").set(func(b *iosB, t []string) error {
						p := b.dhcpPool()
						if p.RangeStart == "" {
							p.RangeStart, p.RangeEnd = t[2], t[3]
						} else {
							p.Ranges = append(p.Ranges, DHCPRangeConf{t[2], t[3]})
						}
						return nil
					}).many())),
			param("A.B.C.D", "Reserved address",
				kw("hardware-address", "Client MAC address",
					param("H.H.H", "MAC address").set(func(b *iosB, t []string) error {
						mac, _ := net.ParseMAC(t[3])
						b.dhcpPool().Static = append(b.dhcpPool().Static, DHCPStaticConf{MAC: mac.String(), IP: t[1]})
						return nil
					}).many()),
				kw("client-id", "Client identifier (option 61)",
					param("WORD", "Identifier in hex, e.g. 0100.5e11.2233.44").set(func(b *iosB, t []string) error {
						id, err := normClientID(t[3])
						if err != nil {
							return err
						}
						b.dhcpPool().Static = append(b.dhcpPool().Static, DHCPStaticConf{ClientID: id, IP: t[1]})
						return nil
					}).many())),
		),
		kw("default-router", "Default routers (up to 8)",
			param("A.B.C.D", "Router's IP address").set(func(b *iosB, t []string) error {
				p := b.dhcpPool()
				p.Router, p.Routers = t[1], t[2:]
				return nil
			}).repeat()),
		kw("dns-server", "DNS servers (up to 8)",
			param("A.B.C.D", "Server's IP address").set(func(b *iosB, t []string) error { b.dhcpPool().DNS = t[1:]; return nil }).repeat()),
		kw("domain-name", "Domain name",
			param("WORD", "Domain name").set(func(b *iosB, t []string) error { b.dhcpPool().Domain = t[1]; return nil })),
		kw("domain-search", "Domain search list (option 119)",
			param("WORD", "Domain").set(func(b *iosB, t []string) error { b.dhcpPool().DomainSearch = t[1:]; return nil }).repeat()),
		kw("lease", "Address lease time",
			param("<0-365>", "Days",
				param("<0-23>", "Hours",
					param("<0-59>", "Minutes").set(leaseTime),
				).set(leaseTime),
			).set(leaseTime),
			kw("infinite", "Leases never expire").set(func(b *iosB, _ []string) error { b.dhcpPool().LeaseTime = -1; return nil })),
		kw("next-server", "Boot server (siaddr), e.g. a TFTP server",
			param("A.B.C.D", "Server address").set(func(b *iosB, t []string) error { b.dhcpPool().NextServer = t[1]; return nil })),
		kw("bootfile", "Boot file name",
			param("WORD", "File name").set(func(b *iosB, t []string) error { b.dhcpPool().Bootfile = t[1]; return nil })),
		kw("bootfile-arch", "Boot file for one client architecture (option 93, e.g. 7 for x64 UEFI)",
			param("<0-65535>", "Client architecture",
				param("WORD", "File name").set(func(b *iosB, t []string) error {
					p := b.dhcpPool()
					a := atoi(t[1])
					for i := range p.ArchBootfile {
						if p.ArchBootfile[i].Arch == a {
							p.ArchBootfile[i].Bootfile = t[2]
							return nil
						}
					}
					p.ArchBootfile = append(p.ArchBootfile, DHCPArchBoot{a, t[2]})
					return nil
				}).many().key(2))),
		kw("classless-static-route", "Classless static route for the clients (option 121)",
			param("A.B.C.D/M", "Destination",
				param("A.B.C.D", "Router").set(func(b *iosB, t []string) error {
					p := b.dhcpPool()
					r := DHCPRouteConf{Prefix: netip.MustParsePrefix(t[1]).Masked().String(), Gateway: t[2]}
					for i := range p.Routes {
						if p.Routes[i].Prefix == r.Prefix {
							p.Routes[i] = r
							return nil
						}
					}
					p.Routes = append(p.Routes, r)
					return nil
				}).many().key(2))),
		kw("option", "Raw DHCP option",
			param("<1-254>", "Option code",
				kw("ip", "IP addresses", ipList()),
				kw("hex", "Bytes in hex", param("WORD", "Hex string, e.g. 0104.c0a8.0001").set(option).many().key(2)),
				kw("ascii", "Text", param("WORD", "Text").set(option).many().key(2).repeat()))),
	)
}

func leaseTime(b *iosB, t []string) error {
	secs := atoi(t[1]) * 86400
	if len(t) > 2 {
		secs += atoi(t[2]) * 3600
	}
	if len(t) > 3 {
		secs += atoi(t[3]) * 60
	}
	b.dhcpPool().LeaseTime = secs
	return nil
}

// childKW is the keyword child of n named word.
func childKW(n *cliNode, word string) *cliNode {
	for _, c := range n.children {
		if !c.param && c.word == word {
			return c
		}
	}
	return nil
}

// addDHCPGrammar adds the interface commands: helper addresses, the DHCP client's
// options and DHCPv6 relay destinations.
func addDHCPGrammar(g map[string]*cliNode) {
	helper := func(vrfAt int, global bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			s := DHCPRelayServer{Address: t[len(t)-1], Global: global}
			if vrfAt > 0 {
				s.VRF = t[vrfAt]
			}
			r := b.relay()
			for i := range r.Interfaces {
				if r.Interfaces[i].Name == b.iface {
					r.Interfaces[i].Servers = append(r.Interfaces[i].Servers, s)
					return nil
				}
			}
			r.Interfaces = append(r.Interfaces, DHCPRelayIface{Name: b.iface, Servers: []DHCPRelayServer{s}})
			return nil
		}
	}
	ip := childKW(g[modeIf], "ip")
	ip.children = append(ip.children,
		kw("helper-address", "Relay DHCP broadcasts to a server",
			param("A.B.C.D", "Server address").set(helper(0, false)).many(),
			kw("vrf", "The server is in a VRF",
				param("WORD", "VRF name", param("A.B.C.D", "Server address").set(helper(3, false)).many())),
			kw("global", "The server is in the default VRF",
				param("A.B.C.D", "Server address").set(helper(0, true)).many())),
		kw("dhcp", "DHCP client commands", wanDHCPClientGrammar()))

	relay6 := func(vrfAt int, global bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			// ipv6 dhcp relay destination [vrf V|global] ADDR [IFNAME]
			rest := t[4:]
			s := DHCPRelayServer{Global: global}
			if vrfAt > 0 {
				s.VRF, rest = t[5], t[6:]
			} else if global {
				rest = t[5:]
			}
			s.Address = rest[0]
			if len(rest) > 1 {
				s.Interface = rest[1]
			}
			r := b.relay()
			for i := range r.Interfaces6 {
				if r.Interfaces6[i].Name == b.iface {
					r.Interfaces6[i].Servers = append(r.Interfaces6[i].Servers, s)
					return nil
				}
			}
			r.Interfaces6 = append(r.Interfaces6, DHCP6RelayIface{Name: b.iface, Servers: []DHCPRelayServer{s}})
			return nil
		}
	}
	dest := func(vrfAt int, global bool) *cliNode {
		f := relay6(vrfAt, global)
		return param("X:X::X", "Server or relay address (ff05::1:3: all DHCPv6 servers)",
			interfaceNameParam("Outgoing interface (for a link-local or multicast address)").set(f).many()).set(f).many()
	}
	dh6 := childKW(childKW(g[modeIf], "ipv6"), "dhcp")
	dh6.children = append(dh6.children,
		kw("relay", "DHCPv6 relay agent",
			kw("destination", "Relay client messages to this server",
				dest(0, false),
				kw("vrf", "The server is in a VRF", param("WORD", "VRF name", dest(5, false))),
				kw("global", "The server is in the default VRF", dest(0, true)))))
}

// renderDHCP prints the global DHCP server and relay settings and the pools.
func renderDHCP(w func(int, string, ...any), sep func(), d *DHCPConfig, r *DHCPRelayConfig) {
	if r != nil {
		if r.Information {
			w(0, "ip dhcp relay information option")
		}
		if r.Policy != "" {
			w(0, "ip dhcp relay information policy %s", r.Policy)
		}
		if r.NoCheck {
			w(0, "no ip dhcp relay information check")
		}
		if r.RemoteID6 {
			w(0, "ipv6 dhcp-relay option remote-id")
		}
		if r.Information || r.Policy != "" || r.NoCheck || r.RemoteID6 {
			sep()
		}
	}
	if d == nil {
		return
	}
	if d.LeasesFile != "" {
		w(0, "ip dhcp database %s", d.LeasesFile)
	}
	for _, x := range d.Excluded {
		line := "ip dhcp excluded-address "
		if x.VRF != "" {
			line += "vrf " + x.VRF + " "
		}
		line += x.Start
		if x.End != "" {
			line += " " + x.End
		}
		w(0, "%s", line)
	}
	for _, p := range d.Interfaces {
		w(0, "ip dhcp pool %s", ifLabel(p.Name, p.Address))
		if p.VRF != "" {
			w(1, "vrf %s", p.VRF)
		}
		if p.Network != "" {
			w(1, "network %s", p.Network)
		}
		if p.RangeStart != "" {
			w(1, "address range %s %s", p.RangeStart, p.RangeEnd)
		}
		for _, r := range p.Ranges {
			w(1, "address range %s %s", r.Start, r.End)
		}
		if p.Router != "" || len(p.Routers) > 0 {
			w(1, "default-router %s", strings.Join(append(nonEmpty(p.Router), p.Routers...), " "))
		}
		if len(p.DNS) > 0 {
			w(1, "dns-server %s", strings.Join(p.DNS, " "))
		}
		if p.Domain != "" {
			w(1, "domain-name %s", p.Domain)
		}
		if len(p.DomainSearch) > 0 {
			w(1, "domain-search %s", strings.Join(p.DomainSearch, " "))
		}
		switch s := p.LeaseTime; {
		case s < 0:
			w(1, "lease infinite")
		case s > 0:
			w(1, "lease %d %d %d", s/86400, s/3600%24, s/60%60)
		}
		if p.NextServer != "" {
			w(1, "next-server %s", p.NextServer)
		}
		if p.Bootfile != "" {
			w(1, "bootfile %s", p.Bootfile)
		}
		for _, ab := range p.ArchBootfile {
			w(1, "bootfile-arch %d %s", ab.Arch, ab.Bootfile)
		}
		for _, r := range p.Routes {
			w(1, "classless-static-route %s %s", r.Prefix, r.Gateway)
		}
		for _, o := range p.Options {
			switch {
			case len(o.IP) > 0:
				w(1, "option %d ip %s", o.Code, strings.Join(o.IP, " "))
			case o.Hex != "":
				w(1, "option %d hex %s", o.Code, o.Hex)
			default:
				w(1, "option %d ascii %s", o.Code, o.ASCII)
			}
		}
		for _, st := range p.Static {
			if st.MAC != "" {
				w(1, "address %s hardware-address %s", st.IP, st.MAC)
			} else {
				w(1, "address %s client-id %s", st.IP, st.ClientID)
			}
		}
		sep()
	}
}

// dhcpInterfaceLines renders the relay agents' interface commands.
func dhcpInterfaceLines(r *DHCPRelayConfig, add func(ref, line string)) {
	if r == nil {
		return
	}
	where := func(s DHCPRelayServer) string {
		switch {
		case s.VRF != "":
			return "vrf " + s.VRF + " "
		case s.Global:
			return "global "
		}
		return ""
	}
	for _, ri := range r.Interfaces {
		for _, s := range ri.Servers {
			add(ri.Name, "ip helper-address "+where(s)+s.Address)
		}
	}
	for _, ri := range r.Interfaces6 {
		for _, s := range ri.Servers {
			line := "ipv6 dhcp relay destination " + where(s) + s.Address
			if s.Interface != "" {
				line += " " + s.Interface
			}
			add(ri.Name, line)
		}
	}
}
