package main

// Grammar and rendering of "ip nat port-mapping" (portmap.go).

import (
	"slices"
	"strconv"
)

func (b *iosB) portMap() *PortMapConfig {
	if b.c.PortMap == nil {
		b.c.PortMap = &PortMapConfig{}
	}
	return b.c.PortMap
}

// portMapGrammar is "ip nat port-mapping" in global configuration.
func portMapGrammar() *cliNode {
	num := func(f func(p *PortMapConfig, v int)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			f(b.portMap(), atoi(t[len(t)-1]))
			return nil
		}
	}
	proto := func(name, help string) *cliNode {
		return kw(name, help).set(func(b *iosB, t []string) error {
			b.portMap().Protocols = appendUnique(b.portMap().Protocols, t[len(t)-1])
			return nil
		}).many()
	}
	limit := "<1-" + strconv.Itoa(pmMaxTotal) + ">"
	return kw("port-mapping", "Let inside hosts ask for port forwards (UPnP, NAT-PMP, PCP); see \"ip nat port-mapping\" on an interface",
		kw("access-list", "Which hosts may ask, and with an extended list for which outside ports",
			param("WORD", "Access list number or name").set(func(b *iosB, t []string) error {
				b.portMap().AccessList = t[4]
				return nil
			})),
		kw("ipv6-pinhole", "Let hosts open ports of their own IPv6 address in the firewall too").set(func(b *iosB, _ []string) error {
			b.portMap().Pinholes = true
			return nil
		}),
		kw("lease", "Longest time a mapping lasts unless the host renews it (default 86400)",
			param("<60-604800>", "Seconds").set(num(func(p *PortMapConfig, v int) { p.MaxLease = v }))),
		kw("limit", "How many mappings there may be",
			kw("host", "For each host (default 32)", param(limit, "Mappings").set(num(func(p *PortMapConfig, v int) { p.HostLimit = v }))),
			kw("total", "For all hosts together (default 512)", param(limit, "Mappings").set(num(func(p *PortMapConfig, v int) { p.TotalLimit = v })))),
		kw("outside", "Use only this outside interface (repeat for more; default: every ip nat outside interface)",
			interfaceParam("Interface name").set(func(b *iosB, t []string) error {
				b.portMap().Outside = appendUnique(b.portMap().Outside, t[4])
				return nil
			}).many()),
		kw("ports", "Outside ports that may be mapped (default 1024 65535)",
			param("<1-65535>", "First port", param("<1-65535>", "Last port").set(func(b *iosB, t []string) error {
				p := b.portMap()
				p.FirstPort, p.LastPort = atoi(t[4]), atoi(t[5])
				return p.validate()
			}).key(4))),
		kw("protocol", "Answer only this protocol (repeat for more; default: all three)",
			proto("nat-pmp", "NAT Port Mapping Protocol (RFC 6886)"),
			proto("pcp", "Port Control Protocol (RFC 6887)"),
			proto("upnp", "UPnP Internet Gateway Device")),
		kw("upnp", "UPnP settings",
			kw("port", "TCP port of the description and control pages (default 2869)",
				param("<1024-65535>", "TCP port").set(num(func(p *PortMapConfig, v int) { p.HTTPPort = v }))),
			kw("version", "Version of the Internet Gateway Device to announce (default 2)",
				param("<1-2>", "1 for old clients that refuse version 2").set(num(func(p *PortMapConfig, v int) { p.IGDVersion = v })))))
}

// portMapIfNode is "ip nat port-mapping" on an interface.
func portMapIfNode() *cliNode {
	return kw("port-mapping", "Let the hosts here ask for port forwards (UPnP, NAT-PMP, PCP)").set(func(b *iosB, _ []string) error {
		b.portMap().Interfaces = appendUnique(b.portMap().Interfaces, b.iface)
		return nil
	})
}

func renderPortMapInterface(c *Config, add func(iface, line string)) {
	if c.PortMap != nil {
		for _, i := range c.PortMap.Interfaces {
			add(i, "ip nat port-mapping")
		}
	}
}

func renderPortMap(c *Config, w func(int, string, ...any), sep func()) {
	p := c.PortMap
	if p == nil {
		return
	}
	n := 0
	line := func(on bool, f string, a ...any) {
		if on {
			n++
			w(0, "ip nat port-mapping "+f, a...)
		}
	}
	for _, o := range p.Outside {
		line(true, "outside %s", o)
	}
	line(p.AccessList != "", "access-list %s", p.AccessList)
	line(p.FirstPort != 0, "ports %d %d", p.FirstPort, p.LastPort)
	line(p.MaxLease != 0, "lease %d", p.MaxLease)
	line(p.HostLimit != 0, "limit host %d", p.HostLimit)
	line(p.TotalLimit != 0, "limit total %d", p.TotalLimit)
	for _, s := range p.Protocols {
		line(true, "protocol %s", s)
	}
	line(p.Pinholes, "ipv6-pinhole")
	line(p.IGDVersion != 0, "upnp version %d", p.IGDVersion)
	line(p.HTTPPort != 0, "upnp port %d", p.HTTPPort)
	if n > 0 {
		sep()
	}
}

// settle drops a section without any setting, which its text form cannot express.
func settlePortMap(c *Config) {
	if p := c.PortMap; p != nil && slices.Equal([]int{len(p.Interfaces) + len(p.Outside) + len(p.Protocols), p.FirstPort, p.MaxLease,
		p.HostLimit, p.TotalLimit, p.IGDVersion, p.HTTPPort}, make([]int, 7)) && p.AccessList == "" && !p.Pinholes {
		c.PortMap = nil
	}
}
