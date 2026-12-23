package main

// IOS-style grammar of multi-WAN (an extension: IOS has no such command):
//
//	wan uplink NAME
//	 description TEXT
//	 interface IFNAME
//	 ip next-hop A.B.C.D | dhcp | interface
//	 ipv6 next-hop X:X::X | autoconfig | interface
//	 track N
//	 weight N
//	 metric N
//	 flush-connections
//	 shutdown
//	wan load-balance hash source-address
//	wan load-balance distance N

import (
	"fmt"
	"slices"
	"strings"
)

const modeUplink = "config-wan-uplink"

func init() { modePrompt[modeUplink] = "config-wan-uplink" }

func (b *iosB) mwan() *MultiWANConfig {
	if b.c.MultiWAN == nil {
		b.c.MultiWAN = &MultiWANConfig{}
	}
	return b.c.MultiWAN
}

func (b *iosB) uplink() *WANUplink {
	m := b.mwan()
	for i := range m.Uplinks {
		if m.Uplinks[i].Name == b.ha.uplink {
			return &m.Uplinks[i]
		}
	}
	m.Uplinks = append(m.Uplinks, WANUplink{Name: b.ha.uplink})
	return &m.Uplinks[len(m.Uplinks)-1]
}

// wanExtra is the DHCP client of a further WAN interface (multi-WAN).
func (b *iosB) wanExtra(iface string) *WANConfig {
	for _, w := range b.c.WANExtra {
		if w.Interface == iface {
			return w
		}
	}
	w := &WANConfig{Interface: iface, Mode: "none"}
	b.c.WANExtra = append(b.c.WANExtra, w)
	return w
}

// haGrammar registers VRRP and multi-WAN.
func haGrammar(g map[string]*cliNode) {
	vrrpGrammar(g)
	hsrpGrammar(g)        // standby (ios_hsrp.go)
	fhrpVersionGrammar(g) // fhrp version vrrp (fhrp.go)
	redundancyGrammar(g)  // redundancy, vrrp delay (ios_ha.go)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("wan", "Multi-WAN uplinks (extension)",
			kw("uplink", "Configure an uplink",
				param("WORD", "Uplink name").enter(modeUplink).set(func(b *iosB, t []string) error {
					if err := validName(t[2]); err != nil {
						return err
					}
					b.ha.uplink = t[2]
					b.uplink()
					return nil
				})),
			kw("load-balance", "How new connections are spread over the uplinks",
				kw("hash", "Choose the uplink of a new connection by a hash",
					kw("source-address", "Of the source address: a client keeps its uplink").set(func(b *iosB, _ []string) error {
						b.mwan().Hash = "source"
						return nil
					})),
				kw("distance", "Administrative distance of the default route",
					param("<1-255>", "Distance (default 1)").set(func(b *iosB, t []string) error {
						b.mwan().Distance = atoi(t[3])
						return nil
					})))))
	set := func(f func(u *WANUplink, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			f(b.uplink(), t)
			return nil
		}
	}
	nh := func(v6 bool) *cliNode {
		word, addr, help, auto, autoHelp := "ip", "A.B.C.D", "Gateway address", "dhcp", "The router of the interface's DHCP lease"
		if v6 {
			word, addr, auto, autoHelp = "ipv6", "X:X::X", "autoconfig", "The router of the interface's router advertisements"
		}
		put := func(u *WANUplink, v string) {
			if v6 {
				u.NextHop6 = v
			} else {
				u.NextHop = v
			}
		}
		return kw(word, "Gateway of the uplink's "+map[bool]string{false: "IPv4", true: "IPv6"}[v6]+" traffic",
			kw("next-hop", "Gateway",
				param(addr, help).set(set(func(u *WANUplink, t []string) { put(u, t[2]) })),
				kw(auto, autoHelp).set(set(func(u *WANUplink, t []string) { put(u, t[2]) })),
				kw("interface", "Out of the interface (point-to-point link)").set(set(func(u *WANUplink, t []string) { put(u, t[2]) }))))
	}
	g[modeUplink] = kw("", "",
		kw("description", "Uplink description",
			param("LINE", "Up to 80 characters").set(set(func(u *WANUplink, t []string) { u.Description = strings.Join(t[1:], " ") }))),
		kw("interface", "The uplink's interface",
			interfaceNameParam("Interface name").set(set(func(u *WANUplink, t []string) { u.Interface = t[1] }))),
		nh(false), nh(true),
		kw("track", "Healthy only while a track object is up",
			param("<1-1000>", "Track object number").set(set(func(u *WANUplink, t []string) { u.Track = atoi(t[1]) }))),
		kw("weight", "Share of the new connections among the active uplinks",
			param("<1-255>", "Weight (default 1)").set(set(func(u *WANUplink, t []string) { u.Weight = atoi(t[1]) }))),
		kw("metric", "Preference: the healthy uplinks of the lowest metric carry the traffic",
			param("<1-255>", "Metric (default 1)").set(set(func(u *WANUplink, t []string) { u.Metric = atoi(t[1]) }))),
		kw("flush-connections", "Delete the uplink's connections when it goes down").set(set(func(u *WANUplink, _ []string) { u.Flush = true })),
		kw("shutdown", "Take the uplink out of service").set(set(func(u *WANUplink, _ []string) { u.Shutdown = true })))
}

// renderMWAN writes the uplinks.
func renderMWAN(c *Config, w func(depth int, f string, a ...any), sep func()) {
	m := c.MultiWAN
	if m == nil {
		return
	}
	if m.Hash == "source" {
		w(0, "wan load-balance hash source-address")
	}
	if m.Distance != 0 {
		w(0, "wan load-balance distance %d", m.Distance)
	}
	us := slices.Clone(m.Uplinks)
	slices.SortFunc(us, func(a, b WANUplink) int { return strings.Compare(a.Name, b.Name) })
	for _, u := range us {
		w(0, "wan uplink %s", u.Name)
		if u.Description != "" {
			w(1, "description %s", u.Description)
		}
		if u.Interface != "" {
			w(1, "interface %s", u.Interface)
		}
		if u.NextHop != "" {
			w(1, "ip next-hop %s", u.NextHop)
		}
		if u.NextHop6 != "" {
			w(1, "ipv6 next-hop %s", u.NextHop6)
		}
		if u.Track != 0 {
			w(1, "track %d", u.Track)
		}
		if u.Weight != 0 {
			w(1, "weight %d", u.Weight)
		}
		if u.Metric != 0 {
			w(1, "metric %d", u.Metric)
		}
		if u.Flush {
			w(1, "flush-connections")
		}
		if u.Shutdown {
			w(1, "shutdown")
		}
		sep()
	}
	if len(us) == 0 && (m.Hash != "" || m.Distance != 0) {
		sep()
	}
}

// renderWANExtra writes the DHCP clients of further WAN interfaces.
func renderWANExtra(c *Config, add func(iface, line string)) {
	for _, wn := range c.WANExtra {
		if wn.Mode == "dhcp" {
			if wn.Hostname != "" {
				add(wn.Interface, "ip address dhcp hostname "+wn.Hostname)
			} else {
				add(wn.Interface, "ip address dhcp")
			}
		}
		for _, l := range wanDHCPClientLines(wn) {
			add(wn.Interface, l)
		}
		if wn.AcceptRA == nil || *wn.AcceptRA {
			add(wn.Interface, "ipv6 address autoconfig")
		}
		if wn.DHCPv6PD { // its LAN subnets are the first WAN client's (mwan_pd.go)
			if wn.PDLength > 0 {
				add(wn.Interface, fmt.Sprintf("ipv6 dhcp client pd hint ::/%d", wn.PDLength))
			} else {
				add(wn.Interface, "ipv6 dhcp client pd")
			}
		}
	}
}

// finishWANExtra applies "ipv6 address autoconfig" to the further WAN clients.
func (b *iosB) finishWANExtra(autocfg map[string]bool) {
	for _, w := range b.c.WANExtra {
		v := autocfg[w.Interface]
		w.AcceptRA = &v
	}
}

// normalizeWANClients makes the first WAN client the one with a non-DHCP mode,
// else the lowest interface with prefix delegation, else the lowest interface,
// and sorts the others: a configuration reads back the same whatever order its
// interfaces came in. Every client with prefix delegation numbers the same LAN
// subnets (mwan_pd.go).
func normalizeWANClients(c *Config) error {
	if len(c.WANExtra) == 0 {
		return nil
	}
	all := c.wanClients()
	first := -1
	for i, w := range all {
		if w.Mode != "dhcp" || w.Classless || w.Distance != 0 {
			if first >= 0 {
				return fmt.Errorf("interfaces %s and %s: static or PPPoE mode, classless routes and the default-router distance belong to one WAN interface", all[first].Interface, w.Interface)
			}
			first = i
		}
	}
	var lan []PDLANConf
	pd := false
	for _, w := range all {
		if lan == nil && len(w.PDLAN) > 0 {
			lan = w.PDLAN
		}
		pd = pd || w.DHCPv6PD
	}
	if first < 0 {
		for i, w := range all {
			if first < 0 || w.DHCPv6PD && !all[first].DHCPv6PD ||
				w.DHCPv6PD == all[first].DHCPv6PD && ifaceLess(w.Interface, all[first].Interface) {
				first = i
			}
		}
	}
	if pd {
		if !all[first].DHCPv6PD {
			return fmt.Errorf("interface %s: prefix delegation on a further WAN interface needs it on the first, %s", firstPD(all).Interface, all[first].Interface)
		}
		for _, w := range all {
			w.PDLAN = nil
			if w.DHCPv6PD {
				w.PDLAN = slices.Clone(lan)
			}
		}
	}
	c.WAN = all[first]
	rest := slices.Delete(slices.Clone(all), first, first+1)
	slices.SortFunc(rest, func(a, b *WANConfig) int { return compareIfnames(a.Interface, b.Interface) })
	c.WANExtra = rest
	return nil
}

func firstPD(all []*WANConfig) *WANConfig {
	for _, w := range all {
		if w.DHCPv6PD {
			return w
		}
	}
	return nil
}
