package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// IOS text of pim_groups.go and pim_mroute.go: accept-register, static-group, join-group,
// access-group, limit, and "ip mroute".

func acceptRegister(cmd func(func(*PIMConfig, []string) error) func(*iosB, []string) error) *cliNode {
	return kw("accept-register", "Which sources may register with this RP",
		kw("list", "Access list with source and group", param("WORD", "Access list").
			set(cmd(func(c *PIMConfig, t []string) error { c.AcceptRegister = t[2]; return nil }))))
}

// memberNodes are the interface lines about groups, for "ip igmp" or "ipv6 mld".
func memberNodes(v6 bool) []*cliNode {
	addr, src := "A.B.C.D", "source"
	of := func(b *iosB) *PIMIfaceConf { return b.pimIf(b.iface) }
	if v6 {
		addr, src = "X:X::X", "include"
		of = func(b *iosB) *PIMIfaceConf { return b.pim6If() }
	}
	member := func(word, help string, list func(*PIMIfaceConf) *[]PIMMember) *cliNode {
		set := func(b *iosB, t []string) error {
			m := PIMMember{Group: netip.MustParseAddr(t[3]).String()}
			if len(t) > 5 {
				m.Source = netip.MustParseAddr(t[5]).String()
			}
			if l := list(of(b)); !slices.Contains(*l, m) {
				*l = append(*l, m)
			}
			return nil
		}
		return kw(word, help, param(addr, "Group address",
			kw(src, "Only from one source", param(addr, "Source address").set(set).many())).set(set).many())
	}
	limit := func(b *iosB, t []string) error {
		i := of(b)
		i.GroupLimit, i.LimitExcept = atoi(t[3]), ""
		if len(t) > 5 {
			i.LimitExcept = t[5]
		}
		return nil
	}
	proxy := []*cliNode{
		kw("proxy-service", "Upstream interface of the IGMP proxy: be a host there").
			set(func(b *iosB, _ []string) error { of(b).ProxyService = true; return nil }),
		kw("mroute-proxy", "Join what this interface wants on an upstream interface", interfaceParam("Upstream interface, with \"ip igmp proxy-service\"").
			set(func(b *iosB, t []string) error { of(b).ProxyTo = t[3]; return nil }).key(3)),
	}
	if v6 {
		proxy = []*cliNode{kw("host-proxy", "Upstream interface of the MLD proxy: join there what the other interfaces want").
			set(func(b *iosB, _ []string) error { of(b).ProxyService = true; return nil })}
	}
	return append(proxy, []*cliNode{
		member("static-group", "Forward a group to the interface without a host asking", func(i *PIMIfaceConf) *[]PIMMember { return &i.Static }),
		member("join-group", "Join a group: this router becomes a member on the interface", func(i *PIMIfaceConf) *[]PIMMember { return &i.Join }),
		kw("access-group", "Groups the hosts on the interface may join", param("WORD", "Access list of groups, or of sources and groups").
			set(func(b *iosB, t []string) error { of(b).AccessGroup = t[3]; return nil })),
		kw("limit", "Memberships the hosts on the interface may have", param("<1-64000>", "Groups and channels",
			kw("except", "Groups that do not count", param("WORD", "Access list").set(limit).key(3))).set(limit).key(3)),
	}...)
}

func igmpGlobal() *cliNode {
	return kw("limit", "Memberships on all interfaces together", param("<1-64000>", "Groups and channels").
		set(func(b *iosB, t []string) error { b.pimOf("").GroupLimit = atoi(t[3]); return nil }))
}

func igmpGlobalVRF() *cliNode {
	name := param("WORD", "VRF name", kw("limit", "Memberships on all interfaces together", param("<1-64000>", "Groups and channels").
		set(func(b *iosB, t []string) error { b.pimOf(t[3]).GroupLimit = atoi(t[5]); return nil })))
	name.vrfArg = true
	return kw("vrf", "Settings of a VRF's instance", name)
}

// mrouteGlobal is "ip mroute [vrf NAME] SOURCE MASK|SOURCE/LEN INTERFACE|NEIGHBOR [DISTANCE]".
func mrouteGlobal() *cliNode {
	set := func(b *iosB, t []string) error {
		t, vrf := t[2:], ""
		if t[0] == "vrf" {
			vrf, t = t[1], t[2:]
		}
		var m PIMMroute
		if strings.Contains(t[0], "/") {
			m.Prefix = netip.MustParsePrefix(t[0]).Masked().String()
		} else {
			bits, err := maskToBits(t[1])
			if err != nil {
				return err
			}
			m.Prefix, t = netip.PrefixFrom(netip.MustParseAddr(t[0]), bits).Masked().String(), t[1:]
		}
		if a, err := netip.ParseAddr(t[1]); err == nil {
			m.NextHop = a.String()
		} else {
			m.Interface = t[1]
		}
		if len(t) > 2 {
			m.Distance = atoi(t[2])
		}
		c := b.pimOf(vrf)
		c.Mroutes = slices.DeleteFunc(c.Mroutes, func(o PIMMroute) bool { return o.Prefix == m.Prefix && o.text() == m.text() })
		c.Mroutes = append(c.Mroutes, m)
		return nil
	}
	routes := func(skip int) []*cliNode {
		via := func(key int) []*cliNode {
			dist := func() *cliNode {
				return param("<0-255>", "Distance; a unicast route with a lower one is used instead (default 0)").set(set).key(key)
			}
			return []*cliNode{param("A.B.C.D", "RPF neighbor", dist()).set(set).many().key(key),
				interfaceNameParam("RPF interface", dist()).set(set).many().key(key)}
		}
		return []*cliNode{
			param("A.B.C.D", "Source network", param("A.B.C.D", "Network mask", via(skip+5)...)),
			param("A.B.C.D/M", "Source network", via(skip+4)...),
		}
	}
	name := param("WORD", "VRF name", routes(2)...)
	name.vrfArg = true
	return kw("mroute", "Static multicast routes: where to expect a source (RPF)", append(routes(0), kw("vrf", "In a VRF's instance", name))...)
}

func renderMembers(cmd, src string, i PIMIfaceConf, add func(string)) {
	list := func(word string, ms []PIMMember) {
		for _, m := range ms {
			s := cmd + " " + word + " " + m.Group
			if m.Source != "" {
				s += " " + src + " " + m.Source
			}
			add(s)
		}
	}
	list("static-group", i.Static)
	list("join-group", i.Join)
	switch {
	case i.ProxyService && cmd == "ipv6 mld":
		add(cmd + " host-proxy")
	case i.ProxyService:
		add(cmd + " proxy-service")
	case i.ProxyTo != "":
		add(cmd + " mroute-proxy " + i.ProxyTo)
	}
	if i.AccessGroup != "" {
		add(cmd + " access-group " + i.AccessGroup)
	}
	if i.GroupLimit != 0 {
		s := fmt.Sprintf("%s limit %d", cmd, i.GroupLimit)
		if i.LimitExcept != "" {
			s += " except " + i.LimitExcept
		}
		add(s)
	}
}

func renderMroutes(in pimInstance, w func(string, ...any)) {
	head := "ip mroute"
	if in.VRF != "" {
		head += " vrf " + in.VRF
	}
	for _, m := range in.C.Mroutes {
		p := netip.MustParsePrefix(m.Prefix)
		s := fmt.Sprintf("%s %s %s %s", head, p.Addr(), maskOf(p.Bits()), m.text())
		if m.Distance != 0 {
			s += fmt.Sprintf(" %d", m.Distance)
		}
		w("%s", s)
	}
}
