package main

// IOS grammar and rendering of object groups (objgroup.go):
//
//	object-group network NAME        IOS XE; IPv6 members are accepted too
//	object-group service NAME        IOS XE
//	object-group mac NAME            extension: MAC addresses
//	object-group interface NAME      extension: interfaces

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	modeOGNetwork = "config-network-group"
	modeOGService = "config-service-group"
	modeOGMAC     = "config-mac-group"
	modeOGIface   = "config-interface-group"
	modeOGDynamic = "config-dynamic-group"
)

func init() {
	modePrompt[modeOGNetwork] = "config-network-group"
	modePrompt[modeOGService] = "config-service-group"
	modePrompt[modeOGMAC] = "config-mac-group"
	modePrompt[modeOGIface] = "config-interface-group"
	modePrompt[modeOGDynamic] = "config-dynamic-group"
}

// fwParseState is the firewall's part of the IOS interpreter state.
type fwParseState struct {
	og       string   // current object group
	cmap     string   // current "class-map type inspect"
	pmap     string   // current "policy-map type inspect"
	pclass   string   // current "class type inspect" in a policy-map
	pmapPar  string   // current "parameter-map type inspect"
	zone     string   // current "zone security"
	zoneDecl []string // "zone security" blocks in the order they appear (orderZones)
	zonePair string   // current "zone-pair security"
	timeR    string   // current "time-range"
	macl     string   // current "mac access-list extended" (ios_fwbridge.go)
}

func (b *iosB) objGroup() *ObjectGroup {
	for i := range b.c.ObjectGroups {
		if b.c.ObjectGroups[i].Name == b.fwst.og {
			return &b.c.ObjectGroups[i]
		}
	}
	return nil
}

func (b *iosB) addObjEntry(e ObjEntry) {
	g := b.objGroup()
	if !slices.ContainsFunc(g.Entries, func(x ObjEntry) bool { return x.text() == e.text() }) {
		g.Entries = append(g.Entries, e)
	}
}

// ogAddr is the canonical spelling of a host or prefix.
func ogAddr(p netip.Prefix) string {
	p = p.Masked()
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// addObjGroupGrammar adds "object-group" to global mode and the group modes.
func addObjGroupGrammar(g map[string]*cliNode) {
	enter := func(typ, mode string) *cliNode {
		return param("WORD", "Object group name").enter(mode).set(func(b *iosB, t []string) error {
			if err := validObjName(t[2]); err != nil {
				return err
			}
			for _, x := range b.c.ObjectGroups {
				if x.Name == t[2] && x.Type != typ {
					return fmt.Errorf("object-group %s is already a %s group", t[2], x.Type)
				}
			}
			b.fwst.og = t[2]
			if b.objGroup() == nil {
				b.c.ObjectGroups = append(b.c.ObjectGroups, ObjectGroup{Name: t[2], Type: typ})
			}
			return nil
		})
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("object-group", "Configure an object group",
			kw("network", "Network object group", enter("network", modeOGNetwork)),
			kw("service", "Service object group", enter("service", modeOGService)),
			kw("mac", "MAC address object group", enter("mac", modeOGMAC)),
			kw("interface", "Interface object group", enter("interface", modeOGIface)),
			kw("dynamic", "Address group filled by access-list entries (add-to-group)", enter("dynamic", modeOGDynamic))))

	desc := kw("description", "Description of the object group",
		param("LINE", "Text").set(func(b *iosB, t []string) error { b.objGroup().Description = t[1]; return nil }))
	group := kw("group-object", "Nest another object group of the same type",
		param("WORD", "Object group name").set(func(b *iosB, t []string) error {
			b.addObjEntry(ObjEntry{Group: t[1]})
			return nil
		}).many())

	// ---- network
	addr := func(b *iosB, p netip.Prefix) { b.addObjEntry(ObjEntry{Address: ogAddr(p)}) }
	host := func(b *iosB, t []string) error {
		a := netip.MustParseAddr(t[1])
		addr(b, netip.PrefixFrom(a, a.BitLen()))
		return nil
	}
	mask := func(b *iosB, t []string) error {
		m := net.ParseIP(t[1]).To4()
		ones, bits := net.IPMask(m).Size()
		if bits == 0 {
			return fmt.Errorf("bad network mask %s", t[1])
		}
		addr(b, netip.PrefixFrom(netip.MustParseAddr(t[0]), ones))
		return nil
	}
	pfx := func(b *iosB, t []string) error { addr(b, netip.MustParsePrefix(t[0])); return nil }
	rng := func(b *iosB, t []string) error {
		r := ObjEntry{Range: t[1] + "-" + t[2]}
		if err := r.check("network"); err != nil {
			return err
		}
		b.addObjEntry(r)
		return nil
	}
	g[modeOGNetwork] = kw("", "", desc, group,
		kw("host", "A single host",
			param("A.B.C.D", "Host address").set(host).many(),
			param("X:X::X", "Host address").set(host).many()),
		param("A.B.C.D", "Network address",
			param("A.B.C.D", "Network mask").set(mask).many()),
		param("A.B.C.D/M", "Network prefix").set(pfx).many(),
		param("X:X::X/M", "IPv6 prefix").set(pfx).many(),
		kw("range", "A range of addresses",
			param("A.B.C.D", "First address", param("A.B.C.D", "Last address").set(rng).many()),
			param("X:X::X", "First address", param("X:X::X", "Last address").set(rng).many())),
		fqdnGrammar(),
		kw("address-list", "The addresses of a list fetched from a URL",
			param("WORD", "Address list name").set(func(b *iosB, t []string) error {
				b.addObjEntry(ObjEntry{List: t[1]})
				return nil
			}).many()),
	)

	// ---- service
	svc := func(b *iosB, t []string) error {
		e := ObjEntry{Protocol: t[0]}
		i := 1
		port := func() string {
			if i >= len(t) || !slices.Contains(portOps, t[i]) {
				return ""
			}
			n := 2
			if t[i] == "range" {
				n = 3
			}
			s := strings.Join(t[i:i+n], " ")
			i += n
			return s
		}
		if i < len(t) && t[i] == "source" {
			i++
			e.SourcePort = port()
		}
		e.Port = port()
		if i < len(t) {
			v6 := e.Protocol == "icmpv6"
			v, ok := icmpNames(v6)[t[i]]
			if !ok {
				v, _ = strconv.Atoi(t[i])
			}
			e.ICMPType = &v
		}
		if err := e.check("service"); err != nil {
			return err
		}
		b.addObjEntry(e)
		return nil
	}
	leaf := func(n *cliNode) *cliNode { return n.set(svc).many() }
	ops := func(terminal bool, next ...*cliNode) []*cliNode {
		val := func(help string) *cliNode {
			n := param("<0-65535>", help, next...)
			if terminal {
				leaf(n)
			}
			return n
		}
		return []*cliNode{
			kw("eq", "Match only packets on a given port number", val("Port number")),
			kw("neq", "Match only packets not on a given port number", val("Port number")),
			kw("lt", "Match only packets with a lower port number", val("Port number")),
			kw("gt", "Match only packets with a greater port number", val("Port number")),
			kw("range", "Match only packets in the range of port numbers",
				param("<0-65535>", "Low port number", val("High port number"))),
		}
	}
	ported := func(word, help string) *cliNode {
		dst := ops(true)
		src := kw("source", "Source port", ops(true, dst...)...)
		return leaf(kw(word, help, append([]*cliNode{src}, dst...)...))
	}
	icmp := func(word, help string, v6 bool) *cliNode {
		var types []*cliNode
		names := icmpNames(v6)
		for _, n := range slices.Sorted(func(y func(string) bool) {
			for k := range names {
				if !y(k) {
					return
				}
			}
		}) {
			types = append(types, leaf(kw(n, fmt.Sprintf("ICMP type %d", names[n]))))
		}
		types = append(types, leaf(param("<0-255>", "ICMP message type")))
		return leaf(kw(word, help, types...))
	}
	svcNodes := []*cliNode{desc, group,
		ported("tcp", "Transmission Control Protocol"),
		ported("udp", "User Datagram Protocol"),
		ported("tcp-udp", "TCP or UDP"),
		icmp("icmp", "Internet Control Message Protocol", false),
		icmp("icmpv6", "ICMP for IPv6", true),
	}
	for _, p := range []string{"gre", "esp", "ahp", "ospf", "pim", "igmp"} {
		svcNodes = append(svcNodes, leaf(kw(p, strings.ToUpper(p)+" protocol")))
	}
	svcNodes = append(svcNodes, leaf(param("<0-255>", "An IP protocol number")))
	g[modeOGService] = kw("", "", svcNodes...)

	// ---- dynamic (fw_dyngroup.go): only a description
	g[modeOGDynamic] = kw("", "", desc)

	// ---- mac
	g[modeOGMAC] = kw("", "", desc, group,
		param("H.H.H", "MAC address").set(func(b *iosB, t []string) error {
			m, err := net.ParseMAC(t[0])
			if err != nil || len(m) != 6 {
				return fmt.Errorf("bad MAC address %q", t[0])
			}
			b.addObjEntry(ObjEntry{MAC: m.String()})
			return nil
		}).many())

	// ---- interface
	g[modeOGIface] = kw("", "", desc, group,
		kw("interface", "An interface",
			interfaceParam("Interface name").set(func(b *iosB, t []string) error {
				if err := validIfname(t[1]); err != nil {
					return err
				}
				b.addObjEntry(ObjEntry{Interface: t[1]})
				return nil
			}).many()))
}

// renderObjectGroups writes the object groups.
func renderObjectGroups(c *Config, w func(int, string, ...any), sep func()) {
	for _, g := range c.ObjectGroups {
		w(0, "object-group %s %s", g.Type, g.Name)
		if g.Description != "" {
			w(1, "description %s", g.Description)
		}
		for _, e := range g.Entries {
			w(1, "%s", e.text())
		}
	}
	if len(c.ObjectGroups) > 0 {
		sep()
	}
}
