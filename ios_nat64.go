package main

// IOS XE grammar and rendering for NAT64 and the IPv6 access lists it uses.

import (
	"slices"
	"strings"
)

const modeIPv6ACL = "config-ipv6-acl"

func (b *iosB) nat64() *NAT64Config {
	f := b.fw()
	if f.NAT64 == nil {
		f.NAT64 = &NAT64Config{}
	}
	return f.NAT64
}

func (b *iosB) ipv6ACL(name string) *IPv6AccessList {
	f := b.fw()
	for i := range f.IPv6AccessLists {
		if f.IPv6AccessLists[i].Name == name {
			return &f.IPv6AccessLists[i]
		}
	}
	f.IPv6AccessLists = append(f.IPv6AccessLists, IPv6AccessList{Name: name})
	return &f.IPv6AccessLists[len(f.IPv6AccessLists)-1]
}

// vrfArg returns the VRF of a line that ends in "... vrf NAME" before position end.
func vrfArg(t []string, end int) string {
	if end >= 2 && t[end-2] == "vrf" {
		return t[end-1]
	}
	return ""
}

// nat64IfGrammar is "nat64 enable" in interface configuration.
func nat64IfGrammar() *cliNode {
	return kw("nat64", "NAT64 on this interface",
		kw("enable", "Translate between IPv6 and IPv4 on this interface").set(func(b *iosB, _ []string) error {
			n := b.nat64()
			n.Interfaces = appendUnique(n.Interfaces, b.iface)
			slices.Sort(n.Interfaces) // as the interfaces are rendered
			return nil
		}))
}

// nat64Grammar is the global "nat64" command.
func nat64Grammar() *cliNode {
	prefix := func(b *iosB, t []string) error {
		// nat64 prefix stateful P [vrf V]
		p := NAT64Prefix{Prefix: t[3], VRF: vrfArg(t, len(t))}
		n := b.nat64()
		n.Prefixes = append(slices.DeleteFunc(n.Prefixes, func(x NAT64Prefix) bool { return x.VRF == p.VRF }), p)
		return nil
	}
	pool := func(b *iosB, t []string) error {
		p := NAT64Pool{Name: t[3], Start: t[4], End: t[5]}
		if _, _, err := nat64PoolRange(p); err != nil {
			return err
		}
		n := b.nat64()
		n.Pools = append(slices.DeleteFunc(n.Pools, func(x NAT64Pool) bool { return x.Name == p.Name }), p)
		return nil
	}
	list := func(b *iosB, t []string) error {
		// nat64 v6v4 list L interface|pool X [vrf V] overload
		d := NAT64Dynamic{List: t[3], VRF: vrfArg(t, len(t)-1)}
		if t[4] == "interface" {
			d.Interface = t[5]
		} else {
			d.Pool = t[5]
		}
		n := b.nat64()
		n.Dynamic = append(slices.DeleteFunc(n.Dynamic, func(x NAT64Dynamic) bool { return x.VRF == d.VRF }), d)
		return nil
	}
	static := func(b *iosB, t []string) error {
		// nat64 v6v4 static V6 V4 [vrf V]
		s := NAT64Static{IPv6: t[3], IPv4: t[4], VRF: vrfArg(t, len(t))}
		n := b.nat64()
		n.Static = append(slices.DeleteFunc(n.Static, func(x NAT64Static) bool { return x.VRF == s.VRF && x.IPv6 == s.IPv6 }), s)
		return nil
	}
	overload := func() *cliNode {
		return kw("overload", "Share the address between many IPv6 hosts by port").set(list)
	}
	target := func() []*cliNode {
		return []*cliNode{overload(), kw("vrf", "VRF the translation is in", param("WORD", "VRF name", overload()))}
	}
	return kw("nat64", "Stateful NAT64 (IPv6 hosts reaching IPv4)",
		kw("prefix", "NAT64 prefix",
			kw("stateful", "Prefix for stateful translation",
				param("X:X::X/M", "IPv6 prefix of length 32, 40, 48, 56, 64 or 96",
					kw("vrf", "VRF it is used in", param("WORD", "VRF name").set(prefix).many()),
				).set(prefix).many())),
		kw("v4", "IPv4 configuration",
			kw("pool", "Define a pool of IPv4 addresses",
				param("WORD", "Pool name",
					param("A.B.C.D", "Start IPv4 address",
						param("A.B.C.D", "End IPv4 address").set(pool).key(4))))),
		kw("v6v4", "Translate IPv6 sources to IPv4",
			kw("list", "Translate sources an IPv6 access list permits",
				param("WORD", "IPv6 access list name",
					kw("interface", "Use an interface's IPv4 address", interfaceParam("Interface name", target()...)),
					kw("pool", "Use a pool", param("WORD", "Pool name", target()...)),
				)),
			kw("static", "One-to-one mapping",
				param("X:X::X", "IPv6 address",
					param("A.B.C.D", "IPv4 address",
						kw("vrf", "VRF it is used in", param("WORD", "VRF name").set(static).many()),
					).set(static).many()))),
	).many()
}

// ace6 reads "any", "host X:X::X" or "X:X::X/M" at t[i], returning it and the next index.
func ace6(t []string, i int) (string, int) {
	switch t[i] {
	case "any":
		return "any", i + 1
	case "host":
		return t[i+1] + "/128", i + 2
	}
	return t[i], i + 1
}

// ipv6ACLGrammar is "ipv6 access-list NAME" and its sub-mode.
func ipv6ACLGrammar() (global, sub *cliNode) {
	global = kw("access-list", "Configure an IPv6 access list",
		param("WORD", "Access list name").enter(modeIPv6ACL).set(func(b *iosB, t []string) error {
			b.acl6 = t[2]
			b.ipv6ACL(b.acl6)
			return nil
		}))
	set := func(b *iosB, t []string) error {
		src, i := ace6(t, 2)
		dst, _ := ace6(t, i)
		l := b.ipv6ACL(b.acl6)
		l.Entries = append(l.Entries, IPv6ACE{Action: t[0], Source: src, Destination: dst})
		return nil
	}
	addr := func(help string, children ...*cliNode) []*cliNode {
		return []*cliNode{
			kw("any", "Any "+help, children...),
			kw("host", "A single "+help, param("X:X::X", "IPv6 address", children...)),
			param("X:X::X/M", "IPv6 "+help+" prefix", children...),
		}
	}
	dst := addr("destination")
	for _, n := range dst {
		if n.word == "host" {
			n.children[0].set(set).many()
		} else {
			n.set(set).many()
		}
	}
	var actions []*cliNode
	for _, a := range []string{"permit", "deny"} {
		actions = append(actions, kw(a, "Specify packets to "+a, kw("ipv6", "Any IPv6 protocol", addr("source", dst...)...)))
	}
	return global, kw("", "", actions...)
}

func ace6Text(s string) string {
	if h, ok := strings.CutSuffix(s, "/128"); ok {
		return "host " + h
	}
	return s
}

// renderNAT64 writes the IPv6 access lists and NAT64 statements.
func renderNAT64(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	for _, l := range f.IPv6AccessLists {
		w(0, "ipv6 access-list %s", l.Name)
		for _, e := range l.Entries {
			w(1, "%s ipv6 %s %s", e.Action, ace6Text(e.Source), ace6Text(e.Destination))
		}
	}
	if len(f.IPv6AccessLists) > 0 {
		sep()
	}
	n := f.NAT64
	if n == nil {
		return
	}
	vrf := func(v string) string {
		if v == "" {
			return ""
		}
		return " vrf " + v
	}
	for _, p := range n.Prefixes {
		w(0, "nat64 prefix stateful %s%s", p.Prefix, vrf(p.VRF))
	}
	for _, p := range n.Pools {
		w(0, "nat64 v4 pool %s %s %s", p.Name, p.Start, p.End)
	}
	for _, d := range n.Dynamic {
		kind, name := "interface", d.Interface
		if d.Pool != "" {
			kind, name = "pool", d.Pool
		}
		w(0, "nat64 v6v4 list %s %s %s%s overload", d.List, kind, name, vrf(d.VRF))
	}
	for _, s := range n.Static {
		w(0, "nat64 v6v4 static %s %s%s", s.IPv6, s.IPv4, vrf(s.VRF))
	}
	if len(n.Prefixes)+len(n.Pools)+len(n.Dynamic)+len(n.Static) > 0 {
		sep()
	}
}
