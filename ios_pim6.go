package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
)

// IPv6 multicast routing in IOS text. Unlike IPv4, "ipv6 multicast-routing [vrf NAME]"
// starts PIM and MLD on every IPv6 interface of the table, "no ipv6 pim" takes one out,
// and nothing else turns it on. The model keeps the interface lines in Config.PIM6 for
// all tables; an instance picks its interfaces when it is built (pim6Conf).

func (b *iosB) pim6Of(vrf string) *PIMConfig {
	at := &b.c.PIM6
	if vrf != "" {
		at = &b.curVRFNamed(vrf).PIM6
	}
	if *at == nil {
		*at = &PIMConfig{}
	}
	return *at
}

func (b *iosB) pim6If() *PIMIfaceConf {
	p := b.pim6Of("")
	for i := range p.Interfaces {
		if p.Interfaces[i].Name == b.iface {
			return &p.Interfaces[i]
		}
	}
	p.Interfaces = append(p.Interfaces, PIMIfaceConf{Name: b.iface})
	return &p.Interfaces[len(p.Interfaces)-1]
}

// pim6Cmd is pimCmd for the lines below "ipv6 pim [vrf NAME]" and "ipv6 mld [vrf NAME]".
func pim6Cmd(f func(c *PIMConfig, t []string) error) func(*iosB, []string) error {
	return func(b *iosB, t []string) error {
		no := t[0] == "no"
		if no {
			t = t[1:]
		}
		t, vrf := t[2:], ""
		if t[0] == "vrf" {
			vrf, t = t[1], t[2:]
		}
		if no {
			t = append([]string{"no"}, t...)
		}
		return f(b.pim6Of(vrf), t)
	}
}

func pim6MulticastRouting() *cliNode {
	name := param("WORD", "VRF name").set(func(b *iosB, t []string) error { b.pim6Of(t[3]).Enabled = true; return nil }).many()
	name.vrfArg = true
	return kw("multicast-routing", "Enable IPv6 multicast routing: PIM and MLD on every IPv6 interface",
		kw("vrf", "Multicast routing in a VRF", name)).set(func(b *iosB, _ []string) error { b.pim6Of("").Enabled = true; return nil })
}

func pim6Global() *cliNode {
	name := param("WORD", "VRF name", pim6GlobalLines(2)...)
	name.vrfArg = true
	return kw("pim", "PIM global configuration subcommands", append(pim6GlobalLines(0), kw("vrf", "Settings of a VRF's instance", name))...)
}

func pim6GlobalLines(skip int) []*cliNode {
	rp := pim6Cmd(func(c *PIMConfig, t []string) error {
		r := PIMRPConf{Address: netip.MustParseAddr(t[1]).String()}
		for _, w := range t[2:] {
			if w == "bidir" {
				r.Bidir = true
			} else {
				r.PIMGroups.set(w)
			}
		}
		for i, x := range c.RPs {
			if x.Address == r.Address && x.Group == r.Group && x.List == r.List {
				c.RPs[i] = r
				return nil
			}
		}
		c.RPs = append(c.RPs, r)
		return nil
	})
	bsr := pim6Cmd(func(c *PIMConfig, t []string) error {
		x := &PIMBSRConf{Address: netip.MustParseAddr(t[3]).String()}
		for t = t[4:]; len(t) > 0; t = t[1:] {
			if t[0] == "priority" {
				x.Priority, t = atoi(t[1]), t[1:]
			} else {
				v := atoi(t[0])
				x.HashLen = &v
			}
		}
		c.BSRCandidate = x
		return nil
	})
	crp := pim6Cmd(func(c *PIMConfig, t []string) error {
		x := PIMRPCandConf{Address: netip.MustParseAddr(t[3]).String()}
		x.options(t[4:])
		c.RPCandidates = slices.DeleteFunc(c.RPCandidates, func(o PIMRPCandConf) bool { return o.Address == x.Address })
		c.RPCandidates = append(c.RPCandidates, x)
		return nil
	})
	bsrPrio := func() *cliNode {
		return kw("priority", "BSR priority; the highest wins", param("<0-255>", "Priority (default 0)").set(bsr).key(skip+5))
	}
	return []*cliNode{
		acceptRegister(pim6Cmd),
		kw("rp-address", "Configure static RP address for multicast groups",
			param("X:X::X", "IPv6 address of the RP",
				param("WORD", "Groups it serves: a prefix (X:X::X/M) or an IPv6 access list", bidirNode(rp)).set(rp).many(), bidirNode(rp)).set(rp).many()),
		kw("rp", "RP options", kw("embedded", "Follow RPs embedded in group addresses (RFC 3956; on by default)").negatable().
			set(pim6Cmd(func(c *PIMConfig, t []string) error { c.NoEmbeddedRP = t[0] == "no"; return nil }))),
		kw("bsr", "Bootstrap router", kw("candidate", "Be a candidate",
			kw("bsr", "Candidate bootstrap router", param("X:X::X", "Address of this router that identifies it",
				param("<0-128>", "Hash mask length (default 126)", bsrPrio()).set(bsr).key(skip+5), bsrPrio()).set(bsr).key(skip+5)),
			kw("rp", "Candidate RP, announced to the bootstrap router", param("X:X::X", "Address of this router that is the RP",
				pimCandOptions(crp, skip+6, "group-list", "priority", "interval", "bidir")...).set(crp).many().key(skip+6)))),
		kw("bidir-enable", "Enable bidirectional PIM (RFC 5015)").set(pim6Cmd(func(c *PIMConfig, _ []string) error { c.BidirEnable = true; return nil })),
		kw("anycast-rp", "Routers that share an RP address (RFC 4610)", param("X:X::X", "The shared RP address",
			param("X:X::X", "Own address of a member, this router included").set(pim6Cmd(func(c *PIMConfig, t []string) error {
				x := PIMAnycastConf{netip.MustParseAddr(t[1]).String(), netip.MustParseAddr(t[2]).String()}
				if !slices.Contains(c.AnycastRP, x) {
					c.AnycastRP = append(c.AnycastRP, x)
				}
				return nil
			})).many())),
		kw("spt-threshold", "Source tree switching threshold",
			kw("infinity", "Stay on the shared tree").set(pim6Cmd(func(c *PIMConfig, _ []string) error { c.SPTThreshold = "infinity"; return nil }))),
	}
}

func pim6Interface() *cliNode {
	num := func(set func(i *PIMIfaceConf, v int)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { set(b.pim6If(), atoi(t[len(t)-1])); return nil }
	}
	return kw("pim", "PIM interface commands",
		kw("dr-priority", "Hello DR priority", param("<0-4294967294>", "Priority").set(num(func(i *PIMIfaceConf, v int) { i.DRPriority = &v }))),
		kw("hello-interval", "PIM hello interval", param("<1-3600>", "Seconds (default 30)").set(num(func(i *PIMIfaceConf, v int) { i.HelloInterval = v }))),
		kw("bsr", "Bootstrap router", kw("border", "Keep bootstrap messages from crossing the interface").
			set(func(b *iosB, _ []string) error { b.pim6If().BSRBorder = true; return nil })),
	).negatable().set(func(b *iosB, t []string) error {
		i := b.pim6If()
		i.Disabled, i.On = t[0] == "no", t[0] != "no"
		return nil
	}).many() // beside its options, which are lines of their own
}

func mldInterface() *cliNode {
	num := func(set func(i *PIMIfaceConf, v int)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { set(b.pim6If(), atoi(t[3])); return nil }
	}
	return kw("mld", "MLD interface commands", append(memberNodes(true),
		kw("query-interval", "MLD host query interval", param("<1-65535>", "Seconds (default 125)").set(num(func(i *PIMIfaceConf, v int) { i.QueryInterval = v }))),
		kw("query-max-response-time", "Time hosts have to answer a query",
			param("<1-25>", "Seconds (default 10)").set(num(func(i *PIMIfaceConf, v int) { i.MaxResponse = v }))),
	)...)
}

// mldGlobal is "ipv6 mld [vrf NAME] state-limit N".
func mldGlobal() *cliNode {
	limit := func() *cliNode {
		return kw("state-limit", "Memberships on all interfaces together", param("<1-64000>", "Groups and channels").
			set(pim6Cmd(func(c *PIMConfig, t []string) error { c.GroupLimit = atoi(t[1]); return nil })))
	}
	name := param("WORD", "VRF name", limit())
	name.vrfArg = true
	return kw("mld", "MLD global configuration commands", limit(), kw("vrf", "Settings of a VRF's instance", name))
}

// tidyPIM6 drops instances whose lines only stated defaults.
func (b *iosB) tidyPIM6() {
	tidy := func(at **PIMConfig) {
		if *at != nil && reflect.DeepEqual(**at, PIMConfig{}) {
			*at = nil
		}
	}
	tidy(&b.c.PIM6)
	for i := range b.c.VRFs {
		tidy(&b.c.VRFs[i].PIM6)
	}
}

// ---- model

// pim6All lists the IPv6 instances that have settings, running or not.
func (c *Config) pim6All() (out []pimInstance) {
	if c.PIM6 != nil {
		out = append(out, pimInstance{"", c.PIM6})
	}
	for i := range c.VRFs {
		if v := &c.VRFs[i]; v.PIM6 != nil {
			out = append(out, pimInstance{v.Name, v.PIM6})
		}
	}
	return out
}

// pim6Instances lists the instances that run, with their interfaces.
func (c *Config) pim6Instances() (out []pimInstance) {
	for _, in := range c.pim6All() {
		if in.C.Enabled {
			out = append(out, pimInstance{in.VRF, c.pim6Conf(in.VRF)})
		}
	}
	return out
}

func (c *Config) validatePIM6() error {
	for _, in := range c.pim6All() {
		err := in.C.validateAF(true)
		if err == nil && in.VRF != "" && len(in.C.Interfaces) > 0 {
			err = fmt.Errorf("pim6 interface settings belong to the top level")
		}
		if x := in.C; err == nil && (len(x.Mroutes) > 0 || x.JoinPruneInterval != 0 || x.KeepaliveTime != 0 ||
			slices.ContainsFunc(x.Interfaces, func(i PIMIfaceConf) bool { return i.Name == "" || i.Address != "" || i.IGMPVersion != 0 })) {
			err = fmt.Errorf("pim6: static mroutes, the join-prune interval, the keepalive time, interface addresses and IGMP versions are IPv4 settings")
		}
		if err != nil {
			if in.VRF != "" {
				err = fmt.Errorf("vrf %s: %w", in.VRF, err)
			}
			return err
		}
	}
	return nil
}

// pim6Conf is what an IPv6 instance runs with; nil when it does not. Its interfaces are
// those of the table with IPv6 in the configuration, and those with "ipv6 pim".
func (c *Config) pim6Conf(vrf string) *PIMConfig {
	pc := c.PIM6
	if vrf != "" {
		pc = nil
		if v := c.vrfConf(vrf); v != nil {
			pc = v.PIM6
		}
	}
	if pc == nil || !pc.Enabled {
		return nil
	}
	out := *pc
	out.Interfaces = nil
	add := func(name string, explicit bool) {
		if name == "" || loopbackRE.MatchString(name) || name == "lo" ||
			slices.ContainsFunc(out.Interfaces, func(i PIMIfaceConf) bool { return i.Name == name }) {
			return
		}
		if in, _ := c.ifaceRefVRF(name, ""); in != vrf {
			return
		}
		ic := PIMIfaceConf{Name: name}
		if c.PIM6 != nil {
			for _, i := range c.PIM6.Interfaces {
				if i.Name == name {
					ic = i
				}
			}
		}
		if !ic.Disabled && (!explicit || ic.On) {
			out.Interfaces = append(out.Interfaces, ic)
		}
	}
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is6() {
				add(i.Name, false)
				break
			}
		}
	}
	if c.WAN != nil {
		for _, l := range c.WAN.PDLAN {
			add(l.Interface, false)
		}
	}
	if c.PIM6 != nil {
		for _, i := range c.PIM6.Interfaces {
			add(i.Name, true)
		}
	}
	slices.SortFunc(out.Interfaces, func(a, b PIMIfaceConf) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	return &out
}

func (c *Config) pim6IfaceNames() (out []string) {
	for _, in := range c.pim6Instances() {
		for _, i := range in.C.Interfaces {
			out = append(out, i.Name)
		}
	}
	return out
}

// ---- rendering

func renderPIM6Interfaces(c *Config, add func(ref, line string)) {
	if c.PIM6 == nil {
		return
	}
	for _, i := range c.PIM6.Interfaces {
		num := func(cmd string, v int) {
			if v != 0 {
				add(i.Name, fmt.Sprintf("%s %d", cmd, v))
			}
		}
		if i.Disabled {
			add(i.Name, "no ipv6 pim")
		} else if i.On {
			add(i.Name, "ipv6 pim")
		}
		if i.DRPriority != nil {
			add(i.Name, fmt.Sprintf("ipv6 pim dr-priority %d", *i.DRPriority))
		}
		num("ipv6 pim hello-interval", i.HelloInterval)
		if i.BSRBorder {
			add(i.Name, "ipv6 pim bsr border")
		}
		num("ipv6 mld query-interval", i.QueryInterval)
		num("ipv6 mld query-max-response-time", i.MaxResponse)
		renderMembers("ipv6 mld", "include", i, func(s string) { add(i.Name, s) })
	}
}

func renderPIM6Global(c *Config, w func(string, ...any)) (any bool) {
	for _, in := range c.pim6All() {
		pc, head, vrf := in.C, "ipv6 pim", ""
		if in.VRF != "" {
			vrf = " vrf " + in.VRF
			head += vrf
		}
		line := func(f string, a ...interface{}) { any = true; w(f, a...) }
		if pc.Enabled {
			line("ipv6 multicast-routing%s", vrf)
		}
		if pc.BidirEnable {
			line("%s bidir-enable", head)
		}
		for _, r := range pc.RPs {
			s := head + " rp-address " + r.Address
			if g := r.text(); g != "" {
				s += " " + g
			}
			if r.Bidir {
				s += " bidir"
			}
			line("%s", s)
		}
		if pc.NoEmbeddedRP {
			line("no %s rp embedded", head)
		}
		if b := pc.BSRCandidate; b != nil {
			s := fmt.Sprintf("%s bsr candidate bsr %s", head, b.Address)
			if b.HashLen != nil {
				s += fmt.Sprintf(" %d", *b.HashLen)
			}
			if b.Priority != 0 {
				s += fmt.Sprintf(" priority %d", b.Priority)
			}
			line("%s", s)
		}
		for _, x := range pc.RPCandidates {
			line("%s bsr candidate rp %s%s", head, x.Address, x.optionText())
		}
		for _, a := range pc.AnycastRP {
			line("%s anycast-rp %s %s", head, a.RP, a.Peer)
		}
		if pc.AcceptRegister != "" {
			line("%s accept-register list %s", head, pc.AcceptRegister)
		}
		if pc.GroupLimit != 0 {
			line("ipv6 mld%s state-limit %d", vrf, pc.GroupLimit)
		}
		if pc.SPTThreshold == "infinity" {
			line("%s spt-threshold infinity", head)
		}
	}
	return any
}
