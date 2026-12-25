package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Multicast routing in IOS text: "ip multicast-routing [vrf NAME]", "ip pim [vrf NAME]
// ..." and the "ip pim" and "ip igmp" lines of interfaces. An interface line of a VRF
// member belongs to its VRF's instance when the text turns multicast routing on there;
// without, it stays with the default instance, as before instances in VRFs existed.

// pimOf returns the instance's configuration, creating it.
func (b *iosB) pimOf(vrf string) *PIMConfig {
	if vrf == "" {
		b.pimExplicit = true
		return b.pim()
	}
	v := b.curVRFNamed(vrf)
	if v.PIM == nil {
		v.PIM = &PIMConfig{}
	}
	return v.PIM
}

// pimCmd wraps the apply function of a line below "ip pim [vrf NAME]": f gets the
// instance and the tokens from the command word on.
func pimCmd(f func(c *PIMConfig, t []string) error) func(*iosB, []string) error {
	return func(b *iosB, t []string) error {
		t, vrf := t[2:], ""
		if t[0] == "vrf" {
			vrf, t = t[1], t[2:]
		}
		return f(b.pimOf(vrf), t)
	}
}

// pimMulticastRouting is "ip multicast-routing [vrf NAME] [distributed]".
func pimMulticastRouting() *cliNode {
	on := func(b *iosB, t []string) error {
		if i := slices.Index(t, "vrf"); i >= 0 {
			b.pimOf(t[i+1])
		} else {
			b.pimOf("")
		}
		return nil
	}
	dist := func() *cliNode {
		return kw("distributed", "Distributed switching (accepted for IOS configurations)").set(on).many()
	}
	name := param("WORD", "VRF name", dist()).set(on).many()
	name.vrfArg = true
	return kw("multicast-routing", "Enable IP multicast forwarding", kw("vrf", "Multicast routing in a VRF", name), dist()).set(on).many() // each VRF has its line
}

func pimGlobal() *cliNode {
	name := param("WORD", "VRF name", pimGlobalLines(2)...)
	name.vrfArg = true
	return kw("pim", "PIM global configuration subcommands", append(pimGlobalLines(0), kw("vrf", "Settings of a VRF's instance", name))...)
}

// pimGlobalLines are the lines after "ip pim", or after "ip pim vrf NAME" with skip 2.
func pimGlobalLines(skip int) []*cliNode {
	rp := pimCmd(func(c *PIMConfig, t []string) error {
		r := PIMRPConf{Address: t[1]}
		for t = t[2:]; len(t) > 0; t = t[1:] {
			switch t[0] {
			case "override":
				r.Override = true
			case "bidir":
				r.Bidir = true
			case "group-list":
			default:
				r.PIMGroups.set(t[0])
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
	override := func() *cliNode {
		return kw("override", "Prefer this RP over a learned one (always the case here)", bidirNode(rp)).set(rp).many()
	}
	list := func(help string, set func(*iosB, []string) error, next ...*cliNode) []*cliNode {
		return []*cliNode{param("WORD", help, next...).set(set).many()}
	}
	bsr := pimCmd(func(c *PIMConfig, t []string) error {
		x := &PIMBSRConf{Interface: t[1]}
		if len(t) > 2 {
			v := atoi(t[2])
			x.HashLen = &v
		}
		if len(t) > 3 {
			x.Priority = atoi(t[3])
		}
		c.BSRCandidate = x
		return nil
	})
	crp := pimCmd(func(c *PIMConfig, t []string) error {
		x := PIMRPCandConf{Interface: t[1]}
		x.options(t[2:])
		c.RPCandidates = slices.DeleteFunc(c.RPCandidates, func(o PIMRPCandConf) bool { return o.Interface == x.Interface })
		c.RPCandidates = append(c.RPCandidates, x)
		return nil
	})
	auto := func(c *PIMConfig) *PIMAutoRPConf {
		if c.AutoRP == nil {
			c.AutoRP = &PIMAutoRPConf{}
		}
		return c.AutoRP
	}
	ann := pimCmd(func(c *PIMConfig, t []string) error {
		x := PIMRPCandConf{Interface: t[1], TTL: atoi(t[3])}
		x.options(t[4:])
		a := auto(c)
		a.Announce = slices.DeleteFunc(a.Announce, func(o PIMRPCandConf) bool { return o.Interface == x.Interface })
		a.Announce = append(a.Announce, x)
		return nil
	})
	disc := pimCmd(func(c *PIMConfig, t []string) error {
		x := &PIMDiscConf{}
		if t[1] != "scope" {
			x.Interface, t = t[1], t[1:]
		}
		x.TTL = atoi(t[2])
		if len(t) > 4 {
			x.Interval = atoi(t[4])
		}
		auto(c).Discovery = x
		return nil
	})
	scope := func() *cliNode {
		return kw("scope", "RP discovery scope", param("<1-255>", "Time to live", kw("interval", "Discovery interval",
			param("<1-16383>", "Seconds").set(disc).key(skip+3))).set(disc).key(skip+3))
	}
	num := func(set func(c *PIMConfig, v int)) func(*iosB, []string) error {
		return pimCmd(func(c *PIMConfig, t []string) error { set(c, atoi(t[1])); return nil })
	}
	spt := pimCmd(func(c *PIMConfig, t []string) error { c.SPTThreshold = t[1]; return nil })
	return []*cliNode{
		acceptRegister(pimCmd),
		kw("rp-address", "Configure static RP address for multicast groups",
			param("A.B.C.D", "IP address of the RP",
				append(list("Group prefix (A.B.C.D/M) or standard access list", rp, override(), bidirNode(rp)),
					kw("group-list", "Group range this RP serves", list("Group prefix (A.B.C.D/M) or standard access list", rp, override(), bidirNode(rp))...), override(), bidirNode(rp))...).set(rp).many()),
		kw("bsr-candidate", "Candidate bootstrap router",
			interfaceParam("Interface whose address identifies the router",
				param("<0-32>", "Hash mask length (default 0)",
					param("<0-255>", "Priority; the highest wins (default 0)").set(bsr).key(skip+3)).set(bsr).key(skip+3)).set(bsr).key(skip+3)),
		kw("rp-candidate", "Candidate RP, announced to the bootstrap router",
			interfaceParam("Interface whose address is the RP", pimCandOptions(crp, skip+4, "group-list", "interval", "priority", "bidir")...).set(crp).many().key(skip+4)),
		kw("send-rp-announce", "Auto-RP: announce this router as an RP",
			interfaceParam("Interface whose address is the RP", kw("scope", "RP announcement scope",
				param("<1-255>", "Time to live", pimCandOptions(ann, skip+4, "group-list", "interval", "bidir")...).set(ann).many().key(skip+4)))),
		kw("send-rp-discovery", "Auto-RP: be a mapping agent", scope(), interfaceParam("Interface whose address identifies the agent", scope())),
		kw("autorp", "Configure Auto-RP", kw("listener", "Learn RPs from Auto-RP and flood its groups").set(pimCmd(func(c *PIMConfig, _ []string) error {
			auto(c).Listener = true
			return nil
		}))),
		kw("bidir-enable", "Enable bidirectional PIM (RFC 5015)").set(pimCmd(func(c *PIMConfig, _ []string) error { c.BidirEnable = true; return nil })),
		kw("anycast-rp", "Routers that share an RP address (RFC 4610)", param("A.B.C.D", "The shared RP address",
			param("A.B.C.D", "Own address of a member, this router included").set(pimCmd(func(c *PIMConfig, t []string) error {
				if x := (PIMAnycastConf{t[1], t[2]}); !slices.Contains(c.AnycastRP, x) {
					c.AnycastRP = append(c.AnycastRP, x)
				}
				return nil
			})).many())),
		kw("spt-threshold", "Source tree switching threshold",
			param("<0-0>", "Switch with the first packet (default)").set(spt),
			kw("infinity", "Stay on the shared tree").set(spt).key(skip+3)),
		kw("ssm", "Configure source-specific multicast",
			kw("default", "Use 232.0.0.0/8").set(pimCmd(func(c *PIMConfig, _ []string) error { c.SSMRange = ""; return nil })).key(skip+3),
			kw("range", "Group range", param("A.B.C.D/M", "SSM group prefix").set(pimCmd(func(c *PIMConfig, t []string) error {
				c.SSMRange = t[2]
				return nil
			})).key(skip+3))),
		kw("join-prune-interval", "PIM router join/prune interval",
			param("<1-65535>", "Seconds").set(num(func(c *PIMConfig, v int) { c.JoinPruneInterval = v }))),
		kw("keep-alive-timer", "Keepalive timer for (S,G) state",
			param("<31-65535>", "Seconds").set(num(func(c *PIMConfig, v int) { c.KeepaliveTime = v }))),
	}
}

// bidirNode ends an "rp-address" line whose groups have a bidirectional tree.
func bidirNode(rp func(*iosB, []string) error) *cliNode {
	return kw("bidir", "The groups use bidirectional PIM (needs bidir-enable)").set(rp).many()
}

func (g *PIMGroups) set(s string) {
	if strings.Contains(s, "/") {
		g.Group = s
	} else {
		g.List = s
	}
}

// options reads "group-list X", "interval N" and "priority N" in any order.
func (x *PIMRPCandConf) options(t []string) {
	for ; len(t) > 0; t = t[2:] {
		if t[0] == "bidir" {
			x.Bidir = true
			t = append([]string{""}, t...)
			continue
		}
		switch t[0] {
		case "group-list":
			x.PIMGroups.set(t[1])
		case "interval":
			x.Interval = atoi(t[1])
		case "priority":
			v := atoi(t[1])
			x.Priority = &v
		}
	}
}

// pimCandOptions is the grammar of those options, each at most once.
func pimCandOptions(set func(*iosB, []string) error, key int, left ...string) []*cliNode {
	var out []*cliNode
	for i, o := range left {
		rest := pimCandOptions(set, key, slices.Delete(slices.Clone(left), i, i+1)...)
		end := func(word, help string) *cliNode { return param(word, help, rest...).set(set).many().key(key) }
		switch o {
		case "bidir":
			out = append(out, kw(o, "The groups use bidirectional PIM (needs bidir-enable)", rest...).set(set).many().key(key))
		case "group-list":
			out = append(out, kw(o, "Groups the RP serves", end("WORD", "Group prefix (A.B.C.D/M) or standard access list")))
		case "interval":
			out = append(out, kw(o, "Announcement interval", end("<1-16383>", "Seconds")))
		case "priority":
			out = append(out, kw(o, "RP priority; the lowest wins", end("<0-255>", "Priority (default 0)")))
		}
	}
	return out
}

func pimInterface() *cliNode {
	return kw("pim", "PIM interface commands",
		kw("sparse-mode", "Enable PIM sparse mode on the interface").set(func(b *iosB, _ []string) error { b.pimIf(b.iface); return nil }),
		kw("dr-priority", "Hello DR priority",
			param("<0-4294967294>", "Priority").set(func(b *iosB, t []string) error {
				v := atoi(t[3])
				b.pimIf(b.iface).DRPriority = &v
				return nil
			})),
		kw("query-interval", "PIM hello interval",
			param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.pimIf(b.iface).HelloInterval = atoi(t[3]); return nil })),
		kw("bsr-border", "Keep bootstrap messages from crossing the interface").set(func(b *iosB, _ []string) error { b.pimIf(b.iface).BSRBorder = true; return nil }),
	)
}

func igmpInterface() *cliNode {
	return kw("igmp", "IGMP interface commands", append(memberNodes(false),
		kw("version", "IGMP version",
			param("<2-3>", "Version").set(func(b *iosB, t []string) error { b.pimIf(b.iface).IGMPVersion = atoi(t[3]); return nil })),
		kw("query-interval", "IGMP host query interval",
			param("<1-18000>", "Seconds").set(func(b *iosB, t []string) error { b.pimIf(b.iface).QueryInterval = atoi(t[3]); return nil })),
		kw("query-max-response-time", "Time hosts have to answer a query",
			param("<1-25>", "Seconds").set(func(b *iosB, t []string) error { b.pimIf(b.iface).MaxResponse = atoi(t[3]); return nil })),
	)...)
}

// movePIMIfaces puts the interface lines of VRF members into their VRF's instance.
func (b *iosB) movePIMIfaces() {
	b.tidyPIM6()
	p := b.c.PIM
	if p == nil {
		return
	}
	n := len(p.Interfaces)
	p.Interfaces = slices.DeleteFunc(p.Interfaces, func(ic PIMIfaceConf) bool {
		vrf, _ := b.c.ifaceRefVRF(ic.Name, ic.Address)
		v := b.c.vrfConf(vrf)
		if vrf == "" || v == nil || v.PIM == nil {
			return false
		}
		v.PIM.Interfaces = append(v.PIM.Interfaces, ic)
		return true
	})
	if len(p.Interfaces) == 0 {
		p.Interfaces = nil
		if n > 0 && !b.pimExplicit {
			b.c.PIM = nil
		}
	}
}

// ---- rendering

type pimInstance struct {
	VRF string
	C   *PIMConfig
}

// pimInstances lists the IPv4 multicast instances: the default one, then the VRFs'.
func (c *Config) pimInstances() (out []pimInstance) {
	if c.PIM != nil {
		out = append(out, pimInstance{"", c.PIM})
	}
	for i := range c.VRFs {
		if v := &c.VRFs[i]; v.PIM != nil {
			out = append(out, pimInstance{v.Name, v.PIM})
		}
	}
	return out
}

func renderPIMInterfaces(c *Config, add func(ref, line string)) {
	for _, in := range c.pimInstances() {
		for _, i := range in.C.Interfaces {
			ref := ifLabel(i.Name, i.Address)
			add(ref, "ip pim sparse-mode")
			if i.DRPriority != nil {
				add(ref, fmt.Sprintf("ip pim dr-priority %d", *i.DRPriority))
			}
			num := func(cmd string, v int) {
				if v != 0 {
					add(ref, fmt.Sprintf("%s %d", cmd, v))
				}
			}
			num("ip pim query-interval", i.HelloInterval)
			if i.BSRBorder {
				add(ref, "ip pim bsr-border")
			}
			num("ip igmp version", i.IGMPVersion)
			num("ip igmp query-interval", i.QueryInterval)
			num("ip igmp query-max-response-time", i.MaxResponse)
			renderMembers("ip igmp", "source", i, func(s string) { add(ref, s) })
		}
	}
}

func (g *PIMGroups) text() string { return g.Group + g.List }

func (x *PIMRPCandConf) optionText() string {
	s := ""
	if g := x.text(); g != "" {
		s += " group-list " + g
	}
	if x.Interval != 0 {
		s += fmt.Sprintf(" interval %d", x.Interval)
	}
	if x.Priority != nil {
		s += fmt.Sprintf(" priority %d", *x.Priority)
	}
	if x.Bidir {
		s += " bidir"
	}
	return s
}

// renderPIMGlobal writes the global lines of every instance.
func renderPIMGlobal(c *Config, w func(string, ...any)) bool {
	for _, in := range c.pimInstances() {
		pc, head := in.C, "ip pim"
		if in.VRF != "" {
			head += " vrf " + in.VRF
			w("ip multicast-routing vrf %s", in.VRF)
		} else {
			w("ip multicast-routing")
		}
		if pc.BidirEnable {
			w("%s bidir-enable", head)
		}
		for _, r := range pc.RPs {
			s := head + " rp-address " + r.Address
			switch {
			case r.Group != "":
				s += " group-list " + r.Group
			case r.List != "":
				s += " " + r.List
			}
			if r.Override {
				s += " override"
			}
			if r.Bidir {
				s += " bidir"
			}
			w("%s", s)
		}
		if b := pc.BSRCandidate; b != nil {
			s := fmt.Sprintf("%s bsr-candidate %s", head, b.Interface)
			if b.HashLen != nil || b.Priority != 0 {
				s += fmt.Sprintf(" %d", b.hashLen(false))
			}
			if b.Priority != 0 {
				s += fmt.Sprintf(" %d", b.Priority)
			}
			w("%s", s)
		}
		for _, x := range pc.RPCandidates {
			w("%s rp-candidate %s%s", head, x.Interface, x.optionText())
		}
		if a := pc.AutoRP; a != nil {
			if a.Listener {
				w("%s autorp listener", head)
			}
			for _, x := range a.Announce {
				w("%s send-rp-announce %s scope %d%s", head, x.Interface, x.TTL, x.optionText())
			}
			if d := a.Discovery; d != nil {
				s := head + " send-rp-discovery"
				if d.Interface != "" {
					s += " " + d.Interface
				}
				s += fmt.Sprintf(" scope %d", d.TTL)
				if d.Interval != 0 {
					s += fmt.Sprintf(" interval %d", d.Interval)
				}
				w("%s", s)
			}
		}
		for _, a := range pc.AnycastRP {
			w("%s anycast-rp %s %s", head, a.RP, a.Peer)
		}
		if pc.AcceptRegister != "" {
			w("%s accept-register list %s", head, pc.AcceptRegister)
		}
		renderMroutes(in, w)
		renderMSDP(pc.MSDP, "ip msdp"+head[len("ip pim"):], w)
		if pc.GroupLimit != 0 {
			w("ip igmp%s limit %d", head[len("ip pim"):], pc.GroupLimit)
		}
		if pc.SPTThreshold != "" {
			w("%s spt-threshold %s", head, pc.SPTThreshold)
		}
		if pc.SSMRange != "" {
			w("%s ssm range %s", head, pc.SSMRange)
		}
		if pc.JoinPruneInterval != 0 {
			w("%s join-prune-interval %d", head, pc.JoinPruneInterval)
		}
		if pc.KeepaliveTime != 0 {
			w("%s keep-alive-timer %d", head, pc.KeepaliveTime)
		}
	}
	return len(c.pimInstances()) > 0
}

// ---- group lists

// mcastRanges turns an access list into group ranges.
func (c *Config) mcastRanges(name string, v6 bool) (out []PIMRange) {
	add := func(action, s string) {
		r := PIMRange{Deny: action == "deny"}
		if s == "any" {
			r.Prefix = (*PIMConfig)(nil).allGroups(v6)
		} else if p, err := netip.ParsePrefix(s); err == nil && p.Addr().IsMulticast() {
			r.Prefix = p.Masked()
		} else if a, err := netip.ParseAddr(s); err == nil && a.IsMulticast() {
			r.Prefix = netip.PrefixFrom(a, a.BitLen())
		} else {
			return
		}
		out = append(out, r)
	}
	fw := c.Firewall
	if fw == nil {
		return nil
	}
	if v6 {
		for _, l := range fw.IPv6AccessLists {
			if l.Name == name {
				for _, e := range l.Entries {
					if e.Action == "permit" || e.Action == "deny" {
						add(e.Action, e.Destination)
					}
				}
			}
		}
		return out
	}
	for _, l := range fw.AccessLists {
		if l.Name == name {
			for _, e := range l.Entries {
				add(e.Action, e.Source)
			}
			return out
		}
	}
	for _, l := range fw.ExtAccessLists {
		if l.Name == name {
			for _, e := range l.Entries {
				if (e.Action == "permit" || e.Action == "deny") && !e.Inactive {
					add(e.Action, e.Destination)
				}
			}
		}
	}
	return out
}

// pimResolved is an instance's configuration with its access lists read. The second
// value is what the lists say, for the unit to notice their changes.
func (c *Config) pimResolved(pc *PIMConfig, v6 bool) (*PIMConfig, map[string][]PIMRange) {
	if pc == nil {
		return nil, nil
	}
	out, used := *pc, map[string][]PIMRange{}
	c.resolveFilters(&out, v6)
	fill := func(g *PIMGroups) {
		if g.List != "" {
			g.lines = c.mcastRanges(g.List, v6)
			used[g.List] = g.lines
		}
	}
	out.RPs = slices.Clone(pc.RPs)
	for i := range out.RPs {
		fill(&out.RPs[i].PIMGroups)
	}
	out.RPCandidates = slices.Clone(pc.RPCandidates)
	for i := range out.RPCandidates {
		fill(&out.RPCandidates[i].PIMGroups)
	}
	if pc.AutoRP != nil {
		a := *pc.AutoRP
		a.Announce = slices.Clone(a.Announce)
		for i := range a.Announce {
			fill(&a.Announce[i].PIMGroups)
		}
		out.AutoRP = &a
	}
	return &out, used
}
