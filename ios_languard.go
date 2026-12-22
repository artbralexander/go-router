package main

// IOS grammar of the LAN guard (languard_config.go): DHCP snooping, dynamic ARP
// inspection, IP source guard, and the IPv6 first hop security policies.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	modeARPACL      = "config-arp-nacl"
	modeVLANConf    = "config-vlan-config"
	modeRAGuard     = "config-nd-raguard"
	modeDHCP6Guard  = "config-dhcp-guard"
	modeNDInspect   = "config-nd-inspection"
	modeSourceGuard = "config-sisf-sourceguard"
)

func init() {
	for _, m := range []string{modeARPACL, modeVLANConf, modeRAGuard, modeDHCP6Guard, modeNDInspect, modeSourceGuard} {
		modePrompt[m] = m
	}
}

// guardCommands are the commands of each kind of policy.
var guardCommands = map[string]struct{ mode, cmd, help, policy string }{
	guardRA:     {modeRAGuard, "ipv6 nd raguard", "RA guard: refuse router advertisements and redirects from hosts", "RA guard policy"},
	guardDHCP6:  {modeDHCP6Guard, "ipv6 dhcp guard", "DHCPv6 guard: refuse DHCPv6 server messages from hosts", "DHCPv6 guard policy"},
	guardND:     {modeNDInspect, "ipv6 nd inspection", "Neighbor discovery inspection: refuse claims of others' addresses", "ND inspection policy"},
	guardSource: {modeSourceGuard, "ipv6 source-guard", "IPv6 source guard: refuse packets from addresses not bound to the port", "Source guard policy"},
}

// iosGuard is the parser's place in the LAN guard's sub-modes.
type iosGuard struct {
	acl    string    // current "arp access-list"
	policy [2]string // current policy: kind, name
	vlans  string    // current "vlan configuration"
}

func (b *iosB) languard() *LANGuardConfig {
	if b.c.LANGuard == nil {
		b.c.LANGuard = &LANGuardConfig{}
	}
	return b.c.LANGuard
}

func (b *iosB) guardPort() *GuardPort {
	g := b.languard()
	if p := g.port(b.iface); p != nil {
		return p
	}
	g.Ports = append(g.Ports, GuardPort{Interface: b.iface})
	return &g.Ports[len(g.Ports)-1]
}

func (b *iosB) guardPolicy() *GuardPolicy {
	g := b.languard()
	kind, name := b.guard.policy[0], b.guard.policy[1]
	for i := range g.Policies {
		if g.Policies[i].Kind == kind && g.Policies[i].Name == name {
			return &g.Policies[i]
		}
	}
	g.Policies = append(g.Policies, GuardPolicy{Kind: kind, Name: name})
	return &g.Policies[len(g.Policies)-1]
}

func (b *iosB) guardVLAN() *GuardVLAN {
	g := b.languard()
	for i := range g.VLANs {
		if g.VLANs[i].VLANs == b.guard.vlans {
			return &g.VLANs[i]
		}
	}
	g.VLANs = append(g.VLANs, GuardVLAN{VLANs: b.guard.vlans})
	return &g.VLANs[len(g.VLANs)-1]
}

// guardUnion adds a list of VLANs or bridge groups to one: several lines add up.
func guardUnion(have, more string, limit int) (string, error) {
	a, err := guardIDList(have, limit)
	if err != nil {
		return "", err
	}
	b, err := guardIDList(more, limit)
	if err != nil {
		return "", err
	}
	a = append(a, b...)
	slices.Sort(a)
	return guardIDText(slices.Compact(a)), nil
}

// guardChild is the keyword child of n, added when it is not there.
func guardChild(n *cliNode, word, help string) *cliNode {
	if c := childKW(n, word); c != nil {
		return c
	}
	c := kw(word, help)
	n.children = append(n.children, c)
	return c
}

// guardScopeNodes are "vlan LIST" and "bridge LIST" adding to two fields.
func guardScopeNodes(what string, field func(g *LANGuardConfig) (vlans, bridges *string)) []*cliNode {
	return []*cliNode{
		kw("vlan", what+" on VLANs of the switch",
			param("WORD", "VLAN IDs, e.g. 10,20,30-40 (added to the ones configured)").set(func(b *iosB, t []string) (err error) {
				v, _ := field(b.languard())
				*v, err = guardUnion(*v, t[len(t)-1], guardMaxVLAN)
				return err
			}).many()),
		kw("bridge", what+" on bridge groups",
			param("WORD", "Bridge group numbers, e.g. 1,2 (added to the ones configured)").set(func(b *iosB, t []string) (err error) {
				_, v := field(b.languard())
				*v, err = guardUnion(*v, t[len(t)-1], guardMaxBridge)
				return err
			}).many()),
	}
}

func addLANGuardGrammar(g map[string]*cliNode) {
	glob, ifc := g[modeGlobal], g[modeIf]
	ip, ip6 := guardChild(glob, "ip", "Global IP configuration"), guardChild(glob, "ipv6", "Global IPv6 configuration")
	ifIP, ifIP6 := guardChild(ifc, "ip", "IP configuration"), guardChild(ifc, "ipv6", "IPv6 configuration")

	// ---- DHCP snooping
	dhcp := guardChild(ip, "dhcp", "DHCP configuration")
	dhcp.children = append(dhcp.children, kw("snooping", "DHCP snooping: only trusted ports may have DHCP servers",
		append(guardScopeNodes("DHCP snooping", func(g *LANGuardConfig) (*string, *string) { return &g.SnoopVLANs, &g.SnoopBridges }),
			kw("verify", "Check client messages",
				kw("mac-address", "The client's hardware address must be the source MAC address (on by default)").negatable().set(func(b *iosB, t []string) error {
					b.languard().NoVerifyMAC = t[0] == "no"
					return nil
				})),
			kw("information", "Relay agent information (option 82)",
				kw("option", "Option 82 in client messages",
					kw("allow-untrusted", "Accept relayed messages and option 82 from untrusted ports").set(func(b *iosB, _ []string) error {
						b.languard().AllowOpt82 = true
						return nil
					}))))...,
	).set(func(b *iosB, _ []string) error { b.languard().Snooping = true; return nil }).many())

	ifDHCP := guardChild(ifIP, "dhcp", "DHCP commands")
	ifDHCP.children = append(ifDHCP.children, kw("snooping", "DHCP snooping",
		kw("trust", "DHCP servers are behind this port").set(func(b *iosB, _ []string) error { b.guardPort().Trust = true; return nil }),
		kw("limit", "Limit DHCP messages from this port",
			kw("rate", "Messages per second",
				param("<1-100000>", "Messages per second; more are dropped").set(func(b *iosB, t []string) error {
					b.guardPort().DHCPRate = atoi(t[len(t)-1])
					return nil
				})))))

	// ---- dynamic ARP inspection
	filterScope := func(word, help string, limit int, field func(f *ARPFilter) *string) *cliNode {
		set := func(b *iosB, t []string) error {
			g := b.languard()
			f := ARPFilter{List: t[4], Static: t[len(t)-1] == "static"}
			i := slices.IndexFunc(g.ARPFilters, func(x ARPFilter) bool { return x.List == f.List && x.Static == f.Static })
			if i < 0 {
				g.ARPFilters = append(g.ARPFilters, f)
				i = len(g.ARPFilters) - 1
			}
			v, err := guardUnion(*field(&g.ARPFilters[i]), t[6], limit)
			*field(&g.ARPFilters[i]) = v
			return err
		}
		return kw(word, help, param("WORD", "List, e.g. 10,20,30-40",
			kw("static", "What the list does not permit is denied, whatever the bindings say").set(set).many()).set(set).many())
	}
	var validate func(from int) []*cliNode
	setValidate := func(b *iosB, t []string) error {
		var v []string
		for _, w := range t[4:] {
			switch w {
			case "allow":
			case "zeros":
				v = append(v, "allow-zeros")
			default:
				v = append(v, w)
			}
		}
		b.languard().ARPValidate = v
		return nil
	}
	validate = func(from int) []*cliNode {
		var out []*cliNode
		for i, h := range []string{"The sender MAC address is the frame's source", "The target MAC address of replies is the frame's destination", "No 0.0.0.0, broadcast or multicast IP addresses"} {
			if i < from {
				continue
			}
			n := kw(guardARPChecks[i], h, validate(i+1)...).set(setValidate)
			if i == 2 {
				n.children = append(n.children, kw("allow", "Exceptions", kw("zeros", "Accept ARP probes (sender 0.0.0.0)").set(setValidate)))
			}
			out = append(out, n)
		}
		return out
	}
	arp := guardChild(ip, "arp", "IP ARP global configuration")
	inspect := append(guardScopeNodes("ARP inspection", func(g *LANGuardConfig) (*string, *string) { return &g.ARPVLANs, &g.ARPBridges }),
		kw("validate", "Further checks of ARP packets", validate(0)...),
		kw("filter", "Check ARP with an access list first",
			param("WORD", "ARP access list name",
				filterScope("vlan", "On VLANs", guardMaxVLAN, func(f *ARPFilter) *string { return &f.VLANs }),
				filterScope("bridge", "On bridge groups", guardMaxBridge, func(f *ARPFilter) *string { return &f.Bridges }))))
	arp.children = append(arp.children, kw("inspection", "Dynamic ARP inspection: ARP must agree with the bindings", inspect...))
	setARPRate := func(b *iosB, t []string) error {
		p := b.guardPort()
		p.ARPRate, p.ARPBurst = atoi(t[5]), 0
		if len(t) == 9 && t[8] != "1" {
			p.ARPBurst = atoi(t[8])
		}
		return nil
	}
	ifARP := guardChild(ifIP, "arp", "ARP commands")
	ifARP.children = append(ifARP.children, kw("inspection", "Dynamic ARP inspection",
		kw("trust", "Do not inspect ARP from this port").set(func(b *iosB, _ []string) error { b.guardPort().ARPTrust = true; return nil }),
		kw("limit", "Limit ARP packets from this port",
			kw("rate", "Packets per second",
				param("<1-100000>", "Packets per second; more are dropped",
					kw("burst", "Measure over more than a second",
						kw("interval", "Length of the interval", param("<1-15>", "Seconds").set(setARPRate)))).set(setARPRate)))))

	arpACL := guardChild(glob, "arp", "Set a static ARP entry")
	arpACL.children = append(arpACL.children, kw("access-list", "ARP access list",
		param("WORD", "Access list name").enter(modeARPACL).set(func(b *iosB, t []string) error {
			b.guard.acl = t[2]
			g := b.languard()
			if !slices.ContainsFunc(g.ARPLists, func(l ARPAccessList) bool { return l.Name == t[2] }) {
				g.ARPLists = append(g.ARPLists, ARPAccessList{Name: t[2]})
			}
			return nil
		})))
	ace := func(b *iosB, t []string) error {
		m := slices.Index(t, "mac")
		e := ARPACE{Action: t[0], IP: strings.Join(t[2:m], " "), MAC: strings.Join(t[m+1:], " ")}
		if t[m+1] == "host" {
			e.MAC = "host " + ciscoMAC(t[m+2])
		} else if t[m+1] != "any" {
			e.MAC = ciscoMAC(t[m+1]) + " " + ciscoMAC(t[m+2])
		}
		if _, err := compileARPACE(e); err != nil {
			return err
		}
		g := b.languard()
		for i := range g.ARPLists {
			if g.ARPLists[i].Name == b.guard.acl {
				g.ARPLists[i].Entries = append(g.ARPLists[i].Entries, e)
			}
		}
		return nil
	}
	mac := func() *cliNode {
		return kw("mac", "Sender MAC address",
			kw("any", "Any MAC address").set(ace).many(),
			kw("host", "A single MAC address", param("H.H.H", "MAC address").set(ace).many()),
			param("H.H.H", "MAC address", param("H.H.H", "Wildcard bits").set(ace).many()))
	}
	aceNode := func(word, help string) *cliNode {
		return kw(word, help, kw("ip", "Sender IP address",
			kw("any", "Any IP address", mac()),
			kw("host", "A single IP address", param("A.B.C.D", "IP address", mac())),
			param("A.B.C.D", "IP address", param("A.B.C.D", "Wildcard bits", mac()))))
	}
	g[modeARPACL] = kw("", "", aceNode("permit", "Accept ARP packets"), aceNode("deny", "Refuse ARP packets"))

	// ---- source guard and static bindings
	verify := guardChild(ifIP, "verify", "Enable per packet validation")
	setVerify := func(mode string) func(b *iosB, _ []string) error {
		return func(b *iosB, _ []string) error { b.guardPort().Verify = mode; return nil }
	}
	verify.children = append(verify.children, kw("source", "IP source guard: only addresses bound to this port may send",
		kw("port-security", "The MAC address must match the binding too").set(setVerify("ip-mac")),
		kw("mac-check", "The MAC address must match the binding too (same as port-security)").set(setVerify("ip-mac")),
	).set(setVerify("ip")))

	where := func(s *GuardStatic, word, n string) {
		if word == "vlan" {
			s.VLAN = atoi(n)
		} else {
			s.Bridge = atoi(n)
		}
	}
	addBinding := func(b *iosB, s GuardStatic, mac, addr string) error {
		hw, err := guardMAC(mac)
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return err
		}
		s.MAC, s.Address = (&guardBinding{MAC: hw}).mac(), a.String()
		g := b.languard()
		for i, o := range g.Bindings {
			if o.domain() == s.domain() && o.Address == s.Address {
				g.Bindings[i] = s
				return nil
			}
		}
		g.Bindings = append(g.Bindings, s)
		return nil
	}
	set4 := func(b *iosB, t []string) error { // ip source binding MAC vlan N IP interface IF
		s := GuardStatic{Interface: t[8]}
		where(&s, t[4], t[5])
		return addBinding(b, s, t[3], t[6])
	}
	in4 := func(word, help, rng string) *cliNode {
		return kw(word, help, param(rng, "Number", param("A.B.C.D", "IP address",
			kw("interface", "The host's port", interfaceParam("Interface name").set(set4).many()))))
	}
	source := guardChild(ip, "source", "Source address bindings")
	source.children = append(source.children, kw("binding", "Bind a host's addresses to its port",
		param("H.H.H", "The host's MAC address",
			in4("vlan", "VLAN of the host", "<1-4094>"), in4("bridge", "Bridge group of the host", "<1-9999>"))))
	set6 := func(b *iosB, t []string) error { // ipv6 neighbor binding vlan N IP interface IF MAC
		s := GuardStatic{Interface: t[7]}
		where(&s, t[3], t[4])
		return addBinding(b, s, t[8], t[5])
	}
	in6 := func(word, help, rng string) *cliNode {
		return kw(word, help, param(rng, "Number", param("X:X::X", "IPv6 address",
			kw("interface", "The host's port", interfaceParam("Interface name",
				param("H.H.H", "The host's MAC address").set(set6).many())))))
	}
	nb := guardChild(ip6, "neighbor", "Neighbor")
	nb.children = append(nb.children, kw("binding", "Bind a host's addresses to its port",
		in6("vlan", "VLAN of the host", "<1-4094>"), in6("bridge", "Bridge group of the host", "<1-9999>")))

	// ---- IPv6 policies
	attach := func(kind string, at func(b *iosB) *GuardAttach) *cliNode {
		c := guardCommands[kind]
		f := strings.Fields(c.cmd)
		return kw(f[len(f)-1], c.help,
			kw("attach-policy", "Apply a policy",
				param("WORD", c.policy+" name").set(func(b *iosB, t []string) error {
					*at(b).field(kind) = t[len(t)-1]
					return nil
				})),
		).set(func(b *iosB, _ []string) error { *at(b).field(kind) = guardDefaultPolicy; return nil })
	}
	ofPort := func(b *iosB) *GuardAttach { return &b.guardPort().GuardAttach }
	ofVLAN := func(b *iosB) *GuardAttach { return &b.guardVLAN().GuardAttach }
	vlan6 := kw("ipv6", "IPv6 first hop security")
	g[modeVLANConf] = kw("", "", vlan6)
	for _, kind := range guardKinds {
		c := guardCommands[kind]
		pol := kw("policy", "Define a policy",
			param("WORD", c.policy+" name").enter(c.mode).set(func(b *iosB, t []string) error {
				b.guard.policy = [2]string{kind, t[len(t)-1]}
				b.guardPolicy()
				return nil
			}))
		under := func(n *cliNode) *cliNode { // the node before the last word of the command
			f := strings.Fields(c.cmd)
			if len(f) == 3 {
				help := map[string]string{"nd": "IPv6 neighbor discovery", "dhcp": "IPv6 DHCP"}[f[1]]
				return guardChild(n, f[1], help)
			}
			return n
		}
		f := strings.Fields(c.cmd)
		n := guardChild(under(ip6), f[len(f)-1], c.help)
		n.children = append(n.children, pol)
		p, v := under(ifIP6), under(vlan6)
		p.children = append(p.children, attach(kind, ofPort))
		v.children = append(v.children, attach(kind, ofVLAN))
	}
	pol := func(f func(p *GuardPolicy, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.guardPolicy(), t); return nil }
	}
	trusted := func(word string) *cliNode {
		return kw(word, "Everything from the port is believed").set(pol(func(p *GuardPolicy, _ []string) { p.Trusted = true }))
	}
	role := func(host, hostHelp, other, otherHelp string) *cliNode {
		return kw("device-role", "What is attached to the port",
			kw(host, hostHelp).set(pol(func(p *GuardPolicy, _ []string) { p.Role = "" })),
			kw(other, otherHelp).set(pol(func(p *GuardPolicy, _ []string) { p.Role = other })))
	}
	onOff := func(word, help string, f func(p *GuardPolicy) *string) *cliNode {
		n := kw(word, help)
		for _, v := range []string{"on", "off"} {
			n.children = append(n.children, kw(v, "The flag must be "+v).set(pol(func(p *GuardPolicy, _ []string) { *f(p) = v })))
		}
		return n
	}
	pref := kw("maximum", "Highest preference accepted")
	for _, v := range []string{"high", "medium", "low"} {
		pref.children = append(pref.children, kw(v, "Up to "+v).set(pol(func(p *GuardPolicy, _ []string) { p.PrefMax = v })))
	}
	g[modeRAGuard] = kw("", "",
		role("host", "Hosts only: no router advertisements or redirects (the default)", "router", "A router, whose advertisements must match the policy"),
		trusted("trusted-port"),
		kw("hop-limit", "The advertised hop limit",
			kw("minimum", "At least", param("<1-255>", "Hop limit").set(pol(func(p *GuardPolicy, t []string) { p.HopMin = atoi(t[2]) }))),
			kw("maximum", "At most", param("<1-255>", "Hop limit").set(pol(func(p *GuardPolicy, t []string) { p.HopMax = atoi(t[2]) })))),
		onOff("managed-config-flag", "The M flag (addresses from DHCPv6)", func(p *GuardPolicy) *string { return &p.Managed }),
		onOff("other-config-flag", "The O flag (other settings from DHCPv6)", func(p *GuardPolicy) *string { return &p.Other }),
		kw("router-preference", "The advertised router preference", pref))
	g[modeDHCP6Guard] = kw("", "",
		role("client", "Clients only: no server messages (the default)", "server", "A DHCPv6 server or relay"),
		trusted("trusted-port"))
	g[modeNDInspect] = kw("", "",
		trusted("trusted-port"),
		kw("limit", "Limits",
			kw("address-count", "Addresses the port may hold",
				param("<1-4096>", "Addresses (default "+strconv.Itoa(guardDefaultPerPort)+")").set(pol(func(p *GuardPolicy, t []string) { p.MaxAddrs = atoi(t[2]) })))))
	g[modeSourceGuard] = kw("", "",
		trusted("trusted"),
		kw("permit", "Exceptions",
			kw("link-local", "Link-local sources need no binding").set(pol(func(p *GuardPolicy, _ []string) { p.PermitLL = true }))))

	vl := guardChild(glob, "vlan", "VLAN configuration")
	vl.children = append(vl.children, kw("configuration", "First hop security of VLANs",
		param("WORD", "VLAN IDs, e.g. 10,20,30-40").enter(modeVLANConf).set(func(b *iosB, t []string) error {
			ids, err := guardIDList(t[2], guardMaxVLAN)
			if err != nil {
				return err
			}
			b.guard.vlans = guardIDText(ids)
			b.guardVLAN()
			return nil
		})))

	// ---- monitoring mode
	glob.children = append(glob.children, kw("first-hop-security", "DHCP snooping, ARP inspection, source guard and IPv6 guards",
		kw("monitor", "Count and log what would be dropped, and drop nothing",
			guardScopeNodes("Monitoring only", func(g *LANGuardConfig) (*string, *string) { return &g.MonitorVLANs, &g.MonitorBridges })...,
		).set(func(b *iosB, _ []string) error { b.languard().Monitor = true; return nil }).many()))
}

// ---------------------------------------------------------------- rendering

func renderLANGuard(w func(int, string, ...any), sep func(), g *LANGuardConfig) {
	if g == nil {
		return
	}
	scope := func(cmd, vlans, bridges, tail string) {
		if vlans != "" {
			w(0, "%s vlan %s%s", cmd, vlans, tail)
		}
		if bridges != "" {
			w(0, "%s bridge %s%s", cmd, bridges, tail)
		}
	}
	for _, l := range g.ARPLists {
		w(0, "arp access-list %s", l.Name)
		for _, e := range l.Entries {
			w(1, "%s", e.text())
		}
		sep()
	}
	if g.Snooping {
		w(0, "ip dhcp snooping")
	}
	scope("ip dhcp snooping", g.SnoopVLANs, g.SnoopBridges, "")
	if g.NoVerifyMAC {
		w(0, "no ip dhcp snooping verify mac-address")
	}
	if g.AllowOpt82 {
		w(0, "ip dhcp snooping information option allow-untrusted")
	}
	scope("ip arp inspection", g.ARPVLANs, g.ARPBridges, "")
	if len(g.ARPValidate) > 0 {
		line := "ip arp inspection validate"
		for _, v := range guardARPChecks {
			if slices.Contains(g.ARPValidate, v) {
				line += " " + strings.Replace(v, "allow-", "allow ", 1)
			}
		}
		w(0, "%s", line)
	}
	for _, f := range g.ARPFilters {
		tail := ""
		if f.Static {
			tail = " static"
		}
		scope("ip arp inspection filter "+f.List, f.VLANs, f.Bridges, tail)
	}
	for _, s := range g.Bindings {
		if strings.Contains(s.Address, ":") {
			w(0, "ipv6 neighbor binding %s %s interface %s %s", s.domain(), s.Address, s.Interface, s.MAC)
		} else {
			w(0, "ip source binding %s %s %s interface %s", s.MAC, s.domain(), s.Address, s.Interface)
		}
	}
	if g.Monitor {
		w(0, "first-hop-security monitor")
	}
	scope("first-hop-security monitor", g.MonitorVLANs, g.MonitorBridges, "")
	sep()
	for _, p := range g.Policies {
		w(0, "%s policy %s", guardCommands[p.Kind].cmd, p.Name)
		for _, l := range p.lines() {
			w(1, "%s", l)
		}
		sep()
	}
	for _, v := range g.VLANs {
		w(0, "vlan configuration %s", v.VLANs)
		for _, l := range guardAttachLines(&v.GuardAttach) {
			w(1, "%s", l)
		}
		sep()
	}
}

// lines are the settings of a policy, as its sub-mode takes them.
func (p *GuardPolicy) lines() (out []string) {
	if p.Role != "" {
		out = append(out, fmt.Sprintf("device-role %s", p.Role))
	}
	if p.Trusted {
		if p.Kind == guardSource {
			out = append(out, "trusted")
		} else {
			out = append(out, "trusted-port")
		}
	}
	if p.HopMin != 0 {
		out = append(out, fmt.Sprintf("hop-limit minimum %d", p.HopMin))
	}
	if p.HopMax != 0 {
		out = append(out, fmt.Sprintf("hop-limit maximum %d", p.HopMax))
	}
	if p.Managed != "" {
		out = append(out, fmt.Sprintf("managed-config-flag %s", p.Managed))
	}
	if p.Other != "" {
		out = append(out, fmt.Sprintf("other-config-flag %s", p.Other))
	}
	if p.PrefMax != "" {
		out = append(out, fmt.Sprintf("router-preference maximum %s", p.PrefMax))
	}
	if p.MaxAddrs != 0 {
		out = append(out, fmt.Sprintf("limit address-count %d", p.MaxAddrs))
	}
	if p.PermitLL {
		out = append(out, "permit link-local")
	}
	return out
}

func guardAttachLines(a *GuardAttach) []string {
	var out []string
	for _, k := range guardKinds {
		switch n := *a.field(k); n {
		case "":
		case guardDefaultPolicy:
			out = append(out, guardCommands[k].cmd)
		default:
			out = append(out, guardCommands[k].cmd+" attach-policy "+n)
		}
	}
	return out
}

func guardInterfaceLines(g *LANGuardConfig, add func(ref, line string)) {
	if g == nil {
		return
	}
	for i := range g.Ports {
		p := &g.Ports[i]
		if p.Trust {
			add(p.Interface, "ip dhcp snooping trust")
		}
		if p.DHCPRate != 0 {
			add(p.Interface, fmt.Sprintf("ip dhcp snooping limit rate %d", p.DHCPRate))
		}
		if p.ARPTrust {
			add(p.Interface, "ip arp inspection trust")
		}
		if p.ARPRate != 0 {
			l := fmt.Sprintf("ip arp inspection limit rate %d", p.ARPRate)
			if p.ARPBurst != 0 {
				l += fmt.Sprintf(" burst interval %d", p.ARPBurst)
			}
			add(p.Interface, l)
		}
		switch p.Verify {
		case "ip":
			add(p.Interface, "ip verify source")
		case "ip-mac":
			add(p.Interface, "ip verify source port-security")
		}
		for _, l := range guardAttachLines(&p.GuardAttach) {
			add(p.Interface, l)
		}
	}
}

// ---------------------------------------------------------------- lists in a session

// guardListLines are the commands whose VLAN or bridge-group lists add up, as on IOS:
// "ip dhcp snooping vlan 20" after "vlan 10" means both, and "no ... vlan 10" takes one out.
var guardListLines = []string{"ip dhcp snooping", "ip arp inspection", "first-hop-security monitor"}

func guardListLine(canon []string) (prefix string, limit int, ok bool) {
	n := len(canon)
	if n < 4 {
		return "", 0, false
	}
	limit = map[string]int{"vlan": guardMaxVLAN, "bridge": guardMaxBridge}[canon[n-2]]
	prefix = strings.Join(canon[:n-2], " ")
	return prefix + " " + canon[n-2], limit, limit != 0 && slices.Contains(guardListLines, prefix)
}

// guardListEdit keeps one line per list in the session. For "no" it reports how the line
// was dealt with: removed counts the numbers taken out.
func (s *cfgSession) guardListEdit(canon []string, no bool) (handled bool, removed int, err error) {
	if line := strings.Join(canon, " "); no && s.mode() == modeGlobal && (line == "ip dhcp snooping" || line == "first-hop-security monitor") {
		// the main switch: as on IOS the lists and options stay
		list := s.container()
		*list = slices.DeleteFunc(*list, func(l *cfgLine) bool {
			if l.text == line {
				removed++
				return true
			}
			return false
		})
		return true, removed, nil
	}
	prefix, limit, ok := guardListLine(canon)
	if !ok || s.mode() != modeGlobal {
		return false, 0, nil
	}
	want, err := guardIDList(canon[len(canon)-1], limit)
	if err != nil {
		return true, 0, err
	}
	list := s.container()
	var have []int
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool {
		v, ok := strings.CutPrefix(l.text, prefix+" ")
		if !ok {
			return false
		}
		ids, err := guardIDList(v, limit)
		if err != nil {
			return false
		}
		have = append(have, ids...)
		return true
	})
	if no {
		left := slices.DeleteFunc(slices.Clone(have), func(v int) bool { return slices.Contains(want, v) })
		removed, have = len(have)-len(left), left
	} else {
		have = append(have, want...)
	}
	slices.Sort(have)
	have = slices.Compact(have)
	if len(have) == 0 {
		return true, removed, nil
	}
	*list = append(*list, &cfgLine{text: prefix + " " + guardIDText(have)})
	return true, removed, nil
}
