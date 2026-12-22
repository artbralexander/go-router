package main

// show and clear commands of the LAN guard (languard.go).

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// languardCLI adds the commands to the exec tree.
func languardCLI(root *cliNode) *cliNode {
	show, clr := childNamed(root, "show"), childNamed(root, "clear")
	byIface := func(n *cliNode, run func(c *cliCtx, iface string) error) *cliNode {
		n.children = append(n.children, kw("interface", "Only one interface",
			interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return run(c, a[len(a)-1]) })))
		return n.do(func(c *cliCtx, _ []string) error { return run(c, "") })
	}
	stats := func(guards ...string) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error { return c.showGuardStats(guards...) }
	}
	ip, ip6 := childNamed(show, "ip"), childNamed(show, "ipv6")
	dhcp := childNamed(ip, "dhcp")
	dhcp.children = append(dhcp.children, kw("snooping", "DHCP snooping",
		byIface(kw("binding", "Which address belongs to which host on which port"), func(c *cliCtx, i string) error { return c.showGuardBindings("4", i, true) }),
		kw("statistics", "Refused messages").do(stats("dhcp-snooping")),
	).do(func(c *cliCtx, _ []string) error { return c.showDHCPSnooping() }))
	arp := childNamed(ip, "arp")
	arp.children = append(arp.children, kw("inspection", "Dynamic ARP inspection",
		kw("statistics", "Refused ARP packets").do(stats("arp-inspection")),
	).do(func(c *cliCtx, _ []string) error { return c.showARPInspection() }))
	guardChild(ip, "verify", "Source address checks").children = append(guardChild(ip, "verify", "").children,
		byIface(kw("source", "IP source guard"), func(c *cliCtx, i string) error { return c.showVerifySource(i) }))
	src := guardChild(ip, "source", "Source address bindings")
	src.children = append(src.children, byIface(kw("binding", "Which address belongs to which host on which port, static and learned"),
		func(c *cliCtx, i string) error { return c.showGuardBindings("4", i, false) }))
	nb := childNamed(ip6, "neighbors")
	nb.children = append(nb.children, byIface(kw("binding", "Which address belongs to which host on which port"),
		func(c *cliCtx, i string) error { return c.showGuardBindings("6", i, false) }))
	show.children = append(show.children, kw("first-hop-security", "DHCP snooping, ARP inspection, source guard and IPv6 guards per port",
		kw("violations", "Refused frames, by host").do(func(c *cliCtx, _ []string) error { return c.showGuardViolations() }),
		kw("policies", "IPv6 policies and where they apply").do(func(c *cliCtx, _ []string) error { return c.showGuardPolicies() }),
		kw("statistics", "Refused frames per port and reason").do(stats()),
	).do(func(c *cliCtx, _ []string) error { return c.showFirstHop() }))

	clearBindings := func(family, key string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"what": {"bindings"}, "family": {family}}
			if key != "" {
				q.Set(key, a[len(a)-1])
			}
			return c.guardClear(q)
		}
	}
	targets := func(family, addr string) []*cliNode {
		return []*cliNode{
			kw("*", "All learned bindings").do(clearBindings(family, "")),
			kw("interface", "The bindings of one port", interfaceParam("Interface name").do(clearBindings(family, "interface"))),
			param(addr, "One address").do(clearBindings(family, "address")),
		}
	}
	cd := childNamed(childNamed(clr, "ip"), "dhcp")
	cd.children = append(cd.children, kw("snooping", "DHCP snooping", kw("binding", "Forget learned bindings", targets("4", "A.B.C.D")...)))
	cn := childNamed(childNamed(clr, "ipv6"), "neighbors")
	cn.children = append(cn.children, kw("binding", "Forget learned bindings", targets("6", "X:X::X")...))
	clr.children = append(clr.children, kw("first-hop-security", "DHCP snooping, ARP inspection, source guard and IPv6 guards",
		kw("counters", "Reset the counters and the list of violations").do(func(c *cliCtx, _ []string) error {
			return c.guardClear(url.Values{"what": {"counters"}})
		})))
	return root
}

func (c *cliCtx) guardClear(q url.Values) error {
	var res map[string]int
	if err := c.postJSON("/api/lan-guard/clear?"+q.Encode(), "", &res); err != nil {
		return err
	}
	if q.Get("what") == "bindings" {
		fmt.Fprintf(c.out, "%d cleared\n", res["cleared"])
	}
	return nil
}

func (c *cliCtx) guardStatus() (st LANGuardStatus, err error) {
	if err = c.get("/api/lan-guard", &st); err != nil {
		return st, err
	}
	if st.Config == nil {
		st.Config = &LANGuardConfig{}
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% Not (fully) enforced: %s\n", st.Error)
	}
	return st, nil
}

func (p *LANGuardPort) has(guard string) bool { return slices.Contains(p.Guards, guard) }

func (p *LANGuardPort) mode() string {
	switch {
	case !p.Active:
		return "not active"
	case p.Monitor:
		return "monitor"
	}
	return "enforce"
}

// guardOfReason is the guard a counter belongs to; "" for the ones of several.
func guardOfReason(reason string) string {
	for r, text := range guardReasonText {
		if text != reason {
			continue
		}
		switch r {
		case grDHCPServer, grDHCPMAC, grDHCPRelay, grDHCPRelease, grDHCPBad, grDHCPRate, guardPermitDHCP:
			return "dhcp-snooping"
		case grARPBinding, grARPInvalid, grARPRate, grARPACL, guardPermitARP:
			return "arp-inspection"
		}
	}
	return ""
}

func guardOnOff(v bool) string {
	if v {
		return "enabled"
	}
	return "disabled"
}

func guardOr(s, none string) string {
	if s == "" {
		return none
	}
	return s
}

func (c *cliCtx) showDHCPSnooping() error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	g, w := st.Config, c.out
	fmt.Fprintf(w, "DHCP snooping is %s\n", guardOnOff(g.Snooping))
	fmt.Fprintf(w, "DHCP snooping is configured on VLANs: %s\n", guardOr(g.SnoopVLANs, "none"))
	if g.SnoopBridges != "" {
		fmt.Fprintf(w, "DHCP snooping is configured on bridge groups: %s\n", g.SnoopBridges)
	}
	fmt.Fprintf(w, "Verification of the client hardware address is %s\n", guardOnOff(!g.NoVerifyMAC))
	fmt.Fprintf(w, "Option 82 on untrusted ports is %s\n", map[bool]string{true: "allowed", false: "not allowed"}[g.AllowOpt82])
	n := 0
	for _, b := range st.Bindings {
		if !strings.Contains(b.Address, ":") {
			n++
		}
	}
	fmt.Fprintf(w, "Bindings: %d, saved in %s\n\n", n, st.File)
	t := c.tab()
	fmt.Fprintln(t, "Interface\tDomain\tTrusted\tRate limit (pps)\tMode")
	for _, p := range st.Ports {
		if !p.has("dhcp-snooping") && !p.DHCPTrust {
			continue
		}
		rate, mode := "unlimited", p.mode()
		if q := g.port(p.Interface); q != nil && q.DHCPRate != 0 {
			rate = strconv.Itoa(q.DHCPRate)
		}
		if p.DHCPTrust && len(p.Guards) == 0 {
			mode = "-"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", p.Interface, guardDomainOf(p.VLAN, p.Bridge), yesNo(p.DHCPTrust), rate, mode)
	}
	return t.Flush()
}

func (c *cliCtx) showGuardBindings(family, iface string, learnedOnly bool) error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	t := c.tab()
	fmt.Fprintln(t, "MacAddress\tAddress\tLease(sec)\tType\tDomain\tInterface")
	n := 0
	for _, b := range st.Bindings {
		if (family == "6") != strings.Contains(b.Address, ":") || iface != "" && iface != b.Interface || learnedOnly && b.Source == guardSrcStatic {
			continue
		}
		lease := "infinite"
		if b.Lease != 0 {
			lease = strconv.FormatInt(b.Lease, 10)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", b.MAC, b.Address, lease, b.Source, guardDomainOf(b.VLAN, b.Bridge), b.Interface)
		n++
	}
	if err := t.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Total number of bindings: %d\n", n)
	return nil
}

func (c *cliCtx) showARPInspection() error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	g, w := st.Config, c.out
	for i, l := range []string{"Source MAC validation     ", "Destination MAC validation", "IP address validation     "} {
		fmt.Fprintf(w, "%s : %s\n", l, guardOnOff(slices.Contains(g.ARPValidate, guardARPChecks[i])))
	}
	for _, f := range g.ARPFilters {
		where := strings.TrimSpace(strings.TrimSuffix("vlan "+f.VLANs, "vlan ") + " " + strings.TrimSuffix("bridge "+f.Bridges, "bridge "))
		static := ""
		if f.Static {
			static = " (static: bindings are not consulted)"
		}
		fmt.Fprintf(w, "Access list %s on %s%s\n", f.List, where, static)
	}
	fmt.Fprintln(w)
	t := c.tab()
	fmt.Fprintln(t, "Interface\tDomain\tTrusted\tRate limit (pps)\tBurst interval\tMode")
	domains := map[guardDomain]bool{}
	for _, p := range st.Ports {
		if p.has("arp-inspection") {
			domains[guardDomainOf(p.VLAN, p.Bridge)] = true
		}
	}
	for _, p := range st.Ports {
		d := guardDomainOf(p.VLAN, p.Bridge)
		q := g.port(p.Interface)
		trust := q != nil && q.ARPTrust
		if !p.has("arp-inspection") && !(trust && domains[d]) {
			continue
		}
		rate, burst, mode := "unlimited", "-", p.mode()
		if q != nil && q.ARPRate != 0 {
			rate, burst = strconv.Itoa(q.ARPRate), strconv.Itoa(max(1, q.ARPBurst))
		}
		if trust {
			mode = "-"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Interface, d, yesNo(trust), rate, burst, mode)
	}
	return t.Flush()
}

// showVerifySource prints IOS's table: a line per allowed address, and "deny-all" for a
// port where nothing is bound.
func (c *cliCtx) showVerifySource(iface string) error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	t := c.tab()
	fmt.Fprintln(t, "Interface\tFilter-type\tFilter-mode\tIP-address\tMac-address\tDomain")
	for _, p := range st.Ports {
		if p.Verify == "" || iface != "" && iface != p.Interface {
			continue
		}
		d := guardDomainOf(p.VLAN, p.Bridge)
		if p.Inactive != "" {
			fmt.Fprintf(t, "%s\t%s\t%s\t\t\t%s\n", p.Interface, p.Verify, p.Inactive, d)
			continue
		}
		mode := map[string]string{"enforce": "active", "monitor": "monitor", "not active": "inactive"}[p.mode()]
		n := 0
		for _, b := range st.Bindings {
			if b.Interface != p.Interface || b.VLAN != p.VLAN || b.Bridge != p.Bridge || strings.Contains(b.Address, ":") {
				continue
			}
			mac := "permit-all"
			if p.Verify == "ip-mac" {
				mac = b.MAC
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Interface, p.Verify, mode, b.Address, mac, d)
			n++
		}
		if n == 0 {
			fmt.Fprintf(t, "%s\t%s\t%s\tdeny-all\t\t%s\n", p.Interface, p.Verify, mode, d)
		}
	}
	return t.Flush()
}

func (c *cliCtx) showFirstHop() error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	t := c.tab()
	fmt.Fprintln(t, "Interface\tDomain\tMode\tRefused\tGuards")
	for _, p := range st.Ports {
		var n uint64
		for r, v := range p.Counters {
			if !strings.HasSuffix(r, " accepted") {
				n += v
			}
		}
		mode := p.mode()
		if len(p.Guards) == 0 {
			mode = "trusted"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%d\t%s\n", p.Interface, guardDomainOf(p.VLAN, p.Bridge), mode, n, guardOr(strings.Join(p.Guards, " "), "-"))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Bindings: %d\n", len(st.Bindings))
	return nil
}

// showGuardStats prints the counters of the ports with one of the guards (none: all).
func (c *cliCtx) showGuardStats(guards ...string) error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	t := c.tab()
	fmt.Fprintln(t, "Interface\tDomain\tFrames\tReason")
	for _, p := range st.Ports {
		for _, r := range slices.Sorted(maps.Keys(p.Counters)) {
			if len(guards) == 0 || slices.Contains(guards, guardOfReason(r)) {
				fmt.Fprintf(t, "%s\t%s\t%d\t%s\n", p.Interface, guardDomainOf(p.VLAN, p.Bridge), p.Counters[r], r)
			}
		}
	}
	return t.Flush()
}

func (c *cliCtx) showGuardViolations() error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	t := c.tab()
	fmt.Fprintln(t, "Last seen\tInterface\tDomain\tMAC\tAddress\tFrames\tAction\tReason")
	for _, v := range st.Violations {
		at := v.Last
		if x, err := time.Parse(time.RFC3339, v.Last); err == nil {
			at = x.Local().Format("2006-01-02 15:04:05")
		}
		act := "dropped"
		if v.Monitor {
			act = "passed"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", at, v.Interface, guardDomainOf(v.VLAN, v.Bridge), v.MAC, guardOr(v.Address, "-"), v.Frames, act, v.Reason)
	}
	return t.Flush()
}

func (c *cliCtx) showGuardPolicies() error {
	st, err := c.guardStatus()
	if err != nil {
		return err
	}
	g := st.Config
	type use struct{ kind, name string }
	uses := map[use][]string{}
	add := func(a *GuardAttach, where string) {
		for _, k := range guardKinds {
			if n := *a.field(k); n != "" {
				uses[use{k, n}] = append(uses[use{k, n}], where)
			}
		}
	}
	for i := range g.VLANs {
		add(&g.VLANs[i].GuardAttach, "vlan "+g.VLANs[i].VLANs)
	}
	for i := range g.Ports {
		add(&g.Ports[i].GuardAttach, g.Ports[i].Interface)
	}
	t := c.tab()
	fmt.Fprintln(t, "Kind\tPolicy\tSettings\tApplied to")
	line := func(p GuardPolicy) {
		where := strings.Join(uses[use{p.Kind, p.Name}], ", ")
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", p.Kind, p.Name, guardOr(strings.Join(p.lines(), "; "), "-"), guardOr(where, "-"))
	}
	for _, k := range guardKinds {
		if len(uses[use{k, guardDefaultPolicy}]) > 0 && !slices.ContainsFunc(g.Policies, func(p GuardPolicy) bool { return p.Kind == k && p.Name == guardDefaultPolicy }) {
			line(GuardPolicy{Kind: k, Name: guardDefaultPolicy})
		}
		for _, p := range g.Policies {
			if p.Kind == k {
				line(p)
			}
		}
	}
	return t.Flush()
}
