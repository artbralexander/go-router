package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// show ip pim ..., show ip mroute, show ip igmp ..., in the form IOS prints them. Every
// command takes "vrf NAME" after its first word.

func (c *cliCtx) pimPath() string {
	if c.mcast6 {
		return "/api/pim6"
	}
	return "/api/pim"
}

func (c *cliCtx) pimStatus() (PIMStatus, error) {
	var st PIMStatus
	err := c.get(c.pimPath(), &st)
	return st, err
}

// pimTime prints a duration as IOS does: 00:01:30, 1d02h.
func pimTime(s, none string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return none
	}
	d = d.Round(time.Second)
	switch h := int(d.Hours()); {
	case h >= 24*7:
		return fmt.Sprintf("%dw%dd", h/(24*7), h/24%7)
	case h >= 24:
		return fmt.Sprintf("%dd%02dh", h/24, h%24)
	default:
		return fmt.Sprintf("%02d:%02d:%02d", h, int(d.Minutes())%60, int(d.Seconds())%60)
	}
}

func (c *cliCtx) showPIMNeighbors(ifname string) error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	dr := map[string]string{}
	for _, i := range st.Interfaces {
		dr[i.Name] = i.DR
	}
	fmt.Fprintln(c.out, "PIM Neighbor Table")
	fmt.Fprintln(c.out, "Mode: DR - Designated Router, B - Bidir Capable")
	w := c.tab()
	fmt.Fprintln(w, "Neighbor Address\tInterface\tUptime/Expires\tVer\tDR Prio/Mode\tGen ID")
	for _, n := range st.Neighbors {
		if ifname != "" && n.Interface != ifname {
			continue
		}
		mode := ""
		if dr[n.Interface] == n.Address {
			mode = " / DR"
		}
		if n.Bidir {
			mode += " / B"
		}
		fmt.Fprintf(w, "%s\t%s\t%s/%s\tv2\t%d%s\t%d\n", n.Address, n.Interface, pimTime(n.Uptime, "never"), pimTime(n.Expires, "never"), n.DRPrio, mode, n.GenID)
	}
	return w.Flush()
}

func (c *cliCtx) showPIMInterfaces(ifname string) error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Address\tInterface\tVer/Mode\tNbr Count\tQuery Intvl\tDR Prior\tDR Address\tHello Tx/Rx\tJoin/Prune Tx/Rx\tAssert Tx/Rx")
	for _, i := range st.Interfaces {
		if ifname != "" && i.Name != ifname {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\tv2/S\t%d\t%d\t%d\t%s\t%d/%d\t%d/%d\t%d/%d\n", i.Address, i.Name, i.Neighbors, i.HelloEvery, i.DRPriority, i.DR,
			i.HelloTx, i.HelloRx, i.JoinPruneTx, i.JoinPruneRx, i.AssertTx, i.AssertRx)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	var names []string
	for n := range st.NotReady {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		fmt.Fprintf(c.out, "%s: not running, %s\n", n, st.NotReady[n])
	}
	return nil
}

// showPIMMapping is "show ip pim rp mapping": every group range with its RPs.
func (c *cliCtx) showPIMMapping() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "PIM Group-to-RP Mappings")
	if st.BSR != nil && st.BSR.State == "elected" {
		fmt.Fprintln(c.out, "This system is the Bootstrap Router (v2)")
	}
	last := ""
	for _, r := range st.RPs {
		g := r.Group
		if r.Deny {
			g = "(-)" + g
		}
		if r.Bidir {
			g += ", Bidir"
			if !st.Bidir {
				g += " (not used: bidir-enable is off)"
			}
		}
		src := r.Source
		if src == "" {
			src = "static"
		}
		if g+src != last {
			note := ""
			if src == "static" {
				note = ", Static"
			}
			fmt.Fprintf(c.out, "\nGroup(s) %s%s\n", g, note)
			last = g + src
		}
		self := ""
		if r.Self {
			self = ", this system"
		}
		fmt.Fprintf(c.out, "  RP %s%s\n", r.RP, self)
		switch src {
		case "bootstrap", "auto-rp":
			via := "bootstrap"
			if src == "auto-rp" {
				via = "Auto-RP"
			}
			prio := ""
			if r.Priority != nil {
				prio = fmt.Sprintf(", priority %d", *r.Priority)
			}
			if r.Holdtime > 0 {
				prio += fmt.Sprintf(", holdtime %d", r.Holdtime)
			}
			fmt.Fprintf(c.out, "    Info source: %s, via %s%s\n", r.From, via, prio)
			fmt.Fprintf(c.out, "         Uptime: %s, expires: %s\n", pimTime(r.Uptime, "never"), pimTime(r.Expires, "never"))
		}
	}
	if c.mcast6 {
		fmt.Fprintf(c.out, "\nGroup(s) ff70::/12, Embedded: %s\n", map[bool]string{true: "the RP named by the group", false: "off"}[st.EmbeddedRP])
	}
	fmt.Fprintf(c.out, "\nSSM range %s\n", st.SSMRange)
	return nil
}

// showPIMRP is "show ip pim rp": the RP of each active group.
func (c *cliCtx) showPIMRP() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	for _, m := range st.Mroutes {
		if m.Source != "*" {
			continue
		}
		rp := m.RP
		if rp == "" {
			rp = "none"
		}
		fmt.Fprintf(c.out, "Group: %s, RP: %s, uptime %s\n", m.Group, rp, pimTime(m.Age, "never"))
	}
	return nil
}

// showPIMRPHash is "show ip pim rp-hash GROUP": the RP this router uses for a group and
// where that comes from.
func (c *cliCtx) showPIMRPHash(g string) error {
	var a PIMGroupRP
	if err := c.get(c.pimPath()+"/rp-hash?group="+g, &a); err != nil {
		return err
	}
	if a.RP == "" {
		fmt.Fprintf(c.out, "RP none for group %s\n", g)
		return nil
	}
	fmt.Fprintf(c.out, "RP %s (%s) for group %s%s\n", a.RP, a.Source, g, map[bool]string{true: ", bidirectional"}[a.Bidir])
	if a.From != "" {
		fmt.Fprintf(c.out, "  Info source: %s\n", a.From)
	}
	if a.Source == "bootstrap" {
		fmt.Fprintf(c.out, "  Hash mask length: %d, hash value %d\n", a.HashLen, a.Hash)
	}
	return nil
}

func (c *cliCtx) showPIMBSR() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "PIMv2 Bootstrap information")
	b := st.BSR
	if b == nil || b.Address == "" && b.Own == "" && len(b.RPs) == 0 {
		fmt.Fprintln(c.out, "No bootstrap router known")
		return nil
	}
	if b.State == "elected" {
		fmt.Fprintln(c.out, "This system is the Bootstrap Router (BSR)")
	}
	if b.Address != "" {
		fmt.Fprintf(c.out, "  BSR address: %s\n", b.Address)
		fmt.Fprintf(c.out, "  Uptime: %s, BSR Priority: %d, Hash mask length: %d\n", pimTime(b.Uptime, "never"), b.Priority, b.HashLen)
		if b.State == "elected" {
			fmt.Fprintf(c.out, "  Next bootstrap message in %s\n", pimTime(b.Expires, "never"))
		} else {
			fmt.Fprintf(c.out, "  Expires: %s\n", pimTime(b.Expires, "never"))
		}
	}
	if b.Own != "" {
		fmt.Fprintf(c.out, "This system is a candidate BSR\n  Candidate BSR address: %s, priority: %d, state: %s\n", b.Own, b.OwnPrio, b.State)
	}
	for _, rp := range b.RPs {
		fmt.Fprintf(c.out, "  Candidate RP: %s, next advertisement in %s\n", rp, pimTime(b.NextAdv, "never"))
	}
	fmt.Fprintf(c.out, "  Bootstrap messages: %d received, %d sent\n", b.Rx, b.Tx)
	return nil
}

// showPIMDF is "show ip pim interface df": the designated forwarders of bidirectional PIM.
func (c *cliCtx) showPIMDF(rp string) error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	if !st.Bidir {
		fmt.Fprintln(c.out, "Bidirectional PIM is not enabled")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tRP\tDF Winner\tState\tPref/Metric\tUptime")
	for _, d := range st.Forwarders {
		if rp != "" && d.RP != rp {
			continue
		}
		df := orStr(d.DF, "none")
		if d.Self {
			df = "*" + df
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d/%d\t%s\n", d.Interface, d.RP, df, d.State, d.Pref, d.Metric, pimTime(d.Uptime, "never"))
	}
	return w.Flush()
}

func (c *cliCtx) showPIMAsserts() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tSource\tGroup\tState\tWinner\tPref/Metric\tUptime/Expires")
	for _, a := range st.Asserts {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d/%d\t%s/%s\n", a.Interface, a.Source, a.Group, a.State, a.Winner, a.Pref, a.Metric,
			pimTime(a.Uptime, "never"), pimTime(a.Expires, "never"))
	}
	return w.Flush()
}

const mrouteLegend = `Flags: D - Dense, S - Sparse, B - Bidir Group, s - SSM Group, C - Connected, P - Pruned,
       R - RP-bit set, F - Register flag, T - SPT-bit set, J - Join SPT
Outgoing interface flags: A - Assert winner
 Timers: Uptime/Expires
 Interface state: Interface, Next-Hop or VCD, State/Mode
`

// showMroute prints the multicast routing table: all of it, or one group, or the entries
// of one source and group (in either order).
func (c *cliCtx) showMroute(count bool, want ...string) error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	for _, x := range want {
		if a, err := netip.ParseAddr(x); err != nil {
			return fmt.Errorf("%q is not an address", x)
		} else if x != a.String() {
			want[slices.Index(want, x)] = a.String()
		}
	}
	match := func(m MrouteStatus) bool {
		for _, x := range want {
			if x != m.Group && x != m.Source {
				return false
			}
		}
		return true
	}
	if count {
		w := c.tab()
		fmt.Fprintln(w, "Source\tGroup\tPackets")
		for _, m := range st.Mroutes {
			if m.Source != "*" && match(m) {
				fmt.Fprintf(w, "%s\t%s\t%d\n", m.Source, m.Group, m.Packets)
			}
		}
		return w.Flush()
	}
	fmt.Fprintln(c.out, map[bool]string{false: "IP Multicast Routing Table", true: "Multicast Routing Table"}[c.mcast6])
	fmt.Fprint(c.out, mrouteLegend)
	for _, m := range st.Mroutes {
		if !match(m) {
			continue
		}
		fmt.Fprintf(c.out, "\n(%s, %s), %s/%s", m.Source, m.Group, pimTime(m.Age, "00:00:00"), pimTime(m.Expires, "stopped"))
		if m.Source == "*" {
			rp := m.RP
			if rp == "" {
				rp = "none"
			}
			fmt.Fprintf(c.out, ", RP %s", rp)
		}
		fmt.Fprintf(c.out, ", flags: %s", m.Flags)
		if m.Packets > 0 {
			fmt.Fprintf(c.out, ", %d packets", m.Packets)
		}
		in, nbr := m.Incoming, m.Upstream
		if in == "" {
			in = "Null"
		}
		if nbr == "" || nbr == "invalid IP" {
			nbr = "0.0.0.0"
			if strings.Contains(m.Group, ":") {
				nbr = "::"
			}
		}
		dir := "Incoming interface"
		if m.Bidir && m.Source == "*" {
			dir = "Bidir-Upstream"
		}
		fmt.Fprintf(c.out, "\n  %s: %s, RPF nbr %s\n", dir, in, nbr)
		if len(m.Outgoing) == 0 {
			fmt.Fprintln(c.out, "  Outgoing interface list: Null")
			continue
		}
		fmt.Fprintln(c.out, "  Outgoing interface list:")
		for i, o := range m.Outgoing {
			d := slices.IndexFunc(m.OIFs, func(x MrouteOIF) bool { return x.Interface == o })
			if d < 0 {
				fmt.Fprintf(c.out, "    %s\n", m.Outgoing[i])
				continue
			}
			x := m.OIFs[d]
			mode := "Sparse"
			if strings.Contains(m.Flags, "D") {
				mode = "Dense"
			}
			fmt.Fprintf(c.out, "    %s, %s/%s, %s/%s", o, x.State, mode, pimTime(x.Uptime, "00:00:00"), pimTime(x.Expires, "stopped"))
			if x.Assert {
				fmt.Fprint(c.out, ", A")
			}
			fmt.Fprintln(c.out)
		}
	}
	return nil
}

func (c *cliCtx) showIGMPGroups(detail bool) error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	if detail {
		for _, g := range st.Groups {
			fmt.Fprintf(c.out, "Interface:\t%s\nGroup:\t\t%s\nUptime:\t\t%s\nGroup mode:\t%s (Expires: %s)\nLast reporter:\t%s\n", g.Interface, g.Group,
				pimTime(g.Uptime, "never"), g.Mode, pimTime(g.Expires, "stopped"), orDash(g.Reporter))
			fmt.Fprintf(c.out, "Source list:\t%s\n", orDash(strings.Join(g.Sources, ", ")))
			if len(g.Excluded) > 0 {
				fmt.Fprintf(c.out, "Excluded:\t%s\n", strings.Join(g.Excluded, ", "))
			}
			fmt.Fprintln(c.out)
		}
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Group Address\tInterface\tUptime\tExpires\tLast Reporter\tMode\tVersion\tSources")
	for _, g := range st.Groups {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\tv%d\t%s\n", g.Group, g.Interface, pimTime(g.Uptime, "never"), pimTime(g.Expires, "stopped"), orDash(g.Reporter),
			g.Mode, g.Version, strings.Join(g.Sources, ","))
	}
	return w.Flush()
}

func (c *cliCtx) showIGMPInterfaces() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tAddress\tVersion\tQuerier\tStates/Limit\tRefused")
	for _, i := range st.Interfaces {
		limit := "none"
		if i.GroupLimit > 0 {
			limit = fmt.Sprint(i.GroupLimit)
		}
		fmt.Fprintf(w, "%s\t%s\tv%d\t%s\t%d/%s\t%d\n", i.Name, i.Address, i.IGMPVersion, orStr(i.Querier, "-"), i.States, limit, i.Refused)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, i := range st.Interfaces {
		if i.Proxy {
			fmt.Fprintf(c.out, "%s is the proxy's upstream interface, joined there: %s\n", i.Name, orStr(strings.Join(i.Proxied, ", "), "nothing"))
		}
	}
	return nil
}

// showRPF is "show ip rpf ADDRESS".
func (c *cliCtx) showRPF(addr string) error {
	var r PIMRPFStatus
	if err := c.get(c.pimPath()+"/rpf?address="+addr, &r); err != nil {
		return err
	}
	if r.Interface == "" {
		fmt.Fprintf(c.out, "RPF information for %s failed, no route exists\n", addr)
		return nil
	}
	fmt.Fprintf(c.out, "RPF information for %s\n  RPF interface: %s\n", r.Address, r.Interface)
	switch {
	case r.Type == "connected":
		fmt.Fprintln(c.out, "  RPF neighbor: directly connected")
	case r.Neighbor == "":
		fmt.Fprintln(c.out, "  RPF neighbor: none, no PIM router is there")
	default:
		fmt.Fprintf(c.out, "  RPF neighbor: %s\n", r.Neighbor)
	}
	fmt.Fprintf(c.out, "  RPF route/mask: %s\n  RPF type: %s\n  Distance/metric: %d/%d\n", r.Route, r.Type, r.Distance, r.Metric)
	return nil
}

// showStaticMroutes is "show ip mroute static".
func (c *cliCtx) showStaticMroutes() error {
	st, err := c.pimStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Source\tRPF interface/neighbor\tDistance")
	for _, m := range st.Static {
		fmt.Fprintf(w, "%s\t%s\t%d\n", m.Prefix, m.text(), m.Distance)
	}
	return w.Flush()
}

func pimShowNodes(vrfNode func(func() *cliNode) *cliNode) []*cliNode {
	pim := func() []*cliNode {
		return []*cliNode{
			kw("neighbor", "PIM neighbor information",
				interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showPIMNeighbors(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showPIMNeighbors("") }),
			kw("interface", "PIM interface information",
				kw("df", "Designated forwarders of bidirectional RPs",
					param("A.B.C.D", "RP address").do(func(c *cliCtx, a []string) error { return c.showPIMDF(a[0]) }),
				).do(func(c *cliCtx, _ []string) error { return c.showPIMDF("") }),
				interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showPIMInterfaces(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showPIMInterfaces("") }),
			kw("rp", "PIM RP information",
				kw("mapping", "Group-to-RP mappings").do(func(c *cliCtx, _ []string) error { return c.showPIMMapping() }),
			).do(func(c *cliCtx, _ []string) error { return c.showPIMRP() }),
			kw("rp-hash", "RP to be chosen for a group",
				param("A.B.C.D", "Group address").do(func(c *cliCtx, a []string) error { return c.showPIMRPHash(a[0]) })),
			kw("bsr-router", "Bootstrap router (v2)").do(func(c *cliCtx, _ []string) error { return c.showPIMBSR() }),
			kw("assert", "Assert winners and losers per interface").do(func(c *cliCtx, _ []string) error { return c.showPIMAsserts() }),
		}
	}
	mroute := func() []*cliNode {
		return []*cliNode{
			kw("count", "Packets per source and group").do(func(c *cliCtx, _ []string) error { return c.showMroute(true) }),
			kw("static", "Static multicast routes").do(func(c *cliCtx, _ []string) error { return c.showStaticMroutes() }),
			param("A.B.C.D", "Group or source address",
				param("A.B.C.D", "Source or group address").do(func(c *cliCtx, a []string) error { return c.showMroute(false, a[0], a[1]) }),
			).do(func(c *cliCtx, a []string) error { return c.showMroute(false, a[0]) }),
		}
	}
	all := func(c *cliCtx, _ []string) error { return c.showMroute(false) }
	igmp := func() []*cliNode {
		return []*cliNode{
			kw("groups", "IGMP group membership",
				kw("detail", "With sources and timers").do(func(c *cliCtx, _ []string) error { return c.showIGMPGroups(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showIGMPGroups(false) }),
			kw("interface", "IGMP interface information").do(func(c *cliCtx, _ []string) error { return c.showIGMPInterfaces() }),
		}
	}
	rpf := func() *cliNode {
		return param("A.B.C.D", "Source or RP address").do(func(c *cliCtx, a []string) error { return c.showRPF(a[0]) })
	}
	return []*cliNode{
		kw("rpf", "The reverse path multicast uses toward an address", rpf(), vrfNode(func() *cliNode { return kw("", "", rpf()) })),
		kw("pim", "PIM information", append(pim(), vrfNode(func() *cliNode { return kw("", "", pim()...) }))...),
		kw("mroute", "IP multicast routing table", append(mroute(), vrfNode(func() *cliNode { return kw("", "", mroute()...).do(all) }))...).do(all),
		kw("igmp", "IGMP information", append(igmp(), vrfNode(func() *cliNode { return kw("", "", igmp()...) }))...),
	}
}
