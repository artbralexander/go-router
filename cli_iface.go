package main

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Exec commands of the interfaces area: interface counters and their clearing, and the
// ARP and IPv6 neighbor tables.

// ifaceCLI adds the area's commands to the exec tree.
func ifaceCLI(root *cliNode) *cliNode {
	child := func(n *cliNode, word string) *cliNode {
		for _, c := range n.children {
			if c.word == word && !c.param {
				return c
			}
		}
		return nil
	}
	replace := func(n *cliNode, with *cliNode) {
		for i, c := range n.children {
			if c.word == with.word && !c.param {
				n.children[i] = with
				return
			}
		}
		n.children = append(n.children, with)
	}
	arp := func() *cliNode {
		n := kw("arp", "IP ARP table",
			interfaceParam("Only this interface").do(func(c *cliCtx, a []string) error { return c.showNeighbors("ipv4", a[len(a)-1]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showNeighbors("ipv4", "") })
		vrf := param("WORD", "VRF name", inVRF(n.children...)...).do(n.run)
		n.children = append(n.children, kw("vrf", "Specify a VRF", inVRF(vrf)...))
		return n
	}
	nd := func() *cliNode {
		n := kw("neighbors", "IPv6 neighbor table",
			interfaceParam("Only this interface").do(func(c *cliCtx, a []string) error { return c.showNeighbors("ipv6", a[len(a)-1]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showNeighbors("ipv6", "") })
		vrf := param("WORD", "VRF name", inVRF(n.children...)...).do(n.run)
		n.children = append(n.children, kw("vrf", "Specify a VRF", inVRF(vrf)...))
		return n
	}
	if show := child(root, "show"); show != nil {
		if ifs := child(show, "interfaces"); ifs != nil {
			ifs.children = append(ifs.children, kw("counters", "Show interface counters",
				kw("errors", "Show interface error counters").do(func(c *cliCtx, _ []string) error { return c.showIfCounters(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showIfCounters(false) }))
		}
		replace(show, arp())
		if ip := child(show, "ip"); ip != nil {
			replace(ip, arp())
			igmp := child(ip, "igmp")
			if igmp == nil {
				igmp = kw("igmp", "IGMP information")
				ip.children = append(ip.children, igmp)
			}
			igmp.children = append(igmp.children, kw("snooping", "IGMP/MLD snooping on the switch and bridge groups",
				kw("groups", "Groups the bridges have learned").do(func(c *cliCtx, _ []string) error { return c.showSnooping(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showSnooping(false) }))
		}
		if ip6 := child(show, "ipv6"); ip6 != nil {
			replace(ip6, nd())
		}
	}
	clearNeigh := func(fam string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			dev := "" // the arguments are the parameters only: [IF]
			if len(a) > 0 {
				dev = a[len(a)-1]
			}
			return c.clearNeighbors(fam, dev)
		}
	}
	arpCache := kw("arp-cache", "Clear the entire ARP cache",
		kw("interface", "Clear the entries of one interface",
			interfaceParam("Interface name").do(clearNeigh("ipv4"))),
	).do(clearNeigh("ipv4"))
	vrfArp := param("WORD", "VRF name", inVRF(arpCache.children...)...).do(arpCache.run)
	arpCache.children = append(arpCache.children, kw("vrf", "Clear the ARP cache of a VRF", inVRF(vrfArp)...))
	ndCache := kw("neighbors", "Clear the IPv6 neighbor table",
		kw("interface", "Clear the entries of one interface",
			interfaceParam("Interface name").do(clearNeigh("ipv6"))),
	).do(clearNeigh("ipv6"))
	vrfND := param("WORD", "VRF name", inVRF(ndCache.children...)...).do(ndCache.run)
	ndCache.children = append(ndCache.children, kw("vrf", "Clear the IPv6 neighbor table of a VRF", inVRF(vrfND)...))
	clearMAC := func(c *cliCtx, a []string) error {
		q := url.Values{}
		if len(a) > 0 {
			if v, err := strconv.Atoi(a[0]); err == nil {
				q.Set("vlan", strconv.Itoa(v))
			} else {
				q.Set("interface", linuxName(a[0]))
			}
		}
		path := "/api/l2/clear-mac"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		return c.post(path)
	}
	macClear := kw("mac", "MAC forwarding table",
		kw("address-table", "MAC forwarding table",
			kw("dynamic", "Clear the learned entries; static entries stay",
				kw("vlan", "Entries of one VLAN", param("<1-4094>", "VLAN id").do(clearMAC)),
				kw("interface", "Entries learned on one port", interfaceParam("Interface name").do(clearMAC)),
			).do(clearMAC)))
	if clr := child(root, "clear"); clr != nil {
		clr.children = append(clr.children, macClear,
			kw("counters", "Clear counters on one or all interfaces",
				interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.clearCounters(a[len(a)-1]) }),
			).do(func(c *cliCtx, _ []string) error { return c.clearCounters("") }),
			arpCache)
		if ip6 := child(clr, "ipv6"); ip6 != nil {
			ip6.children = append(ip6.children, ndCache)
		} else {
			clr.children = append(clr.children, kw("ipv6", "IPv6", ndCache))
		}
	}
	return root
}

func (c *cliCtx) showNeighbors(fam, dev string) error {
	q := "/api/neighbors?family=" + fam
	if dev != "" {
		q += "&interface=" + url.QueryEscape(linuxName(dev))
	}
	var ns []NeighborEntry
	if err := c.get(q, &ns); err != nil {
		return err
	}
	w := c.tab()
	if fam == "ipv4" {
		fmt.Fprintln(w, "Protocol\tAddress\tHardware Addr\tType\tState\tInterface")
		for _, n := range ns {
			fmt.Fprintf(w, "Internet\t%s\t%s\tARPA\t%s\t%s\n", n.Address, orStr(ciscoMAC(n.MAC), "Incomplete"), neighState(n), n.Interface)
		}
	} else {
		fmt.Fprintln(w, "IPv6 Address\tLink-layer Addr\tState\tInterface")
		for _, n := range ns {
			st := neighState(n)
			if n.Router {
				st += " (router)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", n.Address, orStr(ciscoMAC(n.MAC), "-"), st, n.Interface)
		}
	}
	return w.Flush()
}

func neighState(n NeighborEntry) string {
	if len(n.State) == 0 {
		return "-"
	}
	return strings.ToUpper(strings.Join(n.State, ","))
}

func (c *cliCtx) clearNeighbors(fam, dev string) error {
	q := "/api/neighbors/clear?family=" + fam
	if dev != "" {
		q += "&interface=" + url.QueryEscape(linuxName(dev))
	}
	return c.post(q)
}

func (c *cliCtx) clearCounters(dev string) error {
	q := "/api/interfaces/clear-counters"
	if dev != "" {
		q += "?interface=" + url.QueryEscape(linuxName(dev))
	}
	if err := c.post(q); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Clear \"show interface\" counters on all interfaces [confirm]: done")
	return nil
}

func (c *cliCtx) showIfCounters(errs bool) error {
	ifs, err := c.interfaces("")
	if err != nil {
		return err
	}
	w := c.tab()
	if errs {
		fmt.Fprintln(w, "Port\tRcv-Err\tRcv-Drop\tFCS-Err\tFrame-Err\tOverrun\tXmit-Err\tXmit-Drop\tCollisions")
		for _, i := range ifs {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", i.Name, i.RxErrors, i.RxDropped, i.RxCRCErrors, i.RxFrameErrors, i.RxOverErrors, i.TxErrors, i.TxDropped, i.Collisions)
		}
		return w.Flush()
	}
	fmt.Fprintln(w, "Port\tInOctets\tInPkts\tInMcastPkts\tOutOctets\tOutPkts\tIn bps\tOut bps")
	for _, i := range ifs {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", i.Name, i.RxBytes, i.RxPackets, i.RxMulticast, i.TxBytes, i.TxPackets, i.InBitsPerSec, i.OutBitsPerSec)
	}
	return w.Flush()
}

// fmtAgo writes a duration in seconds as IOS does (00:03:21, 2d04h).
func fmtAgo(secs int64) string {
	d := time.Duration(secs) * time.Second
	if d < 24*time.Hour {
		return fmt.Sprintf("%02d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
}

// ifaceDetailLines are the lines this area adds to "show interfaces IF".
func ifaceDetailLines(i ifaceView) []string {
	var out []string
	if i.Speed != 0 || i.Duplex != "" {
		d := "Unknown-duplex"
		switch i.Duplex {
		case "full":
			d = "Full-duplex"
		case "half":
			d = "Half-duplex"
		}
		sp := "unknown speed"
		if i.Speed != 0 {
			sp = fmt.Sprintf("%dMb/s", i.Speed)
		}
		an := "off"
		if i.Autoneg {
			an = "on"
		}
		out = append(out, fmt.Sprintf("  %s, %s, link autonegotiation %s", d, sp, an))
	}
	if i.LinkNote != "" {
		out = append(out, "  Not in effect: "+i.LinkNote)
	}
	if i.LinkChanged {
		out = append(out, fmt.Sprintf("  Last link state change %s ago, %d link flaps", fmtAgo(i.LastChangeSecs), i.Flaps))
	} else if i.Index != 0 {
		out = append(out, "  No link state change since the router started, 0 link flaps")
	}
	cleared := "never"
	if i.Cleared {
		cleared = fmtAgo(i.ClearedSecs)
	}
	out = append(out, "  Last clearing of \"show interface\" counters "+cleared,
		fmt.Sprintf("  5 minute input rate %d bits/sec, %d packets/sec", i.InBitsPerSec, i.InPktsPerSec),
		fmt.Sprintf("  5 minute output rate %d bits/sec, %d packets/sec", i.OutBitsPerSec, i.OutPktsPerSec))
	return out
}

// trunkAllowedEdit turns "switchport trunk allowed vlan add|remove|except|none" into the
// plain "switchport trunk allowed vlan LIST" it results in, as IOS shows it, so that the
// session holds one line per interface.
func (s *cfgSession) trunkAllowedEdit(canon []string) ([]string, bool, error) {
	pre := []string{"switchport", "trunk", "allowed", "vlan"}
	if s.mode() != modeIf || len(canon) < 5 || !slices.Equal(canon[:4], pre) {
		return nil, false, nil
	}
	op := canon[4]
	if op != "add" && op != "remove" && op != "except" && op != "none" {
		return nil, false, nil
	}
	cur := ""
	for _, l := range *s.container() {
		f := strings.Fields(l.text)
		if len(f) == 5 && slices.Equal(f[:4], pre) {
			cur = f[4]
		}
	}
	arg := ""
	if op != "none" {
		arg = canon[len(canon)-1]
	}
	list, err := vlanListEdit(cur, op, arg)
	if err != nil {
		return nil, false, err
	}
	return append(slices.Clone(pre), orStr(list, "all")), true, nil
}

func (c *cliCtx) showSnooping(groups bool) error {
	var st SnoopingStatus
	if err := c.get("/api/l2/snooping", &st); err != nil {
		return err
	}
	w := c.tab()
	if !groups {
		onOff := map[bool]string{true: "Enabled", false: "Disabled"}
		fmt.Fprintln(w, "Bridge\tSnooping\tQuerier")
		for _, b := range st.Bridges {
			fmt.Fprintf(w, "%s\t%s\t%s\n", b.Name, onOff[b.Snooping], onOff[b.Querier])
		}
		return w.Flush()
	}
	fmt.Fprintln(w, "Bridge\tVlan\tGroup\tPort\tType")
	for _, g := range st.Groups {
		vlan := "-"
		if g.VLAN != 0 {
			vlan = strconv.Itoa(g.VLAN)
		}
		typ := "dynamic"
		if g.State == "permanent" {
			typ = "static"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", g.Bridge, vlan, g.Group, g.Port, typ)
	}
	return w.Flush()
}
