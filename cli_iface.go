package main

import (
	"fmt"
	"net/url"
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
	if clr := child(root, "clear"); clr != nil {
		clr.children = append(clr.children,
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
	switch {
	case i.LastChangeSecs > 0:
		out = append(out, fmt.Sprintf("  Last link state change %s ago, %d link flaps", fmtAgo(i.LastChangeSecs), i.Flaps))
	case i.LastChangeSecs < 0:
		out = append(out, fmt.Sprintf("  No link state change since the router started, %d link flaps", i.Flaps))
	}
	cleared := "never"
	if i.ClearedSecs > 0 {
		cleared = fmtAgo(i.ClearedSecs)
	}
	out = append(out, "  Last clearing of \"show interface\" counters "+cleared,
		fmt.Sprintf("  5 minute input rate %d bits/sec, %d packets/sec", i.InBitsPerSec, i.InPktsPerSec),
		fmt.Sprintf("  5 minute output rate %d bits/sec, %d packets/sec", i.OutBitsPerSec, i.OutPktsPerSec))
	return out
}
