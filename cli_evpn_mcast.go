package main

import (
	"fmt"
	"strings"
)

// "show l2vpn evpn multicast" and "clear l2vpn evpn multicast", from /api/evpn/multicast.

func evpnMcastShowNode() *cliNode {
	detail := func(vni bool) *cliNode {
		return kw("detail", "Ports, VTEPs and counters as well").do(func(c *cliCtx, a []string) error {
			if vni {
				return c.showEVPNMcast(uint32(atoi(a[0])), true)
			}
			return c.showEVPNMcast(0, true)
		})
	}
	return kw("multicast", "Multicast groups in the VNIs: who has receivers",
		kw("vni", "One VNI", param("<1-16777215>", "VNI", detail(true)).do(func(c *cliCtx, a []string) error { return c.showEVPNMcast(uint32(atoi(a[0])), false) })),
		detail(false),
	).do(func(c *cliCtx, _ []string) error { return c.showEVPNMcast(0, false) })
}

func evpnMcastClearNode() *cliNode {
	do := func(c *cliCtx, vni string) error {
		return c.postShow("/api/evpn/multicast/clear?vni="+vni, func(r map[string]int) {
			fmt.Fprintf(c.out, "%d groups forgotten; the hosts are asked again, and multicast is flooded until they have answered\n", r["cleared"])
		})
	}
	return kw("l2vpn", "Layer 2 VPN", kw("evpn", "EVPN",
		kw("multicast", "Forget the multicast groups of the hosts and ask for them again",
			kw("vni", "One VNI", param("<1-16777215>", "VNI").do(func(c *cliCtx, a []string) error { return do(c, a[0]) })),
		).do(func(c *cliCtx, _ []string) error { return do(c, "0") })))
}

func (c *cliCtx) showEVPNMcast(vni uint32, detail bool) error {
	var st EVPNMcastStatus
	if err := c.get("/api/evpn/multicast", &st); err != nil {
		if strings.Contains(err.Error(), "not configured") {
			fmt.Fprintln(c.out, "% EVPN is not configured")
			return nil
		}
		return err
	}
	c.printEVPNMcast(st, vni, detail)
	return nil
}

func (c *cliCtx) printEVPNMcast(st EVPNMcastStatus, vni uint32, detail bool) {
	found := false
	yes := map[bool]string{true: "yes", false: "no"}
	for _, v := range st.VNIs {
		if vni != 0 && v.VNI != vni {
			continue
		}
		if found {
			fmt.Fprintln(c.out)
		}
		found = true
		fmt.Fprintf(c.out, "VNI %d, bridge %s: %s", v.VNI, v.Bridge, v.State)
		if v.Reason != "" {
			fmt.Fprintf(c.out, " (%s)", v.Reason)
		}
		fmt.Fprintln(c.out)
		if detail {
			fmt.Fprintf(c.out, "  IGMP and MLD proxy announced: %s\n", yes[v.Announced])
			fmt.Fprintf(c.out, "  Multicast frames to the tunnels: %d to receivers only, %d dropped, %d flooded\n", v.Sent, v.Dropped, v.Flooded)
			w := c.tab()
			fmt.Fprintln(w, "  Port\tGroups\tRouter\tEthernet segment\tForwarder")
			for _, p := range v.Ports {
				seg, df := orStr(p.Segment, "-"), "-"
				if p.Segment != "" {
					df = yes[p.DF]
				}
				n := fmt.Sprint(p.Groups)
				if p.Over {
					n += " (limit)"
				}
				fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\n", orStr(ifLabel(p.Port, ""), "this router"), n, yes[p.Router], seg, df)
			}
			w.Flush()
			w = c.tab()
			fmt.Fprintln(w, "  VTEP\tIGMP proxy\tMLD proxy\tGets")
			for _, p := range v.VTEPs {
				gets := "its groups"
				switch {
				case p.All:
					gets = "everything: it asks for it"
				case !p.IGMP && !p.MLD:
					gets = "everything: no proxy"
				case !p.IGMP || !p.MLD:
					gets = "its groups, and all of the family without proxy"
				}
				fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", p.VTEP, yes[p.IGMP], yes[p.MLD], gets)
			}
			w.Flush()
		}
		if len(v.Groups) == 0 {
			fmt.Fprintln(c.out, "  No groups")
			continue
		}
		w := c.tab()
		fmt.Fprintln(w, "  Group\tSource\tPorts\tVTEPs")
		for _, g := range v.Groups {
			src := orStr(g.Source, "*")
			if g.Exclude {
				src = "not " + src
			}
			var ports []string
			for _, p := range g.Ports {
				ports = append(ports, ifLabel(p, ""))
			}
			for _, p := range g.Synced {
				ports = append(ports, ifLabel(p, "")+" (synchronised)")
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", g.Group, src, orStr(strings.Join(ports, ", "), "-"), orStr(strings.Join(g.VTEPs, ", "), "-"))
		}
		w.Flush()
	}
	if !found {
		fmt.Fprintln(c.out, "% No VNI has \"multicast advertise enable\"")
	}
}
