package main

// "show bgp link-state" (RFC 9552): the table, its details and what this router adds.

import (
	"cmp"
	"fmt"
	"net/url"
	"strings"
)

func init() { famTitle["link-state"] = "Link-state Link-state" }

// bgpLSShowNode is "show bgp link-state link-state ...", as on IOS XE. Without the second
// word it is the whole table.
func bgpLSShowNode(neighbors func(fam string) *cliNode) *cliNode {
	show := func(typ string, detail bool) func(*cliCtx, []string) error {
		return func(c *cliCtx, _ []string) error { return c.showBGPLS(typ, "", detail) }
	}
	kinds := func() []*cliNode {
		out := []*cliNode{kw("detail", "Every descriptor and attribute").do(show("", true))}
		for _, k := range []struct{ word, help string }{{"node", "Routers and LAN pseudonodes"}, {"link", "Links"}, {"prefix", "IPv4 and IPv6 prefixes"}, {"srv6-sid", "SIDs of SRv6"}} {
			out = append(out, kw(k.word, k.help, kw("detail", "Every descriptor and attribute").do(show(k.word, true))).do(show(k.word, false)))
		}
		return append(out,
			kw("sources", "What \"distribute link-state\" adds to the table").do(func(c *cliCtx, _ []string) error { return c.showBGPLSSources() }),
			kw("summary", "Summary of BGP neighbor status").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary("link-state") }),
			neighbors("link-state"))
	}
	return kw("link-state", "Link state of the IGPs (RFC 9552)",
		kw("link-state", "Address Family modifier", kinds()...).do(show("", false))).do(show("", false))
}

// showBGPLS prints the link-state table, or the part learned from one neighbor.
func (c *cliCtx) showBGPLS(typ, from string, detail bool) error {
	var st LSStatus
	q := url.Values{}
	if typ != "" {
		q.Set("type", typ)
	}
	if from != "" {
		q.Set("neighbor", from)
	}
	path := "/api/bgp/link-state"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	if err := c.get(path, &st); err != nil {
		return err
	}
	if detail {
		return c.showBGPLSDetail(st.Routes)
	}
	rows := make([]BGPRouteStatus, len(st.Routes))
	for i, r := range st.Routes {
		rows[i] = r.BGPRouteStatus
	}
	c.showBGPLSTable(rows)
	return nil
}

func (c *cliCtx) showBGPLSTable(rows []BGPRouteStatus) {
	sys := c.bgpSystem()
	fmt.Fprintf(c.out, "BGP table version is 0, local router ID is %s, vrf id 0\n", sys.RouterID)
	fmt.Fprintf(c.out, "Default local pref 100, local AS %d\n", sys.ASN)
	fmt.Fprintln(c.out, "Status codes:  * valid, > best, i internal")
	fmt.Fprintln(c.out, "Origin codes:  i - IGP, e - EGP, ? - incomplete")
	fmt.Fprintln(c.out, "NLRI codes:    V node, E link, T prefix, S SRv6 SID, u unknown; L1/L2 IS-IS level, O OSPF, O3 OSPFv3, D direct, S static, B BGP;")
	fmt.Fprintln(c.out, "               I instance-id, N local node, R remote node, L link, P prefix, S SID; c AS, b BGP-LS identifier, a area,")
	fmt.Fprintln(c.out, "               s system ID, r router ID, d designated router's interface; i interface, n neighbor address, l link IDs,")
	fmt.Fprintln(c.out, "               t topology, o OSPF route type, p prefix, s SID")
	fmt.Fprintln(c.out)
	fmt.Fprintf(c.out, "     %-24s %10s %6s %6s Path\n", "Network / Next Hop", "Metric", "LocPrf", "Weight")
	last, n := "", 0
	for _, r := range rows {
		if r.Prefix != last {
			fmt.Fprintf(c.out, " %-3s %s\n", bgpStatus(r, false), r.Prefix)
			n++
		} else {
			fmt.Fprintf(c.out, " %-3s\n", bgpStatus(r, false))
		}
		last = r.Prefix
		fmt.Fprintf(c.out, "     %-24s %10s %6s %6d %s\n", r.NextHop, r.MED, r.LocalPref, r.Weight, strings.TrimSpace(r.ASPath+" "+r.Origin))
	}
	fmt.Fprintf(c.out, "\nDisplayed %d routes and %d total paths\n", n, len(rows))
}

func (c *cliCtx) showBGPLSDetail(rows []LSRoute) error {
	node := func(title string, n *LSNodeStatus) {
		if n == nil {
			return
		}
		fmt.Fprintf(c.out, "  %s: router %s", title, cmp.Or(n.RouterID, "-"))
		for _, x := range [][2]string{{"interface", n.Interface}, {"area", n.Area}, {"BGP-LS identifier", n.BGPLSID}} {
			if x[1] != "" {
				fmt.Fprintf(c.out, ", %s %s", x[0], x[1])
			}
		}
		if n.AS != 0 {
			fmt.Fprintf(c.out, ", AS %d", n.AS)
		}
		fmt.Fprintln(c.out)
	}
	fields := func(title string, fs []LSField) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(c.out, "  %s:\n", title)
		for _, f := range fs {
			fmt.Fprintf(c.out, "    %-26s %s\n", strings.ReplaceAll(f.Name, "_", " ")+fmt.Sprintf(" (%d)", f.Type), f.Value)
		}
	}
	last, n := "", 0
	for _, r := range rows {
		if r.Prefix != last {
			if n++; n > 1 {
				fmt.Fprintln(c.out)
			}
			fmt.Fprintf(c.out, "BGP routing table entry for %s\n", r.Prefix)
			if r.Protocol != "" {
				fmt.Fprintf(c.out, "  %s of %s, instance-id %d\n", r.NLRIType, r.Protocol, r.InstanceID)
			}
			node("Local node", r.Local)
			node("Remote node", r.Remote)
			fields("Descriptors", r.Descriptors)
		}
		last = r.Prefix
		best := ""
		if r.Best {
			best = ", best (" + cmp.Or(r.BestReason, "only path") + ")"
		}
		from := "from " + r.From
		if r.From == "local" {
			from = "originated by this router"
		} else if r.PeerID != "" {
			from += " (" + r.PeerID + ")"
		}
		fmt.Fprintf(c.out, "  Path %s, next hop %s, AS path %s, origin %s, localpref %s, age %s%s\n", from, r.NextHop,
			cmp.Or(r.ASPath, "local"), r.Origin, cmp.Or(r.LocalPref, "100"), cmp.Or(r.Age, "0s"), best)
		if r.Stale {
			fmt.Fprintln(c.out, "    Stale: kept while the neighbor restarts")
		}
		for _, x := range [][2]string{{"Communities", r.Comm}, {"Extended communities", r.ExtComm}, {"Large communities", r.LargeComm}} {
			if x[1] != "" {
				fmt.Fprintf(c.out, "    %s: %s\n", x[0], x[1])
			}
		}
		if len(r.Attributes) == 0 {
			fmt.Fprintln(c.out, "  No link-state attribute")
		}
		fields("Link-state attribute", r.Attributes)
	}
	fmt.Fprintf(c.out, "\nDisplayed %d routes and %d total paths\n", n, len(rows))
	return nil
}

func (c *cliCtx) showBGPLSSources() error {
	var st LSStatus
	if err := c.get("/api/bgp/link-state?type=node", &st); err != nil {
		return err
	}
	if len(st.Sources) == 0 {
		fmt.Fprintln(c.out, "% No IGP distributes its link state (distribute link-state)")
		return nil
	}
	for i, s := range st.Sources {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		fmt.Fprintf(c.out, "%s, instance-id %d, throttle %d s\n", s.Protocol, s.InstanceID, s.Throttle)
		if !s.Running {
			fmt.Fprintln(c.out, "  The protocol is not running")
			continue
		}
		fmt.Fprintf(c.out, "  Database: %d entries\n", s.Entries)
		fmt.Fprintf(c.out, "  Routes: %d nodes, %d links, %d IPv4 prefixes, %d IPv6 prefixes, %d SRv6 SIDs\n", s.Nodes, s.Links, s.Prefixes4, s.Prefixes6, s.SIDs)
		fmt.Fprintf(c.out, "  Updates: %d advertised, %d withdrawn, last %s\n", s.Advertised, s.Withdrawn, cmp.Or(s.LastRun, "never"))
		if s.Waiting {
			fmt.Fprintln(c.out, "  A change is waiting for the throttle timer")
		}
	}
	return nil
}
