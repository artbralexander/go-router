package main

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// show mpls traffic-eng ..., show ip rsvp ... and show ip explicit-paths, in the layout
// of IOS XE.

func teShowNode() *cliNode {
	return kw("traffic-eng", "Traffic engineering",
		kw("tunnels", "Tunnels and label switched paths",
			kw("brief", "One line each").do(func(c *cliCtx, _ []string) error { return c.withTE(c.showTEBrief) }),
			interfaceNameParam("One tunnel").do(func(c *cliCtx, a []string) error {
				return c.withTE(func(st TEStatus) { c.showTETunnels(st, a[0]) })
			}),
		).do(func(c *cliCtx, _ []string) error { return c.withTE(func(st TEStatus) { c.showTETunnels(st, "") }) }),
		kw("topology", "The traffic engineering database").do(func(c *cliCtx, _ []string) error { return c.showTETopology() }),
		kw("link-management", "This router's links",
			kw("bandwidth-allocation", "Bandwidth reserved and free").do(func(c *cliCtx, _ []string) error { return c.withTE(c.showTELinks) }),
		).do(func(c *cliCtx, _ []string) error { return c.withTE(c.showTELinks) }))
}

func rsvpShowNode() *cliNode {
	f := func(show func(*cliCtx, RSVPStatus)) func(*cliCtx, []string) error {
		return func(c *cliCtx, _ []string) error {
			var st RSVPStatus
			if err := c.get("/api/rsvp", &st); err != nil {
				return err
			}
			if !st.Enabled {
				fmt.Fprintln(c.out, "% RSVP is not running (mpls traffic-eng tunnels)")
				return nil
			}
			show(c, st)
			return nil
		}
	}
	return kw("rsvp", "Resource reservation protocol",
		kw("interface", "Bandwidth per interface").do(f((*cliCtx).showRSVPIfaces)),
		kw("neighbor", "Neighbors").do(f((*cliCtx).showRSVPNeighbors)),
		kw("sender", "Paths (Path messages)").do(f(func(c *cliCtx, st RSVPStatus) { c.showRSVPPaths(st, false) })),
		kw("reservation", "Reservations (Resv messages)").do(f(func(c *cliCtx, st RSVPStatus) { c.showRSVPPaths(st, true) })),
		kw("counters", "Messages sent and received").do(f((*cliCtx).showRSVPCounters)),
	)
}

func explicitPathsShowNode() *cliNode {
	return kw("explicit-paths", "Explicit paths of tunnels").do(func(c *cliCtx, _ []string) error {
		return c.withTE(func(st TEStatus) {
			for _, p := range st.Paths {
				fmt.Fprintf(c.out, "PATH %s (strict source route, path complete, %d hops)\n", p.Name, len(p.Hops))
				for _, h := range p.Hops {
					what := "next-address"
					if h.Exclude {
						what = "exclude-address"
					} else if h.Loose {
						what = "next-address loose"
					}
					fmt.Fprintf(c.out, "    %d: %s %s\n", h.Index, what, h.Addr)
				}
			}
		})
	})
}

// teExecNode is the exec command "mpls traffic-eng reoptimize".
func teExecNode() *cliNode {
	run := func(c *cliCtx, name string) error {
		return c.post("/api/mpls/traffic-eng/reoptimize?" + url.Values{"tunnel": {name}}.Encode())
	}
	return kw("mpls", "MPLS", kw("traffic-eng", "Traffic engineering",
		kw("reoptimize", "Look for better paths now",
			interfaceNameParam("One tunnel").do(func(c *cliCtx, a []string) error { return run(c, a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return run(c, "") })))
}

func (c *cliCtx) withTE(f func(st TEStatus)) error {
	var st TEStatus
	if err := c.get("/api/mpls/traffic-eng", &st); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "% Traffic engineering is not configured (mpls traffic-eng tunnels)")
		return nil
	}
	f(st)
	return nil
}

func (c *cliCtx) showTEBrief(st TEStatus) {
	w := c.out
	fmt.Fprintln(w, "P2P TUNNELS/LSPs:")
	fmt.Fprintf(w, "%-32s %-16s %-14s %-14s %s\n", "TUNNEL NAME", "DESTINATION", "UP IF", "DOWN IF", "STATE/PROT")
	line := func(name string, dst netip.Addr, in, out string, up bool) {
		dash := func(s string) string {
			if s == "" {
				return "-"
			}
			return ciscoName(s)
		}
		fmt.Fprintf(w, "%-32s %-16s %-14s %-14s up/%s\n", name, dst, dash(in), dash(out), strings.ToLower(upDown(up)))
	}
	n, up := 0, 0
	for _, t := range st.Tunnels {
		out := ""
		if t.Path != nil {
			out = t.Path.OutIface
		}
		line(t.Name, t.Destination, "", out, t.Up)
		n++
		if t.Up {
			up++
		}
	}
	mids, tails := 0, 0
	for _, p := range st.Transit {
		line(p.Name, p.Destination, p.InIface, p.OutIface, p.Reserved)
		if p.Role == "tail" {
			tails++
		} else {
			mids++
		}
	}
	fmt.Fprintf(w, "Displayed %d (of %d) heads, %d (of %d) midpoints, %d (of %d) tails\n", n, n, mids, mids, tails, tails)
	c.teFailed(st)
}

func (c *cliCtx) teFailed(st TEStatus) {
	for _, f := range st.Failed {
		fmt.Fprintf(c.out, "%% not installed: %s\n", f)
	}
}

func teHopLabel(l uint32) string {
	if l == ldpImplicitNull {
		return "implicit-null"
	}
	return fmt.Sprint(l)
}

func teAddrs(as []netip.Addr) string {
	if len(as) == 0 {
		return "NONE"
	}
	var out []string
	for _, a := range as {
		out = append(out, a.String())
	}
	return strings.Join(out, " ")
}

func (c *cliCtx) showTETunnels(st TEStatus, only string) {
	w := c.out
	only = linuxName(only)
	found := false
	for _, t := range st.Tunnels {
		if only != "" && !strings.EqualFold(t.Name, only) {
			continue
		}
		found = true
		cf := t.Config
		fmt.Fprintf(w, "Name: %-38s (%s) Destination: %s\n  Status:\n", t.Name, t.Name, t.Destination)
		path := "not valid"
		sig := "Down"
		if t.Path != nil {
			path, sig = "valid", "connected"
		} else if t.Pending != nil {
			path, sig = "valid", "RSVP signalling proceeding"
		}
		fmt.Fprintf(w, "    Admin: up         Oper: %-6s Path: %-13s Signalling: %s\n", strings.ToLower(upDown(t.Up)), path, sig)
		if t.Reason != "" {
			fmt.Fprintf(w, "    Reason: %s\n", t.Reason)
		}
		for _, o := range cf.Options {
			typ := "dynamic"
			if o.Explicit != "" {
				typ = "explicit " + o.Explicit
			}
			if o.Lockdown {
				typ = "(LOCKDOWN) type " + typ
			} else {
				typ = "type " + typ
			}
			basis := ""
			if t.Path != nil && o.Pref == t.Option {
				basis = fmt.Sprintf(" (Basis for Setup, path weight %d)", t.Weight)
			}
			fmt.Fprintf(w, "    path option %d, %s%s\n", o.Pref, typ, basis)
		}
		metric := "TE (default)"
		if cf.Metric == "igp" {
			metric = "IGP"
		}
		auto := "disabled"
		if cf.Autoroute {
			auto = "enabled"
			if m := cf.ARMetric; m != nil && m.Relative {
				auto += fmt.Sprintf(" (metric relative %+d)", m.Value)
			} else if m != nil {
				auto += fmt.Sprintf(" (metric absolute %d)", m.Value)
			}
		}
		fmt.Fprintf(w, "\n  Config Parameters:\n    Bandwidth: %-8d kbps (Global)  Priority: %d  %d   Affinity: 0x%X/0x%X\n", cf.Kbps, t.Setup, t.Hold, t.Affinity.Value, t.Affinity.Mask)
		fmt.Fprintf(w, "    Metric Type: %s\n    AutoRoute: %s  Record Route: %v  Fast Reroute: %v\n", metric, auto, cf.Record, cf.FRR)
		if p := t.Path; p != nil {
			fmt.Fprintf(w, "    Active Path Option Parameters: %s\n", t.Area)
			c.tePathLines(p)
		}
		if p := t.Pending; p != nil {
			fmt.Fprintf(w, "  New path being set up: %s\n", teAddrs(p.Explicit))
		}
		fmt.Fprintf(w, "  History:\n    Current state for: %s, times up: %d\n", uptimeSince(t.Since), t.Ups)
		for _, e := range t.History {
			fmt.Fprintf(w, "    %s  %s\n", e.Time.Local().Format("Jan _2 15:04:05"), e.Text)
		}
		fmt.Fprintln(w)
	}
	if only == "" {
		for i := range st.Transit {
			p := &st.Transit[i]
			state := "signalled, connection is up"
			if !p.Reserved {
				state = "signalled, waiting for the reservation"
			}
			fmt.Fprintf(w, "LSP Tunnel %s is %s (%s)\n", p.Name, state, p.Role)
			c.tePathLines(p)
			fmt.Fprintln(w)
		}
	} else if !found {
		fmt.Fprintf(w, "%% %s is not a traffic engineering tunnel\n", only)
	}
	c.teFailed(st)
}

func (c *cliCtx) tePathLines(p *RSVPPath) {
	w := c.out
	in, out := "-", "-"
	if p.InIface != "" {
		in = ciscoName(p.InIface)
		if p.Role == "tail" {
			in += ", implicit-null"
		} else {
			in += fmt.Sprintf(", %d", p.InLabel)
		}
	}
	if p.OutIface != "" && p.Reserved {
		out = ciscoName(p.OutIface) + ", " + teHopLabel(p.OutLabel)
	}
	fmt.Fprintf(w, "  InLabel  : %s\n  OutLabel : %s\n", in, out)
	if p.Next.IsValid() {
		fmt.Fprintf(w, "  Next Hop : %s\n", p.Next)
	}
	if p.Repaired {
		fmt.Fprintf(w, "  FRR OutLabel : %s (active)\n", p.Backup)
	} else if p.Backup != "" {
		fmt.Fprintf(w, "  FRR OutLabel : %s (ready)\n", p.Backup)
	}
	fmt.Fprintf(w, "  RSVP Signalling Info:\n       Src %s, Dst %s, Tun_Id %d, Tun_Instance %d\n", p.Source, p.Destination, p.TunnelID, p.LSP)
	fmt.Fprintf(w, "    RSVP Path Info:\n      Explicit Route: %s\n", teAddrs(p.Explicit))
	fmt.Fprintf(w, "    RSVP Resv Info:\n      Record   Route: %s\n      Fspec: ave rate=%d kbits, style %s\n", teAddrs(p.Recorded), p.Kbps, p.Style)
	if p.Error != "" {
		fmt.Fprintf(w, "    Last error: %s\n", p.Error)
	}
}

func (c *cliCtx) showTETopology() error {
	var vs []*teView
	if err := c.get("/api/mpls/traffic-eng/topology", &vs); err != nil {
		return err
	}
	w := c.out
	if len(vs) == 0 {
		fmt.Fprintln(w, "% No topology: no IGP has mpls traffic-eng area or level")
	}
	for _, v := range vs {
		fmt.Fprintf(w, "My_System_id: %s (%s %s)\n\n", v.Self, v.Proto, v.Area)
		for _, id := range slices.Sorted(maps.Keys(v.Nodes)) {
			n := v.Nodes[id]
			note := ""
			if n.NoTransit {
				note = ", overloaded"
			}
			fmt.Fprintf(w, "IGP Id: %s, MPLS TE Id:%s Router Node (%s %s)%s\n", id, n.Addr, v.Proto, v.Area, note)
			for i, l := range n.Links {
				typ := "Point-to-Point"
				if l.LAN {
					typ = "Broadcast"
				}
				te := l.IGP
				if l.HasMetric {
					te = l.Metric
				}
				fmt.Fprintf(w, "      link[%d]: %s, Nbr IGP Id: %s\n", i, typ, l.To)
				remote := ""
				if l.Remote.IsValid() {
					remote = ", Nbr Intf Address:" + l.Remote.String()
				}
				fmt.Fprintf(w, "          Intf Address:%s%s\n", l.Local, remote)
				fmt.Fprintf(w, "          TE metric:%d, IGP metric:%d, attribute flags:0x%X\n", te, l.IGP, l.Flags)
				fmt.Fprintf(w, "          physical_bw: %d (kbps), max_reservable_bw_global: %d (kbps)\n", l.Max/125, l.Reservable/125)
				fmt.Fprint(w, "          free (kbps):")
				for p, f := range l.Free {
					fmt.Fprintf(w, " bw[%d] %d", p, f/125)
				}
				fmt.Fprintln(w)
			}
			fmt.Fprintln(w)
		}
	}
	return nil
}

func (c *cliCtx) showTELinks(st TEStatus) {
	w := c.out
	fmt.Fprintf(w, "System Information::\n    Links Count: %d\n    Router ID: %s\nLink information::\n", len(st.Links), st.RouterID)
	for _, l := range st.Links {
		fmt.Fprintf(w, "  %s (%s): %s\n", ciscoName(l.Name), l.Address, upDown(l.Up))
		if l.Reason != "" {
			fmt.Fprintf(w, "    not used: %s\n", l.Reason)
		}
		weight := "the IGP's"
		if l.Weight != nil {
			weight = fmt.Sprint(*l.Weight)
		}
		fmt.Fprintf(w, "    Physical Bandwidth: %d kbps, Max Reservable BW: %d kbps, Allocated: %d kbps, LSPs: %d\n", l.MaxKbps, l.Reservable, l.Allocated, l.Paths)
		fmt.Fprintf(w, "    Administrative weight: %s, Attributes: 0x%X\n", weight, l.Flags)
		if l.Backup != "" {
			fmt.Fprintf(w, "    Backup tunnel: %s\n", l.Backup)
		}
		fmt.Fprint(w, "    Free per priority (kbps):")
		for _, f := range l.Free {
			fmt.Fprintf(w, " %d", f)
		}
		fmt.Fprintln(w)
	}
}

func (c *cliCtx) showRSVPIfaces(st RSVPStatus) {
	fmt.Fprintf(c.out, "%-18s %-6s %-12s %-12s %-12s %s\n", "interface", "rsvp", "allocated", "i/f max", "flow max", "LSPs")
	for _, l := range st.Interfaces {
		state, flow := "ena", "-"
		if l.Reason != "" {
			state = "dis"
		} else if !l.Up {
			state = "down"
		}
		if l.FlowMax > 0 {
			flow = fmt.Sprintf("%dK", l.FlowMax)
		}
		fmt.Fprintf(c.out, "%-18s %-6s %-12s %-12s %-12s %d\n", ciscoName(l.Name), state, fmt.Sprintf("%dK", l.Allocated), fmt.Sprintf("%dK", l.Reservable), flow, l.Paths)
	}
	c.rsvpSendError(st)
}

func (c *cliCtx) rsvpSendError(st RSVPStatus) {
	if st.SendError != "" {
		fmt.Fprintf(c.out, "%% last message not sent: %s\n", st.SendError)
	}
}

func (c *cliCtx) showRSVPNeighbors(st RSVPStatus) {
	fmt.Fprintf(c.out, "%-16s %-18s %-10s %-7s %s\n", "Neighbor", "Interface", "Reduction", "Hello", "Last heard")
	for _, n := range st.Neighbors {
		red, hello := "no", n.Hello
		if n.Reduction {
			red = "yes"
		}
		if hello == "" {
			hello = "-"
		}
		fmt.Fprintf(c.out, "%-16s %-18s %-10s %-7s %s\n", n.Address, ciscoName(n.Interface), red, hello, uptimeSince(n.Heard))
	}
}

func (c *cliCtx) showRSVPPaths(st RSVPStatus, resv bool) {
	if resv {
		fmt.Fprintf(c.out, "%-16s %-16s %-6s %-6s %-16s %-14s %-14s %-5s %s\n", "To", "From", "TunID", "LSPID", "Next Hop", "I/F", "Label", "Style", "BPS")
	} else {
		fmt.Fprintf(c.out, "%-16s %-16s %-6s %-6s %-16s %-14s %s\n", "To", "From", "TunID", "LSPID", "Prev Hop", "I/F", "BPS")
	}
	dash := func(ok bool, s string) string {
		if !ok {
			return "none"
		}
		return s
	}
	for _, p := range st.Paths {
		if !resv {
			fmt.Fprintf(c.out, "%-16s %-16s %-6d %-6d %-16s %-14s %dK\n", p.Destination, p.Source, p.TunnelID, p.LSP, dash(p.Previous.IsValid(), p.Previous.String()), dash(p.InIface != "", ciscoName(p.InIface)), p.Kbps)
		} else if p.Reserved {
			label := "-"
			if p.Role != "tail" {
				label = teHopLabel(p.OutLabel)
			}
			fmt.Fprintf(c.out, "%-16s %-16s %-6d %-6d %-16s %-14s %-14s %-5s %dK\n", p.Destination, p.Source, p.TunnelID, p.LSP, dash(p.Next.IsValid(), p.Next.String()), dash(p.OutIface != "", ciscoName(p.OutIface)), label, p.Style, p.Kbps)
		}
	}
}

func (c *cliCtx) showRSVPCounters(st RSVPStatus) {
	names := map[string]bool{}
	for n := range st.Received {
		names[n] = true
	}
	for n := range st.Sent {
		names[n] = true
	}
	fmt.Fprintf(c.out, "%-12s %12s %12s\n", "Message", "Received", "Sent")
	for _, n := range slices.Sorted(maps.Keys(names)) {
		fmt.Fprintf(c.out, "%-12s %12d %12d\n", n, st.Received[n], st.Sent[n])
	}
	fmt.Fprintf(c.out, "Malformed: %d, refused over a limit: %d, not for this router: %d, retransmitted: %d\n", st.Malformed, st.Refused, st.Dropped, st.Retransmitted)
	fmt.Fprintf(c.out, "Refresh: %d ms, %d misses, reduction %v, hello %v\n", st.RefreshMS, st.Misses, st.Reduction, st.Hello)
	c.rsvpSendError(st)
}

func uptimeSince(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return time.Since(t).Truncate(time.Second).String()
}
