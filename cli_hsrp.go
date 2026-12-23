package main

// "show standby", as on IOS.

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// standbyShowNode is "show standby [IF [N]] [brief] [vrf NAME ...]".
func standbyShowNode() *cliNode {
	cmds := func() []*cliNode {
		brief := func(help string) *cliNode {
			return kw("brief", help).do(func(c *cliCtx, a []string) error { return c.showStandby(true, a) })
		}
		detail := func(c *cliCtx, a []string) error { return c.showStandby(false, a) }
		return []*cliNode{
			brief("One line per group"),
			kw("all", "Every detail of each group").do(func(c *cliCtx, _ []string) error { return c.showStandby(false, nil) }),
			interfaceParam("Groups of one interface",
				param("<0-4095>", "Group number", brief("One line")).do(detail),
				brief("One line per group"),
			).do(detail),
		}
	}
	all := func(c *cliCtx, _ []string) error { return c.showStandby(false, nil) }
	vrf := param("WORD", "VRF name", cmds()...).do(all)
	return kw("standby", "HSRP groups", append(cmds(), kw("vrf", "Groups of a VRF", inVRF(vrf)...))...).do(all)
}

func hsrpAuthText(s string) string {
	if s == "text" {
		return "text"
	}
	return "MD5, " + strings.TrimPrefix(s, "md5 ")
}

// hsrpSecs writes a timer the way IOS does: seconds, or milliseconds below one second.
func hsrpSecs(ms int) string {
	if ms%1000 != 0 {
		return fmt.Sprintf("%d msec", ms)
	}
	return fmt.Sprintf("%d sec", ms/1000)
}

func (c *cliCtx) showStandby(brief bool, args []string) error {
	var rows []HSRPStatus
	path := "/api/hsrp"
	if c.vrf != "" {
		path += "?vrf=" + url.QueryEscape(c.vrf)
	}
	if err := c.get(path, &rows); err != nil {
		return err
	}
	if len(args) > 0 {
		rows = slices.DeleteFunc(rows, func(s HSRPStatus) bool {
			return s.Interface != args[0] || len(args) > 1 && s.ID != atoi(args[1])
		})
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.out, "% No HSRP groups")
		return nil
	}
	peer := func(p *HSRPPeerStatus) string {
		switch {
		case p == nil:
			return "unknown"
		case p.Local:
			return "local"
		}
		return p.Address
	}
	if brief {
		w := c.tab()
		fmt.Fprintln(w, "Interface\tGrp\tPri\tP\tState\tActive\tStandby\tVirtual IP")
		for _, s := range rows {
			p := "-" // P: configured to preempt
			if s.Preempt {
				p = "P"
			}
			vip := s.Address
			if vip == "" {
				vip = "unknown"
			}
			fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n", s.Interface, s.ID, s.EffectivePriority, p, s.State, peer(s.Active), peer(s.Standby), vip)
		}
		return w.Flush()
	}
	for _, s := range rows {
		fmt.Fprintf(c.out, "%s - Group %d", s.Interface, s.ID)
		if s.Version == 2 {
			fmt.Fprint(c.out, " (version 2)")
		}
		fmt.Fprintln(c.out)
		fmt.Fprintf(c.out, "  State is %s", s.State)
		if s.Reason != "" {
			fmt.Fprintf(c.out, " (%s)", s.Reason)
		}
		fmt.Fprintln(c.out)
		fmt.Fprintf(c.out, "    %d state changes", s.Changes)
		if !s.LastChange.IsZero() {
			fmt.Fprintf(c.out, ", last state change %s ago", time.Since(s.LastChange).Truncate(time.Second))
		}
		fmt.Fprintln(c.out)
		if s.VRF != "default" {
			fmt.Fprintf(c.out, "  VRF %s\n", s.VRF)
		}
		kind := "Virtual IP address"
		if s.Family == "ipv6" {
			kind = "Link-Local Virtual IPv6 address"
		}
		switch {
		case s.Address == "":
			fmt.Fprintf(c.out, "  %s is unknown\n", kind)
		case s.Learned:
			fmt.Fprintf(c.out, "  %s is %s (learnt)\n", kind, s.Address)
		default:
			fmt.Fprintf(c.out, "  %s is %s\n", kind, s.Address)
		}
		for _, a := range s.Secondary {
			if s.Family == "ipv6" {
				fmt.Fprintf(c.out, "    Virtual IPv6 address %s\n", a)
			} else {
				fmt.Fprintf(c.out, "    Secondary virtual IP address %s\n", a)
			}
		}
		if s.MAC != "" {
			use, own := "MAC Not In Use", ""
			if s.State == "Active" {
				use = "MAC In Use"
			}
			if !s.VirtualMAC {
				own = ", the interface's"
			}
			fmt.Fprintf(c.out, "  Virtual MAC address is %s (%s%s)\n", ciscoMAC(s.MAC), use, own)
		}
		fmt.Fprintf(c.out, "  Hello time %s, hold time %s\n", hsrpSecs(s.HelloMS), hsrpSecs(s.HoldMS))
		if s.NextHelloMS > 0 {
			fmt.Fprintf(c.out, "    Next hello sent in %.3f secs\n", float64(s.NextHelloMS)/1000)
		}
		fmt.Fprintf(c.out, "  Authentication %s\n", hsrpAuthText(s.Auth))
		line := "Preemption disabled"
		if s.Preempt {
			line = "Preemption enabled"
			for _, d := range []struct {
				name string
				v    int
			}{{"min", s.DelayMin}, {"reload", s.DelayReload}, {"sync", s.DelaySync}} {
				if d.v > 0 {
					line += fmt.Sprintf(", delay %s %d secs", d.name, d.v)
				}
			}
		}
		fmt.Fprintf(c.out, "  %s\n", line)
		for _, p := range []struct {
			name string
			p    *HSRPPeerStatus
		}{{"Active", s.Active}, {"Standby", s.Standby}} {
			fmt.Fprintf(c.out, "  %s router is %s", p.name, peer(p.p))
			if p.p != nil && !p.p.Local {
				fmt.Fprintf(c.out, ", priority %d (expires in %.3f sec)", p.p.Priority, float64(p.p.ExpiresMS)/1000)
			}
			fmt.Fprintln(c.out)
		}
		fmt.Fprintf(c.out, "  Priority %d (configured %d)\n", s.EffectivePriority, s.Priority)
		for _, t := range s.Tracks {
			state := "Up"
			if !t.Up {
				state = "Down"
			}
			what := fmt.Sprintf("decrement %d", t.Decrement)
			if t.Shutdown {
				what = "shutdown"
			}
			fmt.Fprintf(c.out, "    Track object %d state %s %s\n", t.Track, state, what)
		}
		def := ""
		if s.Name == fmt.Sprintf("hsrp-%s-%d", s.Interface, s.ID) {
			def = " (default)"
		}
		fmt.Fprintf(c.out, "  Group name is %q%s\n", s.Name, def)
		if s.Follow != "" {
			fmt.Fprintf(c.out, "  Following %q\n", s.Follow)
		}
		if s.SplitBrain {
			fmt.Fprintln(c.out, "  SPLIT BRAIN: another active router keeps sending")
		}
		fmt.Fprintf(c.out, "  %d messages sent, %d received, %d with bad authentication\n", s.Sent, s.Received, s.BadAuth)
	}
	return nil
}
