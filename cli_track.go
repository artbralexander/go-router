package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// show ip sla statistics|summary, show track [N|brief]

func ipSLAShowNode() *cliNode {
	return kw("sla", "IP Service Level Agreement operations",
		kw("statistics", "Latest results of the operations",
			slaNumber(func(c *cliCtx, id int) error { return c.showIPSLAStats(id, false) },
				kw("details", "With the packets of the last operation").do(func(c *cliCtx, a []string) error { return c.showIPSLAStats(atoi(a[0]), true) })),
			kw("details", "With the packets of the last operation").do(func(c *cliCtx, _ []string) error { return c.showIPSLAStats(0, true) }),
			kw("aggregated", "Statistics by hour", slaNumber((*cliCtx).showIPSLAAggregated)).do(func(c *cliCtx, _ []string) error { return c.showIPSLAAggregated(0) }),
		).do(func(c *cliCtx, _ []string) error { return c.showIPSLAStats(0, false) }),
		kw("summary", "One line per operation").do(func(c *cliCtx, _ []string) error { return c.showIPSLASummary() })).with(slaShowNodes()...)
}

func trackShowNode() *cliNode {
	return kw("track", "Tracking information",
		kw("brief", "One line per object").do(func(c *cliCtx, _ []string) error { return c.showTrackBrief() }),
		param("<1-1000>", "Track object number").do(func(c *cliCtx, a []string) error { return c.showTrack(atoi(a[0])) }),
	).do(func(c *cliCtx, _ []string) error { return c.showTrack(0) })
}

func (c *cliCtx) showIPSLAStats(only int, details bool) error {
	var st []SLAStatus
	if err := c.get("/api/ip-sla", &st); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "IPSLAs Latest Operation Statistics")
	fmt.Fprintln(c.out)
	for _, s := range st {
		if only != 0 && s.ID != only {
			continue
		}
		fmt.Fprintf(c.out, "IPSLA operation id: %d\n", s.ID)
		fmt.Fprintf(c.out, "        Type: %s, target %s", s.Type, s.Target)
		if s.VRF != "" {
			fmt.Fprintf(c.out, ", vrf %s", s.VRF)
		}
		if s.Port != 0 {
			fmt.Fprintf(c.out, ", port %d", s.Port)
		}
		fmt.Fprintln(c.out)
		if s.Tag != "" {
			fmt.Fprintf(c.out, "        Tag: %s\n", s.Tag)
		}
		if s.Code == slaOK || s.Code == slaOverThreshold {
			fmt.Fprintf(c.out, "        Latest RTT: %d milliseconds\n", s.LatestRTT)
		} else {
			fmt.Fprintln(c.out, "        Latest RTT: NoConnection/Busy/Timeout")
		}
		start := "never"
		if !s.Start.IsZero() {
			start = s.Start.Local().Format("15:04:05 MST Mon Jan 2 2006")
		}
		fmt.Fprintf(c.out, "Latest operation start time: %s\n", start)
		fmt.Fprintf(c.out, "Latest operation return code: %s\n", s.Code)
		if s.Detail != "" {
			fmt.Fprintf(c.out, "Latest error: %s\n", s.Detail)
		}
		c.slaJitterText(s.Latest, details)
		c.slaLossText(s.Type, s.Latest)
		c.slaPathText(s.Path)
		fmt.Fprintf(c.out, "Number of successes: %d\n", s.Successes)
		fmt.Fprintf(c.out, "Number of failures: %d\n", s.Failures)
		fmt.Fprintf(c.out, "Operation state: %s\n", s.State)
		life := "Forever"
		if s.LifeLeft >= 0 {
			life = fmt.Sprintf("%d secs", s.LifeLeft)
		}
		fmt.Fprintf(c.out, "Operation time to live: %s\n", life)
		fmt.Fprintf(c.out, "Frequency %d secs, timeout %d ms, threshold %d ms\n\n", s.Frequency, s.Timeout, s.Threshold)
	}
	return nil
}

func (c *cliCtx) showIPSLASummary() error {
	var st []SLAStatus
	if err := c.get("/api/ip-sla", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-8s %-12s %-28s %-10s %-15s %s\n", "ID", "Type", "Destination", "RTT(ms)", "Return Code", "State")
	for _, s := range st {
		rtt := "-"
		if s.Code == slaOK || s.Code == slaOverThreshold {
			rtt = strconv.FormatInt(s.LatestRTT, 10)
		}
		dst := s.Target
		if s.VRF != "" {
			dst += " (vrf " + s.VRF + ")"
		}
		fmt.Fprintf(c.out, "%-8d %-12s %-28s %-10s %-15s %s\n", s.ID, s.Type, dst, rtt, s.Code, s.State)
	}
	return nil
}

func trackWhat(t TrackStatus) (kind, instance, param string) {
	switch t.Type {
	case "ip-sla":
		mode := "reachability"
		if t.SLAMode == "state" {
			mode = "state"
		}
		return "ip sla", strconv.Itoa(t.SLA), mode
	case "interface":
		return "interface", t.Interface, "line-protocol"
	case "ip-route":
		inst := t.Route
		if t.VRF != "" {
			inst += " vrf " + t.VRF
		}
		if strings.Contains(t.Route, ":") {
			return "ipv6 route", inst, "reachability"
		}
		return "ip route", inst, "reachability"
	case "ethernet-cfm":
		inst := "domain " + t.CFMDomain + " service " + t.CFMService
		if t.CFMMPID != 0 {
			return "ethernet cfm mep", inst, "mpid " + strconv.Itoa(t.CFMMPID)
		}
		return "ethernet cfm mep", inst, ""
	case "list":
		return "list", "", "boolean " + t.ListOp
	}
	return t.Type, "", ""
}

func upDown(up bool) string {
	if up {
		return "Up"
	}
	return "Down"
}

func (c *cliCtx) sinceString(at time.Time) string {
	if at.IsZero() {
		return "never"
	}
	d := c.now().Sub(at).Round(time.Second)
	h := int(d.Hours())
	return fmt.Sprintf("%02d:%02d:%02d", h, int(d.Minutes())%60, int(d.Seconds())%60)
}

func (c *cliCtx) showTrack(only int) error {
	var st []TrackStatus
	if err := c.get("/api/track", &st); err != nil {
		return err
	}
	for _, t := range st {
		if only != 0 && t.ID != only {
			continue
		}
		kind, inst, param := trackWhat(t)
		fmt.Fprintf(c.out, "Track %d\n", t.ID)
		state := "Reachability"
		switch t.Type {
		case "interface":
			state = "Line protocol"
		case "ethernet-cfm":
			state = "Continuity"
		case "ip-sla":
			if t.SLAMode == "state" {
				state = "State"
			}
		case "list":
			state = "Boolean " + t.ListOp
		}
		fmt.Fprintf(c.out, "  %s %s %s\n", kind, inst, param)
		fmt.Fprintf(c.out, "  %s is %s\n", state, upDown(t.Up))
		fmt.Fprintf(c.out, "    %d change(s), last change %s\n", t.Changes, c.sinceString(t.LastChange))
		if t.Pending != "" {
			fmt.Fprintf(c.out, "    %s pending, %d secs remaining\n", t.Pending, max(0, int(t.PendingAt.Sub(c.now()).Seconds())))
		}
		if t.DelayUp != 0 || t.DelayDown != 0 {
			fmt.Fprintf(c.out, "  Delay up %d secs, down %d secs\n", t.DelayUp, t.DelayDown)
		}
		if t.Type == "ip-sla" {
			fmt.Fprintf(c.out, "  Latest operation return code: %s\n", t.SLACode)
			if t.SLACode == slaOK || t.SLACode == slaOverThreshold {
				fmt.Fprintf(c.out, "  Latest RTT (millisecs) %d\n", t.SLARTT)
			}
		}
		for _, o := range t.Objects {
			not := ""
			if o.Not {
				not = " not"
			}
			fmt.Fprintf(c.out, "  object %d%s\n", o.ID, not)
		}
		if len(t.TrackedBy) > 0 {
			fmt.Fprintln(c.out, "  Tracked by:")
			for _, w := range t.TrackedBy {
				fmt.Fprintf(c.out, "    %s\n", w)
			}
		}
		fmt.Fprintln(c.out)
	}
	return nil
}

func (c *cliCtx) showTrackBrief() error {
	var st []TrackStatus
	if err := c.get("/api/track", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-6s%-12s%-30s%-17s%-6s%s\n", "Track", "Type", "Instance", "Parameter", "State", "Last Change")
	for _, t := range st {
		kind, inst, param := trackWhat(t)
		fmt.Fprintf(c.out, "%-6d%-12s%-30s%-17s%-6s%s\n", t.ID, kind, inst, param, upDown(t.Up), c.sinceString(t.LastChange))
	}
	return nil
}
