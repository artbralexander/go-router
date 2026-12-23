package main

// Show commands of multi-WAN and VRRP.

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// vrrpShowNode is "show vrrp [brief|detail] [interface IF] [vrf NAME ...]".
func vrrpShowNode() *cliNode {
	cmds := func() []*cliNode {
		return []*cliNode{
			kw("brief", "One line per group").do(func(c *cliCtx, _ []string) error { return c.showVRRP(true, "") }),
			kw("detail", "Every detail of each group").do(func(c *cliCtx, _ []string) error { return c.showVRRP(false, "") }),
			kw("interface", "Groups of one interface",
				interfaceParam("Interface name",
					kw("brief", "One line per group").do(func(c *cliCtx, a []string) error { return c.showVRRP(true, a[0]) }),
				).do(func(c *cliCtx, a []string) error { return c.showVRRP(false, a[0]) })),
		}
	}
	vrf := param("WORD", "VRF name", cmds()...).do(func(c *cliCtx, _ []string) error { return c.showVRRP(false, "") })
	return kw("vrrp", "VRRP groups", append(cmds(), kw("vrf", "Groups of a VRF", inVRF(vrf)...))...).
		do(func(c *cliCtx, _ []string) error { return c.showVRRP(false, "") })
}

func (c *cliCtx) showVRRP(brief bool, iface string) error {
	var rows []VRRPStatus
	path := "/api/vrrp"
	if c.vrf != "" {
		path += "?vrf=" + url.QueryEscape(c.vrf)
	}
	if err := c.get(path, &rows); err != nil {
		return err
	}
	if iface != "" {
		var keep []VRRPStatus
		for _, s := range rows {
			if s.Interface == iface {
				keep = append(keep, s)
			}
		}
		rows = keep
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.out, "% No VRRP groups")
		return nil
	}
	if brief {
		w := c.tab()
		fmt.Fprintln(w, "Interface\tGrp\tA-F\tPri\tTime\tOwn\tPre\tState\tMaster addr\tGroup addr")
		for _, s := range rows {
			pre := "N"
			if s.Preempt {
				pre = "Y"
			}
			master := s.MasterAddr
			if s.State == "Master" {
				master = s.Local + "(local)"
			}
			if master == "" {
				master = "-"
			}
			vip := ""
			if len(s.Addresses) > 0 {
				vip = s.Addresses[len(s.Addresses)-1]
				if s.Family == "ipv4" {
					vip = s.Addresses[0]
				}
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%d\tN\t%s\t%s\t%s\t%s\n", s.Interface, s.ID, famShort(s.Family), s.EffectivePriority,
				s.AdvertiseMS, pre, strings.ToUpper(s.State), master, vip)
		}
		return w.Flush()
	}
	for _, s := range rows {
		fmt.Fprintf(c.out, "%s - Group %d - Address-Family %s\n", s.Interface, s.ID, famShort(s.Family))
		if s.Version == 2 {
			fmt.Fprintln(c.out, "  VRRP version 2")
		}
		if s.Description != "" {
			fmt.Fprintf(c.out, "  Description is %q\n", s.Description)
		}
		fmt.Fprintf(c.out, "  State is %s", strings.ToUpper(s.State))
		if s.Reason != "" {
			fmt.Fprintf(c.out, " (%s)", s.Reason)
		}
		fmt.Fprintln(c.out)
		if !s.LastChange.IsZero() {
			fmt.Fprintf(c.out, "  State duration %s\n", time.Since(s.LastChange).Truncate(time.Second))
		}
		if s.VRF != "default" {
			fmt.Fprintf(c.out, "  VRF %s\n", s.VRF)
		}
		for i, a := range s.Addresses {
			kind := "Virtual IP address is"
			if i > 0 {
				kind = "Secondary virtual IP address is"
			}
			fmt.Fprintf(c.out, "  %s %s\n", kind, a)
		}
		mode := "interface MAC"
		if s.VirtualMAC {
			mode = "virtual MAC"
		}
		if s.MAC != "" {
			fmt.Fprintf(c.out, "  Answers with %s %s\n", mode, s.MAC)
		}
		fmt.Fprintf(c.out, "  Advertisement interval is %d msec\n", s.AdvertiseMS)
		switch {
		case !s.Preempt:
			fmt.Fprintln(c.out, "  Preemption disabled")
		case s.PreemptDelay > 0:
			fmt.Fprintf(c.out, "  Preemption enabled, delay min %d secs\n", s.PreemptDelay)
		default:
			fmt.Fprintln(c.out, "  Preemption enabled")
		}
		fmt.Fprintf(c.out, "  Priority is %d", s.EffectivePriority)
		if s.EffectivePriority != s.Priority {
			fmt.Fprintf(c.out, " (configured %d)", s.Priority)
		}
		fmt.Fprintln(c.out)
		for _, t := range s.Tracks {
			state := "Up"
			if !t.Up {
				state = "Down"
			}
			fmt.Fprintf(c.out, "    Track object %d state %s decrement %d\n", t.Track, state, t.Decrement)
		}
		if s.SyncGroup != "" {
			fmt.Fprintf(c.out, "  Sync group %s\n", s.SyncGroup)
		}
		if s.SplitBrain {
			fmt.Fprintln(c.out, "  SPLIT BRAIN: another master keeps advertising")
		}
		if s.SyncSplitBrain {
			fmt.Fprintln(c.out, "  SPLIT BRAIN: the conntrack sync peer is master too")
		}
		if s.SplitBrains > 0 {
			fmt.Fprintf(c.out, "  Split brain episodes %d\n", s.SplitBrains)
		}
		switch {
		case s.State == "Master":
			fmt.Fprintf(c.out, "  Master Router is %s (local), priority is %d\n", s.Local, s.EffectivePriority)
		case s.MasterAddr != "":
			fmt.Fprintf(c.out, "  Master Router is %s\n", s.MasterAddr)
			if s.MasterAdvertMS > 0 {
				fmt.Fprintf(c.out, "  Master Advertisement interval is %d msec\n", s.MasterAdvertMS)
			}
		default:
			fmt.Fprintln(c.out, "  Master Router is unknown")
		}
		fmt.Fprintf(c.out, "  %d state changes to master, %d advertisements sent, %d received\n", s.Transitions, s.AdvertsSent, s.AdvertsReceived)
		fmt.Fprintln(c.out)
	}
	return nil
}

func famShort(f string) string {
	if f == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// wanShowNodes are the children of "show wan".
func wanShowNodes() []*cliNode {
	return []*cliNode{
		kw("uplinks", "Multi-WAN uplinks: health, gateways, weights",
			kw("detail", "Every detail of each uplink").do(func(c *cliCtx, _ []string) error { return c.showUplinks(true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showUplinks(false) }),
	}
}

func (c *cliCtx) showUplinks(detail bool) error {
	var st MWANStatus
	if err := c.get("/api/multi-wan", &st); err != nil {
		return err
	}
	if !st.Configured {
		fmt.Fprintln(c.out, "% Multi-WAN is not configured")
		return nil
	}
	var clients []WANStatus
	_ = c.get("/api/wan/uplinks", &clients)
	var primary WANStatus
	_ = c.get("/api/wan", &primary)
	lease := func(iface string) *WANStatus {
		if primary.Interface == iface {
			return &primary
		}
		for i := range clients {
			if clients[i].Interface == iface {
				return &clients[i]
			}
		}
		return nil
	}
	share := func(f float64) string {
		if f == 0 {
			return "-"
		}
		return fmt.Sprintf("%.0f%%", f)
	}
	if !detail {
		vrf := ""
		if st.VRF != "" {
			vrf = ", vrf " + st.VRF
		}
		fmt.Fprintf(c.out, "New connections: %s%s\n", st.Hash, vrf)
		w := c.tab()
		fmt.Fprintln(w, "Uplink\tInterface\tState\tGateway\tTrack\tWeight\tMetric\tIPv4\tIPv6\tSince\tReason")
		for _, u := range st.Uplinks {
			gw := u.Gateway
			if gw == "" {
				gw = "-"
			}
			if u.Gateway6 != "" {
				gw += " " + u.Gateway6
			}
			track := "-"
			if u.Track != 0 {
				track = fmt.Sprintf("%d %s", u.Track, upDown(u.TrackUp))
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n", u.Name, u.Interface, u.State, gw, track, u.Weight, u.Metric,
				share(u.Share4), share(u.Share6), ago(u.LastChange), u.Reason)
		}
		if st.Error != "" {
			fmt.Fprintf(w, "%% %s\n", st.Error)
		}
		return w.Flush()
	}
	for _, u := range st.Uplinks {
		fmt.Fprintf(c.out, "Uplink %s, interface %s, %s", u.Name, u.Interface, u.State)
		if u.Reason != "" {
			fmt.Fprintf(c.out, " (%s)", u.Reason)
		}
		fmt.Fprintln(c.out)
		if u.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", u.Description)
		}
		if u.Address != "" {
			fmt.Fprintf(c.out, "  Address %s\n", u.Address)
		}
		if l := lease(u.Interface); l != nil && l.Mode == "dhcp" {
			fmt.Fprintf(c.out, "  DHCP client %s", l.State)
			if l.LeaseExpires != "" {
				fmt.Fprintf(c.out, ", lease expires %s", l.LeaseExpires)
			}
			fmt.Fprintln(c.out)
		}
		fmt.Fprintf(c.out, "  IPv4 gateway %s, IPv6 gateway %s\n", orDash(u.Gateway), orDash(u.Gateway6))
		if u.Prefix6 != "" {
			state := "preferred"
			if u.Deprecated {
				state = "deprecated on the LANs"
			}
			fmt.Fprintf(c.out, "  Delegated prefix %s, %s\n", u.Prefix6, state)
		}
		if u.Track != 0 {
			fmt.Fprintf(c.out, "  Track %d is %s\n", u.Track, upDown(u.TrackUp))
		}
		fmt.Fprintf(c.out, "  Weight %d, metric %d, share of new connections IPv4 %s, IPv6 %s\n", u.Weight, u.Metric, share(u.Share4), share(u.Share6))
		fmt.Fprintf(c.out, "  Mark %s, table %d, flush connections on failure: %s\n", u.Mark, u.Table, yesNo(u.Flush))
		fmt.Fprintf(c.out, "  %d state changes, last %s ago; %d new connections; %d connections flushed\n", u.Changes, ago(u.LastChange), u.NewConns, u.Flushed)
		fmt.Fprintln(c.out)
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% %s\n", st.Error)
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return time.Since(t).Truncate(time.Second).String()
}
