package main

import (
	"fmt"
	"net/url"
)

// "show vpdn" and "clear vpdn": L2TP version 2 (vpdn_run.go), in IOS's layout.

func vpdnShowNode() *cliNode {
	show := func(f func(c *cliCtx, st VPDNStatus) error) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var st VPDNStatus
			if err := c.get("/api/vpdn", &st); err != nil {
				return err
			}
			if !st.Enabled {
				fmt.Fprintln(c.out, "% No vpdn-group is configured")
				return nil
			}
			return f(c, st)
		}
	}
	return kw("vpdn", "L2TP version 2: groups, tunnels and sessions",
		kw("tunnel", "Tunnels").do(show((*cliCtx).showVPDNTunnels)),
		kw("session", "Sessions").do(show((*cliCtx).showVPDNSessions)),
	).do(show(func(c *cliCtx, st VPDNStatus) error {
		n := 0
		for _, t := range st.Tunnels {
			n += len(t.Sessions)
		}
		fmt.Fprintf(c.out, "L2TP tunnels: %d, sessions: %d\n", len(st.Tunnels), n)
		if len(st.Listen) > 0 {
			fmt.Fprintf(c.out, "UDP port %d: %s\n", l2tpPort, svcListenText(st.Listen))
		}
		for _, g := range st.Groups {
			state := "running"
			if g.Problem != "" {
				state = "not running: " + g.Problem
			}
			fmt.Fprintf(c.out, "vpdn-group %s: %s\n", g.Name, state)
		}
		x := st.Stats
		fmt.Fprintf(c.out, "Refused: %d, failed tunnel authentication: %d, over the rate limit: %d, half-open dropped: %d, malformed: %d\n",
			x.Refused, x.AuthFail, x.Limited, x.Evicted, x.Malformed)
		if len(st.Tunnels) == 0 {
			return nil
		}
		fmt.Fprintln(c.out)
		if err := c.showVPDNTunnels(st); err != nil {
			return err
		}
		fmt.Fprintln(c.out)
		return c.showVPDNSessions(st)
	}))
}

func (c *cliCtx) showVPDNTunnels(st VPDNStatus) error {
	w := c.tab()
	fmt.Fprintln(w, "LocTunID\tRemTunID\tRemote Name\tRole\tState\tRemote Address\tVRF\tSessions\tUptime\tVPDN Group")
	for _, t := range st.Tunnels {
		up := "-"
		if !t.Since.IsZero() {
			up = fmtAge(t.Since, c.now())
		}
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", t.ID, t.PeerID, orDash(t.PeerName), t.Role, t.State, t.Remote, orDash(t.VRF), len(t.Sessions), up, t.Group)
	}
	return w.Flush()
}

func (c *cliCtx) showVPDNSessions(st VPDNStatus) error {
	w := c.tab()
	fmt.Fprintln(w, "LocID\tRemID\tTunID\tUsername\tInterface\tAddress\tState\tUptime")
	for _, t := range st.Tunnels {
		for _, s := range t.Sessions {
			up := "-"
			if !s.Since.IsZero() {
				up = fmtAge(s.Since, c.now())
			}
			fmt.Fprintf(w, "%d\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.PeerID, t.ID, orDash(s.User), orDash(orStr(s.Device, s.Source)), orDash(s.Address), s.State, up)
		}
	}
	return w.Flush()
}

func vpdnClearNode() *cliNode {
	id := func(help string, children ...*cliNode) *cliNode { return param("<1-65535>", help, children...) }
	return kw("vpdn", "Close L2TP version 2 tunnels and sessions",
		kw("all", "Every tunnel").do(func(c *cliCtx, _ []string) error { return c.post("/api/vpdn/clear?all=1") }),
		kw("tunnel", "One tunnel with its sessions", id("Local tunnel ID",
			kw("session", "One session of it", id("Local session ID").do(func(c *cliCtx, a []string) error {
				return c.post("/api/vpdn/clear?tunnel=" + a[0] + "&session=" + a[1])
			}))).do(func(c *cliCtx, a []string) error { return c.post("/api/vpdn/clear?tunnel=" + a[0]) })),
		kw("username", "The sessions of a user", param("WORD", "User name").do(func(c *cliCtx, a []string) error {
			return c.post("/api/vpdn/clear?user=" + url.QueryEscape(a[0]))
		})))
}
