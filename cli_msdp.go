package main

import (
	"fmt"
	"net/netip"
	"net/url"
)

// show ip msdp ..., clear ip msdp ....

func msdpShowNode(vrfNode func(func() *cliNode) *cliNode) *cliNode {
	nodes := func() []*cliNode {
		return []*cliNode{
			kw("summary", "One line per peer").do(func(c *cliCtx, _ []string) error { return c.showMSDPSummary() }),
			kw("peer", "Peers in detail", param("A.B.C.D", "Peer address").do(func(c *cliCtx, a []string) error { return c.showMSDPPeer(a[0]) })).
				do(func(c *cliCtx, _ []string) error { return c.showMSDPPeer("") }),
			kw("sa-cache", "Active sources: those of the peers and our own", param("A.B.C.D", "Group or source address").
				do(func(c *cliCtx, a []string) error { return c.showMSDPCache(a[0]) })).
				do(func(c *cliCtx, _ []string) error { return c.showMSDPCache("") }),
		}
	}
	return kw("msdp", "MSDP information", append(nodes(), vrfNode(func() *cliNode { return kw("", "", nodes()...) }))...)
}

// msdpClearNode is "clear ip msdp peer [ADDRESS] | sa-cache".
func msdpClearNode() *cliNode {
	post := func(what string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"what": {what}}
			if len(a) > 0 {
				if _, err := netip.ParseAddr(a[len(a)-1]); err == nil {
					q.Set("peer", a[len(a)-1])
				}
			}
			return c.post("/api/msdp/clear?" + q.Encode())
		}
	}
	return kw("msdp", "MSDP",
		kw("peer", "Reset the sessions with all peers, or one", param("A.B.C.D", "Peer address").do(post("peer"))).do(post("peer")),
		kw("sa-cache", "Forget the sources of all peers").do(post("sa-cache")))
}

func (c *cliCtx) msdpStatus() (st MSDPStatus, err error) {
	err = c.get("/api/msdp", &st)
	return st, err
}

func (c *cliCtx) showMSDPSummary() error {
	st, err := c.msdpStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "MSDP Peer Status Summary")
	w := c.tab()
	fmt.Fprintln(w, "Peer Address\tAS\tState\tUptime/Downtime\tReset Count\tSA Count\tDescription")
	for _, p := range st.Peers {
		as := "?"
		if p.AS != 0 {
			as = fmt.Sprint(p.AS)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", p.Address, as, p.State, pimTime(p.Since, "-"), p.Resets, p.Sources, dashIf(p.Description))
	}
	return w.Flush()
}

func (c *cliCtx) showMSDPPeer(addr string) error {
	st, err := c.msdpStatus()
	if err != nil {
		return err
	}
	found := false
	for _, p := range st.Peers {
		if addr != "" && p.Address != addr {
			continue
		}
		found = true
		as := "?"
		if p.AS != 0 {
			as = fmt.Sprint(p.AS)
		}
		fmt.Fprintf(c.out, "MSDP Peer %s, AS %s\n", p.Address, as)
		if p.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", p.Description)
		}
		fmt.Fprintf(c.out, "  State: %s, for %s, Resets: %d, Connection source: %s\n", p.State, pimTime(p.Since, "-"), p.Resets, dashIf(p.Local))
		if p.Error != "" {
			fmt.Fprintf(c.out, "  Last error: %s\n", p.Error)
		}
		if p.MeshGroup != "" {
			fmt.Fprintf(c.out, "  Mesh group: %s\n", p.MeshGroup)
		}
		if p.Default {
			fmt.Fprintln(c.out, "  Default peer: no RPF check")
		}
		fmt.Fprintf(c.out, "  SA filter: in %s, out %s\n", orStr(p.FilterIn, "none"), orStr(p.FilterOut, "none"))
		limit := "none"
		if p.Limit != 0 {
			limit = fmt.Sprint(p.Limit)
		}
		fmt.Fprintf(c.out, "  Sources learned: %d, limit %s, refused: %d\n  SA messages in/out: %d/%d\n", p.Sources, limit, p.Refused, p.SARx, p.SATx)
	}
	if !found && addr != "" {
		return fmt.Errorf("%s is no MSDP peer", addr)
	}
	return nil
}

func (c *cliCtx) showMSDPCache(match string) error {
	st, err := c.msdpStatus()
	if err != nil {
		return err
	}
	var list []MSDPSource
	for _, s := range st.Sources {
		if match == "" || s.Group == match || s.Source == match {
			list = append(list, s)
		}
	}
	fmt.Fprintf(c.out, "MSDP Source-Active Cache - %d entries\n", len(list))
	for _, s := range list {
		from := "Peer " + s.Peer
		if s.Local {
			from = "local"
		}
		joined := ""
		if s.Joined {
			joined = ", joined"
		}
		fmt.Fprintf(c.out, "(%s, %s), RP %s, %s, %s/%s%s\n", s.Source, s.Group, s.RP, from, pimTime(s.Uptime, "-"), pimTime(s.Expires, "-"), joined)
	}
	return nil
}
