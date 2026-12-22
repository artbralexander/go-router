package main

// Commands of configuration synchronisation (cfgsync.go):
//
//	show redundancy config-sync
//	show redundancy config-sync diff [SECTION]
//	redundancy config-sync push|pull [section SECTION] [dry-run|force]
//	clear redundancy config-sync

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func csSectionNodes(f func(name string) *cliNode) []*cliNode {
	var out []*cliNode
	for _, s := range csSections {
		out = append(out, f(s.name))
	}
	return out
}

// cfgSyncShowNode is "show redundancy config-sync ...".
func cfgSyncShowNode() *cliNode {
	return kw("config-sync", "Configuration synchronisation with the HA peer",
		kw("diff", "What differs between the routers in the synchronised sections",
			param("SECTION", "One section, as \"show redundancy config-sync\" names it").
				do(func(c *cliCtx, a []string) error { return c.cfgSyncDiff(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.cfgSyncDiff("") }),
	).do(func(c *cliCtx, _ []string) error { return c.showCfgSync() })
}

// redundancyExecNode is the exec command "redundancy", as on IOS.
func redundancyExecNode() *cliNode {
	copyNode := func(word, help string) *cliNode {
		opts := func(section string) []*cliNode {
			return []*cliNode{
				kw("dry-run", "Only show what would change").do(func(c *cliCtx, _ []string) error { return c.cfgSyncCopy(word, section, "dry-run") }),
				kw("force", "Also where it overwrites what was only configured on the receiving router").
					do(func(c *cliCtx, _ []string) error { return c.cfgSyncCopy(word, section, "force") }),
			}
		}
		return kw(word, help, append(opts(""), kw("section", "One section only", csSectionNodes(func(name string) *cliNode {
			return kw(name, csFindSection(name).help, opts(name)...).do(func(c *cliCtx, _ []string) error { return c.cfgSyncCopy(word, name, "") })
		})...))...).do(func(c *cliCtx, _ []string) error { return c.cfgSyncCopy(word, "", "") })
	}
	return kw("redundancy", "High availability commands",
		kw("config-sync", "Copy the shared configuration between the routers of an HA pair now",
			copyNode("push", "Copy this router's shared configuration to the peer"),
			copyNode("pull", "Copy the peer's shared configuration to this router")))
}

func cfgSyncClearNode() *cliNode {
	return kw("redundancy", "High availability",
		kw("config-sync", "Forget what was synchronised and take a new identity: the routers are compared from scratch").
			do(func(c *cliCtx, _ []string) error {
				if err := c.cfgPost("/api/redundancy/config-sync/clear", nil, nil); err != nil {
					return err
				}
				fmt.Fprintln(c.out, "History cleared: sections that differ now need \"redundancy config-sync push\" or \"pull\"")
				return nil
			}))
}

func (c *cliCtx) cfgSyncDiff(section string) error {
	var res struct{ Diff []string }
	path := "/api/redundancy/config-sync/diff"
	if section != "" {
		path += "?section=" + url.QueryEscape(section)
	}
	text, err := c.getText(path)
	if err != nil {
		return jsonAPIError(err)
	}
	if err := jsonUnmarshal([]byte(text), &res); err != nil {
		return err
	}
	if len(res.Diff) == 0 {
		fmt.Fprintln(c.out, "The synchronised sections are the same on both routers")
		return nil
	}
	fmt.Fprintln(c.out, "Lines with \"-\" are only on this router, lines with \"+\" only on the peer:")
	c.printConfigLines(res.Diff)
	return nil
}

// printConfigLines prints configuration lines with interface names as the CLI shows them.
func (c *cliCtx) printConfigLines(lines []string) {
	s := strings.Join(lines, "\n")
	if c.cisco {
		s = ifaceTextToCisco(s)
	}
	fmt.Fprintln(c.out, s)
}

// jsonAPIError takes the message out of an error body in JSON.
func jsonAPIError(err error) error {
	var e struct{ Error string }
	if jsonUnmarshal([]byte(err.Error()), &e) == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	return err
}

func (c *cliCtx) cfgSyncCopy(dir, section, opt string) error {
	q := url.Values{}
	if section != "" {
		q.Set("section", section)
	}
	if opt != "" {
		q.Set(opt, "1")
	}
	var res csResult
	if err := c.cfgPost("/api/redundancy/config-sync/"+dir+"?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	to := "the peer"
	if dir == "pull" {
		to = "this router"
	}
	for _, i := range csKeys(res.Skipped) {
		if i != "!" {
			fmt.Fprintf(c.out, "Not copied: %s (%s)\n", i, res.Skipped[i])
		}
	}
	switch {
	case len(res.Items) == 0:
		fmt.Fprintln(c.out, "Nothing to copy: the synchronised sections are the same")
		return nil
	case !res.DryRun:
		fmt.Fprintf(c.out, "Copied to %s: %s (revision %d there)\n", to, strings.Join(res.Items, ", "), res.Revision)
		switch {
		case res.Saved:
			fmt.Fprintln(c.out, "Saved there too")
		case res.SaveError != "":
			fmt.Fprintf(c.out, "%% Not saved there: %s\n", res.SaveError)
		case dir == "pull":
			fmt.Fprintln(c.out, "Not saved yet: \"write memory\" keeps it across restarts")
		}
		return nil
	}
	fmt.Fprintf(c.out, "Dry run, nothing was changed. It would change on %s:\n", to)
	c.printConfigLines(res.Diff)
	for _, u := range res.Changes {
		fmt.Fprintf(c.out, "  %s: %s\n", u.Unit, u.Action)
	}
	if why := res.Skipped["!"]; why != "" {
		fmt.Fprintf(c.out, "%% It %s\n", why)
	}
	return nil
}

func (c *cliCtx) showCfgSync() error {
	var s CfgSyncStatus
	if err := c.get("/api/redundancy/config-sync", &s); err != nil {
		return err
	}
	role := func(src bool) string {
		if src {
			return "source"
		}
		return "receiver"
	}
	fmt.Fprintf(c.out, "Configuration sync: %s\n", strings.ToUpper(s.State))
	if s.Detail != "" {
		fmt.Fprintf(c.out, "  %s\n", s.Detail)
	}
	src := "the VRRP master"
	switch {
	case s.Source == csSourceLocal:
		src = "this router (configured)"
	case s.Source == csSourcePeer:
		src = "the peer (configured)"
	case s.Group != "":
		src += " of sync group " + s.Group
	}
	fmt.Fprintf(c.out, "  Source of the configuration: %s; this router is the %s now\n", src, role(s.IsSource))
	vrf := ""
	if s.VRF != "" {
		vrf = " (vrf " + s.VRF + ")"
	}
	fmt.Fprintf(c.out, "  Link: %s%s, peer %s, TCP port %d (TLS 1.3)\n", s.Interface, vrf, s.Peer, s.Port)
	if s.Listener != "" {
		fmt.Fprintf(c.out, "  NOT LISTENING: %s\n", s.Listener)
	}
	if s.PeerUp {
		fmt.Fprintf(c.out, "  Peer: %s, version %s, %s, last heard %s\n", s.PeerHost, s.PeerVersion, role(s.PeerIsSource), haAgo(s.PeerLastHeard))
	} else {
		fmt.Fprintf(c.out, "  Peer: DOWN, last heard %s\n", haAgo(s.PeerLastHeard))
		if s.PeerError != "" && s.PeerError != s.Detail {
			fmt.Fprintf(c.out, "    %s\n", s.PeerError)
		}
	}
	if s.PeerVersion != "" && s.PeerVersion != s.Version {
		fmt.Fprintf(c.out, "  The versions differ (this router: %s): a section the other cannot read is refused\n", s.Version)
	}
	if s.AuthFailures > 0 {
		fmt.Fprintf(c.out, "  Failed authentications: %d\n", s.AuthFailures)
	}
	if l := s.Last; l != nil {
		by := ""
		if l.User != "" {
			by = " by " + l.User
		}
		fmt.Fprintf(c.out, "  Last sync: %s %s%s: %s (revision %d here)\n", l.Direction, haAgo(l.Time), by, strings.Join(l.Items, ", "), l.Revision)
	} else {
		fmt.Fprintln(c.out, "  Last sync: never")
	}
	fmt.Fprintln(c.out)
	yes := func(b, known bool) string {
		switch {
		case !known:
			return "-"
		case b:
			return "yes"
		}
		return "no"
	}
	w := c.tab()
	fmt.Fprintln(w, "Section\tSynchronised\tState\tSaved here/peer")
	for _, x := range s.Sections {
		sync, st := "yes", orStr(x.Status, "-")
		if !x.Synchronised {
			sync, st = "no: "+x.Why, "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s/%s\n", x.Name, sync, st, yes(x.Saved, x.Status != ""), yes(x.PeerSaved, x.Status != ""))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, x := range s.Sections {
		for _, i := range csKeys(x.Items) {
			fmt.Fprintf(c.out, "  %s %s: %s\n", x.Name, displayName(i, c.cisco), x.Items[i])
		}
	}
	if len(s.Events) > 0 {
		fmt.Fprintln(c.out, "\nLast events:")
		for _, e := range s.Events[max(0, len(s.Events)-8):] {
			fmt.Fprintf(c.out, "  %s  %s %s", e.Time.Local().Format(time.DateTime), e.What, strings.Join(e.Items, ", "))
			if e.Detail != "" {
				fmt.Fprintf(c.out, ": %s", e.Detail)
			}
			fmt.Fprintln(c.out)
		}
	}
	return nil
}

// cfgSyncNote warns an operator who enters configuration mode on the router whose
// changes are not copied. text is the running configuration.
func (c *cliCtx) cfgSyncNote(text string) {
	if !strings.Contains(text, "\n config sync interface ") {
		return
	}
	var s CfgSyncStatus
	if c.get("/api/redundancy/config-sync", &s) != nil || s.IsSource || s.State == "incomplete" {
		return
	}
	fmt.Fprintln(c.out, "% Warning: this router is not the source of the synchronised configuration. Changes to")
	fmt.Fprintln(c.out, "% synchronised sections are not copied to the peer (\"show redundancy config-sync\").")
}
