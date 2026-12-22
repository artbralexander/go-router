package main

// DNS blocklist commands (dns_block.go): show ip dns blocklist [NAME | lookup NAME | top [N]],
// show ip dns filter [NAME], dns blocklist refresh|pause|resume, clear dns blocklist.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func dnsBlockShowNodes() []*cliNode {
	return []*cliNode{
		kw("blocklist", "DNS blocklists: state, entries and queries blocked",
			kw("lookup", "Which lists hold a name, and what each filter does with it",
				param("WORD", "Name").do(func(c *cliCtx, a []string) error { return c.showDNSBlockLookup(a[0]) })),
			kw("top", "The names blocked most often",
				param("<1-4096>", "Number of names (default 20)").do(func(c *cliCtx, a []string) error { return c.showDNSBlockTop(atoi(a[0])) }),
			).do(func(c *cliCtx, _ []string) error { return c.showDNSBlockTop(20) }),
			param("WORD", "List name").do(func(c *cliCtx, a []string) error { return c.showDNSBlocklist(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showDNSBlocklists() }),
		kw("filter", "DNS filters: clients, lists and counters",
			param("WORD", "Filter name").do(func(c *cliCtx, a []string) error { return c.showDNSFilters(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showDNSFilters("") }),
	}
}

func dnsBlockClearNode() *cliNode {
	return kw("blocklist", "Zero the counters of the blocklists and filters").do(func(c *cliCtx, _ []string) error {
		return c.postShow("/api/dns/blocklists/clear", func(map[string]int) { fmt.Fprintln(c.out, "Blocklist counters cleared.") })
	})
}

func dnsBlockExecNode() *cliNode {
	refresh := func(c *cliCtx, name string, force bool) error {
		return c.postShow("/api/dns/blocklists/refresh?"+url.Values{"name": {name}, "force": {strconv.FormatBool(force)}}.Encode(), func(v map[string]int) {
			fmt.Fprintf(c.out, "Fetching %d list%s; see \"show ip dns blocklist\".\n", v["fetching"], map[bool]string{true: "", false: "s"}[v["fetching"] == 1])
		})
	}
	pause := func(c *cliCtx, filter string, minutes int) error {
		return c.postShow("/api/dns/blocklists/pause?"+url.Values{"filter": {filter}, "minutes": {strconv.Itoa(minutes)}}.Encode(), func(map[string]int) {
			what := "Every filter"
			if filter != "" {
				what = "Filter " + filter
			}
			if minutes == 0 {
				fmt.Fprintf(c.out, "%s blocks again.\n", what)
			} else {
				fmt.Fprintf(c.out, "%s lets every name through for %d minutes.\n", what, minutes)
			}
		})
	}
	return kw("dns", "DNS forwarder",
		kw("blocklist", "DNS blocklists",
			kw("refresh", "Fetch now",
				param("WORD", "List name",
					kw("force", "Fetch the whole list and use it however small it is").do(func(c *cliCtx, a []string) error { return refresh(c, a[0], true) }),
				).do(func(c *cliCtx, a []string) error { return refresh(c, a[0], false) }),
			).do(func(c *cliCtx, _ []string) error { return refresh(c, "", false) }),
			kw("pause", "Let every name through for a while; blocking comes back by itself",
				param(fmt.Sprintf("<1-%d>", blockMaxPause), "Minutes",
					kw("filter", "Only one filter", param("WORD", "Filter name").do(func(c *cliCtx, a []string) error { return pause(c, a[1], atoi(a[0])) })),
				).do(func(c *cliCtx, a []string) error { return pause(c, "", atoi(a[0])) })),
			kw("resume", "End a pause",
				kw("filter", "Only one filter", param("WORD", "Filter name").do(func(c *cliCtx, a []string) error { return pause(c, a[0], 0) })),
			).do(func(c *cliCtx, _ []string) error { return pause(c, "", 0) })))
}

func (c *cliCtx) dnsBlock(top int) (s DNSBlockStatus, err error) {
	err = c.get(fmt.Sprintf("/api/dns/blocklists?top=%d", top), &s)
	return s, err
}

func (c *cliCtx) showDNSBlocklists() error {
	s, err := c.dnsBlock(0)
	if err != nil {
		return err
	}
	if len(s.Lists) == 0 {
		fmt.Fprintln(c.out, "No DNS blocklists are configured.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tState\tFormat\tNames\tBlocked\tLast success\tNext fetch\tUsed by")
	for _, l := range s.Lists {
		ok, next := "-", "-"
		if l.URL != "" {
			ok, next = listTime(l.LastOK), "in "+(time.Duration(l.NextIn)*time.Second).String()
		}
		var use []string
		for _, f := range l.BlockIn {
			use = append(use, f)
		}
		for _, f := range l.AllowIn {
			use = append(use, f+" (allow)")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\n", l.Name, l.State, orStr(l.Format, "-"), l.Names, l.Blocked, ok, next, orStr(strings.Join(use, ", "), "-"))
	}
	w.Flush()
	c.dnsBlockPaused(s)
	return nil
}

func (c *cliCtx) dnsBlockPaused(s DNSBlockStatus) {
	for _, f := range s.Filters {
		if f.PausedFor > 0 {
			fmt.Fprintf(c.out, "%% Filter %s is paused: it blocks nothing for another %s\n", f.Name, time.Duration(f.PausedFor)*time.Second)
		}
	}
}

func (c *cliCtx) showDNSBlocklist(name string) error {
	s, err := c.dnsBlock(0)
	if err != nil {
		return err
	}
	for _, l := range s.Lists {
		if l.Name != name {
			continue
		}
		fmt.Fprintf(c.out, "DNS blocklist %s\n", l.Name)
		if l.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", l.Description)
		}
		if l.URL != "" {
			c.showListStatus(l.ListStatus)
			fmt.Fprintf(c.out, "  Format: %s\n", orStr(l.Format, "not known yet"))
		}
		fmt.Fprintf(c.out, "  Names in use: %d (%d from the configuration), exceptions: %d\n", l.Names, l.Configured, l.Exceptions)
		fmt.Fprintf(c.out, "  Queries blocked: %d\n", l.Blocked)
		fmt.Fprintf(c.out, "  Filters: block in %s; allow in %s\n", orStr(strings.Join(l.BlockIn, ", "), "none"), orStr(strings.Join(l.AllowIn, ", "), "none"))
		return nil
	}
	return fmt.Errorf("ip dns blocklist %s is not configured", name)
}

func (c *cliCtx) showDNSFilters(name string) error {
	s, err := c.dnsBlock(0)
	if err != nil {
		return err
	}
	found := false
	for _, f := range s.Filters {
		if name != "" && f.Name != name {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "DNS filter %s, order %d, for %s\n", f.Name, f.Order, f.For)
		if f.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", f.Description)
		}
		fmt.Fprintf(c.out, "  Block: %s; allow: %s\n", orStr(strings.Join(f.Block, ", "), "nothing"), orStr(strings.Join(f.Allow, ", "), "nothing"))
		fmt.Fprintf(c.out, "  Answer: %s, ttl %d\n", f.Answer, f.TTL)
		if f.RouterLookups {
			fmt.Fprintln(c.out, "  The router's own lookups are filtered")
		}
		if f.PausedFor > 0 {
			fmt.Fprintf(c.out, "  Paused: blocks nothing for another %s\n", time.Duration(f.PausedFor)*time.Second)
		}
		fmt.Fprintf(c.out, "  Queries: %d, blocked: %d, let through by an allow list: %d\n", f.Queries, f.Blocked, f.Allowed)
	}
	switch {
	case !found && name != "":
		return fmt.Errorf("ip dns filter %s is not configured", name)
	case !found:
		fmt.Fprintln(c.out, "No DNS filters are configured.")
	}
	return nil
}

func (c *cliCtx) showDNSBlockTop(n int) error {
	s, err := c.dnsBlock(n)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d queries blocked\n", s.Blocked)
	if len(s.Top) == 0 {
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Queries\tName")
	for _, t := range s.Top {
		fmt.Fprintf(w, "%d\t%s\n", t.Count, t.Name)
	}
	return w.Flush()
}

func (c *cliCtx) showDNSBlockLookup(name string) error {
	var r DNSBlockLookup
	if err := c.get("/api/dns/blocklists/lookup?name="+url.QueryEscape(name), &r); err != nil {
		return err
	}
	if r.Local {
		fmt.Fprintf(c.out, "%s is a local name: the forwarder answers it itself and never blocks it.\n", r.Name)
	}
	if len(r.Lists) == 0 {
		fmt.Fprintf(c.out, "%s is in no blocklist.\n", r.Name)
	}
	for _, l := range r.Lists {
		what := "is in list"
		if l.Exception {
			what = "is an exception in list"
		}
		fmt.Fprintf(c.out, "%s %s %s (entry %s)\n", r.Name, what, l.List, l.Entry)
	}
	for _, f := range r.Filters {
		line := "Filter " + f.Filter + ": " + f.Result
		switch f.Result {
		case "blocked":
			line += " by list " + f.List
		case "allowed":
			line += " by list " + f.Allow + " (entry " + f.AEntry + "), otherwise blocked by list " + f.List
		}
		if f.Paused {
			line += "; paused, blocks nothing now"
		}
		fmt.Fprintln(c.out, line)
	}
	fmt.Fprintln(c.out, "A name that is in no list is blocked all the same when it is an alias (CNAME) of one that is.")
	return nil
}
