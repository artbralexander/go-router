package main

// Address list commands (addrlist.go): show address-list [NAME], show address-list lookup
// ADDRESS, address-list refresh [NAME] [force].

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func addrListShowNode() *cliNode {
	look := func(c *cliCtx, a []string) error { return c.showAddressListLookup(a[0]) }
	return kw("address-list", "Address lists fetched from URLs",
		kw("lookup", "Which lists hold an address",
			param("A.B.C.D", "Address").do(look), param("X:X::X", "Address").do(look)),
		param("WORD", "Address list name").do(func(c *cliCtx, a []string) error { return c.showAddressList(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showAddressLists() })
}

func addrListExecNode() *cliNode {
	run := func(c *cliCtx, name string, force bool) error {
		var res map[string]int
		v := url.Values{"name": {name}}
		if force {
			v.Set("force", "true")
		}
		if err := c.postJSON("/api/address-lists/refresh?"+v.Encode(), "", &res); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "Fetching %d list%s; see \"show address-list\".\n", res["fetching"], map[bool]string{true: "", false: "s"}[res["fetching"] == 1])
		return nil
	}
	return kw("address-list", "Address lists fetched from URLs",
		kw("refresh", "Fetch now",
			param("WORD", "Address list name",
				kw("force", "Fetch the whole list and use it however small it is").do(func(c *cliCtx, a []string) error { return run(c, a[0], true) }),
			).do(func(c *cliCtx, a []string) error { return run(c, a[0], false) }),
		).do(func(c *cliCtx, _ []string) error { return run(c, "", false) }))
}

func (c *cliCtx) showAddressLists() error {
	var ls []AddressListStatus
	if err := c.get("/api/address-lists", &ls); err != nil {
		return err
	}
	if len(ls) == 0 {
		fmt.Fprintln(c.out, "No address lists are configured.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tState\tEntries\tIPv4 ranges\tIPv6 ranges\tLast success\tNext fetch\tObject groups")
	for _, l := range ls {
		next := "-"
		if l.State != "no url" {
			next = "in " + (time.Duration(l.NextIn) * time.Second).String()
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n", l.Name, l.State, l.Entries, l.Ranges4, l.Ranges6, listTime(l.LastOK), next,
			orStr(strings.Join(l.Groups, ", "), "-"))
	}
	return w.Flush()
}

// listTime prints an API time in the local zone.
func listTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// showListStatus prints what every list fetched from a URL has.
func (c *cliCtx) showListStatus(l ListStatus) {
	p := func(f string, a ...any) { fmt.Fprintf(c.out, "  "+f+"\n", a...) }
	p("URL: %s", orStr(l.URL, "none"))
	p("State: %s", l.State)
	if l.From != "" {
		p("List in use: %d entries (%d bytes) from the %s, last changed %s", l.Entries, l.Bytes, l.From, listTime(l.LastChange))
	}
	if l.Skipped > 0 {
		p("Lines that are no entries: %d, first %q", l.Skipped, l.BadLine)
	}
	for _, w := range l.Warnings {
		p("Warning: %s", w)
	}
	if l.State != "no url" {
		p("Last success %s, last try %s, next fetch in %s", listTime(l.LastOK), listTime(l.LastTry), time.Duration(l.NextIn)*time.Second)
	}
	p("Fetches: %d successful, %d failed or refused", l.Fetches, l.Failures)
	if l.Error != "" {
		p("Last error: %s", l.Error)
	}
}

func (c *cliCtx) showAddressList(name string) error {
	var ls []AddressListStatus
	if err := c.get("/api/address-lists", &ls); err != nil {
		return err
	}
	for _, l := range ls {
		if l.Name != name {
			continue
		}
		fmt.Fprintf(c.out, "Address list %s\n", l.Name)
		if l.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", l.Description)
		}
		c.showListStatus(l.ListStatus)
		fmt.Fprintf(c.out, "  Merged: %d IPv4 ranges (%d addresses), %d IPv6 ranges\n", l.Ranges4, l.Addresses4, l.Ranges6)
		fmt.Fprintf(c.out, "  Object groups: %s\n", orStr(strings.Join(l.Groups, ", "), "none"))
		return nil
	}
	return fmt.Errorf("address-list %s is not configured", name)
}

func (c *cliCtx) showAddressListLookup(addr string) error {
	var ms []AddressListMatch
	if err := c.get("/api/address-lists/lookup?address="+url.QueryEscape(addr), &ms); err != nil {
		return err
	}
	if len(ms) == 0 {
		fmt.Fprintf(c.out, "%s is in no address list.\n", addr)
	}
	for _, m := range ms {
		fmt.Fprintf(c.out, "%s is in address list %s (%s)\n", addr, m.List, m.Range)
	}
	return nil
}

// addrListShowSuffix adds a list's state to its line in "show object-group".
func addrListShowSuffix(e ObjEntry) string {
	if e.List == "" {
		return ""
	}
	s := addrLists.get(e.List)
	st := addrListEngine.status(e.List)
	switch {
	case s == nil:
		return " (never loaded: matches nothing)"
	case st.Error != "":
		return fmt.Sprintf(" (%d ranges; last fetch failed: %s)", s.len(), st.Error)
	}
	return fmt.Sprintf(" (%d ranges; last success %s)", s.len(), listTime(st.LastOK))
}

func (g *ogNetwork) listRanges() int {
	n := 0
	for _, l := range g.Lists {
		n += addrLists.get(l).len()
	}
	return n
}
