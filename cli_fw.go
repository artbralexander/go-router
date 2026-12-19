package main

// Firewall show and clear commands: object groups, access lists, zones, explain.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// objectGroupShowNode is "show object-group [NAME]".
func objectGroupShowNode() *cliNode {
	return kw("object-group", "Object groups",
		param("WORD", "Object group name").do(func(c *cliCtx, a []string) error { return c.showObjectGroups(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showObjectGroups("") })
}

func (c *cliCtx) showObjectGroups(name string) error {
	var gs []ObjectGroupView
	if err := c.get("/api/object-groups", &gs); err != nil {
		return err
	}
	found := false
	for _, g := range gs {
		if name != "" && g.Name != name {
			continue
		}
		found = true
		title := map[string]string{"network": "Network", "service": "Service", "mac": "MAC", "interface": "Interface", "dynamic": "Dynamic"}[g.Type]
		fmt.Fprintf(c.out, "%s object group %s\n", title, g.Name)
		if g.Description != "" {
			fmt.Fprintf(c.out, " Description %s\n", g.Description)
		}
		for _, e := range g.Entries {
			fmt.Fprintf(c.out, " %s\n", e)
		}
		if g.Type == "dynamic" {
			if err := c.showDynMembers(g.Name); err != nil {
				return err
			}
			continue
		}
		fmt.Fprintf(c.out, " %d member%s after expansion\n\n", g.Members, map[bool]string{true: "", false: "s"}[g.Members == 1])
	}
	if !found && name != "" {
		return fmt.Errorf("object-group %s is not configured", strings.TrimSpace(name))
	}
	return nil
}

// aclShowNode is "show access-lists [NAME]" (and, with family, "show ip
// access-lists" / "show ipv6 access-list").
func aclShowNode(word, family string) *cliNode {
	return kw(word, "List access lists",
		param("WORD", "Access list name").do(func(c *cliCtx, a []string) error { return c.showACLs(family, a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showACLs(family, "") })
}

func (c *cliCtx) showACLs(family, name string) error {
	var ls []ACLView
	if err := c.get("/api/firewall/access-lists", &ls); err != nil {
		return err
	}
	found := false
	for _, l := range ls {
		if name != "" && l.Name != name || family == "ipv6" && l.Type != "ipv6" || family == "ip" && l.Type == "ipv6" {
			continue
		}
		found = true
		title := map[string]string{"standard": "Standard IP access list", "extended": "Extended IP access list", "ipv6": "IPv6 access list", "mac": "Extended MAC access list"}[l.Type]
		fmt.Fprintf(c.out, "%s %s\n", title, l.Name)
		for _, e := range l.Entries {
			var tail []string
			if !e.Remark && !e.Inactive && (e.Packets > 0 || e.Bytes > 0) {
				tail = append(tail, fmt.Sprintf("%d match%s, %d bytes", e.Packets, map[bool]string{true: "", false: "es"}[e.Packets == 1], e.Bytes))
			}
			if e.TimeOff {
				tail = append(tail, "time-range inactive")
			}
			if e.Note != "" {
				tail = append(tail, e.Note)
			}
			t := ""
			if len(tail) > 0 {
				t = " (" + strings.Join(tail, ", ") + ")"
			}
			if l.Type == "ipv6" {
				fmt.Fprintf(c.out, "    %s%s sequence %d\n", e.Text, t, e.Seq)
			} else {
				fmt.Fprintf(c.out, "    %d %s%s\n", e.Seq, e.Text, t)
			}
		}
		if len(l.Bindings) > 0 {
			fmt.Fprintf(c.out, "    applied to: %s\n", strings.Join(l.Bindings, ", "))
		} else {
			fmt.Fprintf(c.out, "    not applied to an interface (no counters)\n")
		}
	}
	if !found && name != "" {
		return fmt.Errorf("access list %s is not configured", name)
	}
	return nil
}

// zoneShowNodes are "show zone security [NAME]", "show zone-pair security [NAME]"
// and "show policy-map type inspect zone-pair [NAME]".
func zoneShowNodes() []*cliNode {
	return []*cliNode{
		kw("zone", "Zone information", kw("security", "Security zones",
			param("WORD", "Zone name").do(func(c *cliCtx, a []string) error { return c.showZones(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showZones("") })),
		kw("zone-pair", "Zone pairs", kw("security", "Zone-pair security",
			param("WORD", "Zone-pair name").do(func(c *cliCtx, a []string) error { return c.showZonePairs(a[0], false) }),
		).do(func(c *cliCtx, _ []string) error { return c.showZonePairs("", false) })),
		kw("policy-map", "Show policy maps", kw("type", "Type of policy map", kw("inspect", "Inspect policy maps",
			kw("zone-pair", "Zone-pair counters",
				param("WORD", "Zone-pair name").do(func(c *cliCtx, a []string) error { return c.showZonePairs(a[0], true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showZonePairs("", true) })))),
	}
}

func (c *cliCtx) showZones(name string) error {
	var v zoneViews
	if err := c.get("/api/firewall/zones", &v); err != nil {
		return err
	}
	found := false
	for _, z := range v.Zones {
		if name != "" && z.Name != name {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "zone %s\n", z.Name)
		if z.Description != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", z.Description)
		}
		if len(z.Members) == 0 {
			fmt.Fprintf(c.out, "  Member Interfaces: none\n")
		} else {
			fmt.Fprintf(c.out, "  Member Interfaces:\n")
			for _, m := range z.Members {
				fmt.Fprintf(c.out, "    %s\n", m)
			}
		}
	}
	if name == "" || name == "self" {
		found = true
		fmt.Fprintf(c.out, "zone self\n  Description: System defined zone\n")
	}
	if !found {
		return fmt.Errorf("zone %s is not configured", name)
	}
	return nil
}

func (c *cliCtx) showZonePairs(name string, counters bool) error {
	var v zoneViews
	if err := c.get("/api/firewall/zones", &v); err != nil {
		return err
	}
	found := false
	for _, p := range v.Pairs {
		if name != "" && p.Name != name {
			continue
		}
		found = true
		if !counters {
			fmt.Fprintf(c.out, "Zone-pair name %s\n    Source-Zone %s  Destination-Zone %s\n", p.Name, p.Source, p.Destination)
			if p.Policy != "" {
				fmt.Fprintf(c.out, "    service-policy %s\n", p.Policy)
			} else {
				fmt.Fprintf(c.out, "    service-policy not configured (everything is dropped)\n")
			}
			continue
		}
		fmt.Fprintf(c.out, "policy exists on zp %s\n  Zone-pair: %s\n\n  Service-policy inspect : %s\n", p.Name, p.Name, orDash(p.Policy))
		for _, cl := range p.Classes {
			fmt.Fprintf(c.out, "\n    Class-map: %s", cl.Class)
			if cl.Match != "" {
				fmt.Fprintf(c.out, " (%s)", cl.Match)
			}
			fmt.Fprintf(c.out, "\n      %s\n      %d packets, %d bytes\n", cl.Action, cl.Packets, cl.Bytes)
			if cl.Policed.Packets > 0 {
				fmt.Fprintf(c.out, "      Police: %d packets, %d bytes dropped\n", cl.Policed.Packets, cl.Policed.Bytes)
			}
			if cl.Limit > 0 {
				fmt.Fprintf(c.out, "      Maximum sessions %d: %d new sessions dropped\n", cl.Limit, cl.Limited.Packets)
			}
		}
		fmt.Fprintln(c.out)
	}
	if !found && name != "" {
		return fmt.Errorf("zone-pair %s is not configured", name)
	}
	return nil
}

// clearACLNodes are "clear access-list counters [NAME]", "clear ipv6 access-list
// [NAME]" and "clear zone-pair [NAME] counter".
func clearACLNodes() []*cliNode {
	clr := func(what string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			name := ""
			if len(a) > 0 {
				name = a[0]
			}
			return c.post("/api/firewall/counters/clear?what=" + what + "&name=" + url.QueryEscape(name))
		}
	}
	return []*cliNode{
		kw("access-list", "Clear access list statistical information", kw("counters", "Clear access list counters",
			param("WORD", "Access list name").do(clr("access-list"))).do(clr("access-list"))),
		kw("zone-pair", "Clear zone-pair counters",
			kw("counter", "Inspect policy counters").do(clr("zone-pair")),
			param("WORD", "Zone-pair name", kw("counter", "Inspect policy counters").do(clr("zone-pair")))),
	}
}

// clearIPv6ACLNode is "clear ipv6 access-list [NAME]".
func clearIPv6ACLNode() *cliNode {
	f := func(c *cliCtx, a []string) error {
		name := ""
		if len(a) > 0 {
			name = a[0]
		}
		return c.post("/api/firewall/counters/clear?what=ipv6-access-list&name=" + url.QueryEscape(name))
	}
	return kw("access-list", "Clear IPv6 access list counters", param("WORD", "Access list name").do(f)).do(f)
}

// fwExplainNode is "show firewall explain [vrf NAME] in IF|self [out IF|self]
// PROTO SRC [SPORT] DST [DPORT] [state S] [flags F,F] [icmp-type N [icmp-code N]]".
func fwExplainNode() *cliNode {
	return kw("explain", "Trace a packet through the firewall",
		param("LINE", "in IF|self [out IF|self] tcp|udp|icmp|PROTO SRC [SPORT] DST [DPORT] [state new|established|related|invalid] [flags syn,ack] [icmp-type N] [icmp-code N] [ext-header hbh,routing,dest-option] [routing-type N] [over-limit] [vrf NAME]").
			do(func(c *cliCtx, a []string) error { return c.showExplain(a[0]) }))
}

// explainQuery turns the command's words into the API query.
func explainQuery(line string) (url.Values, error) {
	q := url.Values{}
	f := strings.Fields(line)
	var pos []string
	for i := 0; i < len(f); i++ {
		switch f[i] {
		case "over-limit":
			q.Set("over-limit", "1")
		case "in", "out", "vrf", "state", "flags", "icmp-type", "icmp-code", "ext-header", "routing-type":
			if i+1 >= len(f) {
				return nil, fmt.Errorf("%s needs a value", f[i])
			}
			q.Set(f[i], f[i+1])
			i++
		default:
			pos = append(pos, f[i])
		}
	}
	if q.Get("in") == "" {
		return nil, fmt.Errorf("in IF|self is required")
	}
	if len(pos) < 3 {
		return nil, fmt.Errorf("need PROTOCOL SOURCE [PORT] DESTINATION [PORT]")
	}
	q.Set("proto", pos[0])
	q.Set("src", pos[1])
	rest := pos[2:]
	if len(rest) > 0 {
		if _, err := strconv.Atoi(rest[0]); err == nil {
			q.Set("sport", rest[0])
			rest = rest[1:]
		}
	}
	if len(rest) == 0 {
		return nil, fmt.Errorf("destination address missing")
	}
	q.Set("dst", rest[0])
	if len(rest) > 1 {
		q.Set("dport", rest[1])
	}
	if len(rest) > 2 {
		return nil, fmt.Errorf("unexpected %q", rest[2])
	}
	return q, nil
}

func (c *cliCtx) showExplain(line string) error {
	q, err := explainQuery(line)
	if err != nil {
		return err
	}
	var x FWExplain
	if err := c.get("/api/firewall/explain?"+q.Encode(), &x); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Packet: %s\n", x.Packet)
	for _, n := range x.Notes {
		fmt.Fprintf(c.out, "Note: %s\n", n)
	}
	t := c.tab()
	fmt.Fprintln(t, "Stage\tVerdict\tRule")
	for _, s := range x.Steps {
		fmt.Fprintf(t, "%s\t%s\t%s\n", s.Stage, s.Verdict, s.Rule)
	}
	t.Flush()
	fmt.Fprintf(c.out, "Result: %s\n", strings.ToUpper(x.Verdict))
	return nil
}

// fwShadowedNode is "show firewall shadowed".
func fwShadowedNode() *cliNode {
	return kw("shadowed", "Access-list entries and zone classes an earlier one covers").do(func(c *cliCtx, _ []string) error {
		var s []FWShadow
		if err := c.get("/api/firewall/shadowed", &s); err != nil {
			return err
		}
		if len(s) == 0 {
			fmt.Fprintln(c.out, "No shadowed or redundant rules")
			return nil
		}
		for _, x := range s {
			fmt.Fprintf(c.out, "%s: %s\n  %s\n  covered by: %s\n  %s\n", x.Where, strings.ToUpper(x.Kind[:1])+x.Kind[1:], x.Rule, x.By, x.Detail)
		}
		return nil
	})
}
