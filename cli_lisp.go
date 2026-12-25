package main

// "show lisp", "show ip lisp", "show ipv6 lisp", their "clear" forms and "lig".

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type lispShow struct {
	what     string // map-cache, database, statistics, "" for the settings
	family   string // "": both
	instance string // "": all
}

func lispShowWhat(sel func(a []string) lispShow) []*cliNode {
	run := func(what string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			s := sel(a)
			s.what = what
			return c.showLISP(s)
		}
	}
	return []*cliNode{
		kw("database", "Our EID prefixes and their locators").do(run("database")),
		kw("map-cache", "Mappings of other sites").do(run("map-cache")),
		kw("statistics", "Counters of the control messages").do(run("statistics")),
	}
}

func lispShowNode() *cliNode {
	fam := func(at int, name string) *cliNode {
		sel := func(a []string) lispShow {
			s := lispShow{family: name}
			if at == 1 && len(a) > 0 {
				s.instance = a[0]
			}
			return s
		}
		return kw(name, name+" EIDs", lispShowWhat(sel)...).do(func(c *cliCtx, a []string) error { return c.showLISP(sel(a)) })
	}
	site := param("WORD", "Name of the site").do(func(c *cliCtx, a []string) error { return c.showLISPSites(a[0], true) })
	return kw("lisp", "Locator/ID Separation Protocol",
		kw("instance-id", "One instance", param("<0-16777215>", "Instance ID", fam(1, "ipv4"), fam(1, "ipv6")).do(func(c *cliCtx, a []string) error {
			return c.showLISP(lispShow{instance: a[0]})
		})),
		kw("service", "One address family of every instance", fam(0, "ipv4"), fam(0, "ipv6")),
		kw("site", "Sites of the map server and what they registered",
			kw("detail", "With the locators").do(func(c *cliCtx, _ []string) error { return c.showLISPSites("", true) }), site).
			do(func(c *cliCtx, _ []string) error { return c.showLISPSites("", false) }),
		kw("statistics", "Counters of the control messages").do(func(c *cliCtx, _ []string) error { return c.showLISP(lispShow{what: "statistics"}) }),
	).do(func(c *cliCtx, _ []string) error { return c.showLISP(lispShow{}) })
}

// lispIPShowNode is "show ip lisp" and "show ipv6 lisp".
func lispIPShowNode(family string) *cliNode {
	nodes := lispShowWhat(func([]string) lispShow { return lispShow{family: family} })
	for _, n := range nodes {
		if n.word == "statistics" {
			continue
		}
		n.children = append(n.children, kw("instance-id", "One instance", param("<0-16777215>", "Instance ID").do(func(c *cliCtx, a []string) error {
			return c.showLISP(lispShow{what: n.word, family: family, instance: a[0]})
		})))
	}
	return kw("lisp", "Locator/ID Separation Protocol", nodes...).do(func(c *cliCtx, _ []string) error { return c.showLISP(lispShow{family: family}) })
}

func lispClearCacheNode(family string) *cliNode {
	clear := func(c *cliCtx, a []string) error {
		q := url.Values{"family": {family}, "instance": {"0"}}
		if len(a) > 0 {
			q.Set("instance", a[0])
		}
		return c.clearLISP("/api/lisp/map-cache/clear", q, "map-cache entries")
	}
	return kw("lisp", "Locator/ID Separation Protocol", kw("map-cache", "Forget the learned mappings",
		kw("instance-id", "Of another instance than 0", param("<0-16777215>", "Instance ID").do(clear)),
	).do(clear))
}

func lispClearNode() *cliNode {
	return kw("lisp", "Locator/ID Separation Protocol",
		kw("map-cache", "Forget the learned mappings of every instance").do(func(c *cliCtx, _ []string) error {
			return c.clearLISP("/api/lisp/map-cache/clear", nil, "map-cache entries")
		}),
		kw("site", "Forget registrations",
			kw("*", "Of every site").do(func(c *cliCtx, _ []string) error { return c.clearLISP("/api/lisp/sites/clear", nil, "registrations") }),
			param("WORD", "Of one site").do(func(c *cliCtx, a []string) error {
				return c.clearLISP("/api/lisp/sites/clear", url.Values{"site": {a[0]}}, "registrations")
			})))
}

func (c *cliCtx) clearLISP(path string, q url.Values, what string) error {
	var r ctClearResult
	if err := c.natPost(withQuery(path, q), &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d %s cleared\n", r.Deleted, what)
	return nil
}

// ligNode is "lig", which asks the mapping system about an EID.
func ligNode() *cliNode {
	run := func(c *cliCtx, a []string) error {
		q := url.Values{}
		t := append(parseCanonWords(c.line), "", "")
		for i := 1; t[i] != ""; i++ {
			switch t[i] {
			case "self":
				q.Set("self", "1")
			case "ipv4", "ipv6":
				q.Set("family", t[i])
			case "instance-id":
				i++
				q.Set("instance", t[i])
			case "to":
				i++
				q.Set("resolver", t[i])
			default:
				q.Set("eid", t[i])
			}
		}
		return c.lig(q)
	}
	to := func() *cliNode {
		return kw("to", "Ask this map resolver", param("A.B.C.D", "Locator").do(run), param("X:X::X", "Locator").do(run))
	}
	tail := func() []*cliNode {
		return []*cliNode{kw("instance-id", "Instance the EID is in (default 0)", param("<0-16777215>", "Instance ID", to()).do(run)), to()}
	}
	return kw("lig", "Ask the LISP mapping system where an EID is",
		param("A.B.C.D", "IPv4 EID", tail()...).do(run), param("X:X::X", "IPv6 EID", tail()...).do(run),
		kw("self", "Ask about our own prefix",
			kw("ipv4", "IPv4 EIDs", tail()...).do(run), kw("ipv6", "IPv6 EIDs", tail()...).do(run)))
}

// parseCanonWords spells the words of a lig command out.
func parseCanonWords(line string) []string {
	if _, canon, _, err := parseCanon(&cliNode{children: []*cliNode{ligNode()}}, line, false); err == nil {
		return canon
	}
	return strings.Fields(line)
}

func (c *cliCtx) lig(q url.Values) error {
	var r LISPLigResult
	if err := c.natPost(withQuery("/api/lisp/lig", q), &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Mapping information for EID %s from %s with RTT %.0f msecs\n", r.EID, r.From, r.RTT)
	c.printLISPEntry(r.Answer)
	return nil
}

// lispWhen is a time to come, as IOS prints it.
func lispWhen(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return fmtAge(now, t)
}

func (c *cliCtx) printLISPEntry(e LISPCacheEntry) {
	now := c.now()
	via := e.Via
	if e.Via == "static" && e.Action == "send-map-request" {
		via = "static-send-map-request"
	} else if e.Via == "map-reply" {
		via += ", complete"
	}
	fmt.Fprintf(c.out, "%s, uptime: %s, expires: %s, via %s\n", e.Prefix, fmtAge(e.Created, now), lispWhen(now, e.Expires), via)
	if e.Action != "" {
		fmt.Fprintf(c.out, "  Negative cache entry, action: %s\n", e.Action)
		return
	}
	c.printLISPLocators(e.Locators, "  ", true)
	if e.Packets > 0 {
		fmt.Fprintf(c.out, "  Encapsulated: %d packets, %d bytes\n", e.Packets, e.Bytes)
	}
}

func (c *cliCtx) printLISPLocators(ls []LISPLocatorStatus, in string, age bool) {
	w := 15
	for _, l := range ls {
		w = max(w, len(l.Address))
	}
	if age {
		fmt.Fprintf(c.out, "%s%-*s  Uptime    State      Pri/Wgt\n", in, w, "Locator")
	} else {
		fmt.Fprintf(c.out, "%s%-*s  Pri/Wgt  Source      State\n", in, w, "Locator")
	}
	for _, l := range ls {
		prio := fmt.Sprintf("%3d/%-3d", l.Priority, l.Weight)
		if age {
			fmt.Fprintf(c.out, "%s%-*s  %-8s  %-10s %s", in, w, l.Address, fmtAge(l.Since, c.now()), l.State, prio)
			if l.RTT > 0 {
				fmt.Fprintf(c.out, "  rtt %.1fms", l.RTT)
			}
			fmt.Fprintln(c.out)
			continue
		}
		src, state := "site-other", l.State
		if l.Local {
			src, state = "site-self", l.State+", reachable"
			if l.State != "up" {
				state = l.State
			}
		}
		fmt.Fprintf(c.out, "%s%-*s  %s  %-10s  %s\n", in, w, l.Address, prio, src, state)
	}
}

func lispTableText(t string) string {
	switch t {
	case "":
		return "no EID-table"
	case lispDefaultTable:
		return "EID-table default"
	}
	return "EID-table vrf " + t
}

var lispFamText = map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}

func (s lispShow) wants(family string, iid uint32) bool {
	return (s.family == "" || s.family == family) && (s.instance == "" || s.instance == strconv.Itoa(int(iid)))
}

func (c *cliCtx) showLISP(s lispShow) error {
	var st LISPStatus
	if err := c.get("/api/lisp", &st); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "LISP is not running")
		return nil
	}
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	switch s.what {
	case "map-cache":
		var ts []LISPCacheTable
		if err := c.get("/api/lisp/map-cache", &ts); err != nil {
			return err
		}
		for _, t := range ts {
			if !s.wants(t.Family, t.Instance) {
				continue
			}
			w("LISP %s Mapping Cache for %s (IID %d), %d entries\n", lispFamText[t.Family], lispTableText(t.Table), t.Instance, len(t.Entries))
			for _, e := range t.Entries {
				c.printLISPEntry(e)
			}
			w("")
		}
	case "database":
		for _, i := range st.Instances {
			if !s.wants(i.Family, i.Instance) || !i.ETR && len(i.Database) == 0 {
				continue
			}
			w("LISP ETR %s Mapping Database for %s (IID %d), %d entries\n", lispFamText[i.Family], lispTableText(i.Table), i.Instance, len(i.Database))
			for _, d := range i.Database {
				if d.LocatorSet != "" {
					w("%s, locator-set %s", d.Prefix, d.LocatorSet)
				} else {
					w("%s", d.Prefix)
				}
				if len(d.Locators) == 0 {
					w("  No locator has an address: the prefix is not registered")
					continue
				}
				c.printLISPLocators(d.Locators, "  ", false)
			}
			w("")
		}
	case "statistics":
		c.printLISPStats(st)
	default:
		c.printLISP(st, s)
	}
	return nil
}

func (c *cliCtx) printLISP(st LISPStatus, s lispShow) {
	w := func(f string, a ...any) { fmt.Fprintf(c.out, f+"\n", a...) }
	onOff := func(on bool) string {
		if on {
			return "enabled"
		}
		return "disabled"
	}
	table := "default"
	if st.LocatorVRF != "" {
		table = "vrf " + st.LocatorVRF
	}
	w("Locator table: %s; control socket: %s", table, st.Listening)
	w("xTR-ID: %s", st.XTRID)
	w("RLOC probing: %s", onOff(st.Probing))
	f := st.Forwarding
	switch {
	case f.State == "ebpf" && f.Problem == "":
		w("Forwarding: kernel (eBPF, VXLAN-GPE device %s)", lispEncapDev)
	case f.Problem != "":
		w("Forwarding: %s: %s", f.State, f.Problem)
	default:
		w("Forwarding: off (no instance has an eid-table and a role)")
	}
	for _, i := range f.Interfaces {
		if s.instance == "" || s.instance == strconv.Itoa(int(i.Instance)) {
			w("  %s: %s, MTU %d; encapsulated %d packets, %d bytes; decapsulated %d packets, %d bytes", i.Name, lispTableText(i.Table), i.MTU,
				i.OutPackets, i.OutBytes, i.InPackets, i.InBytes)
		}
	}
	for _, i := range f.Idle {
		if s.wants(i.Family, i.Instance) {
			w("  IID %d %s: not forwarded: %s", i.Instance, lispFamText[i.Family], i.Reason)
		}
	}
	for _, i := range st.Instances {
		if !s.wants(i.Family, i.Instance) {
			continue
		}
		w("\nInstance ID %d, %s, %s", i.Instance, lispFamText[i.Family], lispTableText(i.Table))
		w("  Ingress Tunnel Router (ITR):   %s", onOff(i.ITR))
		w("  Egress Tunnel Router (ETR):    %s", onOff(i.ETR))
		p := onOff(len(i.PITR) > 0)
		if len(i.PITR) > 0 {
			p += " RLOCs: " + strings.Join(i.PITR, ", ")
		}
		w("  Proxy-ITR Router (PITR):       %s", p)
		w("  Proxy-ETR Router (PETR):       %s", onOff(i.PETR))
		w("  Map Server (MS):               %s", onOff(i.MapServer))
		w("  Map Resolver (MR):             %s", onOff(i.MapResolver))
		w("  ITR Map-Resolver(s):           %s", orStr(strings.Join(i.Resolvers, ", "), "none"))
		for n, m := range i.Servers {
			head := "ETR Map-Server(s):"
			if n > 0 {
				head = ""
			}
			line := m.Address + ", " + m.State
			if !m.LastAck.IsZero() {
				line += ", last acknowledged " + fmtAge(m.LastAck, c.now()) + " ago"
			}
			if m.ProxyReply {
				line += ", proxy-reply"
			}
			w("  %-30s %s", head, line)
		}
		for _, p := range i.UsePETR {
			w("  Use Proxy-ETR:                 %s", p.Address)
		}
		w("  Database: %d prefixes; map cache: %d of %d entries", len(i.Database), i.Entries, i.Limit)
	}
	if len(st.Locators) > 0 {
		w("\nProbed locators:")
		for _, l := range st.Locators {
			rtt := ""
			if l.RTT > 0 {
				rtt = fmt.Sprintf(", rtt %.1f ms", l.RTT)
			}
			w("  %s %s for %s%s", l.Address, l.State, fmtAge(l.Since, c.now()), rtt)
		}
	}
}

func (c *cliCtx) printLISPStats(st LISPStatus) {
	x := st.Counters
	w := func(name string, in, out uint64) { fmt.Fprintf(c.out, "  %-42s %d/%d\n", name+" in/out:", in, out) }
	one := func(name string, n uint64) { fmt.Fprintf(c.out, "  %-42s %d\n", name+":", n) }
	fmt.Fprintln(c.out, "Control Packets:")
	w("Map-Requests", x.RequestsIn, x.RequestsOut)
	one("Encapsulated Map-Requests in", x.EncapIn)
	one("Map-Requests forwarded to ETRs", x.Forwarded)
	w("RLOC-probe Map-Requests", x.ProbesIn, x.ProbesOut)
	w("Solicit-Map-Requests (SMR)", x.SMRIn, x.SMROut)
	w("Map-Reply records", x.RepliesIn, x.RepliesOut)
	w("Map-Registers", x.RegistersIn, x.RegistersOut)
	w("Map-Notifies", x.NotifiesIn, x.NotifiesOut)
	fmt.Fprintln(c.out, "Errors:")
	one("Malformed messages", x.Malformed)
	one("Replies without a request of ours", x.UnknownNonce)
	one("Replies that do not cover the EID", x.BadReplies)
	one("Requests without an answer", x.NoAnswer)
	one("Requests for EIDs that are not ours", x.NotOurs)
	one("Authentication failures", x.AuthFailures)
	one("Registrations seen twice (replays)", x.Replays)
	one("Registrations of prefixes not allowed", x.Refused)
	one("Dropped by rate limits", x.RateLimited)
	one("Map cache full", x.CacheFull)
	one("Requests waiting now", uint64(st.Pending))
}

func (c *cliCtx) showLISPSites(name string, detail bool) error {
	var st LISPStatus
	if err := c.get("/api/lisp", &st); err != nil {
		return err
	}
	var sites []LISPSiteStatus
	if err := c.get("/api/lisp/sites", &sites); err != nil {
		return err
	}
	if !st.Enabled {
		fmt.Fprintln(c.out, "LISP is not running")
		return nil
	}
	now := c.now()
	if !detail {
		fmt.Fprintln(c.out, "LISP Site Registration Information")
		const f = "%-16s %-10s %-4s %-22s %-9s %s\n"
		fmt.Fprintf(c.out, "\n"+f, "Site Name", "Last", "Up", "Who Last", "Inst", "EID Prefix")
		fmt.Fprintf(c.out, f, "", "Register", "", "Registered", "ID", "")
	}
	found := false
	for _, s := range sites {
		if name != "" && s.Name != name {
			continue
		}
		found = true
		if detail {
			fmt.Fprintf(c.out, "Site name: %s\n", s.Name)
			if s.Description != "" {
				fmt.Fprintf(c.out, "Description: %s\n", s.Description)
			}
		}
		for _, r := range s.Records {
			if !detail {
				last, up, who := "never", "no", "--"
				if n := len(r.Registrations); n > 0 {
					g := r.Registrations[0]
					for _, x := range r.Registrations {
						if x.Last.After(g.Last) {
							g = x
						}
					}
					last, up, who = fmtAge(g.Last, now), "yes", g.ETR
				}
				fmt.Fprintf(c.out, "%-16s %-10s %-4s %-22s %-9d %s\n", s.Name, last, up, who, r.Instance, r.Prefix)
				continue
			}
			kind := "configured"
			if r.MoreSpecifics {
				kind = "configured, accepts more specifics"
			} else if !r.Configured {
				kind = "more specific, registered"
			}
			fmt.Fprintf(c.out, "\n  EID-prefix: %s instance-id %d (%s)\n", r.Prefix, r.Instance, kind)
			if len(r.Registrations) == 0 {
				fmt.Fprintln(c.out, "    Not registered")
			}
			for _, g := range r.Registrations {
				proxy := "no"
				if g.ProxyReply {
					proxy = "yes"
				}
				fmt.Fprintf(c.out, "    ETR %s, registered %s ago, last %s ago, expires in %s, TTL %d min, proxy-reply %s, %s\n", g.ETR, fmtAge(g.Since, now), fmtAge(g.Last, now),
					lispWhen(now, g.Expires), g.TTL, proxy, g.Algorithm)
				if g.XTRID != "" {
					fmt.Fprintf(c.out, "      xTR-ID %s\n", g.XTRID)
				}
				c.printLISPLocators(g.Locators, "      ", false)
			}
		}
		if detail {
			fmt.Fprintln(c.out)
		}
	}
	if name != "" && !found {
		return fmt.Errorf("no site %s is configured", name)
	}
	return nil
}
