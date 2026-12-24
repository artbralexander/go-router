package main

// "show ip nat translations|statistics", "show nat66 translations", "show
// conntrack" and the matching clear commands. The data comes from nat_api.go.

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ctFilterWords are the filter keywords of "show conntrack" and "clear conntrack",
// with the query parameter each sets ("" for a keyword without a value).
var ctFilterWords = []struct{ word, key, arg, help string }{
	{"ipv4", "family", "", "IPv4 connections"},
	{"ipv6", "family", "", "IPv6 connections"},
	{"protocol", "proto", "WORD", "Protocol: tcp, udp, icmp, icmpv6, gre, ... or a number"},
	{"address", "address", "WORD", "An address or prefix in either direction"},
	{"source", "source", "WORD", "The originator's address or prefix"},
	{"destination", "destination", "WORD", "The address or prefix the originator sent to"},
	{"port", "port", "<1-65535>", "A port in either direction"},
	{"zone", "zone", "<0-65535>", "A conntrack zone"},
	{"vrf", "vrf", "WORD", "Connections of a VRF's NAT statements (its conntrack zone)"},
	{"nat", "nat", "", "Translated connections only"},
}

// ctWordsQuery turns filter words ("protocol tcp port 443") into API query
// parameters. "detail" asks for the long form.
func ctWordsQuery(words []string) (url.Values, bool, error) {
	q := url.Values{}
	detail := false
	for i := 0; i < len(words); i++ {
		w := strings.ToLower(words[i])
		if w == "detail" || w == "verbose" {
			detail = true
			continue
		}
		found := false
		for _, f := range ctFilterWords {
			if f.word != w {
				continue
			}
			found = true
			switch {
			case f.word == "nat":
				q.Set("nat", "nat")
			case f.arg == "":
				q.Set(f.key, f.word)
			case i+1 >= len(words):
				return nil, false, fmt.Errorf("%s needs a value", f.word)
			default:
				i++
				q.Set(f.key, words[i])
			}
		}
		if !found {
			return nil, false, fmt.Errorf("unknown filter %q: use %s or detail", words[i], ctFilterNames())
		}
	}
	return q, detail, nil
}

func ctFilterNames() string {
	var n []string
	for _, f := range ctFilterWords {
		n = append(n, f.word)
	}
	return strings.Join(n, ", ")
}

// ctFilterTree is the filter keywords under "show conntrack" or "clear
// conntrack". Each takes its value, then optionally more filters as free text.
func ctFilterTree(run func(c *cliCtx, words []string) error, detail bool) []*cliNode {
	more := "More filters: " + ctFilterNames()
	if detail {
		more += ", detail"
	}
	var out []*cliNode
	for _, f := range ctFilterWords {
		word := f.word
		if f.arg == "" {
			out = append(out, kw(word, f.help,
				param("LINE", more).do(func(c *cliCtx, a []string) error {
					return run(c, append([]string{word}, strings.Fields(a[len(a)-1])...))
				})).do(func(c *cliCtx, _ []string) error { return run(c, []string{word}) }))
			continue
		}
		out = append(out, kw(word, f.help,
			param(f.arg, f.help,
				param("LINE", more).do(func(c *cliCtx, a []string) error {
					return run(c, append([]string{word, a[len(a)-2]}, strings.Fields(a[len(a)-1])...))
				})).do(func(c *cliCtx, a []string) error { return run(c, []string{word, a[len(a)-1]}) })))
	}
	return out
}

func conntrackShowNode() *cliNode {
	show := func(c *cliCtx, words []string) error { return c.showConntrack(words) }
	ch := append(ctFilterTree(show, true),
		kw("detail", "Timeouts, marks, ids and counters").do(func(c *cliCtx, _ []string) error { return c.showConntrack([]string{"detail"}) }),
		kw("statistics", "Table size, protocols and the connection tracking settings").do(func(c *cliCtx, _ []string) error { return c.showConntrackStats() }),
		kw("helpers", "Connection tracking helpers (ip nat service) and their expectations").do(func(c *cliCtx, _ []string) error { return c.showCTHelpers() }),
		kw("exclude", "Access lists whose packets are not tracked, with matches").do(func(c *cliCtx, _ []string) error { return c.showCTExclude() }))
	ch = append(ch, ctSyncShowNode()) // HA (cli_redundancy.go)
	return kw("conntrack", "Connection tracking table", ch...).do(func(c *cliCtx, _ []string) error { return c.showConntrack(nil) })
}

func conntrackClearNode() *cliNode {
	clr := func(c *cliCtx, words []string) error { return c.clearConntrack(words, false) }
	ch := append(ctFilterTree(clr, false),
		kw("all", "Every connection: established connections through the firewall must start again").
			do(func(c *cliCtx, _ []string) error { return c.clearConntrack(nil, true) }))
	ch = append(ch, ctSyncClearNode()) // HA (cli_redundancy.go)
	return kw("conntrack", "Delete connection tracking entries", ch...)
}

// natShowNode is "show ip nat".
func natShowNode() *cliNode {
	tr := func(q url.Values) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error { return c.showNATTranslations(q, false) }
	}
	verbose := func(q url.Values) *cliNode {
		return kw("verbose", "With timeouts, state and counters").do(func(c *cliCtx, _ []string) error { return c.showNATTranslations(q, true) })
	}
	var protos []*cliNode
	for _, p := range []string{"tcp", "udp", "icmp"} {
		q := url.Values{"proto": {p}}
		protos = append(protos, kw(p, strings.ToUpper(p)+" translations", verbose(q)).do(tr(q)))
	}
	addr := func(word, key, help string) *cliNode {
		run := func(verb bool) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				return c.showNATTranslations(url.Values{key: {a[len(a)-1]}}, verb)
			}
		}
		return kw(word, help, param("A.B.C.D", "Address",
			kw("verbose", "With timeouts, state and counters").do(run(true))).do(run(false)))
	}
	vrf := func(verb bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			return c.showNATTranslations(url.Values{"vrf": {a[len(a)-1]}}, verb)
		}
	}
	return kw("nat", "IP NAT information", append(cgnShowNodes(), // carrier-grade NAT (cli_cgnat.go)
		kw("translations", "Translation entries", append(protos,
			addr("inside", "inside-local", "Translations of an inside local address"),
			addr("outside", "outside", "Translations to an outside address, local or global"),
			kw("vrf", "Translations of a VRF's statements (default: of the global ones)", param("WORD", "VRF name",
				kw("verbose", "With timeouts, state and counters").do(vrf(true))).do(vrf(false))),
			verbose(nil))...).do(tr(nil)),
		portMapShowNode(), // cli_portmap.go
		kw("statistics", "Translations, interfaces and per-statement counters").do(func(c *cliCtx, _ []string) error { return c.showNATStatistics() }))...)
}

// nat66ShowNode is "show nat66".
func nat66ShowNode() *cliNode {
	q := url.Values{"family": {"ipv6"}}
	return kw("nat66", "NAT66 information",
		kw("translations", "Translated IPv6 connections",
			kw("verbose", "With timeouts, state and counters").do(func(c *cliCtx, _ []string) error { return c.showNATTranslations(q, true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showNATTranslations(q, false) }))
}

// natClearNode is "clear ip nat". As on IOS: translation *, inside GLOBAL LOCAL
// [outside LOCAL GLOBAL], or outside LOCAL GLOBAL. Without "ip nat outside source"
// for the host its local and global addresses are the same.
func natClearNode() *cliNode {
	inside := func(c *cliCtx, a []string) error {
		q := url.Values{"inside-global": {a[0]}, "inside-local": {a[1]}}
		if len(a) == 4 {
			q.Set("outside", a[2])
			q.Set("outside-global", a[3])
		}
		return c.clearNAT(q)
	}
	outside := func(c *cliCtx, a []string) error {
		return c.clearNAT(url.Values{"outside": {a[len(a)-2]}, "outside-global": {a[len(a)-1]}})
	}
	outsideNode := func(run func(c *cliCtx, a []string) error) *cliNode {
		return kw("outside", "Outside addresses", param("A.B.C.D", "Outside local address",
			param("A.B.C.D", "Outside global address").do(run)))
	}
	return kw("nat", "Clear NAT",
		portMapClearNode(), // cli_portmap.go
		kw("translation", "Clear dynamic translation entries",
			param("*", "Delete all translations").do(func(c *cliCtx, _ []string) error { return c.clearNAT(url.Values{"all": {"1"}}) }),
			kw("inside", "Inside addresses", param("A.B.C.D", "Inside global address",
				param("A.B.C.D", "Inside local address", outsideNode(inside)).do(inside))),
			outsideNode(outside),
			kw("vrf", "Every translation of a VRF's statements", param("WORD", "VRF name").do(func(c *cliCtx, a []string) error {
				return c.clearNAT(url.Values{"vrf": {a[len(a)-1]}})
			}))),
		kw("statistics", "Reset the per-statement counters").do(func(c *cliCtx, _ []string) error {
			if err := c.post("/api/nat/statistics/clear"); err != nil {
				return err
			}
			fmt.Fprintln(c.out, "NAT statistics cleared")
			return nil
		}))
}

// nat66ClearNode is "clear nat66 translation *".
func nat66ClearNode() *cliNode {
	return kw("nat66", "Clear NAT66",
		kw("translation", "Clear translated IPv6 connections",
			param("*", "Delete all NAT66 translations").do(func(c *cliCtx, _ []string) error {
				return c.clearNAT(url.Values{"all": {"1"}, "family": {"ipv6"}})
			})))
}

// natPost sends a POST and decodes the answer (VRF scoped, like get).
func (c *cliCtx) natPost(path string, v any) error {
	return c.postJSON(c.apiPath(path), "", v)
}

func withQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

func (c *cliCtx) clearNAT(q url.Values) error {
	var r ctClearResult
	if err := c.natPost(withQuery("/api/nat/clear", q), &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d translations cleared\n", r.Deleted)
	return nil
}

func (c *cliCtx) clearConntrack(words []string, all bool) error {
	q, _, err := ctWordsQuery(words)
	if err != nil {
		return err
	}
	if all {
		q.Set("all", "1")
	}
	var r ctClearResult
	if err := c.natPost(withQuery("/api/conntrack/clear", q), &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d connections cleared\n", r.Deleted)
	return nil
}

func (c *cliCtx) showConntrack(words []string) error {
	q, detail, err := ctWordsQuery(words)
	if err != nil {
		return err
	}
	var es []CTEntry
	if err := c.get(withQuery("/api/conntrack", q), &es); err != nil {
		return err
	}
	if len(es) == 0 {
		fmt.Fprintln(c.out, "No connections")
		return nil
	}
	w := c.tab()
	if detail {
		for _, e := range es {
			fmt.Fprintf(w, "%s %s  id %d, timeout %ds", e.Family, e.Proto, e.ID, e.Timeout)
			if e.State != "" {
				fmt.Fprintf(w, ", %s", e.State)
			}
			if e.Zone != 0 {
				fmt.Fprintf(w, ", zone %d", e.Zone)
			}
			if e.ReplyZone != e.Zone {
				fmt.Fprintf(w, ", reply zone %d", e.ReplyZone)
			}
			if e.VRF != "" {
				fmt.Fprintf(w, ", vrf %s", e.VRF)
			}
			if e.Mark != 0 {
				fmt.Fprintf(w, ", mark %#x", e.Mark)
			}
			if len(e.Flags) > 0 {
				fmt.Fprintf(w, ", %s", strings.Join(e.Flags, " "))
			}
			fmt.Fprintf(w, "\n  original %s\t%d packets\t%d bytes\n  reply    %s\t%d packets\t%d bytes\n",
				e.Original, e.OrigPackets, e.OrigBytes, e.Reply, e.ReplyPackets, e.ReplyBytes)
		}
	} else {
		fmt.Fprintln(w, "Proto\tOriginal\tReply\tState\tTimeout\tFlags")
		for _, e := range es {
			state := e.State
			if state == "" {
				state = "-"
			}
			flags := strings.Join(e.Flags, ",")
			if z := e.zoneID(); z != 0 {
				flags += fmt.Sprintf(" zone=%d", z)
			}
			if e.VRF != "" {
				flags += " vrf=" + e.VRF
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", e.Proto, e.Original, e.Reply, state, e.Timeout, strings.TrimSpace(flags))
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d connections\n", len(es))
	return nil
}

func countList(m map[string]int) string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if m[a] != m[b] {
			return m[b] - m[a]
		}
		return strings.Compare(a, b)
	})
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s %d", k, m[k]))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

func (c *cliCtx) showConntrackStats() error {
	var st ConntrackStatistics
	if err := c.get("/api/conntrack/statistics", &st); err != nil {
		return err
	}
	if st.Max > 0 {
		fmt.Fprintf(c.out, "Connections: %d of %d (%d%%)\n", st.Count, st.Max, st.Count*100/st.Max)
	} else {
		fmt.Fprintf(c.out, "Connections: %d\n", st.Count)
	}
	fmt.Fprintf(c.out, "Translated: %d\n", st.NAT)
	fmt.Fprintf(c.out, "By protocol: %s\n", countList(st.ByProto))
	fmt.Fprintf(c.out, "TCP states: %s\n", countList(st.ByState))
	fmt.Fprintln(c.out, "Settings (ip nat translation ...):")
	w := c.tab()
	fmt.Fprintln(w, "  Command\tKernel setting\tValue\tConfigured")
	for _, s := range st.Settings {
		conf := "-"
		if s.Configured > 0 {
			conf = strconv.Itoa(s.Configured)
		}
		if s.Error != "" {
			conf += " (not applied: " + s.Error + ")"
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", s.Command, s.Sysctl, s.Value, conf)
	}
	return w.Flush()
}

func (c *cliCtx) showNATTranslations(q url.Values, verbose bool) error {
	var ts []NATTranslation
	if err := c.get(withQuery("/api/nat/translations", q), &ts); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Pro\tInside global\tInside local\tOutside local\tOutside global")
	for _, t := range ts {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", t.Proto, t.InsideGlobal, t.InsideLocal, t.OutsideLocal, t.OutsideGlobal)
		if verbose && !t.Static {
			state := ""
			if t.State != "" {
				state = ", " + t.State
			}
			zone := ""
			if t.Zone != 0 {
				zone = fmt.Sprintf(", zone %d", t.Zone)
			}
			if t.VRF != "" {
				zone += ", vrf " + t.VRF
			}
			fmt.Fprintf(w, "    timeout %ds%s, flags %s, %d packets, %d bytes%s, id %d\n",
				t.Timeout, state, strings.Join(t.Flags, " "), t.Packets, t.Bytes, zone, t.ID)
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Total number of translations: %d\n", len(ts))
	return nil
}

func (c *cliCtx) showNATStatistics() error {
	var st NATStatistics
	if err := c.get("/api/nat/statistics", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Total active translations: %d (%d static, %d dynamic)\n", st.Active+st.Static, st.Static, st.Dynamic)
	list := func(title string, names []string) {
		if len(names) == 0 {
			return
		}
		fmt.Fprintf(c.out, "%s:\n  %s\n", title, strings.Join(names, ", "))
	}
	list("Outside interfaces", st.Outside)
	list("Inside interfaces", st.Inside)
	list("NAT66 outside interfaces", st.NAT66Outside)
	list("NAT66 inside interfaces", st.NAT66Inside)
	fmt.Fprintf(c.out, "Hairpin: %s\n", onOff(st.Hairpin))
	if st.ConntrackMax > 0 {
		fmt.Fprintf(c.out, "Connection table: %d of %d entries\n", st.Conntrack, st.ConntrackMax)
	}
	if len(st.Statements) > 0 {
		fmt.Fprintln(c.out, "Translations made per statement (since the ruleset was loaded or the counters cleared):")
		w := c.tab()
		fmt.Fprintln(w, "  Statement\tInbound\tOutbound\tHairpin\tExempt")
		for _, s := range st.Statements {
			fmt.Fprintf(w, "  %s\t%d\t%d\t%d\t%d\n", s.Statement, s.In, s.Out, s.Hairpin, s.Exempt)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	for _, p := range st.Pools {
		fmt.Fprintf(c.out, "Pool %s: %s - %s, %d addresses, %d in use\n", p.Name, p.Start, p.End, p.Addresses, p.InUse)
		if p.Type == "one-to-one" {
			fmt.Fprintf(c.out, "  type one-to-one, allocated %d (%d%%), misses %d\n", p.Allocated, p.Allocated*100/max(p.Addresses, 1), p.Misses)
			for _, b := range p.Bindings {
				fmt.Fprintf(c.out, "    %s -> %s, idle %ds\n", b.Inside, b.Global, b.Idle)
			}
		}
		if p.Type == "outside" {
			fmt.Fprintf(c.out, "  type outside, allocated %d (%d%%), misses %d\n", p.Allocated, p.Allocated*100/max(p.Addresses, 1), p.Misses)
			for _, b := range p.Bindings {
				fmt.Fprintf(c.out, "    outside %s -> local %s, idle %ds\n", b.Outside, b.Local, b.Idle)
			}
		}
	}
	for _, m := range st.Warnings {
		fmt.Fprintf(c.out, "Warning: %s\n", m)
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% %s\n", st.Error)
	}
	return nil
}
