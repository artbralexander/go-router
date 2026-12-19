package main

// Connection tracking exclusions (an extension: IOS has none; VyOS "system
// conntrack ignore"):
//
//	ip conntrack exclude access-list NAME
//	ipv6 conntrack exclude access-list NAME
//
// Packets an access list permits are not tracked: the kernel creates no
// connection for them (nftables "notrack" in prerouting and output, before
// connection tracking). Deny entries, and the end of the list, leave packets
// tracked as usual. Use it for traffic that needs no state and would only fill
// the table: DNS to a busy resolver on the router, a high-rate UDP feed, BGP
// between directly connected routers.
//
// An untracked packet is not translated (no NAT), is never "established" for the
// stateful firewall (its replies must be permitted by the policy themselves) and
// is never offloaded to the flowtable. The ruleset goes into table inet
// bgprouter (chains ct_exclude_pre and ct_exclude_out), so it needs the firewall
// section; counters are per entry, under "ctx" keys.

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// CTExclude is one "ip|ipv6 conntrack exclude access-list NAME".
type CTExclude struct {
	List string `json:"list"`
	IPv6 bool   `json:"ipv6,omitempty"`
}

// ctExcludeGrammar is "conntrack exclude access-list NAME" under "ip" or "ipv6".
func ctExcludeGrammar(v6 bool) *cliNode {
	fam := map[bool]string{false: "IPv4", true: "IPv6"}[v6]
	return kw("conntrack", "Connection tracking",
		kw("exclude", "Do not track packets an access list permits",
			kw("access-list", fam+" access list",
				param("WORD", "Access list name").set(func(b *iosB, t []string) error {
					x := CTExclude{List: t[4], IPv6: v6}
					f := b.fw()
					if !slices.Contains(f.ConntrackExclude, x) {
						f.ConntrackExclude = append(f.ConntrackExclude, x)
					}
					return nil
				}).many())))
}

func renderCTExclude(f *FirewallConfig, w func(int, string, ...any)) {
	for _, x := range f.ConntrackExclude {
		w(0, "%s conntrack exclude access-list %s", map[bool]string{false: "ip", true: "ipv6"}[x.IPv6], x.List)
	}
}

// ctExcludeProgs compiles the exclusion lists, without the implicit IPv6
// neighbour discovery entries (those must stay tracked like everything else).
func ctExcludeProgs(f *FirewallConfig) ([]*aclProg, error) {
	var out []*aclProg
	seen := map[CTExclude]bool{}
	for _, x := range f.ConntrackExclude {
		fam := map[bool]string{false: "ip", true: "ipv6"}[x.IPv6]
		if seen[x] {
			return nil, fmt.Errorf("%s conntrack exclude access-list %s is given twice", fam, x.List)
		}
		seen[x] = true
		prog, err := lookupACL(f, x.List, x.IPv6)
		if err != nil {
			return nil, err
		}
		if prog == nil {
			return nil, fmt.Errorf("%s conntrack exclude: access list %s is not configured or has no entries", fam, x.List)
		}
		p := *prog
		p.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(r aclRule) bool { return r.Implicit })
		p.LogLimit = ""
		for _, r := range p.Rules {
			why := r.firewallOnly()
			if why == "" && (r.MAC != nil || r.MACGroup != "") {
				why = "a mac-source match"
			}
			if why != "" {
				return nil, fmt.Errorf("access list %s: %s: conntrack exclude cannot use %s", p.Name, r.Text, why)
			}
		}
		out = append(out, &p)
	}
	return out, nil
}

// nftCTExclude writes the exclusion chains into table inet bgprouter.
func nftCTExclude(f *FirewallConfig, w func(string, ...any)) error {
	progs, err := ctExcludeProgs(f)
	if err != nil || len(progs) == 0 {
		return err
	}
	var jumps []string
	for i, p := range progs {
		name := fmt.Sprintf("ctx%d", i)
		w("  chain %s {", name)
		for j := range p.Rules {
			for _, l := range nftACLRuleAs(p, j, "notrack return", "return", "ctx ") {
				w("    %s", l)
			}
		}
		w("  }")
		jumps = append(jumps, fmt.Sprintf("meta nfproto %s jump %s", map[bool]string{false: "ipv4", true: "ipv6"}[p.V6], name))
	}
	for _, hook := range []string{"prerouting", "output"} {
		w("  chain ct_exclude_%s {", map[string]string{"prerouting": "pre", "output": "out"}[hook])
		w("    type filter hook %s priority raw - 10; policy accept;", hook)
		for _, j := range jumps {
			w("    %s", j)
		}
		w("  }")
	}
	return nil
}

// ctExcludeGroups lists the object groups the exclusion lists use, for the set
// declarations at the top of the table.
func ctExcludeGroups(f *FirewallConfig) []string {
	progs, _ := ctExcludeProgs(f)
	var out []string
	for _, p := range progs {
		out = append(out, p.groupNames()...)
	}
	return out
}

// CTExcludeView is one exclusion list for "show conntrack exclude".
type CTExcludeView struct {
	List    string               `json:"list"`
	IPv6    bool                 `json:"ipv6,omitempty"`
	Entries []CTExcludeEntryView `json:"entries"`
}

type CTExcludeEntryView struct {
	Entry   string `json:"entry"`
	NoTrack bool   `json:"notrack"` // a permit entry: its packets are not tracked
	Packets uint64 `json:"packets"`
}

func ctExcludeViews(c *Config, counts map[string]fwCount) []CTExcludeView {
	out := []CTExcludeView{}
	if c.Firewall == nil {
		return out
	}
	progs, _ := ctExcludeProgs(c.Firewall)
	for _, p := range progs {
		v := CTExcludeView{List: p.Name, IPv6: p.V6, Entries: []CTExcludeEntryView{}}
		for i, r := range p.Rules {
			key := "ctx " + p.ruleKey(i)
			var n uint64
			for k, cnt := range counts {
				if k == key || strings.HasPrefix(k, key+"/") {
					n += cnt.Packets
				}
			}
			v.Entries = append(v.Entries, CTExcludeEntryView{Entry: fmt.Sprintf("%d %s", r.Seq, r.Text), NoTrack: r.Permit, Packets: n})
		}
		out = append(out, v)
	}
	return out
}

func (r *Router) ctExcludeAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/conntrack/exclude", func(w http.ResponseWriter, _ *http.Request) {
		js(w, ctExcludeViews(r.config(), fwCounters.read()))
	})
}

// showCTExclude is "show conntrack exclude".
func (c *cliCtx) showCTExclude() error {
	var v []CTExcludeView
	if err := c.get("/api/conntrack/exclude", &v); err != nil {
		return err
	}
	if len(v) == 0 {
		fmt.Fprintln(c.out, "No connection tracking exclusions configured (ip conntrack exclude access-list)")
		return nil
	}
	for _, l := range v {
		fmt.Fprintf(c.out, "%s access list %s:\n", map[bool]string{false: "IP", true: "IPv6"}[l.IPv6], l.List)
		for _, e := range l.Entries {
			what := "tracked"
			if e.NoTrack {
				what = "not tracked"
			}
			fmt.Fprintf(c.out, "    %s (%d matches, %s)\n", e.Entry, e.Packets, what)
		}
	}
	return nil
}
