package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// IOS/FRR style grammar and rendering for the routing policy: prefix-lists,
// community lists, AS-path access lists and route-maps.

const modeRouteMap = "config-route-map"

func init() { modePrompt[modeRouteMap] = "config-route-map" }

func (b *iosB) pol() *PolicyConfig {
	if b.c.Policy == nil {
		b.c.Policy = &PolicyConfig{}
	}
	return b.c.Policy
}

func (b *iosB) rmEntry() *RouteMapEntry { return &b.c.Policy.RouteMaps[b.rmName][b.rmIdx] }

// seqArgs splits "[seq N] permit|deny rest..." returning seq (0 if absent).
func seqArgs(t []string) (seq int, action string, rest []string) {
	if len(t) > 1 && t[0] == "seq" {
		seq, t = atoi(t[1]), t[2:]
	}
	return seq, t[0], t[1:]
}

func nextSeq(seqs []int) int {
	m := 0
	for _, s := range seqs {
		m = max(m, s)
	}
	return m + 5
}

func childNamed(n *cliNode, word string) *cliNode {
	for _, c := range n.children {
		if c.word == word {
			return c
		}
	}
	return nil
}

// withSeq builds "WORD [seq N] <actions>" where actions(k) makes the action
// subtree; k is the key length used when an explicit seq is given.
func withSeq(nameHelp string, seqKey int, actions func(key int) []*cliNode) *cliNode {
	return param("WORD", nameHelp,
		append([]*cliNode{kw("seq", "Sequence number of an entry",
			param("<1-4294967295>", "Sequence number", actions(seqKey)...))}, actions(0)...)...)
}

// addPolicyGrammar adds the policy commands to the global mode and the
// route-map mode, and route-map hooks to router bgp.
func addPolicyGrammar(g map[string]*cliNode) {
	glob := g[modeGlobal]

	// ---- ip / ipv6 prefix-list
	plApply := func(v6 bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			name := t[2]
			seq, action, rest := seqArgs(t[3:])
			e := PrefixListEntry{Seq: seq, Action: action, Prefix: rest[0]}
			for i := 1; i+1 < len(rest); i += 2 {
				if rest[i] == "ge" {
					e.GE = atoi(rest[i+1])
				} else {
					e.LE = atoi(rest[i+1])
				}
			}
			lists := &b.pol().PrefixLists
			if v6 {
				lists = &b.pol().PrefixLists6
			}
			if *lists == nil {
				*lists = map[string][]PrefixListEntry{}
			}
			var seqs []int
			for _, x := range (*lists)[name] {
				seqs = append(seqs, x.Seq)
			}
			if e.Seq == 0 {
				e.Seq = nextSeq(seqs)
			}
			es := (*lists)[name]
			for i := range es {
				if es[i].Seq == e.Seq {
					es[i] = e
					return nil
				}
			}
			(*lists)[name] = append(es, e)
			return nil
		}
	}
	plActions := func(v6 bool) func(key int) []*cliNode {
		pfx, rng := "A.B.C.D/M", "<0-32>"
		if v6 {
			pfx, rng = "X:X::X/M", "<0-128>"
		}
		return func(key int) []*cliNode {
			f := plApply(v6)
			le := func() *cliNode {
				return kw("le", "Maximum prefix length to be matched", param(rng, "Maximum prefix length").set(f).many().key(key))
			}
			act := func(a, help string) *cliNode {
				return kw(a, help, param(pfx, "Prefix to match",
					kw("ge", "Minimum prefix length to be matched", param(rng, "Minimum prefix length", le()).set(f).many().key(key)),
					le()).set(f).many().key(key))
			}
			return []*cliNode{act("permit", "Specify packets to forward"), act("deny", "Specify packets to reject")}
		}
	}
	childNamed(glob, "ip").children = append(childNamed(glob, "ip").children,
		kw("prefix-list", "Build a prefix list", withSeq("Name of a prefix list", 5, plActions(false))))
	childNamed(glob, "ipv6").children = append(childNamed(glob, "ipv6").children,
		kw("prefix-list", "Build a prefix list", withSeq("Name of a prefix list", 5, plActions(true))))

	// ---- bgp community-list / large-community-list / extcommunity-list / as-path access-list
	clApply := func(kind string) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			expanded, name := t[2] == "expanded", t[3]
			seq, action, rest := seqArgs(t[4:])
			p := b.pol()
			lists := map[string]*map[string]*CommList{"community-list": &p.CommunityLists,
				"large-community-list": &p.LargeCommLists, "extcommunity-list": &p.ExtCommLists}[kind]
			if *lists == nil {
				*lists = map[string]*CommList{}
			}
			l := (*lists)[name]
			if l == nil {
				l = &CommList{Expanded: expanded}
				(*lists)[name] = l
			} else if l.Expanded != expanded {
				return fmt.Errorf("%s %s is already defined as %s", kind, name, map[bool]string{true: "expanded", false: "standard"}[l.Expanded])
			}
			e := CommListEntry{Seq: seq, Action: action}
			if expanded {
				e.Regex = rest[0]
			} else {
				vals := strings.Fields(rest[0])
				if kind == "extcommunity-list" {
					if len(vals)%2 != 0 {
						return fmt.Errorf("extended communities are given as pairs: rt|soo VALUE")
					}
					for i := 0; i < len(vals); i += 2 {
						if _, err := parseExtCommunity(vals[i], vals[i+1]); err != nil {
							return err
						}
						e.Values = append(e.Values, vals[i]+" "+vals[i+1])
					}
				} else {
					for _, v := range vals {
						var err error
						if kind == "community-list" {
							_, err = parseCommunity(v)
						} else {
							_, err = parseLargeCommunity(v)
						}
						if err != nil {
							return err
						}
					}
					e.Values = vals
				}
			}
			var seqs []int
			for _, x := range l.Entries {
				seqs = append(seqs, x.Seq)
			}
			if e.Seq == 0 {
				e.Seq = nextSeq(seqs)
			}
			for i := range l.Entries {
				if l.Entries[i].Seq == e.Seq {
					l.Entries[i] = e
					return nil
				}
			}
			l.Entries = append(l.Entries, e)
			return nil
		}
	}
	lineActions := func(help string, f func(b *iosB, t []string) error) func(key int) []*cliNode {
		return func(key int) []*cliNode {
			return []*cliNode{
				kw("permit", "Specify community to accept", param("LINE", help).set(f).many().key(key)),
				kw("deny", "Specify community to reject", param("LINE", help).set(f).many().key(key)),
			}
		}
	}
	commList := func(kind, help, stdHelp string) *cliNode {
		f := clApply(kind)
		return kw(kind, help,
			kw("standard", "Add a standard list entry", withSeq("List name", 6, lineActions(stdHelp, f))),
			kw("expanded", "Add an expanded list entry", withSeq("List name", 6, lineActions("Regular expression", f))))
	}
	apApply := func(b *iosB, t []string) error {
		name := t[3]
		seq, action, rest := seqArgs(t[4:])
		if _, err := asPathRegexp(rest[0]); err != nil {
			return fmt.Errorf("bad regular expression: %v", err)
		}
		p := b.pol()
		if p.ASPathLists == nil {
			p.ASPathLists = map[string][]ASPathEntry{}
		}
		var seqs []int
		for _, x := range p.ASPathLists[name] {
			seqs = append(seqs, x.Seq)
		}
		if seq == 0 {
			seq = nextSeq(seqs)
		}
		e := ASPathEntry{Seq: seq, Action: action, Regex: rest[0]}
		es := p.ASPathLists[name]
		for i := range es {
			if es[i].Seq == seq {
				es[i] = e
				return nil
			}
		}
		p.ASPathLists[name] = append(es, e)
		return nil
	}
	glob.children = append(glob.children,
		kw("bgp", "BGP information",
			commList("community-list", "Add a community list entry", "Communities: AA:NN or well-known names (no-export, no-advertise, local-AS, graceful-shutdown, blackhole, ...)"),
			commList("large-community-list", "Add a large community list entry", "Large communities: GA:LD1:LD2"),
			commList("extcommunity-list", "Add an extended community list entry", "Pairs: rt|soo ASN:NN|A.B.C.D:NN"),
			kw("as-path", "BGP autonomous system path filter",
				kw("access-list", "Specify an access list name", withSeq("Regular expression access list name", 6,
					lineActions("Regular expression to match the BGP AS paths", apApply)))),
		),
		kw("route-map", "Create route-map or enter route-map command mode",
			param("WORD", "Route map tag",
				kw("permit", "Route map permits set operations", param("<1-65535>", "Sequence to insert to/delete from existing route-map entry").enter(modeRouteMap).set(rmEnter)),
				kw("deny", "Route map denies set operations", param("<1-65535>", "Sequence to insert to/delete from existing route-map entry").enter(modeRouteMap).set(rmEnter)),
			)),
	)

	g[modeRouteMap] = routeMapGrammar()
	addBGPPolicyGrammar(g)
}

func rmEnter(b *iosB, t []string) error {
	name, action, seq := t[1], t[2], atoi(t[3])
	p := b.pol()
	if p.RouteMaps == nil {
		p.RouteMaps = map[string][]RouteMapEntry{}
	}
	for i, e := range p.RouteMaps[name] {
		if e.Seq == seq {
			p.RouteMaps[name][i].Action = action
			b.rmName, b.rmIdx = name, i
			return nil
		}
	}
	p.RouteMaps[name] = append(p.RouteMaps[name], RouteMapEntry{Seq: seq, Action: action})
	b.rmName, b.rmIdx = name, len(p.RouteMaps[name])-1
	return nil
}

func u32p(s string) *uint32 {
	v, _ := strconv.ParseUint(s, 10, 32)
	x := uint32(v)
	return &x
}

func routeMapGrammar() *cliNode {
	rm := func(f func(e *RouteMapEntry, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.rmEntry(), t) }
	}
	origins := func(f func(e *RouteMapEntry, o string)) []*cliNode {
		var out []*cliNode
		for _, o := range []string{"igp", "egp", "incomplete"} {
			out = append(out, kw(o, map[string]string{"igp": "local IGP", "egp": "remote EGP", "incomplete": "unknown heritage"}[o]).
				set(rm(func(e *RouteMapEntry, t []string) error { f(e, t[len(t)-1]); return nil })).key(2))
		}
		return out
	}
	lastWord := func(f func(e *RouteMapEntry, v string)) func(b *iosB, t []string) error {
		return rm(func(e *RouteMapEntry, t []string) error { f(e, t[len(t)-1]); return nil })
	}
	listName := func(help string, f func(e *RouteMapEntry, t []string) error, children ...*cliNode) *cliNode {
		return param("WORD", help, children...).set(rm(f))
	}
	commSet := func(large bool) func(e *RouteMapEntry, t []string) error {
		return func(e *RouteMapEntry, t []string) error {
			vals := strings.Fields(t[2])
			add := len(vals) > 0 && vals[len(vals)-1] == "additive"
			if add {
				vals = vals[:len(vals)-1]
			}
			if len(vals) == 1 && vals[0] == "none" && !add {
				if large {
					e.Set.LargeNone, e.Set.LargeCommunity, e.Set.LargeAdditive = true, nil, false
				} else {
					e.Set.CommunityNone, e.Set.Community, e.Set.CommunityAdditive = true, nil, false
				}
				return nil
			}
			if len(vals) == 0 {
				return fmt.Errorf("no communities given")
			}
			for _, v := range vals {
				var err error
				if large {
					_, err = parseLargeCommunity(v)
				} else {
					_, err = parseCommunity(v)
				}
				if err != nil {
					return err
				}
			}
			if large {
				e.Set.LargeCommunity, e.Set.LargeAdditive, e.Set.LargeNone = vals, add, false
			} else {
				e.Set.Community, e.Set.CommunityAdditive, e.Set.CommunityNone = vals, add, false
			}
			return nil
		}
	}
	asns := func(s string) ([]uint32, error) {
		var out []uint32
		for _, f := range strings.Fields(s) {
			v, err := strconv.ParseUint(f, 10, 32)
			if err != nil || v == 0 {
				return nil, fmt.Errorf("bad AS number %q", f)
			}
			out = append(out, uint32(v))
		}
		return out, nil
	}
	extVals := func(kind string, set func(e *RouteMapEntry, v []string)) func(b *iosB, t []string) error {
		return rm(func(e *RouteMapEntry, t []string) error {
			vals := strings.Fields(t[3])
			for _, v := range vals {
				if _, err := parseExtCommunity(kind, v); err != nil {
					return err
				}
			}
			set(e, vals)
			return nil
		})
	}
	return kw("", "",
		kw("match", "Match values from routing table",
			kw("ip", "IP information", kw("address", "Match address of route",
				kw("prefix-list", "Match entries of prefix-lists",
					listName("IP prefix-list name", func(e *RouteMapEntry, t []string) error { e.Match.PrefixList = t[4]; return nil })))),
			kw("ipv6", "IPv6 information", kw("address", "Match IPv6 address of route",
				kw("prefix-list", "Match entries of prefix-lists",
					listName("IPv6 prefix-list name", func(e *RouteMapEntry, t []string) error { e.Match.PrefixList6 = t[4]; return nil })))),
			kw("community", "Match BGP community list",
				listName("Community-list name", func(e *RouteMapEntry, t []string) error {
					e.Match.Community, e.Match.CommunityExact = t[2], len(t) > 3
					return nil
				}, kw("exact-match", "Do exact matching of communities").set(rm(func(e *RouteMapEntry, t []string) error {
					e.Match.Community, e.Match.CommunityExact = t[2], true
					return nil
				})).key(2)).key(2)),
			kw("large-community", "Match BGP large community list",
				listName("Large community-list name", func(e *RouteMapEntry, t []string) error {
					e.Match.LargeCommunity, e.Match.LargeExact = t[2], len(t) > 3
					return nil
				}, kw("exact-match", "Do exact matching of communities").set(rm(func(e *RouteMapEntry, t []string) error {
					e.Match.LargeCommunity, e.Match.LargeExact = t[2], true
					return nil
				})).key(2)).key(2)),
			kw("extcommunity", "Match BGP/VPN extended community list",
				listName("Extended community-list name", func(e *RouteMapEntry, t []string) error { e.Match.ExtCommunity = t[2]; return nil })),
			kw("as-path", "Match BGP AS path list",
				listName("AS path access-list name", func(e *RouteMapEntry, t []string) error { e.Match.ASPath = t[2]; return nil })),
			kw("metric", "Match metric of route",
				param("<0-4294967295>", "Metric value").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.Metric = u32p(v) }))),
			kw("local-preference", "Match local-preference of route",
				param("<0-4294967295>", "Local preference value").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.LocalPref = u32p(v) }))),
			kw("origin", "BGP origin code", origins(func(e *RouteMapEntry, o string) { e.Match.Origin = o })...),
			kw("peer", "Match peer address", addrParam("Peer address", lastWord(func(e *RouteMapEntry, v string) { e.Match.Peer = v }))...),
			kw("evpn", "Ethernet Virtual Private Network",
				kw("route-type", "Match route-type",
					kw("ead", "Ethernet auto-discovery route").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNRouteType = v })).key(3),
					kw("es", "Ethernet segment route").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNRouteType = v })).key(3),
					kw("macip", "MAC-IP route").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNRouteType = v })).key(3),
					kw("multicast", "IMET route").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNRouteType = v })).key(3),
					kw("prefix", "Prefix route").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNRouteType = v })).key(3)),
				kw("vni", "Match VNI",
					param("<1-16777215>", "VNI ID").set(lastWord(func(e *RouteMapEntry, v string) { e.Match.EVPNVNI = uint32(atoi(v)) })))),
		),
		kw("set", "Set values in destination routing protocol",
			kw("local-preference", "BGP local preference path attribute",
				param("<0-4294967295>", "Preference value").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.LocalPref = u32p(v) }))),
			kw("metric", "Metric value for destination routing protocol",
				param("WORD", "Metric value: N, +N (add) or -N (subtract)").set(rm(func(e *RouteMapEntry, t []string) error {
					v := strings.TrimLeft(t[2], "+-")
					if _, err := strconv.ParseUint(v, 10, 32); err != nil || len(t[2])-len(v) > 1 {
						return fmt.Errorf("bad metric %q", t[2])
					}
					e.Set.Metric, e.Set.EIGRPMetric = t[2], nil
					return nil
				})).key(2).with(eigrpMetricNode(func(mtu *cliNode) *cliNode { // for EIGRP: BANDWIDTH DELAY RELIABILITY LOAD MTU
					return mtu.set(rm(func(e *RouteMapEntry, t []string) error {
						e.Set.Metric, e.Set.EIGRPMetric = "", eigrpMetricOf(t[2:])
						if e.Set.EIGRPMetric.Bandwidth < 1 {
							return fmt.Errorf("bad bandwidth %q", t[2])
						}
						return nil
					})).key(2)
				}).children...)),
			kw("weight", "BGP weight for routing table",
				param("<0-4294967295>", "Weight value").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.Weight = u32p(v) }))),
			kw("origin", "BGP origin code", origins(func(e *RouteMapEntry, o string) { e.Set.Origin = o })...),
			kw("as-path", "Transform BGP AS-path attribute",
				kw("prepend", "Prepend to the as-path",
					param("LINE", "AS numbers").set(rm(func(e *RouteMapEntry, t []string) error {
						v, err := asns(t[3])
						e.Set.ASPathPrepend = v
						return err
					})),
					kw("last-as", "Use the last AS-number in the as-path",
						param("<1-10>", "Number of times to insert").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.PrependLastAS = atoi(v) })))),
				kw("exclude", "Exclude from the as-path",
					param("LINE", "AS numbers").set(rm(func(e *RouteMapEntry, t []string) error {
						v, err := asns(t[3])
						e.Set.ASPathExclude = v
						return err
					})))),
			kw("community", "BGP community attribute",
				param("LINE", "Communities (AA:NN, well-known names), optionally \"additive\"; or \"none\"").set(rm(commSet(false)))),
			kw("comm-list", "Set BGP community list (for deletion)",
				param("WORD", "Community-list name",
					kw("delete", "Delete matching communities").set(rm(func(e *RouteMapEntry, t []string) error { e.Set.CommListDelete = t[2]; return nil })).key(2))),
			kw("large-community", "BGP large community attribute",
				param("LINE", "Large communities (GA:LD1:LD2), optionally \"additive\"; or \"none\"").set(rm(commSet(true)))),
			kw("large-comm-list", "Set BGP large community list (for deletion)",
				param("WORD", "Large community-list name",
					kw("delete", "Delete matching large communities").set(rm(func(e *RouteMapEntry, t []string) error { e.Set.LargeCommListDelete = t[2]; return nil })).key(2))),
			aigpSetNode(), // bgp_aigp.go
			kw("extcommunity", "BGP extended community attribute",
				kw("rt", "Route Target extended community",
					param("LINE", "ASN:NN, ASN4:NN or A.B.C.D:NN").set(extVals("rt", func(e *RouteMapEntry, v []string) { e.Set.ExtCommunityRT = v }))),
				kw("soo", "Site-of-Origin extended community",
					param("LINE", "ASN:NN, ASN4:NN or A.B.C.D:NN").set(extVals("soo", func(e *RouteMapEntry, v []string) { e.Set.ExtCommunitySoO = v }))),
				kw("color", "Color extended community: the segment routing policy to use (RFC 9012)",
					param("<1-4294967295>", "Colour").set(rm(func(e *RouteMapEntry, t []string) error { e.Set.ExtCommunityColor = asnArg(t[3]); return nil }))),
				kw("bandwidth", "Link bandwidth extended community",
					bandwidthForms()...), // bgp_linkbw.go
				kw("none", "No extended community attribute").set(rm(func(e *RouteMapEntry, _ []string) error { e.Set.ExtCommunityNone = true; return nil }))),
			kw("ip", "IP information",
				kw("next-hop", "Next hop address",
					param("A.B.C.D", "IP address of next hop").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.NextHop = v })).key(3),
					kw("peer-address", "Use peer address (for BGP only)").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.NextHop = v })).key(3),
					kw("unchanged", "Don't modify existing next hop address").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.NextHop = v })).key(3))),
			kw("label-index", "BGP prefix SID: index into the segment routing global block (RFC 8669)",
				param("<0-1048560>", "Label index").set(rm(func(e *RouteMapEntry, t []string) error { v := asnArg(t[2]); e.Set.LabelIndex = &v; return nil }))),
			kw("mpls-label", "Advertise the route to labeled unicast neighbors (send-label)").set(rm(func(e *RouteMapEntry, _ []string) error { e.Set.MPLSLabel = true; return nil })),
			kw("ipv6", "IPv6 information",
				kw("next-hop", "IPv6 next-hop address",
					kw("global", "IPv6 global address",
						param("X:X::X", "IPv6 address of next hop").set(lastWord(func(e *RouteMapEntry, v string) { e.Set.NextHop6 = v }))))),
		),
		kw("on-match", "Exit policy on matches",
			kw("next", "Next clause").set(rm(func(e *RouteMapEntry, _ []string) error { e.OnMatch = "next"; return nil })).key(1),
			kw("goto", "Goto Clause number",
				param("<1-65535>", "Number").set(rm(func(e *RouteMapEntry, t []string) error { e.OnMatch = "goto " + t[2]; return nil })).key(1))),
		kw("call", "Jump to another Route-Map after match+set",
			param("WORD", "Target route-map name").set(rm(func(e *RouteMapEntry, t []string) error { e.Call = t[1]; return nil }))),
	)
}

// addBGPPolicyGrammar adds neighbor route-map/prefix-list/weight/send-community
// and route-maps on network and redistribute statements.
func addBGPPolicyGrammar(g map[string]*cliNode) {
	nb := func(f func(n *NeighborConfig, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if t[0] == "no" {
				return f(b.neighbor(t[2]), t)
			}
			return f(b.neighbor(t[1]), append([]string{""}, t...))
		}
	}
	// with nb, t is ["no"|"", "neighbor", ADDR, ...]
	// dir builds the in/out keywords of a filter command (route-map, prefix-list,
	// filter-list). Under router bgp the filter applies to every family; inside an
	// address family (perAF) to that family only (bgp_afpolicy.go).
	dir := func(perAF bool, word string) []*cliNode {
		f := func(b *iosB, t []string) error {
			if t[0] != "no" {
				t = append([]string{""}, t...)
			}
			fam := ""
			if perAF {
				fam = b.bgpAF
			}
			b.neighbor(t[2]).setPolicy(fam, func(p *NeighborAFPolicy) { *pickAFPolicy(p, word, t[5] == "in") = t[4] })
			return nil
		}
		return []*cliNode{
			kw("in", "Filter incoming routes").set(f),
			kw("out", "Filter outgoing routes").set(f),
		}
	}
	sendComm := nb(func(n *NeighborConfig, t []string) error {
		types := []string{"standard", "extended", "large"}
		if len(t) > 4 && t[4] != "all" {
			types = map[string][]string{"standard": {"standard"}, "extended": {"extended"}, "large": {"large"}, "both": {"standard", "extended"}}[t[4]]
		}
		for _, ty := range types {
			var keep []string
			for _, x := range n.NoSendCommunity {
				if x != ty {
					keep = append(keep, x)
				}
			}
			n.NoSendCommunity = keep
			if t[0] == "no" {
				n.NoSendCommunity = append(n.NoSendCommunity, ty)
			}
		}
		sort.Strings(n.NoSendCommunity)
		return nil
	})
	cmds := func(perAF bool) []*cliNode {
		return []*cliNode{
			kw("route-map", "Apply route map to neighbor",
				param("WORD", "Name of route map", dir(perAF, "route-map")...)),
			kw("prefix-list", "Filter updates to/from this neighbor",
				param("WORD", "Name of a prefix list", dir(perAF, "prefix-list")...)),
			kw("filter-list", "Establish BGP filters",
				param("WORD", "AS path access-list name", dir(perAF, "filter-list")...)), // bgp_filterlist.go
			kw("soft-reconfiguration", "Per neighbor soft reconfiguration",
				kw("inbound", "Allow inbound soft reconfiguration for this neighbor").set(nb(func(n *NeighborConfig, _ []string) error {
					n.SoftReconfigIn = true
					return nil
				}))),
			kw("weight", "Set default weight for routes from this neighbor",
				param("<0-65535>", "Default weight").set(nb(func(n *NeighborConfig, t []string) error { n.Weight = uint32(atoi(t[4])); return nil }))),
			kw("send-community", "Send Community attribute to this neighbor",
				kw("all", "Send Standard, Large and Extended Community attributes").set(sendComm).negatable(),
				kw("both", "Send Standard and Extended Community attributes").set(sendComm).negatable(),
				kw("standard", "Send Standard Community attributes").set(sendComm).negatable(),
				kw("extended", "Send Extended Community attributes").set(sendComm).negatable(),
				kw("large", "Send Large Community attributes").set(sendComm).negatable(),
			).set(sendComm).negatable(),
		}
	}
	for _, mode := range []string{modeBGP, modeBGPAF, modeBGPVRF} {
		nbr := childNamed(g[mode], "neighbor")
		for _, p := range nbr.children { // A.B.C.D and X:X::X
			p.children = append(p.children, cmds(mode != modeBGP)...)
		}
		// network ... route-map NAME, redistribute PROTO route-map NAME
		rmChild := func(f func(b *iosB, t []string) error) *cliNode {
			return kw("route-map", "Route-map to modify the attributes", param("WORD", "Name of the route map").set(f).many())
		}
		netw := childNamed(g[mode], "network")
		for _, p := range netw.children {
			apply := p.apply
			if p.word == "A.B.C.D" { // A.B.C.D mask M
				mk := childNamed(p, "mask").children[0]
				mk.children = append(mk.children, rmChild(networkRM(mk.apply)))
			}
			p.children = append(p.children, rmChild(networkRM(apply)))
		}
		red := childNamed(g[mode], "redistribute")
		for _, p := range red.children {
			proto, apply := p.word, p.apply
			p.children = append(p.children, rmChild(func(b *iosB, t []string) error {
				if err := apply(b, t[:2]); err != nil {
					return err
				}
				if b.c.BGP.RedistRouteMap == nil {
					b.c.BGP.RedistRouteMap = map[string]string{}
				}
				b.c.BGP.RedistRouteMap[proto] = t[3]
				return nil
			}))
		}
	}
}

// networkRM wraps a network apply function to accept a trailing "route-map NAME".
func networkRM(apply func(b *iosB, t []string) error) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error {
		n := len(t)
		name := t[n-1]
		base := t[:n-2]
		before := len(b.c.BGP.Networks)
		if err := apply(b, base); err != nil {
			return err
		}
		var pfx string
		if len(b.c.BGP.Networks) > before {
			pfx = b.c.BGP.Networks[len(b.c.BGP.Networks)-1]
		} else { // already present: find it again
			var p netip.Prefix
			if len(base) == 4 {
				bits, _ := maskToBits(base[3])
				p = netip.PrefixFrom(netip.MustParseAddr(base[1]), bits)
			} else if strings.Contains(base[1], "/") {
				p = netip.MustParsePrefix(base[1])
			} else {
				p = netip.PrefixFrom(netip.MustParseAddr(base[1]), 32)
			}
			pfx = p.Masked().String()
		}
		if b.c.BGP.NetworkRouteMap == nil {
			b.c.BGP.NetworkRouteMap = map[string]string{}
		}
		b.c.BGP.NetworkRouteMap[pfx] = name
		return nil
	}
}

// ---------------------------------------------------------------- rendering

func renderPolicy(w func(depth int, f string, a ...any), sep func(), p *PolicyConfig) {
	if p == nil {
		return
	}
	wrote := false
	for _, v6 := range []bool{false, true} {
		lists, fam := p.PrefixLists, "ip"
		if v6 {
			lists, fam = p.PrefixLists6, "ipv6"
		}
		for _, name := range sortedKeys(lists) {
			for _, e := range bySeq(lists[name], func(e PrefixListEntry) int { return e.Seq }) {
				line := fmt.Sprintf("%s prefix-list %s seq %d %s %s", fam, name, e.Seq, e.Action, e.Prefix)
				if e.GE != 0 {
					line += fmt.Sprintf(" ge %d", e.GE)
				}
				if e.LE != 0 {
					line += fmt.Sprintf(" le %d", e.LE)
				}
				w(0, "%s", line)
				wrote = true
			}
		}
	}
	for _, k := range []struct {
		kind  string
		lists map[string]*CommList
	}{{"community-list", p.CommunityLists}, {"large-community-list", p.LargeCommLists}, {"extcommunity-list", p.ExtCommLists}} {
		for _, name := range sortedKeys(k.lists) {
			l := k.lists[name]
			typ := "standard"
			if l.Expanded {
				typ = "expanded"
			}
			for _, e := range bySeq(l.Entries, func(e CommListEntry) int { return e.Seq }) {
				v := e.Regex
				if !l.Expanded {
					v = strings.Join(e.Values, " ")
				}
				w(0, "bgp %s %s %s seq %d %s %s", k.kind, typ, name, e.Seq, e.Action, v)
				wrote = true
			}
		}
	}
	for _, name := range sortedKeys(p.ASPathLists) {
		for _, e := range bySeq(p.ASPathLists[name], func(e ASPathEntry) int { return e.Seq }) {
			w(0, "bgp as-path access-list %s seq %d %s %s", name, e.Seq, e.Action, e.Regex)
			wrote = true
		}
	}
	if wrote {
		sep()
	}
	for _, name := range sortedKeys(p.RouteMaps) {
		for _, e := range bySeq(p.RouteMaps[name], func(e RouteMapEntry) int { return e.Seq }) {
			w(0, "route-map %s %s %d", name, e.Action, e.Seq)
			for _, l := range routeMapLines(e) {
				w(1, "%s", l)
			}
			sep()
		}
	}
}

func routeMapLines(e RouteMapEntry) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	m, s := e.Match, e.Set
	if m.PrefixList != "" {
		add("match ip address prefix-list %s", m.PrefixList)
	}
	if m.PrefixList6 != "" {
		add("match ipv6 address prefix-list %s", m.PrefixList6)
	}
	exact := func(b bool) string {
		if b {
			return " exact-match"
		}
		return ""
	}
	if m.Community != "" {
		add("match community %s%s", m.Community, exact(m.CommunityExact))
	}
	if m.LargeCommunity != "" {
		add("match large-community %s%s", m.LargeCommunity, exact(m.LargeExact))
	}
	if m.ExtCommunity != "" {
		add("match extcommunity %s", m.ExtCommunity)
	}
	if m.ASPath != "" {
		add("match as-path %s", m.ASPath)
	}
	if m.Metric != nil {
		add("match metric %d", *m.Metric)
	}
	if m.LocalPref != nil {
		add("match local-preference %d", *m.LocalPref)
	}
	if m.Origin != "" {
		add("match origin %s", m.Origin)
	}
	if m.Peer != "" {
		add("match peer %s", m.Peer)
	}
	if m.EVPNRouteType != "" {
		add("match evpn route-type %s", m.EVPNRouteType)
	}
	if m.EVPNVNI != 0 {
		add("match evpn vni %d", m.EVPNVNI)
	}
	if s.LocalPref != nil {
		add("set local-preference %d", *s.LocalPref)
	}
	if s.Metric != "" {
		add("set metric %s", s.Metric)
	}
	if s.EIGRPMetric != nil {
		add("set metric %s", s.EIGRPMetric.words())
	}
	if s.AIGP != "" {
		add("set aigp-metric %s", s.AIGP)
	}
	if s.Weight != nil {
		add("set weight %d", *s.Weight)
	}
	if s.Origin != "" {
		add("set origin %s", s.Origin)
	}
	u32s := func(xs []uint32) string {
		p := make([]string, len(xs))
		for i, x := range xs {
			p[i] = strconv.FormatUint(uint64(x), 10)
		}
		return strings.Join(p, " ")
	}
	if len(s.ASPathPrepend) > 0 {
		add("set as-path prepend %s", u32s(s.ASPathPrepend))
	}
	if s.PrependLastAS > 0 {
		add("set as-path prepend last-as %d", s.PrependLastAS)
	}
	if len(s.ASPathExclude) > 0 {
		add("set as-path exclude %s", u32s(s.ASPathExclude))
	}
	additive := func(b bool) string {
		if b {
			return " additive"
		}
		return ""
	}
	switch {
	case s.CommunityNone:
		add("set community none")
	case len(s.Community) > 0:
		add("set community %s%s", strings.Join(s.Community, " "), additive(s.CommunityAdditive))
	}
	if s.CommListDelete != "" {
		add("set comm-list %s delete", s.CommListDelete)
	}
	switch {
	case s.LargeNone:
		add("set large-community none")
	case len(s.LargeCommunity) > 0:
		add("set large-community %s%s", strings.Join(s.LargeCommunity, " "), additive(s.LargeAdditive))
	}
	if s.LargeCommListDelete != "" {
		add("set large-comm-list %s delete", s.LargeCommListDelete)
	}
	if s.ExtCommunityNone {
		add("set extcommunity none")
	}
	if len(s.ExtCommunityRT) > 0 {
		add("set extcommunity rt %s", strings.Join(s.ExtCommunityRT, " "))
	}
	if len(s.ExtCommunitySoO) > 0 {
		add("set extcommunity soo %s", strings.Join(s.ExtCommunitySoO, " "))
	}
	if s.ExtCommunityColor != 0 {
		add("set extcommunity color %d", s.ExtCommunityColor)
	}
	if s.ExtBandwidth > 0 {
		add("set extcommunity bandwidth %d%s", s.ExtBandwidth, transitiveWord(s.ExtBandwidthTransitive))
	} else if s.ExtBandwidthOf != "" {
		add("set extcommunity bandwidth %s%s", s.ExtBandwidthOf, transitiveWord(s.ExtBandwidthTransitive))
	}
	if s.NextHop != "" {
		add("set ip next-hop %s", s.NextHop)
	}
	if s.NextHop6 != "" {
		add("set ipv6 next-hop global %s", s.NextHop6)
	}
	if s.MPLSLabel {
		add("set mpls-label")
	}
	if s.LabelIndex != nil {
		add("set label-index %d", *s.LabelIndex)
	}
	out = append(out, pbrRouteMapLines(e)...) // routing: policy routing (pbr.go)

	out = append(out, protoRouteMapLines(e)...) // protocols area (ios_protocols.go)
	if e.Call != "" {
		add("call %s", e.Call)
	}
	if e.OnMatch != "" {
		add("on-match %s", e.OnMatch)
	}
	return out
}

// renderNeighborPolicy renders a neighbor's policy lines (inside router bgp).
func renderNeighborPolicy(w func(depth int, f string, a ...any), n NeighborConfig) {
	if n.SoftReconfigIn {
		w(1, "neighbor %s soft-reconfiguration inbound", n.Address)
	}
	if n.Weight != 0 {
		w(1, "neighbor %s weight %d", n.Address, n.Weight)
	}
	for _, t := range n.NoSendCommunity {
		w(1, "no neighbor %s send-community %s", n.Address, t)
	}
	if n.PrefixListIn != "" {
		w(1, "neighbor %s prefix-list %s in", n.Address, n.PrefixListIn)
	}
	if n.PrefixListOut != "" {
		w(1, "neighbor %s prefix-list %s out", n.Address, n.PrefixListOut)
	}
	renderFilterLists(w, n) // bgp_filterlist.go
	if n.RouteMapIn != "" {
		w(1, "neighbor %s route-map %s in", n.Address, n.RouteMapIn)
	}
	if n.RouteMapOut != "" {
		w(1, "neighbor %s route-map %s out", n.Address, n.RouteMapOut)
	}
}
