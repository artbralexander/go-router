package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// show isis | ip ospf | ipv6 ospf | ospfv3 flex-algo [N], topology flex-algo N and rib flex-algo N, in the
// layout of IOS XE. All of it comes from /api/segment-routing.

// flexShowNodes adds the commands to the show nodes of an IGP.
func flexShowNodes(proto string, nodes []*cliNode) []*cliNode {
	algo := func(f func(c *cliCtx, w flexShown)) *cliNode {
		return kw("flex-algo", "In a flexible algorithm", param("<128-255>", "Algorithm").do(func(c *cliCtx, t []string) error {
			return c.showFlex(proto, atoi(t[len(t)-1]), f)
		}))
	}
	add := func(name, help string, n *cliNode) {
		i := slices.IndexFunc(nodes, func(x *cliNode) bool { return x.word == name })
		if i < 0 {
			nodes = append(nodes, kw(name, help))
			i = len(nodes) - 1
		}
		nodes[i].children = append(nodes[i].children, n)
	}
	add("topology", "Paths to the routers", algo((*cliCtx).showFlexTopology))
	add("rib", "Prefixes and their paths", algo((*cliCtx).showFlexRIB))
	return append(nodes, kw("flex-algo", "Flexible algorithms: definitions and participation",
		param("<128-255>", "Algorithm").do(func(c *cliCtx, t []string) error {
			return c.showFlex(proto, atoi(t[len(t)-1]), (*cliCtx).showFlexAlgo)
		})).do(func(c *cliCtx, _ []string) error { return c.showFlex(proto, 0, (*cliCtx).showFlexAlgo) }))
}

// ospfv3FlexNodes are the same commands under "show ospfv3", for the instances that its
// scope selects.
func ospfv3FlexNodes(show func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error) []*cliNode {
	of := func(f func(c *cliCtx, w flexShown)) func(c *cliCtx, a []string) error {
		return show(func(c *cliCtx, i OSPFv3Instance, a []string) {
			c.ospfv3Head(i)
			if i.VRF != "" {
				fmt.Fprintln(c.out, "% Flexible algorithms run in the default table only")
				return
			}
			proto, algo := "ospf6", 0
			if i.Family == "ipv4" {
				proto = ospf6IPv4
			}
			if len(a) > 0 {
				algo = atoi(a[0])
			}
			if err := c.showFlex(proto, algo, f); err != nil {
				fmt.Fprintf(c.out, "%% %v\n", err)
			}
		})
	}
	algo := func(f func(c *cliCtx, w flexShown)) *cliNode {
		return kw("flex-algo", "In a flexible algorithm", param("<128-255>", "Algorithm").do(of(f)))
	}
	return []*cliNode{
		kw("topology", "Paths to the routers", algo((*cliCtx).showFlexTopology)),
		kw("rib", "Prefixes and their paths", algo((*cliCtx).showFlexRIB)),
		kw("flex-algo", "Flexible algorithms: definitions and participation", param("<128-255>", "Algorithm").do(of((*cliCtx).showFlexAlgo))).
			do(of((*cliCtx).showFlexAlgo)),
	}
}

// flexShown is what the commands print: an algorithm in the areas it is configured in.
type flexShown struct {
	proto string
	algo  uint8
	areas []FlexAlgoStatus
	names map[string]string // of nodes
	sids  []srSIDStatus
}

func (w flexShown) node(id string) string { return orStr(w.names[id], id) }

func (w flexShown) area(a string) string {
	if w.proto == "isis" {
		return "IS-IS " + strings.ToUpper(a[:1]) + a[1:]
	}
	return "Area " + a
}

func (c *cliCtx) showFlex(proto string, algo int, f func(*cliCtx, flexShown)) error {
	show := func(st SRStatus) {
		var all []FlexAlgoStatus
		w := flexShown{proto: proto, names: map[string]string{}, sids: st.SIDs}
		for _, g := range st.IGPs {
			if g.Proto == proto {
				all = g.Flex
				for _, n := range g.Nodes {
					w.names[n.ID] = n.Name
				}
			}
		}
		var algos []uint8
		for _, x := range all {
			if algo == 0 || int(x.Algorithm) == algo {
				algos = append(algos, x.Algorithm)
			}
		}
		slices.Sort(algos)
		algos = slices.Compact(algos)
		if len(algos) == 0 {
			if algo != 0 {
				fmt.Fprintf(c.out, "%% %s has no flex-algo %d\n", srProtoName(proto), algo)
			} else {
				fmt.Fprintf(c.out, "%% %s has no flexible algorithm\n", srProtoName(proto))
			}
			return
		}
		for _, n := range algos {
			w.algo = n
			w.areas = slices.DeleteFunc(slices.Clone(all), func(x FlexAlgoStatus) bool { return x.Algorithm != n })
			f(c, w)
		}
	}
	return c.withSRStatus(func(st SRStatus) bool { // they run for SRv6 without labels too
		return st.State != "disabled" || slices.ContainsFunc(st.IGPs, func(g SRIGPStatus) bool { return g.Proto == proto && len(g.Flex) > 0 })
	}, show)
}

func (c *cliCtx) showFlexAlgo(w flexShown) {
	yes := func(b bool) string {
		if b {
			return "Yes"
		}
		return "No"
	}
	fmt.Fprintf(c.out, "Flex-Algo %d:\n", w.algo)
	rules := func(d *FlexDefStatus, indent string) {
		for _, r := range []struct {
			name string
			l    []string
		}{{"Exclude-any", d.ExcludeAny}, {"Include-any", d.IncludeAny}, {"Include-all", d.IncludeAll}} {
			if len(r.l) > 0 {
				fmt.Fprintf(c.out, "%s%s Affinities: %s\n", indent, r.name, flexList(r.l))
			}
		}
		var gs []string
		for _, g := range d.ExcludeSRLG {
			gs = append(gs, strconv.FormatUint(uint64(g), 10))
		}
		if len(gs) > 0 {
			fmt.Fprintf(c.out, "%sExclude-any SRLGs: %s\n", indent, flexList(gs))
		}
	}
	for _, a := range w.areas {
		fmt.Fprintf(c.out, "  %s\n", w.area(a.Area))
		if d := a.Definition; d != nil {
			local := ""
			if d.Local {
				local = ", (Local)"
			}
			fmt.Fprintf(c.out, "    Definition Priority: %d\n", d.Priority)
			fmt.Fprintf(c.out, "    Definition Source: %s%s\n", w.node(d.Node), local)
			if l := a.Local; l != nil {
				same := *l
				same.Node, same.Local, same.Priority = d.Node, d.Local, d.Priority
				fmt.Fprintf(c.out, "    Definition Equal to Local: %s\n", yes(jsonEqual(&same, d)))
			}
			fmt.Fprintf(c.out, "    Definition Metric Type: %s\n", d.MetricType)
			fmt.Fprintf(c.out, "    Definition Flex-Algo Prefix Metric: %s\n", yes(d.PrefixMetric))
			rules(d, "    Definition ")
		}
		if a.Active {
			fmt.Fprintln(c.out, "    Disabled: No")
		} else {
			fmt.Fprintf(c.out, "    Disabled: Yes (%s)\n", a.Reason)
		}
		for _, o := range a.Offers {
			if a.Definition == nil || o.Node != a.Definition.Node {
				fmt.Fprintf(c.out, "    Definition not used: %s, priority %d, metric type %s\n", w.node(o.Node), o.Priority, o.MetricType)
			}
		}
	}
	a := w.areas[0]
	fmt.Fprintf(c.out, "  Local Priority: %d\n", a.Local.Priority)
	adv := "No"
	if a.Advertised {
		adv = "Yes"
	} else if a.LocalReason != "" {
		adv = "No (" + a.LocalReason + ")"
	}
	fmt.Fprintf(c.out, "  Local Definition Advertised: %s\n\n", adv)
}

func flexPathRows(ps []lfibPath) (out [][2]string) {
	for _, p := range ps {
		out = append(out, [2]string{nextHopText(p.NextHop), orStr(p.Iface, strconv.Itoa(p.Ifindex))})
	}
	if len(out) == 0 {
		out = [][2]string{{"-", "-"}}
	}
	return out
}

func (c *cliCtx) flexHead(w flexShown, a FlexAlgoStatus, what string) bool {
	fmt.Fprintf(c.out, "\nFlex-algo %d, %s, %s\n", w.algo, w.area(a.Area), what)
	if !a.Active {
		fmt.Fprintf(c.out, "%% Disabled: %s\n", a.Reason)
	}
	return a.Active
}

func (c *cliCtx) showFlexTopology(w flexShown) {
	for _, a := range w.areas {
		if !c.flexHead(w, a, "paths to routers") {
			continue
		}
		t := c.tab()
		fmt.Fprintln(t, "System Id\tMetric\tNext-Hop\tInterface")
		for _, n := range a.Nodes {
			name, m := w.node(n.Node), strconv.FormatUint(uint64(n.Metric), 10)
			for _, r := range flexPathRows(n.Paths) {
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", name, m, r[0], r[1])
				name, m = "", ""
			}
		}
		t.Flush()
	}
}

func (c *cliCtx) showFlexRIB(w flexShown) {
	for _, a := range w.areas {
		if !c.flexHead(w, a, "prefixes") {
			continue
		}
		t := c.tab()
		fmt.Fprintln(t, "Prefix\tMetric\tSID\tSource\tNext-Hop\tInterface")
		for _, p := range a.Routes {
			head := fmt.Sprintf("%s\t%d\t%d\t%s", p.Prefix, p.Metric, p.Index, w.node(p.Node))
			for _, r := range flexPathRows(p.Paths) {
				fmt.Fprintf(t, "%s\t%s\t%s\n", head, r[0], r[1])
				head = "\t\t\t"
			}
		}
		t.Flush()
		if len(a.Locators) == 0 {
			continue
		}
		fmt.Fprintf(c.out, "\nFlex-algo %d, %s, SRv6 locators\n", w.algo, w.area(a.Area))
		t = c.tab()
		fmt.Fprintln(t, "Locator\tMetric\tSource\tNext-Hop\tInterface")
		for _, l := range a.Locators {
			head := fmt.Sprintf("%s\t%d\t%s", l.Prefix, l.Metric, w.node(l.Node))
			if l.Unused != "" {
				fmt.Fprintf(t, "%s\tno route\t-\n", head)
				continue
			}
			for _, r := range flexPathRows(l.Paths) {
				fmt.Fprintf(t, "%s\t%s\t%s\n", head, r[0], r[1])
				head = "\t\t"
			}
		}
		t.Flush()
		for _, l := range a.Locators {
			if l.Unused != "" {
				fmt.Fprintf(c.out, "%% %s has no route of the algorithm: %s\n", l.Prefix, l.Unused)
			}
		}
	}
	for _, s := range w.sids {
		mine := s.Proto == w.proto
		if w.proto == "ospf6" || w.proto == ospf6IPv4 { // the SIDs of both are OSPFv3's
			mine = s.Proto == "ospf6" && s.Prefix.Addr().Is4() == (w.proto == ospf6IPv4)
		}
		if mine && s.Algo == w.algo && s.Problem != "" {
			fmt.Fprintf(c.out, "%% %s index %d: unused: %s\n", s.Prefix, s.Index, s.Problem)
		}
	}
}
