package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// show segment-routing mpls ..., show isis segment-routing, show ip ospf
// segment-routing, in the layout of IOS XE where it has one.

// srShowNode is "show segment-routing": one child per data plane.
func srShowNode() *cliNode {
	fam := func(f func(c *cliCtx, v6 bool) error) []*cliNode {
		return []*cliNode{
			kw("ipv4", "IPv4").do(func(c *cliCtx, _ []string) error { return f(c, false) }),
			kw("ipv6", "IPv6").do(func(c *cliCtx, _ []string) error { return f(c, true) }),
		}
	}
	return kw("segment-routing", "Segment routing",
		kw("mpls", "Segment routing with the MPLS data plane",
			kw("state", "State, blocks and problems").do(func(c *cliCtx, _ []string) error { return c.withSR(c.showSRState) }),
			kw("gb", "Global block").do(func(c *cliCtx, _ []string) error {
				return c.withSR(func(st SRStatus) { c.showSRBlock(st.Global, st.GlobalHeld) })
			}),
			kw("lb", "Local block").do(func(c *cliCtx, _ []string) error {
				return c.withSR(func(st SRStatus) { c.showSRBlock(st.Local, st.LocalHeld) })
			}),
			kw("connected-prefix-sid-map", "SIDs of this router's prefixes, and the SIDs in use", fam((*cliCtx).showSRConnected)...),
			kw("mapping-server", "Mapping server entries, configured and received", fam((*cliCtx).showSRMapping)...),
		),
		srteShowNode(), // cli_srte.go
		srv6ShowNode()) // cli_srv6.go
}

// withSR fetches the status and hands it to f, unless segment routing is off.
func (c *cliCtx) withSR(f func(st SRStatus)) error {
	return c.withSRStatus(func(st SRStatus) bool { return st.State != "disabled" }, f)
}

// withSRStatus runs f on the status when there is something to show.
func (c *cliCtx) withSRStatus(runs func(SRStatus) bool, f func(SRStatus)) error {
	var st SRStatus
	if err := c.get("/api/segment-routing", &st); err != nil {
		return err
	}
	if !runs(st) {
		fmt.Fprintln(c.out, "% Segment routing is not configured (segment-routing mpls)")
		return nil
	}
	f(st)
	return nil
}

func (c *cliCtx) srProblems(st SRStatus) {
	for _, p := range st.Problems {
		fmt.Fprintf(c.out, "%% %s\n", p)
	}
	for _, p := range st.Failed {
		fmt.Fprintf(c.out, "%% not installed: %s\n", p)
	}
}

func (c *cliCtx) showSRState(st SRStatus) {
	w := c.out
	held := func(b bool) string {
		if b {
			return ""
		}
		return " (not held)"
	}
	fmt.Fprintf(w, "Segment Routing MPLS State : %s\n", strings.ToUpper(st.State))
	fmt.Fprintf(w, "Global block (SRGB)        : %s%s\n", st.Global, held(st.GlobalHeld))
	fmt.Fprintf(w, "Local block (SRLB)         : %s%s\n", st.Local, held(st.LocalHeld))
	list := func(name string, l []string) {
		if len(l) > 0 {
			fmt.Fprintf(w, "%-27s: %s\n", name, strings.Join(l, ", "))
		}
	}
	list("SR label preferred", st.Preferred)
	list("Explicit null", st.ExplicitNul)
	if len(st.IGPs) == 0 && !st.BGP {
		fmt.Fprintln(w, "% Nothing runs segment routing (segment-routing mpls in router isis, router ospf, ipv6 router ospf or an address family of router bgp)")
	}
	if st.BGP {
		n := 0
		for _, x := range st.SIDs {
			if x.Proto == "bgp" {
				n++
			}
		}
		fmt.Fprintf(w, "%-27s: %d prefix SIDs\n", "BGP", n)
	}
	for _, g := range st.IGPs {
		n := 0
		for _, x := range g.Nodes {
			if x.SR {
				n++
			}
		}
		fmt.Fprintf(w, "%-27s: %d nodes with segment routing, %d adjacency SIDs\n", srProtoName(g.Proto), n, len(g.Adjs))
		if g.Problem != "" {
			fmt.Fprintf(w, "%% %s\n", g.Problem)
		}
	}
	c.srProblems(st)
}

func (c *cliCtx) showSRBlock(b SRBlock, held bool) {
	state := "ENABLED"
	if !held {
		state = "NOT HELD"
	}
	w := c.tab()
	fmt.Fprintf(w, "LABEL-MIN\tLABEL_MAX\tSTATUS\n%d\t%d\t%s\n", b.Lo, b.Hi, state)
	w.Flush()
}

func srProtoName(p string) string {
	return map[string]string{"isis": "IS-IS", "bgp": "BGP", "ospf": "OSPF", "ospf6": "OSPFv3", ospf6IPv4: "OSPFv3 IPv4"}[p]
}

func (c *cliCtx) showSRConnected(v6 bool) error {
	return c.withSR(func(st SRStatus) {
		fmt.Fprint(c.out, "               PREFIX_SID_CONN_MAP_ALGO_0\n\n")
		w := c.tab()
		fmt.Fprintln(w, "Prefix/masklen\tSID\tType\tRange\tSRGB")
		for _, e := range st.Connected {
			if e.Prefix.Addr().Is6() == v6 {
				fmt.Fprintf(w, "%s\t%d\tIndx\t%d\t%s\n", e.Prefix, e.Index, e.Range, srYN(uint64(e.Index)+uint64(e.Range) <= uint64(st.Global.size())))
			}
		}
		w.Flush()
		for _, f := range st.Flex { // flexalgo_config.go
			if len(f.Connected) == 0 || f.Connected[0].Prefix.Addr().Is6() != v6 {
				continue
			}
			fmt.Fprintf(c.out, "\n               PREFIX_SID_CONN_MAP_ALGO_%d\n\n", f.Algorithm)
			w := c.tab()
			fmt.Fprintln(w, "Prefix/masklen\tSID\tType\tRange\tSRGB")
			for _, e := range f.Connected {
				fmt.Fprintf(w, "%s\t%d\tIndx\t%d\tY\n", e.Prefix, e.Index, e.Range)
			}
			w.Flush()
		}
		fmt.Fprint(c.out, "\n               PREFIX_SID_PROTOCOL_ADV_MAP_ALGO_0\n\n")
		c.srSIDTable(st, func(s srSIDStatus) bool { return s.Prefix.Addr().Is6() == v6 })
		c.srProblems(st)
	})
}

func srYN(b bool) string {
	if b {
		return "Y"
	}
	return "N"
}

// srSIDTable prints the SIDs the IGPs know and what the router does with them.
func (c *cliCtx) srSIDTable(st SRStatus, want func(srSIDStatus) bool) {
	w := c.tab()
	fmt.Fprintln(w, "Prefix/masklen\tSID\tLabel\tFlags\tSource\tOutgoing")
	for _, s := range st.SIDs {
		if !want(s) {
			continue
		}
		label, out := "-", ""
		if s.Label != 0 {
			label = strconv.FormatUint(uint64(s.Label), 10)
		}
		var ps []string
		for _, p := range s.Paths {
			l := "Pop Label"
			switch {
			case p.Untagged:
				l = "No Label"
			case len(p.Out) > 0:
				l = labelsText(p.Out)
			}
			ps = append(ps, l+" via "+orStr(p.Iface, strconv.Itoa(p.Ifindex)))
		}
		out = strings.Join(ps, ", ")
		if s.Local {
			out = "local"
		}
		if s.Problem != "" {
			out = "unused: " + s.Problem
		}
		src := srProtoName(s.Proto) + " " + s.Node
		if s.Mapped {
			src += " (mapping server)"
		}
		pfx := s.Prefix.String()
		if s.Algo != 0 {
			pfx += fmt.Sprintf(" algo %d", s.Algo)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\n", pfx, s.Index, label, orDash(s.Flags), src, orDash(out))
	}
	w.Flush()
}

func (c *cliCtx) showSRMapping(v6 bool) error {
	return c.withSR(func(st SRStatus) {
		table := func(title string, es []SRMapEntry) {
			fmt.Fprintf(c.out, "%s\n", title)
			w := c.tab()
			fmt.Fprintln(w, "  Prefix/masklen\tSID\tType\tRange\tPreference\tServer")
			for _, e := range es {
				if e.Prefix.Addr().Is6() == v6 {
					pref := "-"
					if e.Node != "" {
						pref = strconv.Itoa(int(e.Preference))
					}
					fmt.Fprintf(w, "  %s\t%d\tIndx\t%d\t%s\t%s\n", e.Prefix, e.Index, e.Range, pref, orDash(e.Node))
				}
			}
			w.Flush()
		}
		table("Configured entries", st.Mapping)
		for _, g := range st.IGPs {
			table("Entries in "+srProtoName(g.Proto), g.Mapping)
		}
		c.srProblems(st)
	})
}

// srIGPShowNode is "segment-routing" under show isis and show ip ospf.
func srIGPShowNode(proto string, sub ...*cliNode) *cliNode {
	return kw("segment-routing", "Segment routing: SIDs, nodes and adjacency SIDs", sub...).do(func(c *cliCtx, _ []string) error {
		return c.showSROf(proto)
	})
}

func (c *cliCtx) showSROf(proto string) error {
	return c.withSR(func(st SRStatus) {
		for _, g := range st.IGPs {
			if g.Proto == proto {
				c.showSRIGP(st, g)
				return
			}
		}
		fmt.Fprintf(c.out, "%% %s does not run segment routing in the default table\n", srProtoName(proto))
	})
}

// srNameOf is the name the segment routing manager knows the IGP by that has the SID of p:
// OSPFv3 runs once for each address family.
func srNameOf(proto string, p netip.Prefix) string {
	if proto == "ospf6" && p.Addr().Is4() {
		return ospf6IPv4
	}
	return proto
}

func (c *cliCtx) showSRIGP(st SRStatus, g SRIGPStatus) {
	w := c.out
	fmt.Fprintf(w, "%s segment routing, state %s, node %s\n", srProtoName(g.Proto), st.State, orDash(g.Self))
	if g.Problem != "" {
		fmt.Fprintf(w, "%% %s\n", g.Problem)
	}
	fmt.Fprint(w, "\nNodes\n")
	t := c.tab()
	fmt.Fprintln(t, "  Node\tName\tCost\tGlobal block\tLocal block")
	for _, n := range g.Nodes {
		if n.Pseudo {
			continue
		}
		gb := "no segment routing"
		if n.SR {
			gb = blockNames(n.SRGB)
		}
		fmt.Fprintf(t, "  %s\t%s\t%d\t%s\t%s\n", n.ID, orDash(n.Name), n.Cost, gb, blockNames(n.SRLB))
	}
	t.Flush()
	fmt.Fprint(w, "\nAdjacency SIDs of this router\n")
	t = c.tab()
	fmt.Fprintln(t, "  Label\tInterface\tNeighbor\tNext Hop")
	for _, a := range g.Adjs {
		fmt.Fprintf(t, "  %d\t%s\t%s\t%s\n", a.Label, a.Iface, a.Node, a.NextHop)
	}
	t.Flush()
	fmt.Fprint(w, "\nPrefix SIDs\n")
	c.srSIDTable(st, func(s srSIDStatus) bool { return srNameOf(s.Proto, s.Prefix) == g.Proto })
	c.srProblems(st)
}
