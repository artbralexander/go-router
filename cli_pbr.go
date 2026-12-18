package main

// show ip policy / show ipv6 policy (pbr.go).

import (
	"fmt"
	"strings"
)

func pbrShowNode(v6 bool) *cliNode {
	return kw("policy", "Policy routing").do(func(c *cliCtx, _ []string) error { return c.showPolicyRouting(v6) })
}

func (c *cliCtx) showPolicyRouting(v6 bool) error {
	var st PBRStatus
	if err := c.get("/api/pbr", &st); err != nil {
		return err
	}
	fam := pbrFamily(v6)
	fmt.Fprintf(c.out, "%-24s %s\n", "Interface", "Route map")
	maps := map[string]bool{}
	for _, b := range st.Bindings {
		if b.Family != fam {
			continue
		}
		name := b.Interface
		if name == "" {
			name = "local"
		}
		vrf := ""
		if b.VRF != "" {
			vrf = " (vrf " + b.VRF + ")"
		}
		fmt.Fprintf(c.out, "%-24s %s%s\n", name, b.RouteMap, vrf)
		maps[b.RouteMap] = true
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% %s\n", st.Error)
	}
	if st.Note != "" {
		fmt.Fprintf(c.out, "Note: %s\n", st.Note)
	}
	for _, cl := range sortedPBRClauses(st.Clauses) {
		if cl.Family != fam {
			continue
		}
		vrf := ""
		if cl.VRF != "" {
			vrf = ", traffic in vrf " + cl.VRF
		}
		fmt.Fprintf(c.out, "\nroute-map %s, %s, sequence %d%s\n", cl.RouteMap, cl.Action, cl.Seq, vrf)
		if cl.Set != "" {
			fmt.Fprintf(c.out, "  Set: %s\n", cl.Set)
		}
		var via []string
		if cl.NextHop != "" {
			via = append(via, "via "+cl.NextHop)
		}
		if cl.Iface != "" {
			via = append(via, cl.Iface)
		}
		if cl.Table != 0 {
			via = append(via, fmt.Sprintf("table %d", cl.Table))
		}
		state := cl.State
		if len(via) > 0 {
			state += " (" + strings.Join(via, ", ") + ")"
		}
		fmt.Fprintf(c.out, "  State: %s\n", state)
		fmt.Fprintf(c.out, "  Policy routing matches: %d packets, %d bytes\n", cl.Packets, cl.Bytes)
	}
	return nil
}

// pbrMatches sums the counters of a route-map entry over its families and VRFs.
func pbrMatches(st *PBRStatus, name string, seq int) (pk, by uint64, ok bool) {
	if st == nil {
		return 0, 0, false
	}
	for _, cl := range st.Clauses {
		if cl.RouteMap == name && cl.Seq == seq {
			pk, by, ok = pk+cl.Packets, by+cl.Bytes, true
		}
	}
	return
}
