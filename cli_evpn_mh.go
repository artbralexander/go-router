package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// "show evpn es [detail]", "show evpn es-evi" and "show evpn l2-nh" (FRR's names;
// "show l2vpn evpn ethernet-segment" is IOS's) from /api/evpn/es.

func esShowNode(word string) *cliNode {
	return kw(word, "Ethernet segments (multihoming)",
		kw("detail", "VTEPs, election and filter of each segment").do(func(c *cliCtx, _ []string) error { return c.showES(true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showES(false) })
}

func esEVIShowNode() *cliNode {
	return kw("es-evi", "Designated forwarder per Ethernet segment and VNI").do(func(c *cliCtx, _ []string) error { return c.showESEVI() })
}

func l2NHShowNode() *cliNode {
	return kw("l2-nh", "Next hop groups toward the VTEPs of Ethernet segments").do(func(c *cliCtx, _ []string) error { return c.showL2NH() })
}

func (c *cliCtx) showES(detail bool) error {
	var st MHStatus
	if err := c.get("/api/evpn/es", &st); err != nil {
		return err
	}
	if st.Hold != "" {
		fmt.Fprintf(c.out, "Member links are held down: %s\n", st.Hold)
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% %s\n", st.Error)
	}
	if detail {
		c.esDetail(st)
	} else if len(st.Segments) > 0 {
		w := c.tab()
		fmt.Fprintln(w, "ESI\tSegment\tPort\tState\tDF\tVTEPs")
		for _, s := range st.Segments {
			id, port, state, df := "-", "-", "remote", "-"
			if s.Local {
				id, port, state, df = fmt.Sprint(s.ID), s.Port, map[bool]string{true: "up", false: "down"}[s.Up], esDF(s)
			}
			var vs []string
			for _, v := range s.VTEPs {
				if !v.Self {
					vs = append(vs, v.Address)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ESI, id, port, state, df, orStr(strings.Join(vs, ", "), "-"))
		}
		w.Flush()
	} else {
		fmt.Fprintln(c.out, "No Ethernet segments")
	}
	for _, i := range st.Idle {
		fmt.Fprintf(c.out, "Ethernet segment %d%s is not used: %s\n", i.ID, map[bool]string{true: " on " + i.Port, false: ""}[i.Port != ""], i.Why)
	}
	return nil
}

// esDF sums up the elections of a segment: yes, no, or for how many VNIs.
func esDF(s MHSegmentStatus) string {
	n := 0
	for _, v := range s.VNIs {
		if v.DF {
			n++
		}
	}
	switch {
	case len(s.VNIs) == 0:
		return "-"
	case n == 0:
		return "no"
	case n == len(s.VNIs):
		return "yes"
	}
	return fmt.Sprintf("%d of %d VNIs", n, len(s.VNIs))
}

func (c *cliCtx) esDetail(st MHStatus) {
	if len(st.Uplinks) > 0 {
		var us []string
		for _, u := range slices.Sorted(maps.Keys(st.Uplinks)) {
			us = append(us, u+" "+map[bool]string{true: "up", false: "down"}[st.Uplinks[u]])
		}
		fmt.Fprintf(c.out, "Tracked uplinks: %s\n", strings.Join(us, ", "))
	}
	fmt.Fprintf(c.out, "Start-up delay %d s, MAC hold time %d s\n", st.Delay, st.MACHold)
	if st.Lease > 0 {
		fmt.Fprintf(c.out, "If this daemon stood still, its ports would stop forwarding for the segments in %s (%s)\n",
			time.Duration(st.Lease)*time.Millisecond, st.LeaseWhy)
	}
	for _, s := range st.Segments {
		fmt.Fprintf(c.out, "\nESI %s\n", s.ESI)
		if s.Local {
			state := "up"
			if !s.Up {
				state = "down (" + s.Why + ")"
			}
			fmt.Fprintf(c.out, "  Segment %d on %s (%s), %s", s.ID, s.Port, strings.Join(s.Members, ", "), state)
			if !s.Since.IsZero() {
				fmt.Fprintf(c.out, " for %s", time.Since(s.Since).Round(time.Second))
			}
			fmt.Fprintf(c.out, "\n  LACP system ID %s\n", orStr(s.LACPMAC, "the port-channel's own (set \"lacp system-mac\", the same on every VTEP)"))
			if s.Single {
				fmt.Fprintln(c.out, "  Single-active: only the designated forwarder of a VNI forwards for the site")
			}
			if s.ConfPref != nil {
				fmt.Fprintf(c.out, "  Non-revertive: configured preference %d is not announced while another VTEP has the role\n", *s.ConfPref)
			}
			if s.Warning != "" {
				fmt.Fprintf(c.out, "  Warning: %s\n", s.Warning)
			}
			if s.WaitLeft > 0 {
				fmt.Fprintf(c.out, "  First election within %d s\n", s.WaitLeft)
			}
		} else {
			fmt.Fprintln(c.out, "  Segment of other VTEPs")
		}
		for _, v := range s.VTEPs {
			who := ""
			if v.Self {
				who = " (this router)"
			}
			df := "no Ethernet segment route: not in the election"
			if v.ES {
				df = "algorithm " + v.Alg
				if strings.HasSuffix(v.Alg, "preference") {
					df += fmt.Sprintf(", preference %d", v.Pref)
				}
				if v.DP {
					df += ", non-revertive"
				}
				if v.AC {
					df += ", access-driven"
				}
			}
			fwd := "forwards"
			if !v.AD {
				fwd = "does not forward (no Ethernet A-D route)"
			} else if v.Single {
				fwd = "single-active"
			}
			fmt.Fprintf(c.out, "  VTEP %s%s: %s; %s\n", v.Address, who, df, fwd)
		}
		for _, v := range s.VNIs {
			fmt.Fprintf(c.out, "  VNI %s: ", v.name())
			if s.Local {
				fmt.Fprintf(c.out, "port %s, %s, ", v.Port, dfText(v))
			}
			fmt.Fprintf(c.out, "%d MACs, other VTEPs %s\n", v.MACs, orStr(strings.Join(v.VTEPs, ", "), "none"))
			if v.Blocked {
				fmt.Fprintln(c.out, "    the port is blocked in both directions")
			}
			if s.Local && !s.Single {
				fmt.Fprintf(c.out, "    flooded frames kept off the segment: %d as not DF, %d by split horizon\n", v.DropNotDF, v.DropHorizon)
			}
		}
	}
}

// name is the VNI or instance, and the service in it.
func (v MHVNIStatus) name() string {
	return strings.TrimSuffix(fmt.Sprintf("%d %s", v.VNI, v.Service), " ")
}

func dfText(v MHVNIStatus) string {
	switch {
	case v.DF:
		return "designated forwarder (" + v.Why + ")"
	case v.Winner != "":
		return fmt.Sprintf("not DF: %s is (%s)", v.Winner, v.Why)
	}
	return "not DF: " + v.Why
}

func (c *cliCtx) showESEVI() error {
	var st MHStatus
	if err := c.get("/api/evpn/es", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "VNI\tESI\tPort\tDF\tDF address\tReason")
	for _, s := range st.Segments {
		for _, v := range s.VNIs {
			df := "-"
			if s.Local {
				df = map[bool]string{true: "yes", false: "no"}[v.DF]
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", v.name(), s.ESI, orStr(v.Port, "remote"), df, orStr(v.Winner, "-"), orStr(v.Why, "-"))
		}
	}
	return w.Flush()
}

func (c *cliCtx) showL2NH() error {
	var st MHStatus
	if err := c.get("/api/evpn/es", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Group\tVNI\tESI\tMACs\tVTEPs\tBalancing")
	for _, g := range st.Groups {
		fmt.Fprintf(w, "%d\t%d\t%s\t%d\t%s\t%s\n", g.ID, g.VNI, g.ESI, g.MACs, strings.Join(g.VTEPs, ", "), map[bool]string{true: "per flow", false: "per MAC"}[g.Kernel])
	}
	return w.Flush()
}
