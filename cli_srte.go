package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// show segment-routing traffic-eng policy, in the layout of IOS XE.

// srPolicies is the answer of /api/segment-routing/policies.
func (r *Router) srPolicies() SRPoliciesStatus {
	out := r.sr.Policies(time.Now())
	for i := range out.Policies {
		for j := range out.Policies[i].Paths {
			h := &out.Policies[i].Paths[j]
			h.Iface = ifNameOf(h.Ifindex)
		}
	}
	c := r.config()
	if len(out.Policies) > 0 || c == nil || c.srTE() == nil || c.srMPLS() != nil {
		return out
	}
	// without "segment-routing mpls" nothing runs that would work them out
	st := srteCompute(&srteNet{res: &srResult{}, off: "segment-routing mpls is not configured"}, compileSRTE(c.srTE()), nil)
	for i := range st.pol {
		st.pol[i].Since = ""
	}
	out.Policies = append(out.Policies, st.pol...)
	return out
}

func srteShowNode() *cliNode {
	show := func(c *cliCtx, keep func(SRPolicyStatus) bool) error {
		var st SRPoliciesStatus
		if err := c.get("/api/segment-routing/policies", &st); err != nil {
			return err
		}
		n := 0
		for _, p := range st.Policies {
			if keep(p) {
				if n++; n > 1 {
					fmt.Fprintln(c.out)
				}
				c.showSRPolicy(p)
			}
		}
		if n == 0 {
			fmt.Fprintln(c.out, "% No such segment routing policy")
		}
		if st.Ignored > 0 {
			fmt.Fprintf(c.out, "\n%% %d candidate paths from BGP are over the limit of %d and not used\n", st.Ignored, srteMaxBGP)
		}
		return nil
	}
	every := func(SRPolicyStatus) bool { return true }
	return kw("traffic-eng", "Segment routing policies", kw("policy", "Policies, their candidate paths and what they push",
		kw("all", "All policies").do(func(c *cliCtx, _ []string) error { return show(c, every) }),
		kw("name", "One policy", param("WORD", "Name").do(func(c *cliCtx, a []string) error {
			return show(c, func(p SRPolicyStatus) bool { return p.Name == a[0] })
		})),
		kw("summary", "One line each").do(func(c *cliCtx, _ []string) error { return c.showSRPolicySummary() }),
	).do(func(c *cliCtx, _ []string) error { return show(c, every) }))
}

func srPolicyState(p SRPolicyStatus) string {
	if p.Up {
		return "up"
	}
	return "down"
}

func srLabels(ls []uint32) string {
	if len(ls) == 0 {
		return "none"
	}
	return strings.Trim(fmt.Sprint(ls), "[]")
}

func (c *cliCtx) showSRPolicySummary() error {
	var st SRPoliciesStatus
	if err := c.get("/api/segment-routing/policies", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tColor\tEnd-point\tState\tBinding SID\tFor")
	for _, p := range st.Policies {
		end := "-"
		if p.Endpoint.IsValid() {
			end = p.Endpoint.String()
		}
		bsid := "-"
		if p.BindingSID != 0 {
			bsid = fmt.Sprint(p.BindingSID)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\n", p.Name, p.Color, end, srPolicyState(p), bsid, orDash(p.Since))
	}
	return w.Flush()
}

func (c *cliCtx) showSRPolicy(p SRPolicyStatus) {
	w := c.out
	if p.Endpoint.IsValid() {
		fmt.Fprintf(w, "Name: %s (Color: %d End-point: %s)\n", p.Name, p.Color, p.Endpoint)
	} else {
		fmt.Fprintf(w, "Name: %s\n", p.Name)
	}
	fmt.Fprintf(w, "  Status: %s", srPolicyState(p))
	if p.Since != "" {
		fmt.Fprintf(w, " for %s", p.Since)
	}
	fmt.Fprintln(w)
	if !p.Up {
		fmt.Fprintf(w, "    Reason: %s\n    Traffic with this colour takes the IGP's path to the next hop\n", p.Problem)
	}
	switch {
	case p.BindingProblem != "":
		fmt.Fprintf(w, "  Binding SID: none (%s)\n", p.BindingProblem)
	case p.BindingSID != 0:
		fmt.Fprintf(w, "  Binding SID: %d\n", p.BindingSID)
	}
	if len(p.Candidates) > 0 {
		fmt.Fprintln(w, "  Candidate-paths:")
	}
	for _, x := range p.Candidates {
		state := "valid"
		if x.Active {
			state = "active"
		} else if !x.Valid {
			state = "not valid"
		}
		fmt.Fprintf(w, "    Preference %d (%s", x.Preference, x.Origin)
		if x.Originator != "" {
			fmt.Fprintf(w, ", %s, discriminator %d", x.Originator, x.Discriminator)
		}
		fmt.Fprintf(w, "): %s\n", state)
		if x.Name != "" {
			fmt.Fprintf(w, "      Name: %s\n", x.Name)
		}
		if x.Problem != "" {
			fmt.Fprintf(w, "      Reason: %s\n", x.Problem)
		}
		if x.Dynamic {
			what := "metric type igp"
			if x.Metric != "" {
				what = "metric type " + x.Metric
			}
			if x.Algorithm != 0 {
				what = fmt.Sprintf("algorithm %d", x.Algorithm)
			}
			fmt.Fprintf(w, "      Dynamic: %s\n", what)
		}
		for _, l := range x.Lists {
			if l.Name != "" || !x.Dynamic {
				fmt.Fprintf(w, "      Explicit: segment-list %s, weight %d\n", orDash(l.Name), l.Weight)
			}
			if len(l.Labels) > 0 {
				fmt.Fprintf(w, "        Labels: %s\n", srLabels(l.Labels))
			}
			if l.Problem != "" && l.Problem != x.Problem {
				fmt.Fprintf(w, "        Not used: %s\n", l.Problem)
			}
		}
	}
	if len(p.Paths) == 0 {
		return
	}
	fmt.Fprintln(w, "  Forwarding:")
	weighted := slices.ContainsFunc(p.Paths, func(h PathNH) bool { return h.Weight > 0 })
	for _, h := range p.Paths {
		fmt.Fprintf(w, "    via %s, %s, labels %s", h.Addr, orDash(h.Iface), srLabels(h.Labels))
		if weighted {
			fmt.Fprintf(w, ", weight %d", max(h.Weight, 1))
		}
		fmt.Fprintln(w)
	}
}

// colorText says what the colour of a route does: where its packets go.
func (c *cliCtx) colorText(color uint32, nh netip.Addr) string {
	var st SRPoliciesStatus
	if err := c.get("/api/segment-routing/policies", &st); err != nil {
		return fmt.Sprintf("Color %d", color)
	}
	for _, p := range st.Policies {
		if p.Color != color || p.Endpoint != nh {
			continue
		}
		if p.Up {
			return fmt.Sprintf("Color %d, segment routing policy %s", color, p.Name)
		}
		return fmt.Sprintf("Color %d, segment routing policy %s is down: IGP path", color, p.Name)
	}
	return fmt.Sprintf("Color %d, no segment routing policy: IGP path", color)
}
