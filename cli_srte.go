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
		} else if p.SRv6 != nil && p.SRv6.BindingSID.IsValid() {
			bsid = p.SRv6.BindingSID.String()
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
	case p.SRv6 != nil && p.SRv6.BindingSID.IsValid():
		fmt.Fprintf(w, "  Binding SID: %s\n", p.SRv6.BindingSID)
	}
	if p.Dataplane == "srv6" {
		fmt.Fprintln(w, "  Data plane: SRv6")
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
			if len(l.SIDs) > 0 {
				fmt.Fprintf(w, "        SIDs: %s\n", srSIDs(l.SIDs))
			}
			if l.Problem != "" && l.Problem != x.Problem {
				fmt.Fprintf(w, "        Not used: %s\n", l.Problem)
			}
		}
	}
	if p.SRv6 != nil {
		c.showSRv6Policy(p.SRv6)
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
func (c *cliCtx) colorText(color uint32, nh, sid netip.Addr) string {
	var st SRPoliciesStatus
	if err := c.get("/api/segment-routing/policies", &st); err != nil {
		return fmt.Sprintf("Color %d", color)
	}
	for _, p := range st.Policies {
		if p.Color != color || p.Endpoint != nh {
			continue
		}
		if why := srPolicyRefuses(p, sid); p.Up && why != "" {
			return fmt.Sprintf("Color %d, not over segment routing policy %s (%s): IGP path", color, p.Name, why)
		}
		if p.Up {
			return fmt.Sprintf("Color %d, segment routing policy %s", color, p.Name)
		}
		return fmt.Sprintf("Color %d, segment routing policy %s is down: IGP path", color, p.Name)
	}
	return fmt.Sprintf("Color %d, no segment routing policy: IGP path", color)
}

// srPolicyRefuses says why a policy that is up does not carry a route's packets: sid is the
// route's service SID.
func srPolicyRefuses(p SRPolicyStatus, sid netip.Addr) string {
	switch {
	case p.SRv6 == nil && sid.IsValid():
		return "it is one of MPLS, and the route has an SRv6 SID"
	case p.SRv6 == nil:
		return ""
	case !p.SRv6.Installed:
		return p.SRv6.Problem
	case !sid.IsValid():
		return p.SRv6.Plain
	}
	return ""
}

func srSIDs(l []netip.Addr) string {
	var out []string
	for _, a := range l {
		out = append(out, a.String())
	}
	return strings.Join(out, ", ")
}

// showSRv6Policy is the forwarding part of a policy over SRv6.
func (c *cliCtx) showSRv6Policy(x *SRv6PolicyStatus) {
	fmt.Fprintln(c.out, "  Forwarding: H.Encaps.Red")
	for _, l := range x.Lists {
		fmt.Fprintf(c.out, "    segment list %s", srSIDs(l.SIDs))
		if len(x.Lists) > 1 {
			fmt.Fprintf(c.out, ", weight %d", l.Weight)
		}
		fmt.Fprintln(c.out)
	}
	if x.Installed {
		fmt.Fprintf(c.out, "    Packets: %d, bytes: %d, dropped: %d\n", x.Packets, x.Bytes, x.Dropped)
	} else {
		fmt.Fprintf(c.out, "    Not installed: %s\n", x.Problem)
	}
	if x.Plain != "" {
		fmt.Fprintf(c.out, "    Only for routes with a service SID: %s\n", x.Plain)
	}
}
