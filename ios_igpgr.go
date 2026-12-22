package main

import (
	"fmt"
	"io"
	"slices"
)

// Grammar and rendering of IGP graceful restart (igp_gr.go). IOS XE spells it
// "nsf ietf [restart-interval N]" and "nsf ietf helper {disable|strict-lsa-checking}"
// under router ospf, and "graceful-restart [restart-interval N]" and
// "graceful-restart helper {disable|strict-lsa-checking}" under ipv6 router ospf; FRR
// spells it "graceful-restart [grace-period N]". Both modes accept every form.

func addIGPGRGrammar(g map[string]*cliNode) {
	add := func(mode, rfc string, conf func(b *iosB) (**OSPFGRConfig, *bool)) {
		root := g[mode]
		root.children = slices.DeleteFunc(root.children, func(c *cliNode) bool { return c.word == "graceful-restart" })
		gr := func(b *iosB) *OSPFGRConfig {
			p, _ := conf(b)
			if *p == nil {
				*p = &OSPFGRConfig{}
			}
			return *p
		}
		restart := func(b *iosB, _ []string) error { gr(b).Restart = true; return nil }
		period := func(word string, k int) *cliNode {
			return kw(word, "Grace period announced to the neighbors",
				param("<1-1800>", "Seconds").set(func(b *iosB, t []string) error {
					gr(b).Restart, gr(b).GracePeriod = true, atoi(t[len(t)-1])
					return nil
				})).key(k)
		}
		helper := func() *cliNode {
			return kw("helper", "Help neighbors that restart",
				kw("disable", "Do not help restarting neighbors").set(func(b *iosB, _ []string) error {
					_, d := conf(b)
					*d = true
					return nil
				}),
				kw("strict-lsa-checking", "End helper mode when the topology changes").set(func(b *iosB, _ []string) error {
					gr(b).HelperStrict = true
					return nil
				}),
				kw("enable", "Help one neighbor although the helper is disabled",
					param("A.B.C.D", "Router ID of the neighbor").set(func(b *iosB, t []string) error {
						gr(b).HelperFor = appendUnique(gr(b).HelperFor, t[len(t)-1])
						return nil
					}).many()),
				kw("planned-only", "Help only planned restarts (software restart or upgrade)").set(func(b *iosB, _ []string) error {
					gr(b).HelperPlannedOnly = true
					return nil
				}),
				kw("supported-grace-time", "Longest grace period to accept",
					param("<10-1800>", "Seconds").set(func(b *iosB, t []string) error {
						gr(b).HelperMaxGrace = atoi(t[len(t)-1])
						return nil
					})))
		}
		root.children = append(root.children,
			kw("graceful-restart", "Graceful restart ("+rfc+")", helper(), period("grace-period", 2), period("restart-interval", 2)).set(restart).many(),
			kw("nsf", "Non-stop forwarding",
				kw("ietf", "IETF graceful restart ("+rfc+")", helper(), period("restart-interval", 3)).set(restart).many()))
	}
	add(modeOSPF, "RFC 3623", func(b *iosB) (**OSPFGRConfig, *bool) { return &b.ospf().GR, &b.ospf().GRHelperDisable })
	add(modeOSPF6, "RFC 5187", func(b *iosB) (**OSPFGRConfig, *bool) { return &b.ospf6().GR, &b.ospf6().GRHelperDisable })
}

// renderIGPGR writes the graceful restart lines of an OSPF instance: "nsf ietf" for
// OSPFv2 (prefix "nsf ietf"), "graceful-restart" for OSPFv3, as IOS XE.
func renderIGPGR(w func(depth int, f string, a ...any), prefix string, g *OSPFGRConfig) {
	if g == nil {
		return
	}
	switch {
	case g.Restart && g.GracePeriod != 0:
		w(1, "%s restart-interval %d", prefix, g.GracePeriod)
	case g.Restart:
		w(1, "%s", prefix)
	}
	if g.HelperStrict {
		w(1, "%s helper strict-lsa-checking", prefix)
	}
	for _, r := range g.HelperFor {
		w(1, "%s helper enable %s", prefix, r)
	}
	if g.HelperPlannedOnly {
		w(1, "%s helper planned-only", prefix)
	}
	if g.HelperMaxGrace > 0 {
		w(1, "%s helper supported-grace-time %d", prefix, g.HelperMaxGrace)
	}
}

// igpGRLines adds graceful restart to "show ip ospf" and "show ipv6 ospf".
func igpGRLines(w io.Writer, g *IGPGRStatus) {
	if g == nil {
		return
	}
	state := "disabled"
	if g.Configured {
		state = fmt.Sprintf("enabled, grace period %d s", g.GracePeriod)
	}
	helper := "helper enabled"
	switch {
	case g.HelperDisabled:
		helper = "helper disabled"
	case g.HelperStrict:
		helper = "helper enabled, strict LSA checking"
	}
	fmt.Fprintf(w, " Graceful restart: %s; %s\n", state, helper)
	switch {
	case g.Restarting:
		fmt.Fprintf(w, " Graceful restart in progress: %s of the grace period left, %d kernel routes kept\n", g.GraceLeft, g.KernelKept)
	case g.Restarted:
		fmt.Fprintf(w, " Last graceful restart: %s after %s, %d kernel routes kept, %d stale routes deleted\n",
			g.ExitReason, g.Took, g.KernelKept, g.StaleSwept)
	}
	if g.Helping > 0 {
		fmt.Fprintf(w, " Helping %d restarting neighbors\n", g.Helping)
	}
}
