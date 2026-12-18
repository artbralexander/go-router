package main

import (
	"fmt"
	"net/netip"
)

// show ip static route [vrf NAME], show ipv6 static route [vrf NAME]: every
// configured line and whether it is used, a backup, or why it cannot forward.

func staticShowNode(fam string) *cliNode {
	run := func(c *cliCtx, _ []string) error { return c.showStaticLines(fam) }
	return kw("static", "Static route lines and their state",
		kw("route", "Every configured static route and whether it is used",
			kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name").do(run))...),
		).do(run))
}

func (c *cliCtx) showStaticLines(fam string) error {
	var lines []lineView
	if err := c.get("/api/static", &lines); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Codes: > used, B backup, D cannot forward now")
	for _, l := range lines {
		p, err := netip.ParsePrefix(l.Line.Prefix)
		if err != nil || famOf(p) != fam {
			continue
		}
		code := "D"
		switch {
		case l.Active:
			code = ">"
		case len(l.Reason) >= 6 && l.Reason[:6] == "backup":
			code = "B"
		}
		line := staticRouteLine(l.Line, "")
		fmt.Fprintf(c.out, "%s %s\n", code, line)
		if l.Reason != "" {
			fmt.Fprintf(c.out, "    %s\n", l.Reason)
		}
	}
	return nil
}
