package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// "show vrf leaks [VRF]": the routes leaked between local VRFs (vrfleak.go), with
// the BGP attributes the importing VRF's BGP got (vrfleak_bgp.go).

func vrfLeaksShowNode() *cliNode {
	return kw("leaks", "Routes leaked between VRFs on this router",
		param("WORD", "Importing VRF").do(func(c *cliCtx, a []string) error { return c.showVRFLeaks(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showVRFLeaks("") })
}

func (c *cliCtx) showVRFLeaks(vrf string) error {
	var pairs []LeakStatus
	if err := c.get("/api/vrf-leak", &pairs); err != nil {
		return err
	}
	var rs []LeakedRoute
	if err := c.get("/api/vrf-leak/routes?vrf="+url.QueryEscape(vrf), &rs); err != nil {
		return err
	}
	if len(pairs) == 0 {
		fmt.Fprintln(c.out, "% No VRFs share a route target")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "From\tTo\tRoute targets\tExport map\tImport map")
	for _, p := range pairs {
		if vrf != "" && p.To != vrf {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.From, p.To, orDash(strings.Join(p.RTs, " ")), orDash(p.ExportMap), orDash(p.ImportMap))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, p := range pairs {
		if p.StaticsHeld > 0 && (vrf == "" || p.To == vrf) {
			fmt.Fprintf(c.out, "%d static routes of %s are not leaked to %s: redistribute them in its BGP, or enter \"export static\" in \"vrf definition %s\"\n", p.StaticsHeld, p.From, p.To, p.From)
		}
	}
	fmt.Fprintln(c.out)
	w = c.tab()
	fmt.Fprintln(w, "VRF\tNetwork\tFrom\tProto\tNext Hop\tMetric\tTag\tBGP\tPath")
	for _, r := range rs {
		nh := r.NextHop
		if nh == "" {
			nh = "directly connected"
		}
		if r.Iface != "" {
			nh += ", " + r.Iface
		}
		tag, bgp, path := "", "no", ""
		if r.Tag != 0 {
			tag = strconv.FormatUint(uint64(r.Tag), 10)
		}
		if r.BGP {
			bgp, path = "yes", r.ASPath
			if path == "" {
				path = "Local"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.To, r.Prefix, r.From, r.Proto, nh, r.Metric, orDash(tag), bgp, path)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nTotal leaked routes: %d\n", len(rs))
	return nil
}
