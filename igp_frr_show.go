package main

// Fast-reroute in the show commands and the API:
//
//	show ip|ipv6 route repair-paths [PREFIX]
//	show ip ospf | ipv6 ospf | ospfv3 ... | isis  fast-reroute [PREFIX | prefix-summary]
//
// The first shows what the RIB has and which path forwards; the others what the protocol
// computed, and why a prefix has no repair path.

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// FRRStatus is one IGP instance's, or IS-IS level's, last computation.
type FRRStatus struct {
	Protocol string    `json:"protocol"` // ospf, ospf6 or isis
	Process  string    `json:"process,omitempty"`
	Family   string    `json:"address_family,omitempty"`
	VRF      string    `json:"vrf,omitempty"`
	RouterID string    `json:"router_id,omitempty"`
	Level    int       `json:"level,omitempty"`
	Enabled  bool      `json:"enabled"`
	TILFA    string    `json:"ti_lfa,omitempty"` // "on", or why it is not
	TookUS   int64     `json:"computation_us"`
	Routes   []lfaView `json:"routes,omitempty"`
}

func (s *FRRStatus) add(on bool, r *lfaResult) {
	s.Enabled = on
	if r != nil {
		s.TookUS, s.Routes = r.took.Microseconds(), r.views
	}
}

// FRRStatus reads the last computation. The views are replaced by each SPF run, never
// changed.
func (o *OSPF) FRRStatus() []FRRStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := FRRStatus{Protocol: "ospf", RouterID: u32ToAddr(o.rid).String(), Family: "ipv4"}
	s.add(o.cfg.FastReroute != nil && len(o.cfg.FastReroute.Areas) > 0, o.lfa)
	if f := o.cfg.FastReroute; f != nil && len(f.TIAreas) > 0 {
		s.ti(o.sr, o.srOn() != nil)
	}
	return []FRRStatus{s}
}

func (o *OSPF6) FRRStatus() []FRRStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := FRRStatus{Protocol: "ospf6", Process: ospf6Proc(o.cfg), RouterID: u32ToAddr(o.rid).String(), Family: familyWord(o.v4)}
	s.add(o.cfg.FastReroute != nil && len(o.cfg.FastReroute.Areas) > 0, o.lfa)
	return []FRRStatus{s}
}

func (s *ISIS) FRRStatus() (out []FRRStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := 1; n <= 2; n++ {
		if lv := s.lv[n]; lv != nil {
			x := FRRStatus{Protocol: "isis", Level: n}
			x.add(s.cfg.FastReroute != nil && s.cfg.FastReroute.Levels[fmt.Sprintf("level-%d", n)] != "", lv.lfa)
			if f := s.cfg.FastReroute; f != nil && f.TILFA[fmt.Sprintf("level-%d", n)] != nil {
				x.ti(s.sr, s.srOn() != nil)
			}
			out = append(out, x)
		}
	}
	return out
}

// ti says whether TI-LFA works, and adds the label of the prefix to the segments: it is
// known to segment routing, not to the computation.
func (s *FRRStatus) ti(sr *SR, on bool) {
	switch {
	case !on:
		s.TILFA = "segment routing is not running for this protocol"
		return
	case !sr.pushes():
		s.TILFA = "this router cannot forward labels (show mpls)"
		return
	}
	s.TILFA = "on"
	s.Routes = slices.Clone(s.Routes)
	for i := range s.Routes {
		v := &s.Routes[i]
		p, err := netip.ParsePrefix(v.Prefix)
		if v.end == "" || err != nil {
			continue
		}
		if l, ok := sr.endLabel(p, v.end); ok && l != ldpImplicitNull {
			v.Labels = append(slices.Clone(v.Labels), l)
		}
	}
}

// registerFRRAPI serves GET /api/fast-reroute?protocol=ospf|ospf6|isis, with vrf, and for
// OSPFv3 process and af.
func (r *Router) registerFRRAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/fast-reroute", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		var out []FRRStatus
		add := func(vrf string, l []FRRStatus) {
			for _, x := range l {
				x.VRF = vrf
				out = append(out, x)
			}
		}
		switch q.Get("protocol") {
		case "ospf":
			if p, vrf := igpFor(r, req, r.ospf, func(h *vrfIGP) *OSPF { return h.ospf }); p != nil {
				add(vrf, p.FRRStatus())
			}
		case "isis":
			if p, vrf := igpFor(r, req, r.isis, func(h *vrfIGP) *ISIS { return h.isis }); p != nil {
				add(vrf, p.FRRStatus())
			}
		case "ospf6":
			l, err := r.ospfv3Instances(q)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			for _, x := range l {
				add(x.vrf, x.o.FRRStatus())
			}
		default:
			http.Error(w, "protocol must be ospf, ospf6 or isis", 400)
			return
		}
		if len(out) == 0 {
			http.Error(w, igpNotConfigured(q.Get("protocol"), q.Get("vrf")), 404)
			return
		}
		dnsJSON(w, out)
	})
}

// ---- CLI

// frrShowNode is "fast-reroute [PREFIX | prefix-summary]". q gives the query, and what is
// left of the arguments.
func frrShowNode(q func(a []string) (url.Values, []string)) *cliNode {
	show := func(summary bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			v, rest := q(a)
			return c.showFRR(v, strings.Join(rest, ""), summary)
		}
	}
	return kw("fast-reroute", "Repair paths of the prefixes (loop-free alternates)",
		kw("prefix-summary", "How many prefixes are protected").do(show(true)),
		param("PREFIX", "One prefix, or the longest match of an address").do(show(false)),
	).do(show(false))
}

func frrQuery(proto, af string) func(a []string) (url.Values, []string) {
	return func(a []string) (url.Values, []string) {
		v := url.Values{"protocol": {proto}}
		if af != "" {
			v.Set("af", af)
		}
		return v, a
	}
}

func (c *cliCtx) showFRR(q url.Values, arg string, summary bool) error {
	var l []FRRStatus
	if err := c.get("/api/fast-reroute?"+q.Encode(), &l); err != nil {
		return err
	}
	match := func([]lfaView) (netip.Prefix, bool) { return netip.Prefix{}, false }
	if arg != "" {
		if p, err := netip.ParsePrefix(arg); err == nil {
			match = func([]lfaView) (netip.Prefix, bool) { return p.Masked(), true }
		} else if a, err := netip.ParseAddr(arg); err == nil {
			match = func(vs []lfaView) (best netip.Prefix, _ bool) {
				for _, v := range vs {
					if p, err := netip.ParsePrefix(v.Prefix); err == nil && p.Contains(a) && (!best.IsValid() || p.Bits() > best.Bits()) {
						best = p
					}
				}
				return best, true
			}
		} else {
			return fmt.Errorf("bad prefix %q", arg)
		}
	}
	for _, s := range l {
		c.frrHead(s)
		if !s.Enabled {
			fmt.Fprintln(c.out, "  Fast reroute is not enabled")
			continue
		}
		if s.TILFA != "" && s.TILFA != "on" {
			fmt.Fprintf(c.out, "  TI-LFA is configured but not used: %s\n", s.TILFA)
		}
		if summary {
			c.frrSummary(s)
			continue
		}
		vs := s.Routes
		if p, one := match(vs); one {
			vs = slices.DeleteFunc(slices.Clone(vs), func(v lfaView) bool { return v.Prefix != p.String() })
		}
		if len(vs) == 0 {
			fmt.Fprintln(c.out, "  No prefix")
		}
		for _, v := range vs {
			frrPrefix(c, v)
		}
	}
	return nil
}

func (c *cliCtx) frrHead(s FRRStatus) {
	vrf := ""
	if s.VRF != "" {
		vrf = " vrf " + s.VRF
	}
	switch s.Protocol {
	case "isis":
		fmt.Fprintf(c.out, "\n          IS-IS level-%d%s\n\n", s.Level, vrf)
	case "ospf6":
		fmt.Fprintf(c.out, "\n          OSPFv3 %s address-family %s%s (router-id %s)\n\n", s.Process, s.Family, vrf, s.RouterID)
	default:
		fmt.Fprintf(c.out, "\n          OSPF Router with ID (%s)%s\n\n", s.RouterID, vrf)
	}
}

func frrPrefix(c *cliCtx, v lfaView) {
	area := ""
	if v.Area != "" && !strings.HasPrefix(v.Area, "level-") {
		area = ", area " + v.Area
	}
	prio := ""
	if v.High {
		prio = ", priority high"
	}
	fmt.Fprintf(c.out, "%s, metric %d%s%s\n", v.Prefix, v.Metric, area, prio)
	for _, h := range v.Via {
		fmt.Fprintf(c.out, "    via %s\n", h)
	}
	switch {
	case v.Repair != nil:
		l := ""
		if len(v.Labels) > 0 {
			l = ", label " + labelsText(v.Labels)
		}
		fmt.Fprintf(c.out, "      repair path via %s%s, router %s, metric %d\n", v.Repair, l, v.RepairVia, v.RMetric)
		if len(v.Segments) > 0 {
			fmt.Fprintf(c.out, "      TI-LFA segments: %s\n", strings.Join(v.Segments, ", "))
		}
		if len(v.Attrs) > 0 {
			fmt.Fprintf(c.out, "      attributes: %s\n", strings.Join(v.Attrs, ", "))
		}
	case v.ECMP:
		fmt.Fprintln(c.out, "      each path is repaired by the others")
	default:
		fmt.Fprintf(c.out, "      no repair path: %s\n", v.Why)
	}
}

func (c *cliCtx) frrSummary(s FRRStatus) {
	type count struct{ all, prot, high, highProt, node, ti int }
	per := map[string]*count{}
	for _, v := range s.Routes {
		n := per[v.Area]
		if n == nil {
			n = &count{}
			per[v.Area] = n
		}
		prot := v.Repair != nil || v.ECMP
		add := func(p *int, on bool) {
			if on {
				*p++
			}
		}
		add(&n.all, true)
		add(&n.prot, prot)
		add(&n.high, v.High)
		add(&n.highProt, v.High && prot)
		add(&n.node, slices.Contains(v.Attrs, "node-protecting"))
		add(&n.ti, len(v.Segments) > 0)
	}
	w := c.tab()
	fmt.Fprintln(w, "Area\tPrefixes\tProtected\t%\tHigh priority\tProtected\tNode-protecting\tWith segments")
	for _, a := range sortedKeys(per) {
		n := per[a]
		fmt.Fprintf(w, "%s\t%d\t%d\t%d%%\t%d\t%d\t%d\t%d\n", a, n.all, n.prot, n.prot*100/n.all, n.high, n.highProt, n.node, n.ti)
	}
	w.Flush()
	fmt.Fprintf(c.out, "Computed in %d us with the last SPF run\n", s.TookUS)
}

// repairPathsNode is "show ip|ipv6 route repair-paths [PREFIX]".
func repairPathsNode(fam string) *cliNode {
	return kw("repair-paths", "Routes with a repair path",
		param("PREFIX", "One prefix, or the longest match of an address").do(func(c *cliCtx, a []string) error { return c.showRouteDetail(fam, a[0]) }),
	).do(func(c *cliCtx, _ []string) error {
		es, err := c.rib(fam)
		if err != nil {
			return err
		}
		fmt.Fprint(c.out, routeLegend)
		fmt.Fprintln(c.out)
		for _, e := range es {
			if e.Selected && e.Backup != nil {
				fmt.Fprintln(c.out, c.routeLine(e))
			}
		}
		return nil
	})
}
