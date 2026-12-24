package main

// More of "show ospfv3" and "clear ospfv3", and the same under "show ipv6 ospf" and "clear
// ipv6 ospf", where they mean the IPv6 instance of the routing table:
//
//	show ospfv3 ... border-routers | summary-prefix | database detail [adv-router R | self-originate]
//	clear ospfv3 ... neighbor [ROUTER-ID | IFNAME]

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"time"
)

// moreStatus adds the border routers, the summaries and the silent configured neighbors.
// Caller holds o.mu.
func (o *OSPF6) moreStatus(st *OSPF6Status) {
	for _, i := range o.ifaces {
		st.Neighbors = append(st.Neighbors, o.nbmaDown(i)...)
	}
	path := func(nhs []ospf6NH) (out []PathNH) {
		for _, n := range nhs {
			p := PathNH{Addr: n.addr}
			if n.ifc != nil {
				p.Iface = n.ifc.ifc.Name
			}
			out = append(out, p)
		}
		return out
	}
	for _, a := range o.areaList() {
		if a.tree == nil {
			continue
		}
		for k, v := range a.tree.v {
			l := a.tree.rtrs[k.rid]
			if k.net || v.root || !v.done || l == nil || l.flags&3 == 0 {
				continue
			}
			st.BorderRouters = append(st.BorderRouters, OSPFBorderRouter{RouterID: u32ToAddr(k.rid).String(), Area: u32ToAddr(a.id).String(),
				Route: "intra-area", Cost: v.dist, ABR: l.flags&1 != 0, ASBR: l.flags&2 != 0, Paths: path(v.nhs)})
		}
	}
	for rid, r := range o.asbrs {
		if r.kind == r6Inter {
			st.BorderRouters = append(st.BorderRouters, OSPFBorderRouter{RouterID: u32ToAddr(rid).String(), Area: u32ToAddr(r.area).String(),
				Route: "inter-area", Cost: r.cost, ASBR: true, Paths: path(r.nhs)})
		}
	}
	slices.SortFunc(st.BorderRouters, func(a, b OSPFBorderRouter) int {
		return cmp.Or(addrTextCmp(a.RouterID, b.RouterID), addrTextCmp(a.Area, b.Area))
	})
	sum := func(kind, area string, r areaRange, own, xl map[netip.Prefix]ospfSumState) {
		s := OSPFSummaryStatus{Prefix: r.pfx.String(), Kind: kind, Area: area, NotAdvertise: r.noAdv, Tag: r.tag, Own: own[r.pfx].n, Translated: xl[r.pfx].n}
		if s.Own+s.Translated > 0 {
			m := xl[r.pfx].metric
			if x, ok := own[r.pfx]; ok {
				m = x.metric
			}
			s.Metric, s.MetricType = m.metric, 1
			if m.e2 {
				s.MetricType = 2
			}
		}
		st.Summaries = append(st.Summaries, s)
	}
	for _, r := range o.sumPfxs {
		sum("summary-prefix", "", r, o.extSums, o.xlatSums)
	}
	for _, a := range o.areaList() {
		for _, r := range a.nssaRanges {
			sum("nssa range", u32ToAddr(a.id).String(), r, nil, o.xlatSums)
		}
	}
}

// ClearNeighbors drops the neighbors with router ID who, or on interface ifn, or all of
// them; they form their adjacencies again. It returns how many there were.
func (o *OSPF6) ClearNeighbors(who, ifn string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, i := range o.ifaces {
		if ifn != "" && i.ifc.Name != ifn {
			continue
		}
		cleared := false
		for rid, x := range i.nbrs {
			if who != "" && u32ToAddr(rid).String() != who {
				continue
			}
			x.helper = false
			o.nbrDown(x)
			delete(i.nbrs, rid)
			n, cleared = n+1, true
		}
		if cleared && !i.noDR() && !i.passive && i.state != "Waiting" {
			o.elect(i)
		}
		if cleared {
			i.helloAt = time.Time{} // the neighbor learns at once that we do not see it
		}
	}
	o.dirty = o.dirty || n > 0
	o.timers()
	return n
}

// LSAText describes the contents of the LSAs in the order of Status().LSDB.
func (o *OSPF6) addLSAText(st *OSPF6Status) {
	o.mu.Lock()
	defer o.mu.Unlock()
	byKey := map[string]*lsa6{}
	key := func(code uint16, id, adv, scope string) string {
		return fmt.Sprint(code, "/", id, "/", adv, "/", scope)
	}
	for _, l := range o.lsdb {
		byKey[key(l.Type, fmt.Sprint(l.ID), u32ToAddr(l.Adv).String(), lsa6ScopeText(l))] = l
	}
	for i := range st.LSDB {
		s := &st.LSDB[i]
		if l := byKey[key(s.Code, s.ID, s.Adv, s.Scope)]; l != nil {
			s.Text = o.lsaText(l)
		}
	}
}

func lsa6ScopeText(l *lsa6) string {
	switch lsa6Scope(l.Type) {
	case lsa6ScopeArea:
		return "area " + u32ToAddr(l.Scope).String()
	case lsa6ScopeLink:
		return fmt.Sprintf("if %d", l.Scope)
	}
	return ""
}

func (o *OSPF6) lsaText(l *lsa6) (out []string) {
	p := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	pfxs := func(ps []pfx6) {
		p("Number of Prefixes: %d", len(ps))
		for _, x := range o.familyPfxs(ps) {
			p("  Prefix Address: %s, Metric: %d, Options: %s", x.Prefix, x.Metric, pfxOptionText(x.Opts))
		}
	}
	p("Length: %d", len(l.raw))
	switch b := l.body(); l.Type {
	case lsa6Router:
		fl, opts, links := decodeRouter6LSA(b)
		p("Options: %s", ospf6OptionText(opts))
		for _, x := range []struct {
			bit  uint8
			text string
		}{{0x01, "Area Border Router"}, {0x02, "AS Boundary Router"}, {0x04, "Virtual Link Endpoint"}, {0x10, "Unconditional NSSA translator"}} {
			if fl&x.bit != 0 {
				p("%s", x.text)
			}
		}
		p("Number of Links: %d", len(links))
		for _, k := range links {
			t := map[uint8]string{link6P2P: "another Router (point-to-point)", link6Transit: "a Transit Network", link6Virtual: "a Virtual Link"}[k.Type]
			p("  Link connected to: %s", orStr(t, fmt.Sprintf("type %d", k.Type)))
			p("    Link Metric: %d, Local Interface ID: %d, Neighbor Interface ID: %d, Neighbor Router ID: %s", k.Metric, k.IfaceID, k.NbrIfaceID, u32ToAddr(k.NbrRouterID))
		}
	case lsa6Network:
		for _, r := range decodeNetwork6LSA(b) {
			p("Attached Router: %s", u32ToAddr(r))
		}
	case lsa6InterPfx:
		if m, x, ok := decodeInterPfx6LSA(b); ok {
			x, _ = o.familyPfx(x)
			p("Metric: %d", m)
			p("Prefix Address: %s", x)
		}
	case lsa6InterRtr:
		if m, rid, ok := decodeInterRtr6LSA(b); ok {
			p("Metric: %d", m)
			p("Destination Router ID: %s", u32ToAddr(rid))
		}
	case lsa6External, lsa6NSSA:
		if e, ok := o.decodeExt(b); ok {
			p("Prefix Address: %s", e.Prefix)
			if e.E2 {
				p("Metric Type: 2 (Larger than any link state path)")
			} else {
				p("Metric Type: 1 (Comparable directly to link state metric)")
			}
			p("Metric: %d", e.Metric)
			if e.Fwd.IsValid() {
				p("Forward Address: %s", e.Fwd)
			}
			p("External Route Tag: %d", e.Tag)
		}
	case lsa6Link:
		ll, ps := decodeLink6LSA(b)
		p("Link Local Address: %s", o.familyAddr(ll))
		pfxs(ps)
	case lsa6IntraPfx:
		t, id, adv, ps := decodeIntraPfx6LSA(b)
		p("Referenced LSA Type: 0x%04x, Link State ID: %d, Advertising Router: %s", t, id, u32ToAddr(adv))
		pfxs(ps)
	default:
		p("Data: %x", b)
	}
	return out
}

func bitText(v uint32, names []struct {
	bit  uint32
	name string
}) string {
	s := ""
	for _, x := range names {
		if v&x.bit != 0 {
			s += "," + x.name
		}
	}
	if s == "" {
		return "none"
	}
	return s[1:]
}

func ospf6OptionText(v uint32) string {
	return bitText(v, []struct {
		bit  uint32
		name string
	}{{ospf6OptV6, "V6"}, {ospf6OptE, "E"}, {ospf6OptN, "N"}, {ospf6OptR, "R"}, {ospf6OptAF, "AF"}, {ospf6OptAT, "AT"}})
}

func pfxOptionText(v uint8) string {
	return bitText(uint32(v), []struct {
		bit  uint32
		name string
	}{{ospf6PfxNU, "NU"}, {ospf6PfxLA, "LA"}, {pfxOptP, "P"}})
}

// ---- CLI

func (c *cliCtx) ospfv3DatabaseDetail(i OSPFv3Instance, adv string, self bool) {
	c.ospfv3Head(i)
	title := ""
	for _, l := range i.LSDB {
		if adv != "" && l.Adv != adv || self && !l.Self {
			continue
		}
		t := l.Type + " Link States"
		if l.Scope != "" {
			t += " (" + l.Scope + ")"
		}
		if t != title {
			title = t
			fmt.Fprintf(c.out, "                %s\n\n", t)
		}
		p := func(f string, a ...any) { fmt.Fprintf(c.out, "  "+f+"\n", a...) }
		p("LS age: %d", l.Age)
		p("LS Type: %s", l.Type)
		p("Link State ID: %s", l.ID)
		p("Advertising Router: %s", l.Adv)
		p("LS Seq Number: %s", l.Seq)
		p("Checksum: 0x%s", l.Checksum)
		for _, x := range l.Text {
			p("%s", x)
		}
		fmt.Fprintln(c.out)
	}
}

// ospfv3MoreShow are the nodes of this file. show runs a function on each instance.
func ospfv3MoreShow(show func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error) []*cliNode {
	return []*cliNode{
		kw("border-routers", "Border and Boundary Router Information").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) {
			c.ospfv3Head(i)
			printOSPFBorderRouters(c.out, i.BorderRouters)
		})),
		kw("summary-prefix", "Summary-prefix redistribution Information").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) {
			c.ospfv3Head(i)
			printOSPFSummaries(c.tab(), i.Summaries)
		})),
		kw("virtual-links", "Virtual link information").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) {
			c.ospfv3Head(i)
			printOSPFVLinks(c.out, i.VirtualLinks)
		})),
		kw("sham-links", "Sham link information").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) {
			c.ospfv3Head(i)
			writeShamLinks(c.out, i.ShamLinks, i.ShamRoutes)
		})),
	}
}

func ospfv3DatabaseNodes(detail func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error) *cliNode {
	return kw("detail", "Contents of the LSAs",
		kw("adv-router", "Advertising Router link states", param("A.B.C.D", "Advertising Router (as an IP address)").do(detail(func(c *cliCtx, i OSPFv3Instance, a []string) {
			c.ospfv3DatabaseDetail(i, a[0], false)
		}))),
		kw("self-originate", "Self-originated link states").do(detail(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3DatabaseDetail(i, "", true) })),
	).do(detail(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3DatabaseDetail(i, "", false) }))
}

// ospfv3Each fetches the instances q selects and runs f on each.
func (c *cliCtx) ospfv3Each(q url.Values, args []string, f func(c *cliCtx, i OSPFv3Instance, args []string)) error {
	var l []OSPFv3Instance
	if err := c.get("/api/ospfv3?"+q.Encode(), &l); err != nil {
		return err
	}
	for _, i := range l {
		f(c, i, args)
	}
	return nil
}

// ospf6MoreShow are the same commands under "show ipv6 ospf".
func ospf6MoreShow() []*cliNode {
	q := func(contents bool) func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error {
		return func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				v := url.Values{"af": {"ipv6"}}
				if contents {
					v.Set("contents", "1")
				}
				return c.ospfv3Each(v, a, f)
			}
		}
	}
	return append(ospfv3MoreShow(q(false)), frrShowNode(frrQuery("ospf6", "ipv6")),
		kw("interface", "Interface information",
			kw("brief", "Brief summary of interface information").do(q(false)(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3IfaceBrief(i) })),
			interfaceParam("Interface name").do(q(false)(func(c *cliCtx, i OSPFv3Instance, a []string) { c.ospfv3Ifaces(i, a[0]) })),
		).do(func(c *cliCtx, _ []string) error { return c.showOSPF6Interfaces() }),
		kw("database", "Database summary", ospfv3DatabaseNodes(q(true))).do(func(c *cliCtx, _ []string) error { return c.showOSPF6Database() }))
}

// ospfv3NeighborClear is "neighbor [ROUTER-ID | IFNAME]"; q gives the query of the words before.
func ospfv3NeighborClear(q func(a []string) (url.Values, []string)) *cliNode {
	do := func(key string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			v, rest := q(a)
			v.Set("what", "neighbor")
			if key != "" {
				v.Set(key, rest[0])
			}
			return c.post("/api/ospfv3/clear?" + v.Encode())
		}
	}
	return kw("neighbor", "Reset neighbors: their adjacencies form again",
		param("A.B.C.D", "Neighbor ID").do(do("neighbor")),
		interfaceNameParam("Every neighbor on this interface").do(do("interface"))).do(do(""))
}

// clearIPv6OSPFNode is "clear ipv6 ospf [vrf NAME] ...".
func clearIPv6OSPFNode() *cliNode {
	nodes := func() []*cliNode {
		q := func(a []string) (url.Values, []string) { return url.Values{"af": {"ipv6"}}, a }
		return append(ospfv3ClearLeaves(q), ospfv3NeighborClear(q))
	}
	return kw("ospf", "OSPFv3 clear commands", append(nodes(), kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name", nodes()...))...))...)
}

func printOSPFBorderRouters(w io.Writer, rs []OSPFBorderRouter) {
	fmt.Fprintln(w, "Codes: i - Intra-area route, I - Inter-area route")
	fmt.Fprintln(w)
	for _, r := range rs {
		code, role := "i", "ABR"
		if r.Route == "inter-area" {
			code = "I"
		}
		switch {
		case r.ABR && r.ASBR:
			role = "ABR/ASBR"
		case r.ASBR:
			role = "ASBR"
		}
		for _, p := range r.Paths {
			fmt.Fprintf(w, "%s %s [%d] via %s, %s, %s, Area %s\n", code, r.RouterID, r.Cost, p.Addr, orDash(p.Iface), role, r.Area)
		}
	}
}
