package main

// The detailed OSPFv2 views and "clear ip ospf":
//
//	show ip ospf neighbor [IF | A.B.C.D] [detail]
//	show ip ospf interface [IF | brief]
//	show ip ospf database [TYPE [LINK-STATE-ID] [adv-router R | self-originate]]
//	show ip ospf border-routers
//	show ip ospf summary-address
//	show ip ospf virtual-links
//	show ip ospf sham-links
//	clear ip ospf [vrf NAME] process
//	clear ip ospf [vrf NAME] neighbor [A.B.C.D]

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ospfLSANames maps the keyword of "show ip ospf database" to the LSA type.
var ospfLSANames = []struct {
	word, help string
	t          uint8
}{
	{"router", "Router link states", lsaRouter},
	{"network", "Network link states", lsaNetwork},
	{"summary", "Network summary link states", lsaSummary},
	{"asbr-summary", "ASBR summary link states", lsaASBRSum},
	{"external", "External link states", lsaExternal},
	{"nssa-external", "NSSA external link states", lsaNSSA},
	{"opaque-link", "Link local opaque LSAs", lsaOpaqueLink},
	{"opaque-area", "Link area opaque LSAs", lsaOpaqueArea},
	{"opaque-as", "Link AS opaque LSAs", lsaOpaqueAS},
}

var ospfLSATitles = map[uint8]string{1: "Router Link States", 2: "Net Link States", 3: "Summary Net Link States", 4: "Summary ASB Link States",
	5: "Type-5 AS External Link States", 7: "Type-7 AS External Link States",
	9: "Type-9 Link-Local Opaque Link States", 10: "Type-10 Area-Local Opaque Link States", 11: "Type-11 AS Opaque Link States"}

// OSPFLSADetail is one LSA with its contents.
type OSPFLSADetail struct {
	OSPFLSAStatus
	Options  uint8            `json:"options"`
	Length   int              `json:"length"`
	Flags    []string         `json:"flags,omitempty"` // router LSA: abr, asbr, virtual-link, nssa-translator
	Links    []OSPFLinkStatus `json:"links,omitempty"`
	Mask     int              `json:"mask,omitempty"`    // prefix length
	Routers  []string         `json:"routers,omitempty"` // network LSA
	Metric   uint32           `json:"metric,omitempty"`
	ExtType  int              `json:"metric_type,omitempty"`
	Forward  string           `json:"forward_address,omitempty"`
	Tag      uint32           `json:"tag,omitempty"`
	OpaqueID string           `json:"opaque,omitempty"` // TYPE/ID
	Data     string           `json:"data,omitempty"`   // opaque: hexadecimal
}

type OSPFLinkStatus struct {
	Type   string `json:"type"` // point-to-point, transit, stub, virtual
	ID     string `json:"id"`
	Data   string `json:"data"`
	Metric uint16 `json:"metric"`
}

func (o *OSPF) lsaStatus(l *ospfLSA) OSPFLSAStatus {
	s := OSPFLSAStatus{Type: l.Type, ID: u32ToAddr(l.ID).String(), Adv: u32ToAddr(l.Adv).String(),
		Age: l.Age(), Seq: fmt.Sprintf("%08x", uint32(l.Seq)), Checksum: fmt.Sprintf("%04x", l.Checksum), Self: l.Adv == o.rid}
	switch l.Type {
	case lsaExternal, lsaOpaqueAS: // the whole AS
	case lsaOpaqueLink: // one link: l.Area is its interface index
		for _, i := range o.ifaces {
			if uint32(i.ifc.Index) == l.Area {
				s.Area, s.Interface = u32ToAddr(i.area).String(), i.ifc.Name
			}
		}
	default:
		s.Area = u32ToAddr(l.Area).String()
	}
	return s
}

func ospfLSADetail(s OSPFLSAStatus, l *ospfLSA) OSPFLSADetail {
	d := OSPFLSADetail{OSPFLSAStatus: s, Options: l.Options, Length: len(l.raw)}
	addr := func(v uint32) string { return u32ToAddr(v).String() }
	switch l.Type {
	case lsaRouter:
		fl, links := decodeRouterLSA(l.body())
		for _, f := range []struct {
			bit  uint8
			name string
		}{{1, "abr"}, {2, "asbr"}, {4, "virtual-link"}, {0x10, "nssa-translator"}} {
			if fl&f.bit != 0 {
				d.Flags = append(d.Flags, f.name)
			}
		}
		for _, x := range links {
			t := map[uint8]string{linkP2P: "point-to-point", linkTransit: "transit", linkStub: "stub", linkVirtual: "virtual"}[x.Type]
			d.Links = append(d.Links, OSPFLinkStatus{orStr(t, fmt.Sprintf("type %d", x.Type)), addr(x.ID), addr(x.Data), x.Metric})
		}
	case lsaNetwork:
		mask, rs := decodeNetworkLSA(l.body())
		d.Mask = maskBits(u32ToAddr(mask))
		for _, r := range rs {
			d.Routers = append(d.Routers, addr(r))
		}
	case lsaSummary, lsaASBRSum:
		mask, metric, _ := decodeSummaryLSA(l.body())
		d.Mask, d.Metric = maskBits(u32ToAddr(mask)), metric
	case lsaExternal, lsaNSSA:
		if e, ok := decodeExternalLSA(l.body()); ok {
			d.Mask, d.Metric, d.ExtType, d.Forward, d.Tag = maskBits(u32ToAddr(e.Mask)), e.Metric, 1, addr(e.FwdAddr), e.Tag
			if e.E2 {
				d.ExtType = 2
			}
		}
	default:
		d.OpaqueID, d.Data = fmt.Sprintf("%d/%d", l.ID>>24, l.ID&0xffffff), hex.EncodeToString(l.body())
	}
	return d
}

// Database returns the LSAs of a type (0: all) with their contents, filtered by link
// state ID and advertising router ("": any).
func (o *OSPF) Database(typ uint8, id, adv string, self bool) []OSPFLSADetail {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := []OSPFLSADetail{}
	for _, l := range o.lsdb {
		s := o.lsaStatus(l)
		if typ != 0 && l.Type != typ || id != "" && s.ID != id || adv != "" && s.Adv != adv || self && !s.Self {
			continue
		}
		out = append(out, ospfLSADetail(s, l))
	}
	slices.SortFunc(out, func(a, b OSPFLSADetail) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), addrTextCmp(a.Area, b.Area), addrTextCmp(a.ID, b.ID), addrTextCmp(a.Adv, b.Adv))
	})
	return out
}

func addrTextCmp(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x.Compare(y)
}

// OSPFBorderRouter is a route to an area border or AS boundary router.
type OSPFBorderRouter struct {
	RouterID string   `json:"router_id"`
	Area     string   `json:"area"`
	Route    string   `json:"route"` // intra-area or inter-area
	Cost     uint32   `json:"cost"`
	ABR      bool     `json:"abr,omitempty"`
	ASBR     bool     `json:"asbr,omitempty"`
	Paths    []PathNH `json:"paths"`
}

// BorderRouters lists the routes to other border routers.
func (o *OSPF) BorderRouters() []OSPFBorderRouter {
	o.mu.Lock()
	defer o.mu.Unlock()
	names := map[int]string{}
	for _, i := range o.ifaces {
		names[i.ifc.Index] = i.ifc.Name
	}
	paths := func(nhs []ospfNH) []PathNH {
		ps := nhPaths(nhs)
		for i := range ps {
			ps[i].Iface = names[ps[i].Ifindex]
		}
		return ps
	}
	out := []OSPFBorderRouter{}
	for id, a := range o.areas {
		if a.tree == nil || len(a.ifaces) == 0 {
			continue
		}
		for _, v := range a.tree.verts {
			if v.root || !v.done || v.key.Type != lsaRouter {
				continue
			}
			if fl, _ := decodeRouterLSA(v.lsa.body()); fl&0x03 != 0 {
				out = append(out, OSPFBorderRouter{u32ToAddr(v.key.Adv).String(), u32ToAddr(id).String(), "intra-area", v.dist, fl&1 != 0, fl&2 != 0, paths(v.nhs)})
			}
		}
	}
	for rid, r := range o.asbrs {
		if r.kind == routeInter {
			out = append(out, OSPFBorderRouter{u32ToAddr(rid).String(), u32ToAddr(r.area).String(), "inter-area", r.cost, false, true, paths(r.nhs)})
		}
	}
	slices.SortFunc(out, func(a, b OSPFBorderRouter) int {
		return cmp.Or(addrTextCmp(a.RouterID, b.RouterID), addrTextCmp(a.Area, b.Area))
	})
	return out
}

// OSPFSummaryStatus is one configured summary of externals.
type OSPFSummaryStatus struct {
	Prefix       string `json:"prefix"`
	Kind         string `json:"kind"` // summary-address, or nssa range
	Area         string `json:"area,omitempty"`
	NotAdvertise bool   `json:"not_advertise,omitempty"`
	Tag          uint32 `json:"tag,omitempty"`
	Metric       uint32 `json:"metric,omitempty"`
	MetricType   int    `json:"metric_type,omitempty"`
	Own          int    `json:"own_externals"`        // own externals it covers
	Translated   int    `json:"translated_externals"` // type 7 LSAs it covers
}

// OSPFVLinkStatus is one configured virtual link.
type OSPFVLinkStatus struct {
	Peer      string `json:"router_id"`
	Transit   string `json:"transit_area"`
	Up        bool   `json:"up"`
	Interface string `json:"interface,omitempty"`
	PeerAddr  string `json:"peer_address,omitempty"`
	Cost      uint16 `json:"cost,omitempty"`
	Neighbor  string `json:"neighbor_state,omitempty"`
	Hello     string `json:"hello"`
	Dead      string `json:"dead"`
	Rxmt      string `json:"retransmit"`
	Delay     int    `json:"transmit_delay"`
	Auth      string `json:"auth,omitempty"`
}

// extraStatus fills in what this file shows. Caller holds o.mu.
func (o *OSPF) extraStatus(st *OSPFStatus) {
	sum := func(kind, area string, r areaRange, own, xl map[netip.Prefix]ospfSumState) {
		s := OSPFSummaryStatus{Prefix: r.pfx.String(), Kind: kind, Area: area, NotAdvertise: r.noAdv, Tag: r.tag, Own: own[r.pfx].n, Translated: xl[r.pfx].n}
		m, ok := own[r.pfx]
		if !ok {
			m, ok = xl[r.pfx]
		}
		if ok && !r.noAdv {
			s.Metric, s.MetricType = m.metric.metric, 1
			if m.metric.e2 {
				s.MetricType = 2
			}
		}
		st.Summaries = append(st.Summaries, s)
	}
	for _, r := range o.sumAddrs {
		sum("summary-address", "", r, o.extSums, o.xlatSums)
	}
	for id, a := range o.areas {
		for _, r := range a.nssaRanges {
			sum("nssa range", u32ToAddr(id).String(), r, nil, o.xlatSums)
		}
	}
	slices.SortFunc(st.Summaries, func(a, b OSPFSummaryStatus) int { return cmp.Compare(a.Prefix, b.Prefix) })
	for _, k := range o.vlConf {
		vi := o.vlinks[k]
		v := OSPFVLinkStatus{Peer: u32ToAddr(k.peer).String(), Transit: u32ToAddr(k.transit).String(), Up: vi != nil}
		if vi == nil {
			vi = &ospfIface{cfg: o.vlinkConf(k), ar: o.areaFor(0)}
		} else {
			v.PeerAddr, v.Cost = vi.virt.peerAddr.String(), vi.cost
			if vi.virt.out != nil {
				v.Interface = vi.virt.out.ifc.Name
			}
			v.Neighbor = "Down"
			for _, n := range vi.nbrs {
				v.Neighbor = nbrStateNames[n.state]
			}
		}
		v.Hello, v.Dead, v.Rxmt, v.Delay = o.helloFor(vi).String(), o.deadFor(vi).String(), vi.rxmt().String(), vi.txDelay()
		v.Auth = ospfAuthText(vi.auth(), time.Now().UTC())
		st.VirtualLinks = append(st.VirtualLinks, v)
	}
}

// ---- clear ip ospf

// ClearNeighbors drops the neighbors with this router ID or address (all of them when
// invalid): their adjacencies form again from the next hello. It returns how many.
func (o *OSPF) ClearNeighbors(who netip.Addr) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, i := range o.ifaces {
		cleared := false
		for a, x := range i.nbrs {
			if who.IsValid() && a != who && u32ToAddr(x.rid) != who {
				continue
			}
			x.helper = false
			o.nbrDown(x)
			delete(i.nbrs, a)
			n, cleared = n+1, true
		}
		if cleared && !i.noDR() && !i.passive && i.state != "Waiting" {
			o.elect(i)
		}
		if cleared {
			i.helloAt = time.Time{} // the neighbor learns at once that we do not see it
		}
	}
	o.timers()
	return n
}

// ClearProcess starts the instance over: it withdraws its LSAs, drops every neighbor and
// its database, and forms the adjacencies again.
func (o *OSPF) ClearProcess() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.log.Warn("process cleared: adjacencies form again")
	now := time.Now()
	for k, l := range o.lsdb {
		if k.Adv == o.rid && l.Age() < maxAge {
			o.flushLSA(k, l)
			o.seqs.flushed(k, l.Seq, now)
		}
	}
	for _, i := range slices.Clone(o.ifaces) {
		o.detach(i)
	}
	o.vlinks, o.lsdb, o.own, o.lastOrig = nil, map[lsaKey]*ospfLSA{}, map[lsaKey]*ospfLSA{}, map[lsaKey]time.Time{}
	o.xlat, o.xlatPfx = map[lsaKey]bool{}, nil
	o.pending = slices.Clone(o.cfg.Interfaces)
	o.lastWatch = time.Time{}
	o.dirty, o.spfDirty = true, true
	o.timers()
}

func (r *Router) registerOSPFShowAPI(mux *http.ServeMux) {
	find := func(w http.ResponseWriter, req *http.Request) *OSPF {
		p, vrf := igpFor(r, req, r.ospf, func(h *vrfIGP) *OSPF { return h.ospf })
		if p == nil {
			http.Error(w, igpNotConfigured("ospf", vrf), 404)
		}
		return p
	}
	mux.HandleFunc("/api/ospf/database", func(w http.ResponseWriter, req *http.Request) {
		q, typ := req.URL.Query(), uint8(0)
		if name := q.Get("type"); name != "" {
			for _, t := range ospfLSANames {
				if t.word == name {
					typ = t.t
				}
			}
			if typ == 0 {
				http.Error(w, "unknown LSA type", 400)
				return
			}
		}
		if p := find(w, req); p != nil {
			dnsJSON(w, p.Database(typ, q.Get("id"), q.Get("adv"), q.Get("self") != ""))
		}
	})
	mux.HandleFunc("/api/ospf/border-routers", func(w http.ResponseWriter, req *http.Request) {
		if p := find(w, req); p != nil {
			dnsJSON(w, p.BorderRouters())
		}
	})
	mux.HandleFunc("/api/ospf/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 400)
			return
		}
		p := find(w, req)
		if p == nil {
			return
		}
		q := req.URL.Query()
		switch q.Get("what") {
		case "process":
			p.ClearProcess()
			dnsJSON(w, "ok")
		case "neighbor":
			who, err := netip.ParseAddr(q.Get("neighbor"))
			if err != nil && q.Get("neighbor") != "" {
				http.Error(w, "neighbor must be a router ID or an address", 400)
				return
			}
			n := p.ClearNeighbors(who)
			if n == 0 && who.IsValid() {
				http.Error(w, "no OSPF neighbor "+who.String(), 404)
				return
			}
			dnsJSON(w, map[string]int{"cleared": n})
		default:
			http.Error(w, "what must be process or neighbor", 400)
		}
	})
}

// ---- CLI

// ospfShowNodes are the commands under "show ip ospf [vrf NAME]".
func ospfShowNodes() []*cliNode {
	nbr := func(detail bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error { return c.showOSPFNeighborList(strings.Join(a, ""), detail) }
	}
	detail := func() *cliNode { return kw("detail", "Detail of all neighbors").do(nbr(true)) }
	var types []*cliNode
	for _, t := range ospfLSANames {
		show := func(self bool, adv, id int) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				q := url.Values{"type": {t.word}}
				if self {
					q.Set("self", "1")
				}
				if adv >= 0 {
					q.Set("adv", a[adv])
				}
				if id >= 0 {
					q.Set("id", a[id])
				}
				return c.showOSPFLSAs(q)
			}
		}
		filters := func(id int) []*cliNode {
			return []*cliNode{
				kw("adv-router", "Advertising Router link states", param("A.B.C.D", "Advertising Router (as an IP address)").do(show(false, id+1, id))),
				kw("self-originate", "Self-originated link states").do(show(true, -1, id)),
			}
		}
		types = append(types, kw(t.word, t.help, append(filters(-1),
			param("A.B.C.D", "Link state ID (as an IP address)", filters(0)...).do(show(false, -1, 0)))...).do(show(false, -1, -1)))
	}
	return []*cliNode{
		kw("neighbor", "Neighbor list", detail(),
			param("A.B.C.D", "Neighbor ID or address").do(nbr(true)),
			param("IFNAME", "Interface name", detail()).do(nbr(false)),
		).do(nbr(false)),
		kw("interface", "Interface information",
			kw("brief", "Summary of interface information").do(func(c *cliCtx, _ []string) error { return c.showOSPFIfaceBrief() }),
			param("IFNAME", "Interface name").do(func(c *cliCtx, a []string) error { return c.showOSPFInterfaces(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showOSPFInterfaces("") }),
		kw("database", "Database summary", types...).do(func(c *cliCtx, _ []string) error { return c.showOSPFDatabase() }),
		kw("route", "OSPF routing table").do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv4", "ospf") }),
		kw("border-routers", "Border and Boundary Router Information").do(func(c *cliCtx, _ []string) error { return c.showOSPFBorderRouters() }),
		kw("summary-address", "Summary-address redistribution Information").do(func(c *cliCtx, _ []string) error { return c.showOSPFSummaries() }),
		kw("virtual-links", "Virtual link information").do(func(c *cliCtx, _ []string) error { return c.showOSPFVLinks() }),
		kw("sham-links", "Sham link information").do(func(c *cliCtx, _ []string) error { return c.showOSPFShamLinks() }),
	}
}

// ospfClearNodes are the commands under "clear ip ospf [vrf NAME]".
func ospfClearNodes() []*cliNode {
	return []*cliNode{
		kw("process", "Reset the OSPF process: every adjacency forms again").do(func(c *cliCtx, _ []string) error {
			return c.post("/api/ospf/clear?what=process")
		}),
		kw("neighbor", "Reset neighbors", param("A.B.C.D", "Neighbor ID or address").do(func(c *cliCtx, a []string) error {
			return c.post("/api/ospf/clear?what=neighbor&neighbor=" + a[0])
		})).do(func(c *cliCtx, _ []string) error { return c.post("/api/ospf/clear?what=neighbor") }),
	}
}

func ospfClearNode() *cliNode {
	vrf := param("WORD", "VRF name", ospfClearNodes()...)
	return kw("ospf", "OSPF clear commands", append(ospfClearNodes(), kw("vrf", "Specify a VRF", inVRF(vrf)...))...)
}

func (c *cliCtx) showOSPFNeighborList(which string, detail bool) error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	_, err := netip.ParseAddr(which)
	byAddr := err == nil
	w := c.tab()
	if !detail {
		fmt.Fprintln(w, "Neighbor ID\tPri\tState\tDead Time\tAddress\tInterface")
	}
	for _, n := range st.Neighbors {
		if which != "" && !(byAddr && (n.Address == which || n.RouterID == which) || !byAddr && strings.EqualFold(n.Interface, c.nameLine(which))) {
			continue
		}
		if !detail {
			fmt.Fprintf(w, "%s\t%d\t%s/%s\t%s\t%s\t%s\n", n.RouterID, n.Priority, strings.ToUpper(n.State), n.Role, n.DeadIn, n.Address, n.Interface)
			continue
		}
		fmt.Fprintf(c.out, " Neighbor %s, interface address %s\n", n.RouterID, n.Address)
		fmt.Fprintf(c.out, "    In the area %s via interface %s\n", orDash(n.Area), n.Interface)
		fmt.Fprintf(c.out, "    Neighbor priority is %d, State is %s, %d state changes\n", n.Priority, strings.ToUpper(n.State), n.Changes)
		fmt.Fprintf(c.out, "    DR is %s BDR is %s\n", orStr(n.DR, "0.0.0.0"), orStr(n.BDR, "0.0.0.0"))
		fmt.Fprintf(c.out, "    Options is 0x%02x (%s)\n", n.Options, ospfOptionText(n.Options, n.Opaque))
		fmt.Fprintf(c.out, "    Dead timer due in %s\n", n.DeadIn)
		if n.Uptime != "" {
			fmt.Fprintf(c.out, "    In this state for %s\n", n.Uptime)
		}
		fmt.Fprintf(c.out, "    Link State retransmission list %d, request list %d\n", n.Rxmt, n.Req)
		if n.Helper {
			fmt.Fprintln(c.out, "    Graceful restart: helping this neighbor")
		}
	}
	return w.Flush()
}

func ospfOptionText(o uint8, opaque bool) string {
	var out []string
	for _, x := range []struct {
		bit  uint8
		name string
	}{{optE, "E"}, {0x04, "MC"}, {optNP, "N/P"}, {0x10, "L"}, {0x20, "DC"}, {optO, "O"}, {optDN, "DN"}} {
		if o&x.bit != 0 || x.bit == optO && opaque {
			out = append(out, x.name)
		}
	}
	return orStr(strings.Join(out, ", "), "none")
}

func (c *cliCtx) showOSPFIfaceBrief() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tArea\tIP Address/Mask\tCost\tState\tNbrs F/C")
	for _, i := range st.Interfaces {
		full := 0
		for _, n := range st.Neighbors {
			if n.Interface == i.Name && n.State == "Full" {
				full++
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%d/%d\n", i.Name, orStr(i.Area, st.Area), i.Address, i.Cost, i.State, full, i.Nbrs)
	}
	return w.Flush()
}

func (c *cliCtx) showOSPFLSAs(q url.Values) error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	var ls []OSPFLSADetail
	if err := c.get("/api/ospf/database?"+q.Encode(), &ls); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\n            OSPF Router with ID (%s)\n", st.RouterID)
	title := ""
	for _, l := range ls {
		t := ospfLSATitles[l.Type]
		if l.Interface != "" {
			t += " (Area " + l.Area + ", " + l.Interface + ")"
		} else if l.Area != "" {
			t += " (Area " + l.Area + ")"
		}
		if t != title {
			title = t
			fmt.Fprintf(c.out, "\n                %s\n", t)
		}
		printOSPFLSA(c.out, l)
	}
	return nil
}

func printOSPFLSA(w io.Writer, l OSPFLSADetail) {
	p := func(f string, a ...any) { fmt.Fprintf(w, "  "+f+"\n", a...) }
	fmt.Fprintln(w)
	p("LS age: %d", l.Age)
	p("Options: 0x%02x (%s)", l.Options, ospfOptionText(l.Options, false))
	p("LS Type: %s", map[uint8]string{1: "Router Links", 2: "Network Links", 3: "Summary Links (Network)", 4: "Summary Links (AS Boundary Router)",
		5: "AS External Link", 7: "AS External Link (NSSA)", 9: "Opaque Link-Local Link", 10: "Opaque Area Link", 11: "Opaque AS Link"}[l.Type])
	p("Link State ID: %s", l.ID)
	p("Advertising Router: %s", l.Adv)
	p("LS Seq Number: 0x%s", l.Seq)
	p("Checksum: 0x%s", l.Checksum)
	p("Length: %d", l.Length)
	switch l.Type {
	case lsaRouter:
		for _, f := range l.Flags {
			p("%s", map[string]string{"abr": "Area Border Router", "asbr": "AS Boundary Router", "virtual-link": "Virtual Link Endpoint",
				"nssa-translator": "Unconditional NSSA translator"}[f])
		}
		p("Number of Links: %d", len(l.Links))
		for _, k := range l.Links {
			a, b, title := "Neighboring Router ID", "Router Interface address", k.Type
			switch k.Type {
			case "transit":
				a, title = "Designated Router address", "a Transit Network"
			case "stub":
				a, b, title = "Network/subnet number", "Network Mask", "a Stub Network"
			case "point-to-point":
				title = "another Router (point-to-point)"
			case "virtual":
				title = "a Virtual Link"
			}
			fmt.Fprintln(w)
			p("  Link connected to: %s", title)
			p("   (Link ID) %s: %s", a, k.ID)
			p("   (Link Data) %s: %s", b, k.Data)
			p("    TOS 0 Metric: %d", k.Metric)
		}
	case lsaNetwork:
		p("Network Mask: /%d", l.Mask)
		for _, r := range l.Routers {
			p("      Attached Router: %s", r)
		}
	case lsaSummary, lsaASBRSum:
		p("Network Mask: /%d", l.Mask)
		p("      TOS: 0  Metric: %d", l.Metric)
	case lsaExternal, lsaNSSA:
		p("Network Mask: /%d", l.Mask)
		if l.ExtType == 2 {
			p("      Metric Type: 2 (Larger than any link state path)")
		} else {
			p("      Metric Type: 1")
		}
		p("      Metric: %d", l.Metric)
		p("      Forward Address: %s", l.Forward)
		p("      External Route Tag: %d", l.Tag)
	default:
		p("Opaque Type/ID: %s", l.OpaqueID)
		p("Data: %s", l.Data)
	}
}

func (c *cliCtx) showOSPFBorderRouters() error {
	var rs []OSPFBorderRouter
	if err := c.get("/api/ospf/border-routers", &rs); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Codes: i - Intra-area route, I - Inter-area route")
	fmt.Fprintln(c.out)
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
			fmt.Fprintf(c.out, "%s %s [%d] via %s, %s, %s, Area %s\n", code, r.RouterID, r.Cost, p.Addr, orDash(p.Iface), role, r.Area)
		}
	}
	return nil
}

func (c *cliCtx) showOSPFSummaries() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Summary\tConfigured by\tState\tOwn\tTranslated\tMetric\tTag")
	for _, s := range st.Summaries {
		state, metric := "inactive", "-"
		switch {
		case s.Own+s.Translated == 0:
		case s.NotAdvertise:
			state = "suppressing"
		default:
			state, metric = "advertised", fmt.Sprintf("%d (type %d)", s.Metric, s.MetricType)
		}
		by := s.Kind
		if s.Area != "" {
			by = "area " + s.Area + " " + s.Kind
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%d\n", s.Prefix, by, state, s.Own, s.Translated, metric, s.Tag)
	}
	return w.Flush()
}

func (c *cliCtx) showOSPFVLinks() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	for _, v := range st.VirtualLinks {
		if !v.Up {
			fmt.Fprintf(c.out, "Virtual Link to router %s is down: not reachable through area %s\n", v.Peer, v.Transit)
		} else {
			fmt.Fprintf(c.out, "Virtual Link to router %s is up\n", v.Peer)
			fmt.Fprintf(c.out, "  Transit area %s, via interface %s, address %s, Cost %d\n", v.Transit, v.Interface, v.PeerAddr, v.Cost)
			fmt.Fprintf(c.out, "  Adjacency State %s\n", strings.ToUpper(v.Neighbor))
		}
		fmt.Fprintf(c.out, "  Timer intervals configured, Hello %s, Dead %s, Retransmit %s, Transmit Delay %d sec\n", v.Hello, v.Dead, v.Rxmt, v.Delay)
		if v.Auth != "" {
			fmt.Fprintf(c.out, "  %s\n", v.Auth)
		}
	}
	return nil
}
