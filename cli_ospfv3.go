package main

// "show ospfv3" and "clear ospfv3", as IOS XE has them for OSPFv3 with address families:
//
//	show ospfv3 [N] [ipv4|ipv6] [vrf NAME|*] [neighbor [IF] [detail] | interface [IF|brief] | database]
//	clear ospfv3 [N] [ipv4|ipv6] [vrf NAME|*] {process|force-spf|redistribution}
//
// They cover every OSPFv3 instance, those of "ipv6 router ospf" too, which run as
// process 1 unless a VRF's instance has another number.

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OSPFv3Instance is one instance in GET /api/ospfv3.
type OSPFv3Instance struct {
	VRF string `json:"vrf,omitempty"`
	OSPF6Status
}

type ospfv3Running struct {
	vrf string
	o   *OSPF6
}

// ospfv3Instances are the running instances the query asks for: process, af (ipv4 or
// ipv6) and vrf ("" the default table, "*" every one).
func (r *Router) ospfv3Instances(q url.Values) ([]ospfv3Running, error) {
	process, af, vrf := q.Get("process"), q.Get("af"), q.Get("vrf")
	if _, err := strconv.Atoi(process); process != "" && err != nil {
		return nil, fmt.Errorf("process must be a number")
	}
	if af != "" && af != "ipv4" && af != "ipv6" {
		return nil, fmt.Errorf("af must be ipv4 or ipv6")
	}
	all := []ospfv3Running{{"", r.ospf6}, {"", r.ospf6v4}}
	var names []string
	for n := range r.vrfIGPs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		all = append(all, ospfv3Running{n, r.vrfIGPs[n].ospf6}, ospfv3Running{n, r.vrfIGPs[n].ospf6v4})
	}
	return slices.DeleteFunc(all, func(x ospfv3Running) bool {
		return x.o == nil || vrf != "*" && x.vrf != vrf || af != "" && af != familyWord(x.o.v4) || process != "" && process != x.o.process()
	}), nil
}

func (o *OSPF6) process() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return ospf6Proc(o.cfg)
}

func ospf6Proc(c *OSPF6Config) string { return strconv.Itoa(cmp.Or(c.Process, 1)) }

func (r *Router) ospfv3API(mux *apiMux) {
	find := func(w http.ResponseWriter, req *http.Request) []ospfv3Running {
		l, err := r.ospfv3Instances(req.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
		} else if len(l) == 0 {
			http.Error(w, "no such ospfv3 instance", 404)
		}
		return l
	}
	mux.HandleFunc("GET /api/ospfv3", func(w http.ResponseWriter, req *http.Request) {
		if l := find(w, req); len(l) > 0 {
			var out []OSPFv3Instance
			for _, x := range l {
				st := x.o.Status()
				if req.URL.Query().Get("contents") != "" {
					x.o.addLSAText(&st) // cli_ospf6opts.go
				}
				out = append(out, OSPFv3Instance{x.vrf, st})
			}
			dnsJSON(w, out)
		}
	})
	mux.HandleFunc("POST /api/ospfv3/clear", func(w http.ResponseWriter, req *http.Request) {
		if q := req.URL.Query(); q.Get("what") == "neighbor" { // cli_ospf6opts.go
			if l := find(w, req); len(l) > 0 {
				n := 0
				for _, x := range l {
					n += x.o.ClearNeighbors(q.Get("neighbor"), q.Get("interface"))
				}
				if who := orStr(q.Get("neighbor"), q.Get("interface")); n == 0 && who != "" {
					http.Error(w, "no OSPFv3 neighbor "+who, 404)
					return
				}
				dnsJSON(w, map[string]int{"cleared": n})
			}
			return
		}
		do := map[string]func(*OSPF6){"process": (*OSPF6).ClearProcess, "force-spf": (*OSPF6).ForceSPF,
			"redistribution": (*OSPF6).ClearRedistribution}[req.URL.Query().Get("what")]
		if do == nil {
			http.Error(w, "what must be process, neighbor, force-spf or redistribution", 400)
			return
		}
		if l := find(w, req); len(l) > 0 {
			for _, x := range l {
				do(x.o)
			}
			dnsJSON(w, map[string]int{"cleared": len(l)})
		}
	})
}

// ClearProcess starts the instance over: it withdraws its LSAs, drops every neighbor and
// its database, and forms the adjacencies again.
func (o *OSPF6) ClearProcess() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.log.Warn("process cleared: adjacencies form again")
	now := time.Now()
	for k, l := range o.lsdb {
		if k.Adv == o.rid && l.Age() < ospf6MaxLSAAge {
			o.flushWire(k)
			o.seqs.flushed(k, l.Seq, now)
		}
	}
	for _, i := range slices.Clone(o.ifaces) {
		o.detach(i)
	}
	o.lsdb, o.own, o.lastOrig, o.xlat = map[lsa6Key]*lsa6{}, map[lsa6Key]*lsa6{}, map[lsa6Key]time.Time{}, map[lsa6Key]bool{}
	o.viewed, o.bases = nil, nil
	o.pending = slices.Clone(o.cfg.Interfaces)
	o.lastWatch = time.Time{}
	o.dirty, o.spfDirty = true, true
	o.timers()
}

// ForceSPF computes the routes again now.
func (o *OSPF6) ForceSPF() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.spf()
}

// ClearRedistribution reads the redistributed routes again and originates their LSAs.
func (o *OSPF6) ClearRedistribution() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.updateRedist()
	o.dirty = true
	o.timers()
}

// OSPF6LSABody is what the database summary shows of an LSA's contents.
type OSPF6LSABody struct {
	Count     int    `json:"count,omitempty"`     // links of a router LSA, routers of a network LSA
	Bits      string `json:"bits,omitempty"`      // router LSA: B (area border), E (AS boundary)
	Prefix    string `json:"prefix,omitempty"`    // inter-area prefix and external LSAs
	Ref       string `json:"ref,omitempty"`       // intra-area prefix: LS type and ID; inter-area router: router ID
	Interface string `json:"interface,omitempty"` // LSAs of one link
}

// lsaBody reads what is shown of an LSA. Caller holds o.mu.
func (o *OSPF6) lsaBody(l *lsa6) (b OSPF6LSABody) {
	pfx := func(p netip.Prefix, ok bool) {
		if q, fits := o.familyPfx(p); ok && fits {
			b.Prefix = q.String()
		}
	}
	switch l.Type {
	case lsa6Router:
		fl, _, links := decodeRouter6LSA(l.body())
		b.Count = len(links)
		for _, x := range []struct {
			bit  uint8
			name string
		}{{0x04, "V"}, {0x02, "E"}, {0x01, "B"}} {
			if fl&x.bit != 0 {
				b.Bits += x.name
			}
		}
	case lsa6Network:
		b.Count = len(decodeNetwork6LSA(l.body()))
	case lsa6InterPfx:
		_, p, ok := decodeInterPfx6LSA(l.body())
		pfx(p, ok)
	case lsa6InterRtr:
		if _, rid, ok := decodeInterRtr6LSA(l.body()); ok {
			b.Ref = u32ToAddr(rid).String()
		}
	case lsa6External, lsa6NSSA:
		if e, ok := o.decodeExt(l.body()); ok {
			b.Prefix = e.Prefix.String()
		}
	case lsa6IntraPfx:
		t, id, _, _ := decodeIntraPfx6LSA(l.body())
		b.Ref = fmt.Sprintf("0x%04x %d", t, id)
	}
	if lsa6Scope(l.Type) == lsa6ScopeLink {
		if i := o.ifaceByID(l.Scope); i != nil {
			b.Interface = i.ifc.Name
		}
	}
	return b
}

// ---- CLI

// ospfv3Scope is the grammar after "show ospfv3" and "clear ospfv3": leaves, optionally
// after a process ID, an address family and a VRF. f gets the query those words make.
func ospfv3Scope(leaves func(q func(a []string) (url.Values, []string)) []*cliNode) []*cliNode {
	level := func(pid bool, af string, vrf bool) []*cliNode {
		return leaves(func(a []string) (url.Values, []string) {
			q := url.Values{}
			if pid {
				q.Set("process", a[0])
				a = a[1:]
			}
			if af != "" {
				q.Set("af", af)
			}
			if vrf {
				q.Set("vrf", a[0])
				a = a[1:]
			}
			return q, a
		})
	}
	// a level's own command (word "") belongs to the node above it
	hang := func(n *cliNode, ls []*cliNode) *cliNode {
		for _, l := range ls {
			if l.word == "" {
				n.run = l.run
			} else {
				n.children = append(n.children, l)
			}
		}
		return n
	}
	withVRF := func(pid bool, af string) []*cliNode {
		name := hang(param("WORD", "VRF name, or * for every VRF and the default table"), level(pid, af, true))
		name.vrfArg = true
		return append(level(pid, af, false), kw("vrf", "Select a VPN Routing/Forwarding instance", name))
	}
	withAF := func(pid bool) []*cliNode {
		return append(withVRF(pid, ""), hang(kw("ipv4", "IPv4 address family"), withVRF(pid, "ipv4")), hang(kw("ipv6", "IPv6 address family"), withVRF(pid, "ipv6")))
	}
	return append(withAF(false), hang(param("<1-65535>", "Process ID"), withAF(true)))
}

func ospfv3Node(help string, nodes []*cliNode) *cliNode {
	n := kw("ospfv3", help)
	for _, l := range nodes {
		if l.word == "" {
			n.run = l.run
		} else {
			n.children = append(n.children, l)
		}
	}
	return n
}

func ospfv3ShowNode() *cliNode {
	return ospfv3Node("OSPFv3 information, every address family", ospfv3Scope(func(q func([]string) (url.Values, []string)) []*cliNode {
		show := func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				v, rest := q(a)
				return c.ospfv3Each(v, rest, f)
			}
		}
		contents := func(f func(c *cliCtx, i OSPFv3Instance, args []string)) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				v, rest := q(a)
				v.Set("contents", "1")
				return c.ospfv3Each(v, rest, f)
			}
		}
		nbr := func(detail bool) func(c *cliCtx, a []string) error {
			return show(func(c *cliCtx, i OSPFv3Instance, a []string) { c.ospfv3Neighbors(i, strings.Join(a, ""), detail) })
		}
		detail := func() *cliNode { return kw("detail", "Detail of the neighbors").do(nbr(true)) }
		return append(append(ospfv3MoreShow(show), ospfv3FlexNodes(show)...), // cli_ospf6opts.go, cli_flexalgo.go
			frrShowNode(func(a []string) (url.Values, []string) { // igp_frr_show.go
				v, rest := q(a)
				v.Set("protocol", "ospf6")
				return v, rest
			}),
			kw("", "").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3Summary(i) })),
			kw("neighbor", "Neighbor list", detail(), interfaceParam("Interface name").with(detail()).do(nbr(false))).do(nbr(false)),
			kw("interface", "Interface information",
				kw("brief", "Brief summary of interface information").do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3IfaceBrief(i) })),
				interfaceParam("Interface name").do(show(func(c *cliCtx, i OSPFv3Instance, a []string) { c.ospfv3Ifaces(i, a[0]) })),
			).do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3Ifaces(i, "") })),
			kw("database", "Database summary", ospfv3DatabaseNodes(contents)).do(show(func(c *cliCtx, i OSPFv3Instance, _ []string) { c.ospfv3Database(i) })),
		)
	}))
}

func ospfv3ClearNode() *cliNode {
	return ospfv3Node("OSPFv3 clear commands", ospfv3Scope(func(q func([]string) (url.Values, []string)) []*cliNode {
		return append(ospfv3ClearLeaves(q), ospfv3NeighborClear(q))
	}))
}

func ospfv3ClearLeaves(q func([]string) (url.Values, []string)) []*cliNode {
	clear := func(what, help string) *cliNode {
		return kw(what, help).do(func(c *cliCtx, a []string) error {
			v, _ := q(a)
			v.Set("what", what)
			return c.post("/api/ospfv3/clear?" + v.Encode())
		})
	}
	return []*cliNode{clear("process", "Reset the OSPFv3 process: every adjacency forms again"), clear("force-spf", "Run SPF for the OSPFv3 process"),
		clear("redistribution", "Clear OSPFv3 route redistribution")}
}

func (i OSPFv3Instance) pid() int { return cmp.Or(i.Process, 1) }

// ospfv3Head is the line IOS starts the tables of an instance with.
func (c *cliCtx) ospfv3Head(i OSPFv3Instance) {
	vrf := ""
	if i.VRF != "" {
		vrf = " vrf " + i.VRF
	}
	fmt.Fprintf(c.out, "\n          OSPFv3 %d address-family %s%s (router-id %s)\n\n", i.pid(), i.Family, vrf, i.RouterID)
}

func (c *cliCtx) ospfv3Summary(i OSPFv3Instance) {
	vrf := ""
	if i.VRF != "" {
		vrf = " vrf " + i.VRF
	}
	fmt.Fprintf(c.out, " OSPFv3 %d address-family %s%s\n", i.pid(), i.Family, vrf)
	c.ospf6Summary(i.OSPF6Status)
}

func (c *cliCtx) ospfv3Neighbors(i OSPFv3Instance, ifn string, detail bool) {
	ns := slices.DeleteFunc(slices.Clone(i.Neighbors), func(n OSPF6NeighborStatus) bool { return ifn != "" && n.Interface != ifn })
	if len(ns) == 0 {
		return
	}
	c.ospfv3Head(i)
	if !detail {
		w := c.tab()
		fmt.Fprintln(w, "Neighbor ID\tPri\tState\tDead Time\tInterface ID\tInterface")
		for _, n := range ns {
			fmt.Fprintf(w, "%s\t%d\t%s/%s\t%s\t%d\t%s\n", n.RouterID, n.Priority, strings.ToUpper(n.State), n.Role, n.DeadIn, n.IfaceID, n.Interface)
		}
		w.Flush()
		return
	}
	for _, n := range ns {
		area := ""
		for _, x := range i.Interfaces {
			if x.Name == n.Interface {
				area = x.Area
			}
		}
		fmt.Fprintf(c.out, " Neighbor %s\n    In the area %s via interface %s\n    Neighbor: interface-id %d, link-local address %s\n",
			n.RouterID, area, n.Interface, n.IfaceID, n.Address)
		fmt.Fprintf(c.out, "    Neighbor priority is %d, State is %s, role %s\n", n.Priority, strings.ToUpper(n.State), n.Role)
		if n.NextHop != "" {
			fmt.Fprintf(c.out, "    Next hop of routes through it: %s\n", n.NextHop)
		}
		fmt.Fprintf(c.out, "    Dead timer due in %s\n    Retransmission queue length %d, requests outstanding %d\n", n.DeadIn, n.Rxmt, n.Req)
	}
}

func (c *cliCtx) ospfv3Ifaces(i OSPFv3Instance, name string) {
	for _, x := range i.Interfaces {
		if name != "" && x.Name != name {
			continue
		}
		if c.ospfDownIface(x.OSPFIfaceStatus, x.Area) {
			continue
		}
		fmt.Fprintf(c.out, "%s is up, line protocol is up\n", x.Name)
		fmt.Fprintf(c.out, "  Link Local Address %s, Interface ID %d\n", x.Address, x.ID)
		fmt.Fprintf(c.out, "  Area %s, Process ID %d, Instance ID %d, Router ID %s\n", x.Area, i.pid(), x.Instance, i.RouterID)
		fmt.Fprintf(c.out, "  Address family %s unicast\n", i.Family)
		fmt.Fprintf(c.out, "  Network Type %s, Cost: %d\n", strings.ToUpper(x.Type), x.Cost)
		if x.Auth != "" {
			fmt.Fprintf(c.out, "  %s\n", x.Auth)
		}
		fmt.Fprintf(c.out, "  State %s, Priority %d\n", x.State, x.Priority)
		if x.DR != "" {
			fmt.Fprintf(c.out, "  Designated Router (ID) %s\n", x.DR)
		}
		if x.BDR != "" {
			fmt.Fprintf(c.out, "  Backup Designated router (ID) %s\n", x.BDR)
		}
		fmt.Fprintf(c.out, "  Transmit Delay is %d sec\n", x.TransmitDelay)
		fmt.Fprintf(c.out, "  Timer intervals configured, Hello %d, Dead %d, Retransmit %d\n", x.Hello, x.Dead, x.Retransmit)
		if x.Suppressed {
			fmt.Fprintln(c.out, "  Prefix-suppression is enabled")
		}
		if x.DatabaseFilter {
			fmt.Fprintln(c.out, "  Database-filter all out")
		}
		fmt.Fprintf(c.out, "  Neighbor Count is %d\n", x.Nbrs)
	}
}

func (c *cliCtx) ospfv3IfaceBrief(i OSPFv3Instance) {
	if len(i.Interfaces) == 0 {
		return
	}
	c.ospfv3Head(i)
	full := map[string]int{}
	for _, n := range i.Neighbors {
		if strings.EqualFold(n.State, "full") {
			full[n.Interface]++
		}
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tPID\tArea\tAF\tCost\tState\tNbrs F/C")
	for _, x := range i.Interfaces {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%d\t%s\t%d/%d\n", x.Name, i.pid(), x.Area, i.Family, x.Cost, x.State, full[x.Name], x.Nbrs)
	}
	w.Flush()
}

// ospfv3Database prints the database by type and area, with the columns IOS has for each
// type.
func (c *cliCtx) ospfv3Database(i OSPFv3Instance) {
	c.ospfv3Head(i)
	type group struct{ typ, scope string }
	var order []group
	groups := map[group][]OSPF6LSAStatus{}
	for _, l := range i.LSDB {
		g := group{l.Type, l.Scope}
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], l)
	}
	for _, g := range order {
		title := g.typ + " Link States"
		if g.scope != "" {
			title += " (" + g.scope + ")"
		}
		fmt.Fprintf(c.out, "                %s\n\n", title)
		w := c.tab()
		cols, row := ospfv3Columns(groups[g][0].Code)
		fmt.Fprintf(w, "ADV Router\tAge\tSeq#\t%s\n", cols)
		for _, l := range groups[g] {
			fmt.Fprintf(w, "%s\t%d\t0x%s\t", l.Adv, l.Age, strings.ToUpper(l.Seq))
			row(w, l)
			fmt.Fprintln(w)
		}
		w.Flush()
		fmt.Fprintln(c.out)
	}
}

func ospfv3Columns(code uint16) (string, func(w io.Writer, l OSPF6LSAStatus)) {
	switch code {
	case lsa6Router:
		return "Fragment ID\tLink count\tBits", func(w io.Writer, l OSPF6LSAStatus) {
			fmt.Fprintf(w, "%s\t%d\t%s", l.ID, l.Count, orStr(l.Bits, "None"))
		}
	case lsa6Network:
		return "Link ID\tRtr count", func(w io.Writer, l OSPF6LSAStatus) { fmt.Fprintf(w, "%s\t%d", l.ID, l.Count) }
	case lsa6InterPfx, lsa6External, lsa6NSSA:
		return "Prefix", func(w io.Writer, l OSPF6LSAStatus) { fmt.Fprint(w, l.Prefix) }
	case lsa6InterRtr:
		return "Link ID\tDest RtrID", func(w io.Writer, l OSPF6LSAStatus) { fmt.Fprintf(w, "%s\t%s", l.ID, l.Ref) }
	case lsa6IntraPfx:
		return "Link ID\tRef-lstype\tRef-LSID", func(w io.Writer, l OSPF6LSAStatus) {
			fmt.Fprintf(w, "%s\t%s", l.ID, strings.Replace(l.Ref, " ", "\t", 1))
		}
	}
	return "Link ID\tInterface", func(w io.Writer, l OSPF6LSAStatus) { fmt.Fprintf(w, "%s\t%s", l.ID, l.Interface) }
}
