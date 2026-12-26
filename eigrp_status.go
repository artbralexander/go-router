package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// EIGRP's state for the API, its show and clear commands, and its firewall rule.

type EIGRPStatus struct {
	Protocol   string             `json:"protocol"` // eigrp or eigrp6
	Process    string             `json:"process"`
	Named      bool               `json:"named,omitempty"`
	VRF        string             `json:"vrf,omitempty"`
	AS         int                `json:"as"`
	RouterID   string             `json:"router_id"`
	K          [6]uint8           `json:"k_values"`
	Wide       bool               `json:"wide_metrics,omitempty"`
	RIBScale   int                `json:"rib_scale,omitempty"`
	MaxPaths   int                `json:"maximum_paths"`
	MaxHops    int                `json:"maximum_hops"`
	Variance   int                `json:"variance"`
	Internal   int                `json:"distance_internal"`
	External   int                `json:"distance_external"`
	ActiveTime int                `json:"active_time"` // seconds, 0: no limit
	Stub       []string           `json:"stub,omitempty"`
	Networks   []string           `json:"networks,omitempty"`
	Redist     []string           `json:"redistribute,omitempty"`
	NoMetric   []string           `json:"redistribute_without_metric,omitempty"`
	Interfaces []EIGRPIfaceStatus `json:"interfaces"`
	Neighbors  []EIGRPNbrStatus   `json:"neighbors"`
	Topology   []EIGRPRouteStatus `json:"topology"`
}

type EIGRPIfaceStatus struct {
	Name         string            `json:"name"`
	Address      string            `json:"address,omitempty"`
	Passive      bool              `json:"passive,omitempty"`
	Peers        int               `json:"peers"`
	Queued       int               `json:"queued"`
	SRTT         int               `json:"srtt_ms"`
	Hello        int               `json:"hello"`
	Hold         int               `json:"hold"`
	SplitHorizon bool              `json:"split_horizon"`
	NextHopSelf  bool              `json:"next_hop_self"`
	Auth         string            `json:"authentication,omitempty"`
	KeyChain     string            `json:"key_chain,omitempty"`
	Link         eVec              `json:"metric"`
	Summaries    []string          `json:"summaries,omitempty"`
	Static       []string          `json:"static_neighbors,omitempty"`
	Sent         map[string]uint64 `json:"sent"`
	Received     map[string]uint64 `json:"received"`
	Multicast    uint64            `json:"multicast"`
	Unicast      uint64            `json:"unicast"`
	Resent       uint64            `json:"retransmitted"`
	Ignored      uint64            `json:"ignored"`
	LastIgnored  string            `json:"last_ignored,omitempty"`
	Error        string            `json:"error,omitempty"`
}

type EIGRPNbrStatus struct {
	Handle    int      `json:"handle"`
	Address   string   `json:"address"`
	Interface string   `json:"interface"`
	Up        bool     `json:"up"`
	Hold      int      `json:"hold"`   // seconds left
	Uptime    int      `json:"uptime"` // seconds
	SRTT      int      `json:"srtt_ms"`
	RTO       int      `json:"rto_ms"`
	Queue     int      `json:"queue"`
	Seq       uint32   `json:"sequence"`
	Version   string   `json:"version"`
	Wide      bool     `json:"wide,omitempty"`
	Retrans   uint64   `json:"retransmissions"`
	Prefixes  int      `json:"prefixes"`
	Stub      []string `json:"stub,omitempty"`
	BFD       bool     `json:"bfd,omitempty"`
}

type EIGRPRouteStatus struct {
	Prefix     string            `json:"prefix"`
	Active     bool              `json:"active"`
	Successors int               `json:"successors"`
	FD         uint64            `json:"feasible_distance"` // 0: inaccessible
	RIBMetric  uint32            `json:"rib_metric,omitempty"`
	Tag        uint32            `json:"tag,omitempty"`
	Since      int               `json:"since"`
	Origin     string            `json:"query_origin,omitempty"`
	Waiting    []string          `json:"waiting_for,omitempty"`
	Paths      []EIGRPPathStatus `json:"paths"`
}

type EIGRPPathStatus struct {
	Via        string `json:"via"` // a neighbor's address, or Connected, Summary, Redistributed, Rstatic
	NextHop    string `json:"next_hop,omitempty"`
	Interface  string `json:"interface,omitempty"`
	Distance   uint64 `json:"distance"`
	Reported   uint64 `json:"reported_distance"`
	Successor  bool   `json:"successor,omitempty"`
	Feasible   bool   `json:"feasible,omitempty"`
	External   bool   `json:"external,omitempty"`
	Metric     eVec   `json:"metric"`
	OriginRID  string `json:"originating_router,omitempty"`
	OriginAS   uint32 `json:"external_as,omitempty"`
	OriginFrom string `json:"external_protocol,omitempty"`
	OriginCost uint32 `json:"external_metric,omitempty"`
	Tag        uint32 `json:"tag,omitempty"`
}

var eigrpOpNames = []string{"acks", "updates", "requests", "queries", "replies", "hellos", "", "", "", "", "sia_queries", "sia_replies"}

func eigrpCounts(c [12]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, n := range eigrpOpNames {
		if n != "" && n != "requests" {
			out[n] = c[k]
		}
	}
	return out
}

func stubWordsOf(f uint16) (out []string) {
	for _, w := range eigrpStubWords {
		if a := (EIGRPAF{Stub: []string{w}}); f&a.stubFlags() != 0 {
			out = append(out, w)
		}
	}
	return out
}

func (r *EIGRP) Status() EIGRPStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	secs := func(d time.Duration) int { return int(max(d, 0) / time.Second) }
	a := &r.cfg.AF
	st := EIGRPStatus{Protocol: a.proto(), Process: r.cfg.Process, Named: r.cfg.Named, VRF: r.vrf, AS: a.AS, RouterID: r.rid().String(),
		K: r.m.K, Wide: r.m.Wide, MaxPaths: a.maxPaths(), MaxHops: a.maxHops(), Variance: cmp.Or(a.Variance, 1),
		Internal: int(r.cfg.distance(false)), External: int(r.cfg.distance(true)), ActiveTime: 180, Stub: a.Stub,
		Networks: a.Networks, Redist: a.Redistribute, NoMetric: slices.Sorted(maps.Keys(r.noMet)),
		Interfaces: []EIGRPIfaceStatus{}, Neighbors: []EIGRPNbrStatus{}, Topology: []EIGRPRouteStatus{}}
	if a.ActiveTime != nil {
		st.ActiveTime = *a.ActiveTime * 60
	}
	if r.m.Wide {
		st.RIBScale = cmp.Or(a.RIBScale, 128)
	}
	for _, name := range slices.Sorted(maps.Keys(r.ifs)) {
		i := r.ifs[name]
		s := EIGRPIfaceStatus{Name: name, Passive: i.passive, Hello: secs(i.conf.hello()), Hold: int(i.conf.hold()), SplitHorizon: !isOff(i.conf.SplitHorizon),
			NextHopSelf: !isOff(i.conf.NextHopSelf), Auth: i.conf.AuthMode, KeyChain: i.conf.KeyChain, Link: i.link,
			Sent: eigrpCounts(i.tx), Received: eigrpCounts(i.rx), Multicast: i.mcast, Unicast: i.ucast, Resent: i.resent,
			Ignored: i.bad, LastIgnored: i.lastBad, Error: i.openErr}
		if i.src.IsValid() {
			s.Address = i.src.String()
		}
		for _, x := range i.static {
			s.Static = append(s.Static, x.String())
		}
		for p := range r.summariesOf(i) {
			s.Summaries = append(s.Summaries, p.String())
		}
		slices.Sort(s.Summaries)
		for _, n := range r.nbrs {
			if n.i == i {
				s.Peers++
				s.Queued += len(n.q)
				s.SRTT = max(s.SRTT, int(n.srtt/time.Millisecond))
			}
		}
		st.Interfaces = append(st.Interfaces, s)
	}
	for _, n := range r.sortedNbrs() {
		s := EIGRPNbrStatus{Handle: n.handle, Address: n.Addr.String(), Interface: n.If, Up: n.up, Hold: secs(n.expires.Sub(now)),
			SRTT: int(n.srtt / time.Millisecond), RTO: int(n.rto / time.Millisecond), Queue: len(n.q), Seq: n.lastSeq, Wide: n.wide, Retrans: n.retrans, Prefixes: len(n.in),
			Version: fmt.Sprintf("%d.%d/%d.%d", n.version[0], n.version[1], n.version[2], n.version[3]), BFD: n.bfdStop != nil}
		if n.up {
			s.Uptime = secs(now.Sub(n.upSince))
		}
		if n.isStub {
			s.Stub = stubWordsOf(n.stub)
		}
		st.Neighbors = append(st.Neighbors, s)
	}
	ps := slices.Collect(maps.Keys(r.d.dests))
	slices.SortFunc(ps, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	for _, p := range ps {
		st.Topology = append(st.Topology, r.routeStatus(r.d.dests[p], now))
	}
	return st
}

func (r *EIGRP) routeStatus(e *eDest, now time.Time) EIGRPRouteStatus {
	plain := func(d uint64) uint64 {
		if d >= eigrpInfDist {
			return 0
		}
		return d &^ eigrpExternal
	}
	s := EIGRPRouteStatus{Prefix: e.prefix.String(), Active: e.active, FD: plain(e.fd), Tag: e.rep.rt.X.Tag, Since: int(max(now.Sub(e.since), 0) / time.Second)}
	if e.dist < eigrpInfDist {
		s.RIBMetric, _ = r.metric32(e.dist)
	}
	if e.active {
		s.Origin = e.origin
		for _, k := range slices.SortedFunc(maps.Keys(e.waiting), ePeer.compare) {
			s.Waiting = append(s.Waiting, fmt.Sprintf("%s (%s)", k.Addr, k.If))
		}
	}
	used := e.feasible(r.cfg.AF.Variance, r.cfg.AF.maxPaths())
	for _, k := range slices.SortedFunc(maps.Keys(e.paths), ePeer.compare) {
		h := e.paths[k]
		x := EIGRPPathStatus{Via: k.Addr.String(), Interface: k.If, Distance: plain(h.dist), Reported: plain(h.rd), External: h.rt.Ext, Metric: h.vec,
			Successor: h.dist == e.dist && slices.Contains(used, k), Feasible: h.rd < e.fd, Tag: h.rt.X.Tag}
		if x.Successor {
			s.Successors++
		}
		if h.rt.NextHop.IsValid() {
			x.NextHop = h.rt.NextHop.String()
		}
		if h.rt.RID != 0 {
			x.OriginRID = u32ToAddr(h.rt.RID).String()
		}
		if h.rt.Ext {
			x.OriginRID, x.OriginAS, x.OriginFrom, x.OriginCost = u32ToAddr(h.rt.X.RID).String(), h.rt.X.AS, eigrpProtoName(h.rt.X.Proto), h.rt.X.Metric
		}
		if !k.Addr.IsValid() {
			switch {
			case h.kind == "summary":
				x.Via = "Summary"
			case h.kind == "connected" && !h.rt.Ext:
				x.Via = "Connected"
				for _, i := range r.ifs {
					if _, ok := i.subnetOf(e.prefix.Addr()); ok || slices.Contains(i.V4, e.prefix) || slices.Contains(i.V6, e.prefix) {
						x.Interface = i.Name
					}
				}
			case h.kind == "connected" || h.kind == "static":
				x.Via = "R" + h.kind
			default:
				x.Via = "Redistributed"
			}
		}
		s.Paths = append(s.Paths, x)
	}
	slices.SortStableFunc(s.Paths, func(a, b EIGRPPathStatus) int { return cmp.Compare(a.Distance, b.Distance) })
	return s
}

func (r *Router) eigrpAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	find := func(w http.ResponseWriter, req *http.Request, name string) *EIGRP {
		pick := func(d *dvIGP) *EIGRP {
			if name == "eigrp6" {
				return d.eigrp6
			}
			return d.eigrp
		}
		p, vrf := igpFor(r, req, pick(&r.dvIGP), func(h *vrfIGP) *EIGRP { return pick(&h.dv) })
		if p == nil {
			http.Error(w, igpNotConfigured(name, vrf), 404)
		}
		return p
	}
	for _, name := range []string{"eigrp", "eigrp6"} {
		clearNbrs := func(w http.ResponseWriter, req *http.Request) {
			var addr netip.Addr
			if s := req.URL.Query().Get("neighbor"); s != "" {
				var err error
				if addr, err = netip.ParseAddr(s); err != nil {
					http.Error(w, "bad neighbor address", 400)
					return
				}
			}
			if p := find(w, req, name); p != nil {
				js(w, map[string]int{"cleared": p.clearNbrs(addr, req.URL.Query().Get("interface"))})
			}
		}
		show := func(w http.ResponseWriter, req *http.Request) {
			if p := find(w, req, name); p != nil {
				js(w, p.Status())
			}
		}
		if name == "eigrp" {
			mux.HandleFunc("/api/eigrp", show)
			mux.HandleFunc("POST /api/eigrp/clear", clearNbrs)
		} else {
			mux.HandleFunc("/api/eigrp6", show)
			mux.HandleFunc("POST /api/eigrp6/clear", clearNbrs)
		}
	}
}

// eigrp lets IP protocol 88 in, as rip does for its port.
func (a *allowList) eigrp() {
	for _, vrf := range a.c.routingTables() {
		if run := eigrpRunOf(a.c, vrf, false); run != nil {
			from := a.notWAN()
			if wan := a.wanWith(vrf, run.covers); from != "" && len(wan) > 0 {
				a.add("eigrp", "%smeta nfproto ipv4 meta l4proto %d", a.ifaces(wan), eigrpProto)
			}
			a.add("eigrp", "%smeta nfproto ipv4 meta l4proto %d", from, eigrpProto)
		}
		if run := eigrpRunOf(a.c, vrf, true); run != nil {
			from := a.notWAN()
			if !run.Named {
				var ifs []string
				for n, i := range run.Ifaces {
					if i.Enable {
						ifs = append(ifs, n)
					}
				}
				if slices.Sort(ifs); len(ifs) == 0 {
					continue
				}
				from = a.ifaces(ifs)
			}
			a.add("eigrp6", "%smeta nfproto ipv6 meta l4proto %d", from, eigrpProto)
		}
	}
}

// ---- show commands

func eigrpShowNodes(v6 bool) []*cliNode {
	topo := func(all, active bool, p string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			if p == "arg" {
				return c.showEIGRPRoute(v6, a[len(a)-1])
			}
			return c.showEIGRPTopology(v6, all, active)
		}
	}
	addr, pfx := "A.B.C.D", "A.B.C.D/M"
	if v6 {
		addr, pfx = "X:X::X", "X:X::X/M"
	}
	return []*cliNode{
		kw("neighbors", "EIGRP neighbors",
			kw("detail", "Show detailed peer information").do(func(c *cliCtx, _ []string) error { return c.showEIGRPNeighbors(v6, true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showEIGRPNeighbors(v6, false) }),
		kw("topology", "EIGRP topology table",
			kw("all-links", "Show all links in the topology table").do(topo(true, false, "")),
			kw("active", "Show only active entries").do(topo(true, true, "")),
			param(addr, "Network").do(topo(false, false, "arg")),
			param(pfx, "Network prefix").do(topo(false, false, "arg")),
		).do(topo(false, false, "")),
		kw("interfaces", "EIGRP interfaces",
			kw("detail", "Show detailed interface information").do(func(c *cliCtx, _ []string) error { return c.showEIGRPInterfaces(v6, true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showEIGRPInterfaces(v6, false) }),
		kw("traffic", "EIGRP packet counters").do(func(c *cliCtx, _ []string) error { return c.showEIGRPTraffic(v6) }),
	}
}

func eigrpVRFNode(nodes ...*cliNode) *cliNode {
	return kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name", nodes...))...)
}

func eigrpShowNode(v6 bool) *cliNode {
	return kw("eigrp", "EIGRP information", append(eigrpShowNodes(v6), eigrpVRFNode(eigrpShowNodes(v6)...))...)
}

// eigrpFamilyShowNode is IOS's other spelling of the show commands: "show eigrp address-family
// ipv4|ipv6 [vrf NAME] [AS] neighbors|topology|interfaces|traffic".
func eigrpFamilyShowNode() *cliNode {
	inAS := func(nodes []*cliNode) *cliNode {
		var wrap func(l []*cliNode) []*cliNode
		wrap = func(l []*cliNode) (out []*cliNode) {
			for _, n := range l {
				cp := *n
				if run := n.run; run != nil {
					cp.run = func(c *cliCtx, a []string) error {
						c.eigrpAS = atoi(a[0])
						defer func() { c.eigrpAS = 0 }()
						return run(c, a[1:])
					}
				}
				cp.children = wrap(n.children)
				out = append(out, &cp)
			}
			return
		}
		return param("<1-65535>", "Autonomous system", wrap(nodes)...)
	}
	family := func(word, help string, v6 bool) *cliNode {
		nodes := func() []*cliNode { return append(eigrpShowNodes(v6), inAS(eigrpShowNodes(v6))) }
		return kw(word, help, append(nodes(), eigrpVRFNode(nodes()...))...)
	}
	return kw("eigrp", "EIGRP information", kw("address-family", "EIGRP by address family",
		family("ipv4", "EIGRP for IPv4", false), family("ipv6", "EIGRP for IPv6", true)))
}

func eigrpClearNode(v6 bool) *cliNode {
	run := func(c *cliCtx, a []string) error {
		path, sep := "/api/eigrp/clear", "?"
		if v6 {
			path = "/api/eigrp6/clear"
		}
		if len(a) > 0 {
			key := "interface"
			if _, err := netip.ParseAddr(a[len(a)-1]); err == nil {
				key = "neighbor"
			}
			path += sep + key + "=" + a[len(a)-1]
		}
		return c.post(path)
	}
	addr := "A.B.C.D"
	if v6 {
		addr = "X:X::X"
	}
	nbrs := func() *cliNode {
		return kw("neighbors", "Clear EIGRP neighbors", param(addr, "Neighbor address").do(run), param("IFNAME", "Interface name").do(run)).do(run)
	}
	return kw("eigrp", "Clear EIGRP", nbrs(), eigrpVRFNode(nbrs()))
}

func (c *cliCtx) eigrpStatus(v6 bool) (st EIGRPStatus, err error) {
	path := "/api/eigrp"
	if v6 {
		path = "/api/eigrp6"
	}
	if err = c.get(path, &st); err == nil && c.eigrpAS != 0 && c.eigrpAS != st.AS {
		err = fmt.Errorf("EIGRP runs in autonomous system %d here, not in %d", st.AS, c.eigrpAS)
	}
	return st, err
}

// eigrpTitle is the first line of the show commands, in the words of IOS.
func (st EIGRPStatus) title(what string) string {
	fam, vrf := "IPv4", ""
	if st.Protocol == "eigrp6" {
		fam = "IPv6"
	}
	if st.VRF != "" {
		vrf = " VRF(" + st.VRF + ")"
	}
	if st.Named {
		return fmt.Sprintf("EIGRP-%s VR(%s) Address-Family %s for AS(%d)%s", fam, st.Process, what, st.AS, vrf)
	}
	return fmt.Sprintf("EIGRP-%s %s for AS(%d)%s", fam, what, st.AS, vrf)
}

func (c *cliCtx) showEIGRPNeighbors(v6, detail bool) error {
	st, err := c.eigrpStatus(v6)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, st.title("Neighbors"))
	fmt.Fprintf(c.out, "%-3s %-26s %-14s %5s %-9s %5s %5s %3s %s\n", "H", "Address", "Interface", "Hold", "Uptime", "SRTT", "RTO", "Q", "Seq")
	fmt.Fprintf(c.out, "%-3s %-26s %-14s %5s %-9s %5s %5s %3s %s\n", "", "", "", "(sec)", "", "(ms)", "", "Cnt", "Num")
	for _, n := range st.Neighbors {
		up := clockOf(n.Uptime)
		if !n.Up {
			up = "pending"
		}
		fmt.Fprintf(c.out, "%-3d %-26s %-14s %5d %-9s %5d %5d %3d %d\n", n.Handle, n.Address, n.Interface, n.Hold, up, n.SRTT, n.RTO, n.Queue, n.Seq)
		if !detail {
			continue
		}
		fmt.Fprintf(c.out, "   Version %s, Retrans: %d, Prefixes: %d\n", n.Version, n.Retrans, n.Prefixes)
		if n.BFD {
			fmt.Fprintln(c.out, "   BFD session")
		}
		if len(n.Stub) > 0 {
			fmt.Fprintf(c.out, "   Stub Peer Advertising (%s) Routes\n   Suppressing queries\n", strings.ToUpper(strings.Join(n.Stub, " ")))
		}
	}
	return nil
}

const eigrpTopoCodes = "Codes: P - Passive, A - Active, s - summary\n\n"

func fdOf(d uint64) string {
	if d == 0 {
		return "Inaccessible"
	}
	return fmt.Sprint(d)
}

func (c *cliCtx) showEIGRPTopology(v6, all, active bool) error {
	st, err := c.eigrpStatus(v6)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s/ID(%s)\n%s", st.title("Topology Table"), st.RouterID, eigrpTopoCodes)
	for _, r := range st.Topology {
		if active && !r.Active {
			continue
		}
		code, tag := "P", ""
		if r.Active {
			code = "A"
		}
		if r.Tag != 0 {
			tag = fmt.Sprintf(", tag is %d", r.Tag)
		}
		fmt.Fprintf(c.out, "%s %s, %d successors, FD is %s%s\n", code, r.Prefix, r.Successors, fdOf(r.FD), tag)
		if r.Active {
			fmt.Fprintf(c.out, "    active for %s, query-origin: %s, waiting for: %s\n", clockOf(r.Since), r.Origin, strings.Join(r.Waiting, ", "))
		}
		for _, p := range r.Paths {
			if !all && !p.Successor && !p.Feasible {
				continue
			}
			switch {
			case p.Via == "Connected":
				fmt.Fprintf(c.out, "        via Connected%s\n", commaIf(p.Interface))
			case p.Reported == 0:
				fmt.Fprintf(c.out, "        via %s (%d/0)\n", p.Via, p.Distance)
			default:
				fmt.Fprintf(c.out, "        via %s (%d/%d)%s\n", p.Via, p.Distance, p.Reported, commaIf(p.Interface))
			}
		}
	}
	return nil
}

func commaIf(s string) string {
	if s == "" {
		return ""
	}
	return ", " + s
}

func (c *cliCtx) showEIGRPRoute(v6 bool, arg string) error {
	st, err := c.eigrpStatus(v6)
	if err != nil {
		return err
	}
	var found *EIGRPRouteStatus
	if want, err := netip.ParsePrefix(arg); err == nil {
		for k := range st.Topology {
			if st.Topology[k].Prefix == want.Masked().String() {
				found = &st.Topology[k]
			}
		}
	} else if a, err := netip.ParseAddr(arg); err == nil { // the longest match
		best := -1
		for k := range st.Topology {
			if p, err := netip.ParsePrefix(st.Topology[k].Prefix); err == nil && p.Contains(a) && p.Bits() > best {
				found, best = &st.Topology[k], p.Bits()
			}
		}
	}
	if found == nil {
		return fmt.Errorf("%% %s not in the topology table", arg)
	}
	r := found
	state := "Passive"
	if r.Active {
		state = "Active"
	}
	fmt.Fprintf(c.out, "%s/ID(%s) for %s\n", st.title("Topology Entry"), st.RouterID, r.Prefix)
	fmt.Fprintf(c.out, "  State is %s, Query origin flag is %d, %d Successor(s), FD is %s", state, map[string]int{"": 1, "Local origin": 1, "Multiple Origins": 2, "Successor Origin": 3}[r.Origin], r.Successors, fdOf(r.FD))
	if st.Wide && r.RIBMetric != 0 {
		fmt.Fprintf(c.out, ", RIB is %d", r.RIBMetric)
	}
	fmt.Fprintln(c.out)
	if len(r.Waiting) > 0 {
		fmt.Fprintf(c.out, "  Waiting for replies of: %s\n", strings.Join(r.Waiting, ", "))
	}
	fmt.Fprintln(c.out, "  Descriptor Blocks:")
	for _, p := range r.Paths {
		at := p.Via
		if p.NextHop != "" {
			at = p.NextHop + " (" + p.Interface + "), from " + p.Via
		} else if p.Interface != "" {
			at += " (" + p.Interface + ")"
		}
		flags := "Not feasible"
		if p.Successor {
			flags = "Successor"
		} else if p.Feasible {
			flags = "Feasible successor"
		}
		kind := "Internal"
		if p.External {
			kind = "External"
		}
		m := p.Metric
		fmt.Fprintf(c.out, "  %s, %s\n      Composite metric is (%d/%d), route is %s\n", at, flags, p.Distance, p.Reported, kind)
		delay := fmt.Sprintf("%d microseconds", m.Delay/1_000_000)
		if st.Wide {
			delay = fmt.Sprintf("%d picoseconds", m.Delay)
		}
		fmt.Fprintf(c.out, "      Vector metric:\n        Minimum bandwidth is %d Kbit\n        Total delay is %s\n        Reliability is %d/255\n        Load is %d/255\n        Minimum MTU is %d\n        Hop count is %d\n",
			m.BW, delay, m.Rel, m.Load, m.MTU, m.Hops)
		if p.OriginRID != "" {
			fmt.Fprintf(c.out, "        Originating router is %s\n", p.OriginRID)
		}
		if p.External {
			fmt.Fprintf(c.out, "      External data:\n        AS number of route is %d\n        External protocol is %s, external metric is %d\n        Administrator tag is %d (0x%08X)\n", p.OriginAS, p.OriginFrom, p.OriginCost, p.Tag, p.Tag)
		}
	}
	return nil
}

func (c *cliCtx) showEIGRPInterfaces(v6, detail bool) error {
	st, err := c.eigrpStatus(v6)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, st.title("Interfaces"))
	fmt.Fprintf(c.out, "%-16s %5s %7s %9s %13s %s\n", "Interface", "Peers", "Queued", "Mean SRTT", "Un/multicast", "State")
	for _, i := range st.Interfaces {
		state := "active"
		if i.Passive {
			state = "passive"
		}
		if i.Error != "" {
			state = i.Error
		}
		fmt.Fprintf(c.out, "%-16s %5d %7d %9d %13s %s\n", i.Name, i.Peers, i.Queued, i.SRTT, fmt.Sprintf("%d/%d", i.Unicast, i.Multicast), state)
		if !detail {
			continue
		}
		on := map[bool]string{true: "enabled", false: "disabled"}
		fmt.Fprintf(c.out, "  Hello-interval is %d, Hold-time is %d\n", i.Hello, i.Hold)
		fmt.Fprintf(c.out, "  Split-horizon is %s, next-hop-self is %s\n", on[i.SplitHorizon], on[i.NextHopSelf])
		fmt.Fprintf(c.out, "  Bandwidth %d kbit/s, delay %d microseconds\n", i.Link.BW, i.Link.Delay/1_000_000)
		fmt.Fprintf(c.out, "  Retransmissions sent: %d, packets ignored: %d%s\n", i.Resent, i.Ignored, noteIf(i.LastIgnored))
		switch i.Auth {
		case "":
			fmt.Fprintln(c.out, "  Authentication mode is not set")
		case "md5":
			fmt.Fprintf(c.out, "  Authentication mode is md5, key-chain is \"%s\"\n", i.KeyChain)
		default:
			fmt.Fprintf(c.out, "  Authentication mode is %s\n", i.Auth)
		}
		if len(i.Summaries) > 0 {
			fmt.Fprintf(c.out, "  Summary addresses: %s\n", strings.Join(i.Summaries, ", "))
		}
		if len(i.Static) > 0 {
			fmt.Fprintf(c.out, "  Static neighbors, no multicast: %s\n", strings.Join(i.Static, ", "))
		}
	}
	return nil
}

func noteIf(s string) string {
	if s == "" {
		return ""
	}
	return " (last: " + s + ")"
}

func (c *cliCtx) showEIGRPTraffic(v6 bool) error {
	st, err := c.eigrpStatus(v6)
	if err != nil {
		return err
	}
	sum := func(k string) string {
		var tx, rx uint64
		for _, i := range st.Interfaces {
			tx, rx = tx+i.Sent[k], rx+i.Received[k]
		}
		return fmt.Sprintf("%d/%d", tx, rx)
	}
	fmt.Fprintln(c.out, st.title("Traffic Statistics"))
	for _, x := range [][2]string{{"Hellos", "hellos"}, {"Updates", "updates"}, {"Queries", "queries"}, {"Replies", "replies"}, {"Acks", "acks"}, {"SIA-Queries", "sia_queries"}, {"SIA-Replies", "sia_replies"}} {
		fmt.Fprintf(c.out, "  %s sent/received: %s\n", x[0], sum(x[1]))
	}
	return nil
}

func (c *cliCtx) eigrpProtocolLines(st EIGRPStatus) {
	out := c.out
	if st.Protocol == "eigrp6" {
		fmt.Fprintf(out, "IPv6 Routing Protocol is \"eigrp %d\"%s\n", st.AS, vrfNote(st.VRF))
	} else {
		fmt.Fprintf(out, "Routing Protocol is \"eigrp %d\"%s\n", st.AS, vrfNote(st.VRF))
	}
	if len(st.Redist) > 0 {
		fmt.Fprintf(out, "  Redistributing: %s\n", strings.Join(st.Redist, ", "))
	}
	if len(st.NoMetric) > 0 {
		fmt.Fprintf(out, "  Not advertised, no metric is set: routes from %s\n", strings.Join(st.NoMetric, ", "))
	}
	fmt.Fprintf(out, "  %s\n", st.title("Protocol"))
	fmt.Fprintf(out, "    Metric weight K1=%d, K2=%d, K3=%d, K4=%d, K5=%d", st.K[0], st.K[1], st.K[2], st.K[3], st.K[4])
	if st.Wide {
		fmt.Fprintf(out, " K6=%d\n    Metric rib-scale %d\n    Metric version 64bit", st.K[5], st.RIBScale)
	}
	fmt.Fprintf(out, "\n    Router-ID: %s\n", st.RouterID)
	if len(st.Stub) > 0 {
		fmt.Fprintf(out, "    Stub, %s\n", strings.Join(st.Stub, ", "))
	}
	active := fmt.Sprintf("%d min", st.ActiveTime/60)
	if st.ActiveTime == 0 {
		active = "disabled"
	}
	fmt.Fprintf(out, "    Active Timer: %s\n    Distance: internal %d external %d\n    Maximum path: %d\n    Maximum hopcount %d\n    Maximum metric variance %d\n",
		active, st.Internal, st.External, st.MaxPaths, st.MaxHops, st.Variance)
	if len(st.Networks) > 0 {
		fmt.Fprintf(out, "  Routing for Networks: %s\n", strings.Join(st.Networks, ", "))
	}
	var passive []string
	for _, i := range st.Interfaces {
		if i.Passive {
			passive = append(passive, i.Name)
		}
	}
	if len(passive) > 0 {
		fmt.Fprintf(out, "  Passive Interface(s): %s\n", strings.Join(passive, ", "))
	}
	fmt.Fprintf(out, "  Routing Information Sources:\n    %-26s %-9s %s\n", "Gateway", "Distance", "Up for")
	for _, n := range st.Neighbors {
		fmt.Fprintf(out, "    %-26s %-9d %s\n", n.Address, st.Internal, clockOf(n.Uptime))
	}
}

// eigrpProtocols prints the running instances for "show ip protocols".
func (c *cliCtx) eigrpProtocols(cfg *Config) bool {
	any := false
	save := c.vrf
	defer func() { c.vrf = save }()
	for _, vrf := range cfg.routingTables() {
		for _, v6 := range []bool{false, true} {
			if eigrpRunOf(cfg, vrf, v6) == nil {
				continue
			}
			c.vrf = vrf
			if st, err := c.eigrpStatus(v6); err == nil {
				any = true
				c.eigrpProtocolLines(st)
			}
		}
	}
	return any
}

// adjStates is for the alerts and the history (callhome_collect.go).
func (r *EIGRP) adjStates() (ifaces []string, out []igpAdj) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ifaces = slices.Clone(r.down)
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		if !r.ifs[n].passive {
			ifaces = append(ifaces, n)
		}
	}
	for _, n := range r.sortedNbrs() {
		a := n.Addr.String()
		out = append(out, igpAdj{a, a, n.If, map[bool]string{true: "Up", false: "Pending"}[n.up], n.up})
	}
	return
}
