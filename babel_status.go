package main

import (
	"fmt"
	"maps"
	"math/bits"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// State of Babel for the API (/api/babel), the show and clear commands and the metrics,
// and the firewall rule it needs.

type BabelStatus struct {
	VRF        string             `json:"vrf,omitempty"`
	RouterID   string             `json:"router_id"`
	Seqno      uint16             `json:"seqno"`
	Distance   int                `json:"distance"`
	Redist     []string           `json:"redistribute,omitempty"`
	Requests   uint64             `json:"seqno_requests_sent"`
	Forwarded  uint64             `json:"seqno_requests_forwarded"`
	Unfeasible uint64             `json:"unfeasible_updates"`
	Switches   uint64             `json:"route_changes"`
	Interfaces []BabelIfaceStatus `json:"interfaces"`
	Neighbors  []BabelNbrStatus   `json:"neighbors"`
	Routes     []BabelRouteStatus `json:"routes"`
}

type BabelIfaceStatus struct {
	Name      string   `json:"name"`
	State     string   `json:"state"`            // up, passive or down
	Reason    string   `json:"reason,omitempty"` // why it does not run
	LinkLocal string   `json:"link_local,omitempty"`
	Addresses []string `json:"addresses"`
	Type      string   `json:"link_type"`
	Cost      int      `json:"cost"`
	HelloMS   int      `json:"hello_interval_ms"`
	Update    int      `json:"update_interval"`
	Split     bool     `json:"split_horizon"`
	Penalty   int      `json:"rtt_penalty,omitempty"`
	RTTMin    int      `json:"rtt_min_ms,omitempty"`
	RTTMax    int      `json:"rtt_max_ms,omitempty"`
	Auth      string   `json:"authentication,omitempty"`
	KeyChain  string   `json:"key_chain,omitempty"`
	Neighbors int      `json:"neighbors"`
	Rx        uint64   `json:"packets_received"`
	Tx        uint64   `json:"packets_sent"`
	Bad       uint64   `json:"packets_ignored"`
	BadTLVs   uint64   `json:"tlvs_ignored"`
}

type BabelNbrStatus struct {
	Address   string    `json:"address"`
	Interface string    `json:"interface"`
	State     string    `json:"state"` // up or down
	Since     time.Time `json:"since"`
	LastHeard time.Time `json:"last_heard"`
	Reach     string    `json:"reach"`             // the last 16 Hellos, the newest first
	RxCost    int       `json:"rxcost"`            // 65535: not usable
	TxCost    int       `json:"txcost"`            // as the neighbor says
	Cost      int       `json:"cost"`              // of the link
	RTT       float64   `json:"rtt_ms,omitempty"`  // 0: not known
	BFD       string    `json:"bfd,omitempty"`     // on or down
	Routes    int       `json:"routes"`            // learned from it
	Selected  int       `json:"selected"`          // of these, in use
	Lost      int       `json:"lost_hellos_of_16"` // of the scheduled ones
}

type BabelRouteStatus struct {
	Prefix  string            `json:"prefix"`
	State   string            `json:"state"`            // active, local, unreachable or no-route
	Source  string            `json:"source,omitempty"` // of a local one: connected, default, a protocol
	Metric  int               `json:"metric"`           // 65535: none
	Since   time.Time         `json:"since"`
	Paths   []BabelPathStatus `json:"paths,omitempty"`
	Pending bool              `json:"seqno_requested,omitempty"`
}

type BabelPathStatus struct {
	NextHop    string `json:"next_hop"`
	Neighbor   string `json:"neighbor"`
	Interface  string `json:"interface"`
	RouterID   string `json:"router_id"`
	Seqno      uint16 `json:"seqno"`
	Metric     int    `json:"metric"`
	Advertised int    `json:"advertised_metric"`
	Smoothed   int    `json:"smoothed_metric"`
	Feasible   bool   `json:"feasible"`
	Selected   bool   `json:"selected,omitempty"`
	FDSeqno    uint16 `json:"feasible_seqno,omitempty"` // the feasibility distance
	FDMetric   int    `json:"feasible_metric,omitempty"`
	Expires    int    `json:"expires_seconds"`
}

func (n *babelNbr) up() bool { return n.cost != babelInfinity }

func (r *Babel) Status() BabelStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	st := BabelStatus{VRF: r.vrf, RouterID: r.id.String(), Seqno: r.seqno, Distance: int(r.cfg.distance()), Redist: r.cfg.Conf.Redistribute,
		Requests: r.stats.SeqnoRequests, Forwarded: r.stats.SeqnoForwarded, Unfeasible: r.stats.Unfeasible, Switches: r.stats.Switches,
		Interfaces: []BabelIfaceStatus{}, Neighbors: []BabelNbrStatus{}, Routes: []BabelRouteStatus{}}
	have, used := map[*babelNbr]int{}, map[*babelNbr]int{}
	for _, p := range slices.SortedFunc(maps.Keys(r.table), babelCmp) {
		e := r.table[p]
		_, _, metric, ok := r.current(e)
		s := BabelRouteStatus{Prefix: p.String(), State: "active", Metric: int(metric), Since: e.since}
		switch {
		case e.local != nil:
			s.State, s.Source = "local", e.local.Kind
		case !ok && !e.hold.IsZero():
			s.State = "unreachable"
		case !ok:
			s.State = "no-route"
		}
		for _, t := range r.sortedRoutes(e) {
			have[t.nbr]++
			x := BabelPathStatus{NextHop: t.nh.String(), Neighbor: t.nbr.addr.String(), Interface: t.nbr.i.Name, RouterID: t.id.String(), Seqno: t.seqno,
				Metric: int(t.metric()), Advertised: int(t.ref), Smoothed: int(t.smooth), Feasible: r.feasible(p, t.id, t.seqno, t.ref), Selected: e.sel == t,
				Expires: int(max(t.expire.Sub(now), 0) / time.Second)}
			if fd := r.src[babelKey{p, t.id}]; fd != nil {
				x.FDSeqno, x.FDMetric = fd.seqno, int(fd.metric)
			}
			if x.Selected {
				used[t.nbr]++
			}
			s.Pending = s.Pending || r.reqs[babelKey{p, t.id}] != nil
			s.Paths = append(s.Paths, x)
		}
		slices.SortStableFunc(s.Paths, func(a, b BabelPathStatus) int { return btoi(b.Selected) - btoi(a.Selected) })
		st.Routes = append(st.Routes, s)
	}
	for _, name := range slices.Sorted(maps.Keys(r.cfg.Ifaces)) {
		i := r.ifs[name]
		if i == nil {
			st.Interfaces = append(st.Interfaces, BabelIfaceStatus{Name: name, State: "down", Reason: "the interface is down or not there", Addresses: []string{}})
			continue
		}
		s := BabelIfaceStatus{Name: name, State: "up", Reason: i.why, Addresses: []string{}, Type: i.par.Type, Cost: int(i.par.Cost),
			HelloMS: int(i.par.Hello.Milliseconds()), Update: int(i.par.Update / time.Second), Split: i.par.Split, KeyChain: i.conf.KeyChain,
			Neighbors: i.reachable(), Rx: i.rxPackets, Tx: i.txPackets, Bad: i.rxBad, BadTLVs: i.rxBadTLVs}
		switch {
		case i.passive:
			s.State, s.Reason = "passive", ""
		case i.conn == nil:
			s.State = "down"
		}
		if i.LL.IsValid() {
			s.LinkLocal = i.LL.String()
		}
		for _, p := range slices.Concat(i.V4, i.V6) {
			s.Addresses = append(s.Addresses, p.String())
		}
		if i.par.Penalty > 0 {
			s.Penalty, s.RTTMin, s.RTTMax = i.par.Penalty, int(i.par.RTTMin.Milliseconds()), int(i.par.RTTMax.Milliseconds())
		}
		if i.conf.KeyChain != "" {
			s.Auth = i.authMode()
		}
		st.Interfaces = append(st.Interfaces, s)
		for _, a := range slices.SortedFunc(maps.Keys(i.nbrs), netip.Addr.Compare) {
			n := i.nbrs[a]
			h := n.mc.got | n.uc.got
			x := BabelNbrStatus{Address: a.String(), Interface: name, State: "down", Since: n.since, LastHeard: n.heard, Reach: fmt.Sprintf("%04x", h),
				RxCost: int(n.rxcost), TxCost: int(n.txcost), Cost: int(n.cost), Routes: have[n], Selected: used[n], Lost: 16 - bits.OnesCount16(h)}
			if n.up() {
				x.State = "up"
			}
			if n.hasRTT {
				x.RTT = float64(n.rtt.Microseconds()) / 1000
			}
			if n.bfdDown {
				x.BFD = "down"
			} else if n.bfdStop != nil {
				x.BFD = "on"
			}
			st.Neighbors = append(st.Neighbors, x)
		}
	}
	return st
}

// adjStates is for the alerts and the history (callhome_collect.go).
func (r *Babel) adjStates() (ifaces []string, out []igpAdj) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, i := range r.sortedIfs() {
		if i.passive {
			continue
		}
		ifaces = append(ifaces, i.Name)
		for a, n := range i.nbrs {
			out = append(out, igpAdj{a.String(), a.String(), i.Name, map[bool]string{true: "Up", false: "Down"}[n.up()], n.up()})
		}
	}
	return
}

// clear forgets the neighbors, of one interface or of all; they are found again.
func (r *Babel) clear(ifn string) (count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, i := range r.sortedIfs() {
		if ifn != "" && i.Name != ifn {
			continue
		}
		for _, n := range i.nbrs {
			r.dropNbr(n)
			count++
		}
		i.burst, i.wantAll = 3, true
		if i.conn != nil {
			r.helloSoon(i)
			r.soon(i, babelUrgentIn)
		}
	}
	r.wake()
	return
}

func (r *Router) babelAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	pick := func(w http.ResponseWriter, req *http.Request) *Babel {
		p, vrf := igpFor(r, req, r.babel, func(h *vrfIGP) *Babel { return h.babel })
		if p == nil {
			http.Error(w, igpNotConfigured("babel", vrf), 404)
		}
		return p
	}
	mux.HandleFunc("/api/babel", func(w http.ResponseWriter, req *http.Request) {
		if p := pick(w, req); p != nil {
			js(w, p.Status())
		}
	})
	mux.HandleFunc("POST /api/babel/clear", func(w http.ResponseWriter, req *http.Request) {
		if p := pick(w, req); p != nil {
			js(w, map[string]int{"cleared": p.clear(req.URL.Query().Get("interface"))})
		}
	})
}

// babelCoPPPeers are the neighbors that control plane policing must not cut off: those we
// exchange routes with, both ways (coppPeerSources).
func babelCoPPPeers(r *Router) (out []coppPeer) {
	add := func(b *Babel) {
		if b == nil {
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, i := range b.ifs {
			for a, n := range i.nbrs {
				if n.cost != babelInfinity {
					out = append(out, coppPeer{addr: a, port: babelPort})
				}
			}
		}
	}
	add(r.babel)
	for _, h := range r.vrfIGPs {
		add(h.babel)
	}
	return out
}

// babel opens the port on the interfaces that run the protocol, to their own links.
func (a *allowList) babel() {
	var names []string
	for _, f := range a.c.BabelIfaces {
		if f.Enable {
			names = append(names, f.Name)
		}
	}
	if len(names) > 0 {
		a.add("babel", "%sip6 saddr fe80::/10 udp dport %d", a.ifaces(names), babelPort)
	}
}

func (p *promWriter) babel(vrf string, st *BabelStatus) {
	for _, n := range st.Neighbors {
		l := []string{"vrf", vrf, "neighbor", n.Address, "interface", n.Interface}
		p.m("bgprouter_babel_neighbor_up", "gauge", "1 if the Babel neighbor is usable", b2f(n.State == "up"), l...)
		if n.State == "up" {
			p.m("bgprouter_babel_neighbor_cost", "gauge", "Cost of the link to the Babel neighbor", float64(n.Cost), l...)
		}
		if n.RTT > 0 {
			p.m("bgprouter_babel_neighbor_rtt_seconds", "gauge", "Round-trip time to the Babel neighbor", n.RTT/1000, l...)
		}
	}
}

// ---- show and clear commands

func babelShowNodes() []*cliNode {
	return []*cliNode{
		kw("interface", "Interfaces that run Babel").do(func(c *cliCtx, _ []string) error { return c.showBabelInterfaces() }),
		kw("neighbors", "Babel neighbors and the cost of their links").do(func(c *cliCtx, _ []string) error { return c.showBabelNeighbors() }),
		kw("topology", "All routes known, with feasibility").do(func(c *cliCtx, _ []string) error { return c.showBabelTopology() }),
	}
}

func babelClearNode() *cliNode {
	nodes := func() []*cliNode {
		do := func(c *cliCtx, a []string) error {
			q := ""
			if len(a) > 0 {
				q = "?interface=" + a[len(a)-1]
			}
			return c.post("/api/babel/clear" + q)
		}
		return []*cliNode{kw("neighbors", "Forget the neighbors and find them again", interfaceParam("Interface name").do(do)).
			do(func(c *cliCtx, _ []string) error { return do(c, nil) })}
	}
	return kw("babel", "Babel clear commands", append(nodes(), kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name", nodes()...))...))...)
}

func (c *cliCtx) babelStatus() (st BabelStatus, err error) { return st, c.get("/api/babel", &st) }

func babelCostStr(v int) string {
	if v >= babelInfinity {
		return "-"
	}
	return fmt.Sprint(v)
}

func (c *cliCtx) showBabel() error {
	st, err := c.babelStatus()
	if err == nil {
		c.babelLines(&st)
	}
	return err
}

func (c *cliCtx) babelLines(st *BabelStatus) {
	fmt.Fprintf(c.out, "Routing Protocol is \"babel\"%s\n  Router-ID %s, sequence number %d\n", vrfNote(st.VRF), st.RouterID, st.Seqno)
	var ifs []string
	for _, i := range st.Interfaces {
		n := i.Name
		if i.State != "up" {
			n += " (" + i.State + ")"
		}
		ifs = append(ifs, n)
	}
	fmt.Fprintf(c.out, "  Routing on interfaces: %s\n", strings.Join(ifs, ", "))
	if len(st.Redist) > 0 {
		fmt.Fprintf(c.out, "  Redistributing: %s\n", strings.Join(st.Redist, ", "))
	}
	up, active := 0, 0
	for _, n := range st.Neighbors {
		up += btoi(n.State == "up")
	}
	for _, r := range st.Routes {
		active += btoi(r.State == "active")
	}
	fmt.Fprintf(c.out, "  Neighbors: %d, %d usable\n  Prefixes: %d, %d reached through neighbors\n", len(st.Neighbors), up, len(st.Routes), active)
	fmt.Fprintf(c.out, "  Sequence number requests: %d sent, %d forwarded; unfeasible updates: %d\n", st.Requests, st.Forwarded, st.Unfeasible)
	fmt.Fprintf(c.out, "  Distance: (default is %d)\n", st.Distance)
}

func (c *cliCtx) showBabelInterfaces() error {
	st, err := c.babelStatus()
	if err != nil {
		return err
	}
	for _, i := range st.Interfaces {
		why := ""
		if i.Reason != "" {
			why = " (" + i.Reason + ")"
		}
		fmt.Fprintf(c.out, "%s is %s%s\n", i.Name, i.State, why)
		if i.Type == "" {
			continue
		}
		fmt.Fprintf(c.out, "  Addresses: %s\n", strings.Join(append(slices.DeleteFunc([]string{i.LinkLocal}, func(s string) bool { return s == "" }), i.Addresses...), ", "))
		if i.State == "passive" {
			continue
		}
		fmt.Fprintf(c.out, "  Link type %s, cost %d, split horizon %s\n", i.Type, i.Cost, map[bool]string{true: "on", false: "off"}[i.Split])
		fmt.Fprintf(c.out, "  Hello interval %d ms, update interval %d s\n", i.HelloMS, i.Update)
		if i.Penalty > 0 {
			fmt.Fprintf(c.out, "  Round-trip time cost: up to %d, from %d ms to %d ms\n", i.Penalty, i.RTTMin, i.RTTMax)
		}
		if i.Auth != "" {
			fmt.Fprintf(c.out, "  Authentication %s, key-chain %s\n", i.Auth, i.KeyChain)
		}
		fmt.Fprintf(c.out, "  Usable neighbors %d; packets received %d, sent %d, ignored %d; malformed TLVs %d\n", i.Neighbors, i.Rx, i.Tx, i.Bad, i.BadTLVs)
	}
	return nil
}

func (c *cliCtx) showBabelNeighbors() error {
	st, err := c.babelStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Neighbor\tInterface\tState\tUptime\tReach\tRxcost\tTxcost\tCost\tRTT\tRoutes\tBFD")
	for _, n := range st.Neighbors {
		rtt := "-"
		if n.RTT > 0 {
			rtt = fmt.Sprintf("%.3f ms", n.RTT)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\n", n.Address, n.Interface, n.State, fmtAge(n.Since, c.now()), n.Reach,
			babelCostStr(n.RxCost), babelCostStr(n.TxCost), babelCostStr(n.Cost), rtt, n.Selected, n.Routes, orStr(n.BFD, "-"))
	}
	return w.Flush()
}

func (c *cliCtx) showBabelTopology() error {
	st, err := c.babelStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Babel topology%s, router-id %s\n  > - route in use, f - feasible\n", vrfNote(st.VRF), st.RouterID)
	for _, r := range st.Routes {
		switch r.State {
		case "local":
			fmt.Fprintf(c.out, "%s, %s, metric %d\n", r.Prefix, r.Source, r.Metric)
		case "active":
			fmt.Fprintf(c.out, "%s, metric %d\n", r.Prefix, r.Metric)
		case "unreachable":
			fmt.Fprintf(c.out, "%s, unreachable: just lost, until the neighbors know\n", r.Prefix)
		default:
			note := ""
			if r.Pending {
				note = ", sequence number requested"
			}
			fmt.Fprintf(c.out, "%s, no feasible route%s\n", r.Prefix, note)
		}
		for _, p := range r.Paths {
			mark := []byte("  ")
			if p.Selected {
				mark[0] = '>'
			}
			if p.Feasible {
				mark[1] = 'f'
			}
			fd := ""
			if p.FDMetric > 0 || p.FDSeqno > 0 {
				fd = fmt.Sprintf(", feasibility distance %d/%d", p.FDMetric, p.FDSeqno)
			}
			fmt.Fprintf(c.out, " %s [%s/%s] via %s, %s, router-id %s, seqno %d%s, expires in %d s\n", mark, babelCostStr(p.Metric), babelCostStr(p.Advertised),
				p.NextHop, p.Interface, p.RouterID, p.Seqno, fd, p.Expires)
		}
	}
	return nil
}

// babelProtocols is Babel's part of "show ip protocols".
func (c *cliCtx) babelProtocols(cfg *Config) bool {
	any, save := false, c.vrf
	defer func() { c.vrf = save }()
	for _, t := range append([]VRFConfig{{}}, cfg.VRFs...) {
		if babelRunOf(cfg, t.Name) == nil {
			continue
		}
		c.vrf = t.Name
		if st, err := c.babelStatus(); err == nil {
			any = true
			c.babelLines(&st)
		}
	}
	return any
}

// babelStatuses are the running instances by VRF.
func (r *Router) babelStatuses() map[string]*BabelStatus {
	out := map[string]*BabelStatus{}
	add := func(vrf string, b *Babel) {
		if b != nil {
			st := b.Status()
			out[vrf] = &st
		}
	}
	add("", r.babel)
	for vrf, h := range r.vrfIGPs {
		if h != nil {
			add(vrf, h.babel)
		}
	}
	return out
}
