package main

// IS-IS process options that are not in ISISConfig itself: their model, grammar, rendering
// and validation, "clear isis", and what they add to the show commands. What they do is in
// isis_mt.go (multi-topology), isis_spfdelay.go, isis_purge.go, isis_ldpsync.go,
// isis_gr.go (graceful restart) and isis_summary.go.

import (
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

type ISISOptions struct {
	// MultiTopology is "" (off), "on" or "transition".
	MultiTopology string `json:"multi_topology,omitempty"`
	// SPFInitial and SPFSecond, in ms, make "spf-interval" an exponential back-off.
	SPFInitial int           `json:"spf_initial_wait,omitempty"`
	SPFSecond  int           `json:"spf_second_wait,omitempty"`
	SPFDelay   *ISISSPFDelay `json:"spf_delay_ietf,omitempty"`
	// PurgeOriginator names the originator in purges (RFC 6232).
	PurgeOriginator bool `json:"purge_originator,omitempty"`
	LDPSync         bool `json:"mpls_ldp_sync,omitempty"`
	// GR is "nsf ietf"; only its Restart and GracePeriod are used.
	GR              *OSPFGRConfig `json:"graceful_restart,omitempty"`
	GRHelperDisable bool          `json:"graceful_restart_helper_disable,omitempty"`
	Summaries       []ISISSummary `json:"summaries,omitempty"`
	Distance        int           `json:"distance,omitempty"` // of IPv4 routes, 0: 115
	Distance6       int           `json:"ipv6_distance,omitempty"`
}

const modeISISAF = "config-router-isis-af"

func init() { modePrompt[modeISISAF] = "config-router-af" }

func (i *ISISConfig) validateOptions() error {
	switch i.MultiTopology {
	case "", "on", mtTransition:
	default:
		return fmt.Errorf("isis multi-topology %q: want on or transition", i.MultiTopology)
	}
	for _, v := range []int{i.SPFInitial, i.SPFSecond} {
		if v < 0 || v > 120000 {
			return fmt.Errorf("isis spf-interval: the waits must be 1-120000 ms")
		}
	}
	if (i.SPFInitial != 0 || i.SPFSecond != 0) && i.SPFInt == 0 {
		return fmt.Errorf("isis spf-interval: the waits need the maximum")
	}
	for _, d := range []int{i.Distance, i.Distance6} {
		if d < 0 || d > 255 {
			return fmt.Errorf("isis distance must be 1-255")
		}
	}
	if err := i.GR.validate("isis"); err != nil {
		return err
	}
	if err := i.SPFDelay.validate(); err != nil {
		return err
	}
	return i.validateSummaries()
}

// ---- grammar

func addISISOptsGrammar(g map[string]*cliNode) {
	is := func(b *iosB) *ISISConfig { return b.isis() }
	gr := func(b *iosB) *OSPFGRConfig {
		if is(b).GR == nil {
			is(b).GR = &OSPFGRConfig{}
		}
		return is(b).GR
	}
	r := g[modeISIS]
	spf := func(b *iosB, t []string) error {
		i := is(b)
		i.SPFInt, i.SPFInitial, i.SPFSecond = 0, 0, 0
		if t[0] == "no" {
			return nil
		}
		if len(t) < 2 {
			return fmt.Errorf("incomplete command")
		}
		i.SPFInt = atoi(t[1])
		if len(t) == 4 {
			i.SPFInitial, i.SPFSecond = atoi(t[2]), atoi(t[3])
		}
		return nil
	}
	ietf := func(b *iosB, t []string) error {
		is(b).SPFDelay = &ISISSPFDelay{Init: atoi(t[2]), Short: atoi(t[4]), Long: atoi(t[6]), Holddown: atoi(t[8]), Learn: atoi(t[10])}
		return nil
	}
	var delay *cliNode // the five words of spf-delay-ietf, from the last
	for _, x := range [][2]string{{"time-to-learn", "How long changes take to arrive after the first"}, {"holddown", "Time without a change that ends the back-off"},
		{"long-delay", "Delay while changes keep coming"}, {"short-delay", "Delay after the first SPF"}, {"init-delay", "Delay before the first SPF"}} {
		v := param("<0-60000>", "Milliseconds")
		if delay == nil {
			v.set(ietf).key(1)
		} else {
			v.children = append(v.children, delay)
		}
		delay = kw(x[0], x[1], v)
	}
	distance := func(f func(i *ISISConfig) *int) *cliNode {
		return kw("distance", "Administrative distance of the IS-IS routes",
			param("<1-255>", "Distance").set(func(b *iosB, t []string) error { *f(is(b)) = atoi(t[1]); return nil }))
	}
	sync := func(b *iosB, _ []string) error { is(b).LDPSync = true; return nil }
	enter := func(*iosB, []string) error { return nil }
	r.children = append(r.children,
		kw("spf-interval", "Minimum interval between SPF runs",
			param("<1-120>", "Seconds between two runs, or the longest wait of the back-off",
				param("<1-120000>", "Wait before the first run after a quiet time (ms)",
					param("<1-120000>", "Wait before the second run, doubled for each further one (ms)").set(spf).key(1))).set(spf).key(1)).
			negatable().set(spf),
		kw("spf-delay-ietf", "SPF back-off of RFC 8405", delay),
		flagNode("purge-originator", "Name the originator in purges (RFC 6232)", func(b *iosB, on bool) { is(b).PurgeOriginator = on }),
		kw("mpls", "MPLS interaction", kw("ldp", "LDP", kw("sync", "Advertise the largest metric on a link until LDP is up across it").set(sync))),
		kw("nsf", "Non-stop forwarding",
			kw("ietf", "IETF graceful restart (RFC 8706)",
				kw("helper", "Help neighbors that restart",
					kw("disable", "Do not help restarting neighbors").set(func(b *iosB, _ []string) error { is(b).GRHelperDisable = true; return nil }))).
				set(func(b *iosB, _ []string) error { gr(b).Restart = true; return nil }).many(),
			kw("t3", "How long the neighbors wait for this router (default 120 s)",
				kw("manual", "Set the time", param("<5-1800>", "Seconds").set(func(b *iosB, t []string) error {
					gr(b).GracePeriod = atoi(t[3])
					return nil
				})))),
		isisSummaryNodes("summary-address", "Summarize IPv4 prefixes in this router's LSPs", false),
		distance(func(i *ISISConfig) *int { return &i.Distance }),
		kw("address-family", "Address family configuration",
			kw("ipv6", "IPv6", kw("unicast", "Address family modifier").enter(modeISISAF).set(enter)).enter(modeISISAF).set(enter)))
	mt := func(v string) func(b *iosB, _ []string) error {
		return func(b *iosB, _ []string) error { is(b).MultiTopology = v; return nil }
	}
	g[modeISISAF] = kw("", "",
		kw("multi-topology", "Compute an IPv6 topology of its own (RFC 5120)",
			kw("transition", "Announce both forms and compute one topology").set(mt(mtTransition)).key(1)).set(mt("on")).key(1),
		isisSummaryNodes("summary-prefix", "Summarize IPv6 prefixes in this router's LSPs", true),
		distance(func(i *ISISConfig) *int { return &i.Distance6 }))
	if n := childNamed(g[modeIf], "isis"); n != nil {
		n.children = append(n.children, kw("ipv6", "The IPv6 topology",
			kw("metric", "Metric of the interface in the IPv6 topology (default: isis metric)",
				param("<1-16777214>", "Metric value").set(func(b *iosB, t []string) error { b.isisIf(b.iface).Metric6 = atoi(t[3]); return nil }))))
	}
}

// isisOptLines are the lines of "router isis" for the options, isisAFLines those that go
// into its address family.
func isisOptLines(i *ISISConfig) (l []string) {
	if i.SPFInt != 0 {
		x := fmt.Sprintf("spf-interval %d", i.SPFInt)
		if i.backoffTimers() != nil {
			x += fmt.Sprintf(" %d %d", i.SPFInitial, i.SPFSecond)
		}
		l = append(l, x)
	}
	if i.SPFDelay != nil {
		l = append(l, i.SPFDelay.line())
	}
	if i.PurgeOriginator {
		l = append(l, "purge-originator")
	}
	if i.LDPSync {
		l = append(l, "mpls ldp sync")
	}
	if i.GR.restart() {
		l = append(l, "nsf ietf")
	}
	if i.GR != nil && i.GR.GracePeriod != 0 {
		l = append(l, fmt.Sprintf("nsf t3 manual %d", i.GR.GracePeriod))
	}
	if i.GRHelperDisable {
		l = append(l, "nsf ietf helper disable")
	}
	if i.Distance != 0 {
		l = append(l, fmt.Sprintf("distance %d", i.Distance))
	}
	for _, x := range i.Summaries {
		if !strings.Contains(x.Prefix, ":") {
			l = append(l, isisSummaryLine(x))
		}
	}
	return l
}

func isisAFLines(i *ISISConfig) (l []string) {
	switch i.MultiTopology {
	case "":
	case mtTransition:
		l = append(l, " multi-topology transition")
	default:
		l = append(l, " multi-topology")
	}
	if i.Distance6 != 0 {
		l = append(l, fmt.Sprintf(" distance %d", i.Distance6))
	}
	for _, x := range i.Summaries {
		if strings.Contains(x.Prefix, ":") {
			l = append(l, " "+isisSummaryLine(x))
		}
	}
	if len(l) == 0 {
		return nil
	}
	return append(append([]string{"address-family ipv6"}, l...), "exit-address-family")
}

// ---- clear

// ClearProcess drops the databases and every adjacency and starts again.
func (s *ISIS) ClearProcess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log.Warn("process cleared: adjacencies form again")
	for _, c := range slices.Clone(s.circuits) {
		s.pending = append(s.pending, pendingCircuit{c.cfg, c.id})
		s.closeCircuit(c)
	}
	s.eachLevel(func(lv *isisLevel) {
		lv.lsdb = map[lspID]*isisLSP{} // the sequence numbers stay: the new LSPs replace the old
		lv.ownAt = time.Time{}
	})
	s.lastWatch = time.Time{}
	s.markDirty()
	s.markSPF()
	s.timers()
}

// ClearNeighbors drops the adjacencies with who, a system ID, a host name or an interface,
// or all of them for "".
func (s *ISIS) ClearNeighbors(who string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.circuits {
		for _, a := range slices.Clone(c.adjs) {
			if who != "" && !strings.EqualFold(who, a.sys.String()) && who != s.names[a.sys] && who != c.ifc.Name {
				continue
			}
			s.log.Info("adjacency cleared", "if", c.ifc.Name, "nbr", s.name(a.sys))
			s.adjDown(c, a)
			n++
		}
	}
	return n
}

func (r *Router) registerISISAPI(mux *apiMux) {
	mux.HandleFunc("/api/isis/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 400)
			return
		}
		p, vrf := igpFor(r, req, r.isis, func(h *vrfIGP) *ISIS { return h.isis })
		if p == nil {
			http.Error(w, igpNotConfigured("isis", vrf), 404)
			return
		}
		q := req.URL.Query()
		switch q.Get("what") {
		case "process":
			p.ClearProcess()
			dnsJSON(w, "ok")
		case "neighbor":
			n := p.ClearNeighbors(q.Get("neighbor"))
			if n == 0 && q.Get("neighbor") != "" {
				http.Error(w, "no IS-IS neighbor "+q.Get("neighbor"), 404)
				return
			}
			dnsJSON(w, map[string]int{"cleared": n})
		default:
			http.Error(w, "what must be process or neighbor", 400)
		}
	})
}

func isisClearNode() *cliNode {
	nodes := func() []*cliNode {
		nbr := func(c *cliCtx, a []string) error {
			q := "/api/isis/clear?what=neighbor"
			if len(a) > 0 {
				q += "&neighbor=" + url.QueryEscape(c.nameLine(a[0]))
			}
			return c.post(q)
		}
		return []*cliNode{
			kw("*", "Reset the IS-IS process: databases and adjacencies").do(func(c *cliCtx, _ []string) error {
				return c.post("/api/isis/clear?what=process")
			}),
			kw("neighbors", "Reset adjacencies", param("WORD", "System ID, host name or interface").do(nbr)).do(nbr),
		}
	}
	vrf := param("WORD", "VRF name", nodes()...)
	return kw("isis", "IS-IS clear commands", append(nodes(), kw("vrf", "Specify a VRF", inVRF(vrf)...))...)
}

// ---- show

// ISISOptStatus is what the options add to the status.
type ISISOptStatus struct {
	MultiTopology string       `json:"multi_topology,omitempty"`
	SPFTimers     string       `json:"spf_timers,omitempty"`
	GR            *IGPGRStatus `json:"graceful_restart,omitempty"`
	Summaries     []string     `json:"active_summaries,omitempty"`
}

func (s *ISIS) optStatus() ISISOptStatus {
	o := ISISOptStatus{MultiTopology: s.cfg.MultiTopology, GR: s.grStatus()}
	switch t := s.cfg.backoffTimers(); {
	case s.cfg.SPFDelay != nil:
		o.SPFTimers = strings.TrimPrefix(s.cfg.SPFDelay.line(), "spf-delay-ietf ") + " ms (RFC 8405)"
	case t != nil:
		o.SPFTimers = fmt.Sprintf("initial wait %d ms, second wait %d ms, maximum wait %d ms", t.Start, t.Hold, t.Max)
	case s.cfg.SPFInt > 0:
		o.SPFTimers = fmt.Sprintf("minimum interval %d s", s.cfg.SPFInt)
	}
	for n, sums := range s.sums {
		for p := range sums {
			o.Summaries = append(o.Summaries, "L"+strconv.Itoa(n)+" "+p.String())
		}
	}
	slices.Sort(o.Summaries)
	return o
}

// spfState is the back-off of one level for show.
func (s *ISIS) spfState(lv *isisLevel) string {
	now := time.Now()
	var out []string
	if s.cfg.SPFDelay != nil {
		out = append(out, "state "+lv.sched.ietf.name(now))
	} else if t := s.cfg.backoffTimers(); t != nil && !lv.sched.spf.quiet(t, now) {
		out = append(out, "current wait "+lv.sched.spf.wait.String())
	}
	if d := lv.sched.spfDue; !d.IsZero() {
		out = append(out, "next run in "+max(d.Sub(now), 0).Round(time.Millisecond).String())
	}
	return strings.Join(out, ", ")
}

func isisOptSummary(w io.Writer, o ISISOptStatus) {
	switch o.MultiTopology {
	case "":
	case mtTransition:
		fmt.Fprintln(w, "  Multi-topology: transition (one topology, both forms announced)")
	default:
		fmt.Fprintln(w, "  Multi-topology: ipv4-unicast, ipv6-unicast")
	}
	if o.SPFTimers != "" {
		fmt.Fprintf(w, "  SPF timers: %s\n", o.SPFTimers)
	}
	for _, x := range o.Summaries {
		fmt.Fprintf(w, "  Summary announced: %s\n", x)
	}
	if o.GR != nil {
		fmt.Fprint(w, " ")
		igpGRLines(w, o.GR)
	}
}

// describeOpt decodes the TLVs of the options for "show isis database detail".
func (s *ISIS) describeOpt(l *isisLSP, t tlv) (out []string) {
	switch t.t {
	case tlvMTs:
		out = append(out, "Multi-topology: "+mtNames(t.v))
	case tlvPurgeOriginator:
		out = append(out, "Purge Originator: "+s.purgeText(purgeSource(l)))
	case tlvMTISReach, tlvMTIPv6Reach:
		if len(t.v) < 2 {
			return nil
		}
		mt := mtName(uint16(t.v[0]&0x0f)<<8 | uint16(t.v[1]))
		if t.t == tlvMTISReach {
			eachExtIS(t.v[2:], func(n isisNode, m uint32) {
				out = append(out, fmt.Sprintf("MT Reachability: %s (Metric: %d) %s", s.nodeName(n), m, mt))
			})
			return append(out, s.describeSRv6(t)...) // srv6_isis.go
		}
		eachIPv6Reach(t.v[2:], func(p netip.Prefix, ri reachInfo) {
			x := fmt.Sprintf("MT IPv6 Reachability: %s (Metric: %d) %s", p, ri.metric, mt)
			if ri.down {
				x += " [down]"
			}
			out = append(out, x)
		})
	}
	return out
}
