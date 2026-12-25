package main

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The unit, the API and the show commands of multicast VPNs (mvpn.go).

// mvPIMs is where the multicast VPN finds the running PIM instances: they start and stop
// on their own.
type mvPIMs struct {
	mu   sync.Mutex
	m    map[string]*PIM // by pimKey
	tell func()
}

func (x *mvPIMs) set(key string, p *PIM) {
	x.mu.Lock()
	if x.m == nil {
		x.m = map[string]*PIM{}
	}
	if p == nil {
		delete(x.m, key)
	} else {
		x.m[key] = p
	}
	tell := x.tell
	x.mu.Unlock()
	if tell != nil {
		tell()
	}
}

func (x *mvPIMs) all() map[string]*PIM {
	x.mu.Lock()
	defer x.mu.Unlock()
	return maps.Clone(x.m)
}

func (x *mvPIMs) onChange(f func()) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.tell = f
}

// mvCoreMTU is the smallest MTU of the core interfaces.
func mvCoreMTU(ifaces []string) int {
	mtu := 0
	for _, n := range ifaces {
		if i, err := net.InterfaceByName(n); err == nil && (mtu == 0 || i.MTU < mtu) {
			mtu = i.MTU
		}
	}
	return orInt(mtu, 1500)
}

// mvRPFilterNote: the kernel applies the larger of the setting for all interfaces and that
// of one, and the device of a VRF needs none.
func mvRPFilterNote() string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	if s := strings.TrimSpace(string(b)); err == nil && s != "0" {
		return "net.ipv4.conf.all.rp_filter is " + s + ": the kernel drops what comes from other PEs; set it to 0 (ip verify unicast on the interfaces does the same check)"
	}
	return ""
}

func (r *Router) mvpnUnit(vrfUnits []string) *unit {
	type base struct {
		PE  netip.Addr
		ASN uint32
	}
	plan := func(c *Config) *mvPlan { p, _ := planMVPN(c); return p }
	return &unit{name: "mvpn", class: classProtocol, deps: append([]string{"bgp", "vrfs"}, vrfUnits...),
		spec: func(c *Config) any {
			if p := plan(c); p != nil {
				return p
			}
			return nil
		},
		restart: func(old, new *Config) string {
			if a, b := plan(old), plan(new); a == nil || b == nil || (base{a.PE, a.ASN}) != (base{b.PE, b.ASN}) {
				return "the PE address or the AS changed"
			}
			return ""
		},
		update: func(_, c *Config) error {
			if m := r.mvpn; m != nil {
				m.SetPlan(plan(c))
			}
			return nil
		},
		start: func(c *Config) error {
			dp, err := r.l2share.openMVPN()
			if err != nil {
				return r.optional("mvpn", fmt.Errorf("multicast vpn: %w", err))
			}
			m := newMVPN(plan(c), r.bgp, dp, r.labels.For(labelOwnerMVPN))
			m.transport, m.core, m.coreMTU = r.mrib.Transport, r.evpnCore, mvCoreMTU
			m.subscribe = func() (<-chan struct{}, func()) {
				ch := r.mrib.Subscribe()
				return ch, func() { r.mrib.Unsubscribe(ch) }
			}
			m.pims, m.sysNote = r.mvPIMs.all, mvRPFilterNote
			vrfs := r.vrfs
			m.vrfComms = vrfs.setMVPN
			r.mvPIMs.onChange(m.wake)
			m.attach()
			r.mvpn = m
			r.onStop("mvpn", func() {
				r.mvPIMs.onChange(nil)
				m.Stop()
				r.mvpn = nil
			})
			r.launch("mvpn", "multicast vpn", m.Run)
			return nil
		}}
}

// ---------------------------------------------------------------- status

type MVPNReceiver struct {
	PE       string       `json:"pe"`
	Label    uint32       `json:"label"`
	Up       bool         `json:"up"`
	Reason   string       `json:"reason,omitempty"`
	Counters l2PWCounters `json:"counters"`
	Labels   []uint32     `json:"transport_labels,omitempty"`
	addr     netip.Addr
}

type MVPNFlow struct {
	Source    string         `json:"source"`
	Group     string         `json:"group"`
	Direction string         `json:"direction"` // "from-core" or "to-core"
	Upstream  string         `json:"upstream,omitempty"`
	MovingTo  string         `json:"moving_to,omitempty"`
	Selective bool           `json:"selective"` // the sender knows which PEs want it
	Label     uint32         `json:"label,omitempty"`
	Uptime    string         `json:"uptime,omitempty"`
	Receivers []MVPNReceiver `json:"receivers,omitempty"`
	Counters  mvFlowCounters `json:"counters"`
}

type MVPNVRFStatus struct {
	VRF       string     `json:"vrf"`
	Family    string     `json:"family"`
	Up        bool       `json:"up"`
	Reason    string     `json:"reason,omitempty"`
	RD        string     `json:"rd,omitempty"`
	Number    uint16     `json:"number,omitempty"` // in the VRF Route Import community
	Interface string     `json:"interface,omitempty"`
	MTU       int        `json:"mtu,omitempty"`
	Label     uint32     `json:"inclusive_label,omitempty"`
	PEs       []string   `json:"pes,omitempty"`
	Joins     int        `json:"join_limit,omitempty"`
	Sources   int        `json:"source_limit,omitempty"`
	Flows     []MVPNFlow `json:"flows,omitempty"`
	Active    []string   `json:"active_sources,omitempty"` // that other PEs announce: (S, G)
	Notes     []string   `json:"notes,omitempty"`
	Unjoined  uint64     `json:"rx_unjoined"`
}

type MVPNStatus struct {
	PE     string            `json:"pe,omitempty"`
	Core   []string          `json:"core_interfaces,omitempty"`
	VRFs   []MVPNVRFStatus   `json:"vrfs"`
	Held   int               `json:"held_routes"` // withdrawals that wait: the route came and went
	Routes int               `json:"routes"`
	Errors map[string]string `json:"errors,omitempty"`
}

func (m *mvpn) Status() MVPNStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := MVPNStatus{PE: m.plan.PE.String(), Core: slices.Clone(m.coreSet), Errors: maps.Clone(m.errs)}
	for _, s := range m.state {
		st.Held += int(b2i(s.held))
		st.Routes += int(b2i(s.attrs != nil))
	}
	now := time.Now()
	for _, p := range m.plan.VRFs {
		v := m.vrfs[p.Name]
		for i, fp := range p.Fam {
			if fp == nil {
				continue
			}
			s := MVPNVRFStatus{VRF: p.Name, Family: afiName(i == 1), RD: p.RD.String(), Number: p.Num, Joins: fp.Joins, Sources: fp.Sources,
				Interface: mvInnerName(p.Table), MTU: m.mtu, Reason: "starting"}
			if v == nil || v.fam[i] == nil {
				s.Reason = orStr(m.errs["vrf "+p.Name], s.Reason)
				st.VRFs = append(st.VRFs, s)
				continue
			}
			f := v.fam[i]
			s.Up, s.Reason, s.Notes = true, "", slices.Clone(f.notes)
			if f.noRP {
				s.Notes = append(s.Notes, "sparse mode groups are in use, and this PE is no rendezvous point for them and has no msdp peer: only source trees cross the core, so a source must be known at a PE that is its RP or learns it by msdp")
			}
			if f.pim == nil {
				s.Up, s.Reason = false, "multicast routing does not run in the VRF"
			}
			if l := m.lbl[mvLabelKey{table: p.Table}]; l != nil {
				s.Label = l.label
			}
			for _, pe := range f.pes {
				s.PEs = append(s.PEs, pe.String())
			}
			s.Unjoined = m.dp.Unjoined(p.Table)
			s.Flows = m.flowStatus(v, f, now)
			if f.view != nil {
				for _, k := range sortedFlows(slices.Collect(maps.Keys(f.view.Active))) {
					s.Active = append(s.Active, fmt.Sprintf("(%s, %s)", k.S, k.G))
				}
			}
			st.VRFs = append(st.VRFs, s)
		}
	}
	return st
}

func (m *mvpn) flowStatus(v *mvVRF, f *mvFam, now time.Time) (out []MVPNFlow) {
	table := v.plan.Table
	for _, k := range sortedFlows(slices.Collect(maps.Keys(f.flows))) {
		x := f.flows[k]
		s := MVPNFlow{Source: k.S.String(), Group: k.G.String(), Direction: "from-core", Upstream: x.from.PE.String(),
			Uptime: now.Sub(x.since).Round(time.Second).String(), Counters: m.dp.FlowCounters(table, k), Selective: x.leaf}
		if x.up != x.from {
			s.MovingTo = x.up.PE.String()
		}
		if l := m.lbl[mvLabelKey{table, x.from.PE}]; l != nil && x.leaf {
			s.Label = l.label
		}
		out = append(out, s)
	}
	for _, k := range sortedFlows(slices.Collect(maps.Keys(f.sends))) {
		s := MVPNFlow{Source: k.S.String(), Group: k.G.String(), Direction: "to-core", Selective: true, Counters: m.dp.FlowCounters(table, k)}
		for ck, c := range m.copies {
			if !slices.Contains(f.sends[k], c.id) {
				continue
			}
			r := MVPNReceiver{PE: ck.pe.String(), addr: ck.pe, Label: ck.label, Up: c.value != nil, Reason: c.why, Counters: m.dp.CopyCounters(c.id)}
			if c.value != nil {
				r.Labels = c.value.Labels[:len(c.value.Labels)-1]
			}
			s.Receivers = append(s.Receivers, r)
		}
		slices.SortFunc(s.Receivers, func(a, b MVPNReceiver) int { return a.addr.Compare(b.addr) })
		out = append(out, s)
	}
	return out
}

func mvpnStatus(m *mvpn, c *Config) MVPNStatus {
	st := MVPNStatus{}
	if m != nil {
		st = m.Status()
	}
	for i := range st.VRFs {
		s := &st.VRFs[i]
		if v := c.vrfConf(s.VRF); v != nil {
			if x := []*MVPNConfig{v.MVPN, v.MVPN6}[b2i(s.Family == "ipv6")]; x != nil && x.Overlay == "shared" {
				s.Notes = append(s.Notes, "shared trees across the core are not supported: mdt overlay use-bgp runs as mdt overlay use-bgp spt-only")
			}
		}
	}
	_, idle := planMVPN(c)
	for _, x := range idle {
		st.VRFs = append(st.VRFs, MVPNVRFStatus{VRF: x.VRF, Family: x.Family, Reason: x.Why})
	}
	if st.VRFs == nil {
		st.VRFs = []MVPNVRFStatus{}
	}
	return st
}

func (r *Router) registerMVPNAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/mvpn", func(w http.ResponseWriter, _ *http.Request) {
		c := r.config()
		if !c.mvpnConfigured() {
			http.Error(w, "multicast vpn not configured", 404)
			return
		}
		apiJSON(w, mvpnStatus(r.mvpn, c))
	})
}

// ---------------------------------------------------------------- show mvpn

func mvpnShowNode() *cliNode {
	show := func(detail bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			vrf := ""
			if len(a) > 0 {
				vrf = a[0]
			}
			return c.showMVPN(vrf, detail)
		}
	}
	return kw("mvpn", "Multicast VPNs",
		kw("detail", "Receivers, labels and counters of every flow").do(show(true)),
		kw("vrf", "One VRF", param("WORD", "VRF name", kw("detail", "Receivers, labels and counters of every flow").do(show(true))).do(show(false))),
	).do(show(false))
}

func (c *cliCtx) showMVPN(vrf string, detail bool) error {
	var st MVPNStatus
	if err := c.get("/api/mvpn", &st); err != nil {
		if strings.Contains(err.Error(), "not configured") {
			fmt.Fprintln(c.out, "% No multicast VPN")
			return nil
		}
		return err
	}
	o := c.out
	fmt.Fprintf(o, "Multicast VPN, PE address %s, core interfaces %s\n", orStr(st.PE, "-"), orStr(strings.Join(st.Core, ", "), "none"))
	fmt.Fprintf(o, "BGP routes announced: %d", st.Routes)
	if st.Held > 0 {
		fmt.Fprintf(o, ", %d of them kept for now although not needed (they came and went too often)", st.Held)
	}
	fmt.Fprintln(o)
	for _, k := range slices.Sorted(maps.Keys(st.Errors)) {
		fmt.Fprintf(o, "%% %s: %s\n", k, st.Errors[k])
	}
	found := false
	for _, v := range st.VRFs {
		if vrf != "" && v.VRF != vrf {
			continue
		}
		found = true
		if !v.Up {
			fmt.Fprintf(o, "\nVRF %s, %s: idle: %s\n", v.VRF, v.Family, v.Reason)
			continue
		}
		fmt.Fprintf(o, "\nVRF %s, %s: up, ingress replication\n  RD %s, interface %s, MTU %d, VRF number %d, inclusive label %d\n  Other PEs: %s\n",
			v.VRF, v.Family, v.RD, v.Interface, v.MTU, v.Number, v.Label, orStr(strings.Join(v.PEs, ", "), "none"))
		for _, n := range v.Notes {
			fmt.Fprintf(o, "  Note: %s\n", n)
		}
		if detail {
			fmt.Fprintf(o, "  Limits: %d joins, %d active sources\n  Packets of flows that nobody joined: %d\n", v.Joins, v.Sources, v.Unjoined)
			for _, a := range v.Active {
				fmt.Fprintf(o, "  Active source at another PE: %s\n", a)
			}
		}
		c.showMVPNFlows(v.Flows, detail)
	}
	if vrf != "" && !found {
		fmt.Fprintf(o, "%% VRF %s has no multicast VPN\n", vrf)
	}
	return nil
}

func (c *cliCtx) showMVPNFlows(flows []MVPNFlow, detail bool) {
	if len(flows) == 0 {
		fmt.Fprintln(c.out, "  No flows cross the core")
		return
	}
	w := c.tab()
	fmt.Fprintln(w, "  Source\tGroup\tDirection\tPE\tPackets")
	for _, f := range flows {
		pe, n := f.Upstream, f.Counters.RxPackets
		if f.Direction == "to-core" {
			n = f.Counters.TxPackets
			l := []string{}
			for _, r := range f.Receivers {
				l = append(l, r.PE)
			}
			pe = orStr(strings.Join(l, ", "), "no answer yet")
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%d\n", f.Source, f.Group, f.Direction, pe, n)
		if !detail {
			continue
		}
		if f.Direction == "from-core" {
			w.Flush()
			fmt.Fprintf(c.out, "    up %s, label %s", f.Uptime, map[bool]string{true: strconv.Itoa(int(f.Label)), false: "inclusive"}[f.Selective])
			if f.MovingTo != "" {
				fmt.Fprintf(c.out, ", moving to PE %s", f.MovingTo)
			}
			fmt.Fprintf(c.out, ", %d packets of other PEs dropped\n", f.Counters.WrongPE)
			continue
		}
		w.Flush()
		for _, r := range f.Receivers {
			if !r.Up {
				fmt.Fprintf(c.out, "    PE %s: label %d, down: %s\n", r.PE, r.Label, r.Reason)
				continue
			}
			ls := []string{}
			for _, l := range r.Labels {
				ls = append(ls, strconv.Itoa(int(l)))
			}
			fmt.Fprintf(c.out, "    PE %s: label %d, transport labels %s, %s packets sent\n", r.PE, r.Label, orStr(strings.Join(ls, "/"), "none"), r.Counters.sent(r.Counters.TxPackets))
		}
	}
	w.Flush()
}
