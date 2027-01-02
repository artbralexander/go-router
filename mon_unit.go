package main

// The monitoring area's units and HTTP API (docs/monitoring.md): the SNMP agent,
// flow export and the metrics endpoint. Each unit takes back what it started:
// sockets and goroutines end, the link hook is cleared, the nftables table is
// deleted and conntrack accounting is restored.

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// monRuntime is what the monitoring units keep (Router.mon).
type monRuntime struct {
	mu       sync.Mutex
	snmp     *snmpAgent
	snmpBind *vrfBinder // its sockets (svc_vrf.go)
	flow     *flowEngine
	fk       *flowKernel
	flowErr  string
	lastIn   mibInput
	lastVRF  map[string]mibInput // by VRF: mibInputVRF
}

// snmpLinkHook is called by the link monitor on every link state change
// (iface_stats.go); nil while no agent runs.
var snmpLinkHook atomic.Pointer[func(name string, index int, admin, up bool)]

func (r *Router) monitoringUnits(old, target *Config, add func(*unit) *unit) {
	vrfDeps := func(c *Config) []string {
		var out []string
		if c == nil {
			return nil
		}
		if s := c.SNMP; s != nil {
			for _, h := range s.Hosts {
				if h.VRF != "" {
					out = appendUnique(out, "vrf "+h.VRF)
				}
			}
		}
		if f := c.Flow; f != nil {
			for _, e := range f.Exporters {
				if e.VRF != "" {
					out = appendUnique(out, "vrf "+e.VRF)
				}
			}
		}
		return out
	}
	deps := append(vrfDeps(old), vrfDeps(target)...)
	add(&unit{name: "snmp", class: classResource, deps: deps,
		spec: func(c *Config) any {
			if !c.SNMP.runs() {
				return nil
			}
			return struct {
				S        *SNMPConfig
				Contexts map[string]string
				ACLs     [][]string
			}{c.SNMP, snmpContexts(c), snmpACLSpec(c)}
		},
		start: r.startSNMP,
		// communities, users, receivers, traps and the VRFs change in place; the engine
		// ID needs a new agent
		restart: func(o, n *Config) string {
			if o.SNMP.EngineID != n.SNMP.EngineID {
				return "snmp-server engineID changed"
			}
			if o.SNMP.enabled() != n.SNMP.enabled() {
				return "the first or last community or user: the agent opens or closes its port"
			}
			return ""
		},
		update: func(_, c *Config) error {
			r.mon.mu.Lock()
			a, b := r.mon.snmp, r.mon.snmpBind
			r.mon.mu.Unlock()
			if a != nil {
				a.setConfig(c.SNMP, c)
			}
			if b != nil {
				b.set(c.SNMP.bind())
			}
			return nil
		}})
	add(&unit{name: "flow", class: classResource, deps: deps,
		spec: func(c *Config) any {
			if c.Flow == nil || len(c.Flow.Interfaces) == 0 {
				return nil
			}
			return c.Flow
		},
		start: r.startFlow,
		update: func(_, c *Config) error {
			r.mon.mu.Lock()
			g, k := r.mon.flow, r.mon.fk
			r.mon.mu.Unlock()
			if g == nil {
				return nil
			}
			g.configure(c.Flow)
			if k != nil {
				if err := k.update(flowSlots(c.Flow)); err != nil {
					return r.optional("flow", err)
				}
			}
			return nil
		}})
}

func (r *Router) startSNMP(c *Config) error {
	a := newSNMPAgent(c.SNMP, c, r.mibInput)
	a.inputVRF, a.commit = r.mibInputVRF, r.snmpSet
	r.mon.mu.Lock()
	r.mon.snmp = a
	r.mon.mu.Unlock()
	r.onStop("snmp", func() {
		snmpLinkHook.Store(nil)
		snmpVRRPHook.Store(nil)
		snmpStormHook.Store(nil)
		snmpCFMHook.Store(nil)
		snmpSLAHook.Store(nil)
		r.mon.mu.Lock()
		r.mon.snmp, r.mon.snmpBind = nil, nil
		r.mon.mu.Unlock()
	})
	if r.super == nil || r.ctx == nil {
		return nil
	}
	if c.SNMP.enabled() { // with receivers of notifications only, no port is open
		if err := r.listenSNMP(c, a); err != nil {
			return err
		}
	}
	r.launch("snmp", "snmp-traps", func(ctx context.Context) error { a.sendTraps(ctx); return nil })
	r.launch("snmp", "snmp-bgp-watch", func(ctx context.Context) error {
		a.watchBGP(ctx, func() *BGP { return r.bgpRef.Load() })
		return nil
	})
	hook := a.linkChanged
	snmpLinkHook.Store(&hook)
	vh := a.vrrpChanged
	snmpVRRPHook.Store(&vh)
	sh := a.stormDetected
	snmpStormHook.Store(&sh)
	ch := a.cfmAlarm
	snmpCFMHook.Store(&ch)
	ih := a.slaReaction
	snmpSLAHook.Store(&ih)
	a.notify("coldstart", oidColdStart)
	return nil
}

func (r *Router) listenSNMP(c *Config, a *snmpAgent) error {
	b := newVRFBinder("snmp", c.SNMP.bind(), udpOpener(func(dev string) ([]net.PacketConn, error) { return snmpListen(dev, snmpAgentPort) },
		func(cn net.PacketConn) error { a.serve(r.ctx, cn); return nil }))
	r.mon.mu.Lock()
	r.mon.snmpBind = b
	r.mon.mu.Unlock()
	return r.startBinder("snmp", b)
}

func (r *Router) startFlow(c *Config) error {
	g := newFlowEngine(time.Now())
	g.configure(c.Flow)
	r.mon.mu.Lock()
	r.mon.flow, r.mon.flowErr = g, ""
	r.mon.mu.Unlock()
	r.onStop("flow", func() {
		g.close()
		r.mon.mu.Lock()
		r.mon.flow, r.mon.fk = nil, nil
		r.mon.mu.Unlock()
	})
	if r.super == nil || r.ctx == nil {
		return nil
	}
	k, err := startFlowKernel(flowSlots(c.Flow))
	if k != nil {
		r.onStop("flow", k.stop)
	}
	if err != nil {
		r.mon.mu.Lock()
		r.mon.flowErr = err.Error()
		r.mon.mu.Unlock()
		return r.optional("flow", err)
	}
	r.mon.mu.Lock()
	r.mon.fk = k
	r.mon.mu.Unlock()
	logFlowStart(c.Flow)
	r.launch("flow", "flow-events", func(ctx context.Context) error { return runFlowEvents(ctx, g) })
	r.launch("flow", "flow-dump", func(ctx context.Context) error {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
			now := time.Now()
			if es, err := flowDumpKernel(); err == nil {
				g.onDump(es, now)
			}
			g.refreshTemplates(now)
		}
	})
	return nil
}

// mibInput gathers the router's state for the SNMP agent. It never waits for a
// reconfiguration: while one runs, the previous state is served.
func (r *Router) mibInput() mibInput {
	if !r.stateMu.TryRLock() {
		r.mon.mu.Lock()
		defer r.mon.mu.Unlock()
		return r.mon.lastIn
	}
	defer r.stateMu.RUnlock()
	c := r.config()
	in := mibInput{Descr: snmpDescr(), Name: c.Hostname, RouterID: c.routerID}
	if in.Name == "" {
		in.Name, _ = os.Hostname()
	}
	in.Interfaces = r.monInterfaces(c)
	if v, err := readSysctl("net/ipv4/ip_forward"); err == nil {
		in.Forwarding = v == "1"
	} else if c.IPForwarding != nil {
		in.Forwarding = *c.IPForwarding
	}
	if r.mrib != nil {
		in.Routes = r.mrib.selectedCount()
	}
	if b := r.bgpRef.Load(); b != nil && c.BGP != nil {
		in.BGPAS = c.BGP.ASN
		in.BGPPeers = b.NeighborStatus()
	}
	if r.ospf != nil {
		st := r.ospf.Status()
		in.OSPFRouterID, _ = netip.ParseAddr(st.RouterID)
		in.OSPFNeighbors = st.Neighbors
	}
	res := systemResources(0)
	in.Res = &res
	r.mon.mu.Lock()
	r.mon.lastIn = in
	r.mon.mu.Unlock()
	return in
}

// mibInputVRF is what the SNMP context of a VRF shows: its interfaces, routes, BGP and
// OSPF. Like mibInput it never waits for a reconfiguration.
func (r *Router) mibInputVRF(vrf string) mibInput {
	if !r.stateMu.TryRLock() {
		r.mon.mu.Lock()
		defer r.mon.mu.Unlock()
		return r.mon.lastVRF[vrf]
	}
	defer r.stateMu.RUnlock()
	c := r.config()
	in := mibInput{Descr: snmpDescr(), Name: c.Hostname, RouterID: c.routerID, Scoped: true}
	if in.Name == "" {
		in.Name, _ = os.Hostname()
	}
	for _, i := range r.monInterfaces(c) {
		if v, _ := c.ifaceRefVRF(i.Name, ""); v == vrf {
			in.Interfaces = append(in.Interfaces, i)
		}
	}
	if v, err := readSysctl("net/ipv4/ip_forward"); err == nil {
		in.Forwarding = v == "1"
	} else if c.IPForwarding != nil {
		in.Forwarding = *c.IPForwarding
	}
	if m := r.ribOf(vrf); m != nil {
		in.Routes = m.selectedCount()
	}
	if b := r.vrfBGPOf(vrf); b != nil && c.BGP != nil {
		in.BGPAS = c.BGP.ASN
		in.BGPPeers = b.NeighborStatus()
	}
	if h := r.vrfIGPs[vrf]; h != nil && h.ospf != nil {
		st := h.ospf.Status()
		in.OSPFRouterID, _ = netip.ParseAddr(st.RouterID)
		in.OSPFNeighbors = st.Neighbors
	}
	r.mon.mu.Lock()
	if r.mon.lastVRF == nil {
		r.mon.lastVRF = map[string]mibInput{}
	}
	r.mon.lastVRF[vrf] = in
	r.mon.mu.Unlock()
	return in
}

// snmpACLSpec is the text of the access lists the agent uses, so that a change of one
// reaches the running agent.
func snmpACLSpec(c *Config) [][]string {
	var names []string
	for _, m := range c.SNMP.Communities {
		names = append(names, m.ACL, m.ACL6)
	}
	for _, g := range c.SNMP.Groups {
		names = append(names, g.ACL, g.ACL6)
	}
	var out [][]string
	if c.Firewall == nil {
		return nil
	}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, l := range c.Firewall.AccessLists {
		if slices.Contains(names, l.Name) {
			out = append(out, []string{l.Name, text(l.Entries)})
		}
	}
	for _, l := range c.Firewall.IPv6AccessLists {
		if slices.Contains(names, l.Name) {
			out = append(out, []string{"ipv6 " + l.Name, text(l.Entries)})
		}
	}
	return out
}

// monInterfaces are the interfaces with raw (never cleared) counters, VPP's own
// counters for VPP ports, descriptions and the time of the last link change.
func (r *Router) monInterfaces(c *Config) []mibIface {
	views, err := r.allInterfaceViews()
	if err != nil {
		return nil
	}
	hidden := c.internalDevices()
	views = slices.DeleteFunc(views, func(v ifaceView) bool { return hidden[v.Name] || c.hiddenL2VPN(v.Name) })
	applyVPPCounters(views, r.vppPortCounters())
	desc := map[string]string{}
	for _, ic := range c.Interfaces {
		desc[ic.Name] = ic.Description
	}
	r.mon.mu.Lock()
	a := r.mon.snmp
	r.mon.mu.Unlock()
	out := make([]mibIface, 0, len(views))
	for _, v := range views {
		m := mibIface{ifaceView: v, Alias: desc[v.Name]}
		if t, ok := ifStats.lastChange(v.Name, v.Index); ok && a != nil && t.After(a.started) {
			m.LastChange = uint64(t.Sub(a.started) / (10 * time.Millisecond))
		}
		out = append(out, m)
	}
	return out
}

// lastChange is when a device's link state last changed.
func (s *ifStatsStore) lastChange(name string, index int) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.links[name]
	if h == nil || h.index != index || h.lastChange.IsZero() {
		return time.Time{}, false
	}
	return h.lastChange, true
}

// selectedCount is the number of selected routes.
func (m *MainRIB) selectedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nsel
}

// registerMonitoringAPI adds GET /api/snmp, /api/flow and /api/metrics.
func (r *Router) registerMonitoringAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	mux.HandleFunc("GET /api/snmp", func(w http.ResponseWriter, _ *http.Request) {
		r.mon.mu.Lock()
		a, b := r.mon.snmp, r.mon.snmpBind
		r.mon.mu.Unlock()
		if a == nil {
			http.Error(w, "snmp not configured", http.StatusNotFound)
			return
		}
		st := a.status()
		if c := r.config().SNMP; b != nil && c != nil {
			st.Listeners = b.listeners(c.bind())
		}
		js(w, st)
	})
	mux.HandleFunc("GET /api/snmp/access", func(w http.ResponseWriter, req *http.Request) {
		c := r.config()
		if c.SNMP == nil {
			http.Error(w, "snmp not configured", http.StatusNotFound)
			return
		}
		st := compileVACM(c.SNMP, c).status()
		if !privileged(req) {
			for i := range st.Communities { // a community string is a password
				st.Communities[i].Community = redacted
			}
		}
		js(w, st)
	})
	mux.HandleFunc("GET /api/flow", func(w http.ResponseWriter, req *http.Request) {
		r.mon.mu.Lock()
		g, ferr := r.mon.flow, r.mon.flowErr
		r.mon.mu.Unlock()
		if g == nil {
			http.Error(w, "flow export not configured (ip flow monitor on an interface)", http.StatusNotFound)
			return
		}
		n, _ := strconv.Atoi(req.URL.Query().Get("cache"))
		st := g.status(time.Now(), min(max(n, 0), 1000))
		st.Error, st.Accounting = ferr, flowAccounting()
		js(w, st)
	})
	mux.HandleFunc("GET /api/metrics", r.handleMetrics)
}

// ---------------------------------------------------------------- firewall

// monitoring opens the SNMP agent's port when it runs (firewall_allow.go). The
// communities' and groups' access lists still decide who gets an answer.
func (a *allowList) monitoring() {
	if !a.c.SNMP.enabled() {
		return
	}
	for _, in := range a.boundMatches(a.c.SNMP.bind()) {
		a.add("snmp agent", "%sudp dport 161", in)
	}
}

// monitoringVPPModes keeps the ports with flow monitors in the kernel: flow
// export reads the kernel's connection tracking, which VPP's forwarding bypasses.
func monitoringVPPModes(c *Config, set func(name, why string)) {
	nbarVPPModes(c, set)  // application recognition (nbar_config.go)
	utdVPPModes(c, set)   // intrusion detection (utd_config.go)
	sflowVPPModes(c, set) // sFlow data sources (sflow.go)
	spanVPPModes(c, set)  // port mirroring (span.go)
	stormVPPModes(c, set) // storm control (storm.go)
	snapVPPModes(c, set)  // CDP and UDLD (snap.go)
	cfmVPPModes(c, set)   // Ethernet CFM (cfm_run.go)
	linkOAMVPPModes(c, set)
	erpsVPPModes(c, set)
	vpcVPPModes(c, set) // multichassis port-channels (mlag_run.go)
	ptpVPPModes(c, set) // PTP over Ethernet (ptp_config.go)
	if c.Flow == nil {
		return
	}
	for _, a := range c.Flow.Interfaces {
		name := a.Interface
		if m := subIfaceRE.FindStringSubmatch(name); m != nil {
			name = m[1]
		}
		set(name, "flow monitor (flow export reads the kernel's connection tracking)")
	}
}
