package main

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// Incremental IGP configuration. Costs, metrics, timers, priorities, BFD,
// redistribution and the set of interfaces change on a running instance, which
// re-originates its LSAs or LSPs and runs SPF again. Adjacencies on interfaces whose
// circuit itself did not change stay up. Areas, identity and authentication of the
// whole instance need a new one.

// ---- OSPFv2

func ospfRestartReason(old, new *OSPFConfig) string {
	switch {
	case old.RouterID != new.RouterID: // instances in VRFs (igp_vrf.go)
		return "the router ID changed"
	case old.Area != new.Area:
		return "the default area changed"
	case !jsonEqual(ospfAreasFixed(old.Areas), ospfAreasFixed(new.Areas)): // everything else about areas changes in place (ospf_areaopts.go)
		return "an area type changed"
	}
	return ""
}

func ospfKey(c OSPFIfaceConf) string { return c.Name + "|" + c.Address }

// ospfCircuit is what an open interface cannot change without being reopened.
func ospfCircuit(c OSPFIfaceConf) string {
	c.Cost, c.Priority, c.BFD, c.MTUIgnore, c.NoNodeSID = 0, nil, false, false, false
	// timers and keys are read per packet: a neighbor that does not follow is lost when its
	// dead interval ends, one that does stays
	c.HelloInterval, c.DeadInterval, c.HelloMultiplier, c.RetransmitInterval, c.TransmitDelay, c.Auth = 0, 0, 0, 0, 0, nil
	c.OSPF2IfaceOpts = OSPF2IfaceOpts{} // ospf2_opts.go
	c.FRRIface = FRRIface{}             // read by SPF
	c.FlexAlgoIface = FlexAlgoIface{}   // flexalgo_config.go
	return marshal(c)
}

func (o *OSPF) reconfigure(cfg *OSPFConfig) {
	addrs := o.qol.scan() // asks the kernel: the hellos go on meanwhile
	o.mu.Lock()
	defer o.mu.Unlock()
	o.qol.user = cfg
	o.reconfigureLocked(expandNetworks(cfg, addrs))
}

// reconfigureLocked applies cfg with its network statements expanded. Caller holds o.mu.
func (o *OSPF) reconfigureLocked(cfg *OSPFConfig) {
	stop := cfg.Shutdown && !o.cfg.Shutdown
	o.cfg = cfg
	if stop {
		o.stopInterfaces() // ospf2_opts.go
	}
	o.applyAreas(cfg) // ospf_areaopts.go
	o.applyPE()       // ospf_sham.go
	want := map[string]OSPFIfaceConf{}
	for _, ic := range cfg.Interfaces {
		want[ospfKey(ic)] = ic
	}
	have := map[string]bool{}
	for _, i := range slices.Clone(o.ifaces) {
		if i.virtual() {
			continue
		}
		ic, ok := want[ospfKey(i.cfg)]
		if !ok {
			o.log.Info("interface removed", "if", i.ifc.Name)
			o.goodbye(i) // ospf2_opts.go
			o.detach(i)
			continue
		}
		if ospfCircuit(i.cfg) != ospfCircuit(ic) || i.passive != (ic.Passive || i.ifc.Loop || cfg.passiveByDefault(i.ifc.Name, ic.Address)) {
			o.log.Warn("configuration change resets adjacencies", "if", i.ifc.Name)
			o.detach(i)
			continue // opened again below
		}
		have[ospfKey(ic)] = true
		if o.helloFor(i) != o.helloForConf(ic) {
			i.helloAt = time.Time{} // tell the neighbors at once
		}
		i.cfg = ic
		o.applyTTL(i)                                                         // ospf2_opts.go
		i.cost, i.prio = ospfIfCost(ic.Cost, i.ifc.Name, cfg.RefBandwidth), 1 // ospf_autocost.go
		if ic.Priority != nil {
			i.prio = uint8(*ic.Priority)
		}
		for _, n := range i.nbrs {
			if !ic.BFD && n.bfdStop != nil {
				n.bfdStop()
				n.bfdStop = nil
			}
			o.bfdSync(n)
		}
		o.syncMulti(i) // ospf_multiarea.go
	}
	o.pending = nil
	for _, ic := range cfg.Interfaces {
		if !have[ospfKey(ic)] {
			o.pending = append(o.pending, ic)
		}
	}
	o.lastWatch = time.Time{}
	o.dirty, o.spfDirty = true, true
	o.syncFast() // ospf_ifopts.go
	o.srAttach() // sr_ospf.go
	o.teAttach() // te_ospf.go
	o.updateRedist()
	o.timers()
}

// shutdown releases what a stopped instance still holds: BFD watches and routes.
func (o *OSPF) shutdown() {
	o.mu.Lock()
	for _, i := range slices.Clone(o.ifaces) {
		o.detach(i)
	}
	o.grShutdown()      // ospf_gr.go
	o.sr.detach("ospf") // sr.go
	o.te.detach("ospf") // te.go
	o.mu.Unlock()
	o.mrib.Flush("ospf")
}

// ---- OSPFv3

func ospf6RestartReason(old, new *OSPF6Config) string {
	switch {
	case old.RouterID != new.RouterID: // instances in VRFs (igp_vrf.go)
		return "the router ID changed"
	case old.Area != new.Area:
		return "the default area changed"
	case !jsonEqual(ospf6AreasFixed(old.Areas), ospf6AreasFixed(new.Areas)): // the rest changes in place (ospf6_opts.go)
		return "area settings changed"
	}
	return ""
}

func ospf6Circuit(c OSPF6IfaceConf) string {
	c.Cost, c.Priority, c.BFD, c.MTUIgnore, c.InstanceID = 0, nil, false, false, 0
	c.RetransmitInterval, c.TransmitDelay, c.PrefixSuppression, c.Neighbors = 0, 0, nil, nil // the instance ID in effect is compared apart
	c.FRRIface, c.FlexAlgoIface = FRRIface{}, FlexAlgoIface{}
	return marshal(c)
}

func (o *OSPF6) reconfigure(cfg *OSPF6Config) {
	cfg = activeOSPF6(cfg)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cfg = cfg
	o.applyAreas(cfg) // ospf6_opts.go
	o.applyPE()       // ospf6_sham.go
	want := map[string]OSPF6IfaceConf{}
	for _, ic := range cfg.Interfaces {
		want[ic.Name] = ic
	}
	have := map[string]bool{}
	for _, i := range slices.Clone(o.ifaces) {
		if i.virtual() {
			continue
		}
		ic, ok := want[i.cfg.Name]
		if !ok {
			o.log.Info("interface removed", "if", i.ifc.Name)
			o.detach(i)
			continue
		}
		if ospf6Circuit(i.cfg) != ospf6Circuit(ic) || int(i.inst) != cfg.instanceOf(ic) || i.passive != (ic.Passive || i.ifc.Loop || cfg.passiveByDefault(i.ifc.Name, ic.Name)) {
			o.log.Warn("configuration change resets adjacencies", "if", i.ifc.Name)
			o.detach(i)
			continue
		}
		have[ic.Name] = true
		i.cfg = ic
		i.cost, i.prio = ospfIfCost(ic.Cost, i.ifc.Name, cfg.RefBandwidth), 1 // ospf_autocost.go
		if ic.Priority != nil {
			i.prio = uint8(*ic.Priority)
		}
		for _, n := range i.nbrs {
			if !ic.BFD && n.bfdStop != nil {
				n.bfdStop()
				n.bfdStop = nil
			}
			o.bfdSync(n)
		}
	}
	o.pending = nil
	for _, ic := range cfg.Interfaces {
		if !have[ic.Name] {
			o.pending = append(o.pending, ic)
		}
	}
	o.lastWatch = time.Time{}
	o.viewed = nil                   // ospf6_ext.go
	o.srAttach()                     // sr_ospf6.go
	o.dirty, o.spfDirty = true, true // spf: the distance may have changed
	o.updateRedist()
	o.timers()
}

func (o *OSPF6) shutdown() {
	o.mu.Lock()
	for _, i := range slices.Clone(o.ifaces) {
		o.detach(i)
	}
	o.grShutdown()        // ospf6_gr.go
	o.srv6Drop()          // srv6_ospf6.go
	o.sr.detach(o.name()) // sr.go
	o.mu.Unlock()
	o.mrib.FlushFamily("ospf6", o.v4)
}

// ---- IS-IS

func isisRestartReason(old, new *ISISConfig) string {
	switch {
	case old.NET != new.NET:
		return "the NET changed"
	case old.IsType != new.IsType:
		return "is-type changed"
	case old.MetricStyle != new.MetricStyle:
		return "the metric style changed"
	case old.Hostname != new.Hostname:
		return "the dynamic hostname changed"
	case !jsonEqual(old.AreaAuth, new.AreaAuth) || !jsonEqual(old.DomainAuth, new.DomainAuth):
		return "area or domain authentication changed"
	}
	return ""
}

func isisKey(c ISISIfaceConf) string { return c.Name + "|" + c.Address }

func isisCircuitFixed(c ISISIfaceConf) string {
	c.Metric, c.Priority, c.BFD, c.HelloInterval, c.HelloMultiplier, c.CSNPInterval = 0, nil, false, 0, 0, 0
	c.HelloPadding, c.PrefixSuppress, c.NoNodeSID, c.Metric6, c.FRR = nil, false, false, 0, nil
	c.FlexAlgoIface = FlexAlgoIface{} // flexalgo_config.go
	return marshal(c)
}

func (s *ISIS) closeCircuit(c *isisCircuit) {
	c.stopped.Store(true)
	if c.conn != nil {
		lateClose(c.conn)
	}
	for _, a := range slices.Clone(c.adjs) {
		s.adjDown(c, a)
	}
	s.circuits = slices.DeleteFunc(s.circuits, func(x *isisCircuit) bool { return x == c })
}

func (s *ISIS) reconfigure(cfg *ISISConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
	want := map[string]ISISIfaceConf{}
	for _, ic := range cfg.Interfaces {
		want[isisKey(ic)] = ic
	}
	have := map[string]bool{}
	used := map[byte]bool{}
	for _, c := range slices.Clone(s.circuits) {
		ic, ok := want[isisKey(c.cfg)]
		if !ok || isisCircuitFixed(c.cfg) != isisCircuitFixed(ic) {
			s.log.Warn("circuit removed or changed, its adjacencies reset", "if", c.ifc.Name)
			s.closeCircuit(c)
			continue
		}
		have[isisKey(ic)], used[c.id] = true, true
		n := s.newCircuit(ic, c.ifc, c.id)
		c.cfg, c.metric, c.metric6, c.prio, c.helloInt, c.mult, c.csnpInt, c.padding = ic, n.metric, n.metric6, n.prio, n.helloInt, n.mult, n.csnpInt, n.padding
		for _, a := range c.adjs {
			if !ic.BFD {
				for _, stop := range a.bfdStop {
					stop()
				}
				a.bfdStop = nil
			}
			s.bfdSync(c, a)
		}
	}
	s.pending = nil
	id := byte(1)
	for _, ic := range cfg.Interfaces {
		if have[isisKey(ic)] {
			continue
		}
		for used[id] {
			id++
		}
		used[id] = true
		s.pending = append(s.pending, pendingCircuit{ic, id})
	}
	s.lastWatch = time.Time{}
	s.srAttach() // sr_isis.go
	s.teAttach() // te_isis.go
	s.markDirty()
	s.markSPF()
	s.updateRedist()
	s.timers()
}

func (s *ISIS) shutdown() {
	s.mu.Lock()
	for _, c := range slices.Clone(s.circuits) {
		s.closeCircuit(c)
	}
	s.srv6Drop() // srv6_isis.go
	s.mu.Unlock()
	s.sr.detach("isis") // sr.go
	s.te.detach("isis") // te.go
	s.mrib.Flush("isis")
}

// ---- units

type igpSpec[C any] struct {
	C   *C
	ID  netip.Addr
	Pol string // the policy, when the protocol uses route-maps (igpPolicySpec)
	AS  uint32 // for the default VPN route tag (ospfTagAS)
}

// igpUnit builds the unit of a link-state protocol.
func igpUnit[C any, P interface {
	comparable
	Run(context.Context) error
	reconfigure(*C)
	shutdown()
	setPolicy(*routePolicy)
	linkFollower
}](r *Router, name string, field *P, conf func(*Config) *C, reason func(old, new *C) string,
	create func(*Config) (P, error), attachBFD func(P, *BFD), maps func(*C) []string) *unit {
	u := &unit{name: name, class: classProtocol,
		spec: func(c *Config) any {
			if conf(c) == nil {
				return nil
			}
			return igpSpec[C]{conf(c), c.routerID, igpPolicySpec(c, maps(conf(c))), ospfTagAS(c, conf(c))}
		},
		restart: func(old, new *Config) string {
			if old.routerID != new.routerID {
				return "the router ID changed"
			}
			return reason(conf(old), conf(new))
		},
		start: func(c *Config) error {
			p, err := create(c)
			if err != nil {
				return err
			}
			if needBFD(c) {
				r.ensureBFD(c)
			}
			attachBFD(p, r.bfd)
			p.setPolicy(c.policy)
			setTagAS(p, c, conf(c))
			p.followLinks(r.linkIsUp) // igp_linkdown.go
			*field = p
			r.onStop(name, func() {
				p.shutdown()
				var zero P
				*field = zero
			})
			r.launch(name, name, p.Run)
			return nil
		},
		update: func(_, c *Config) error {
			if needBFD(c) {
				r.ensureBFD(c)
				attachBFD(*field, r.bfd)
			}
			(*field).setPolicy(c.policy)
			setTagAS(*field, c, conf(c))
			(*field).reconfigure(conf(c))
			return nil
		}}
	u.stop = func() { r.stopUnit(name) }
	return u
}

func (r *Router) ospfUnit() *unit {
	return igpUnit(r, "ospf", &r.ospf, func(c *Config) *OSPFConfig { return c.OSPF }, ospfRestartReason,
		func(c *Config) (*OSPF, error) {
			warnDefaultIGPInVRF(c, "ospf", ospfIfaceRefs(c.OSPF))
			warnPEInDefault("ospf", c.OSPF.PE, len(c.OSPF.shams()) > 0) // ospf_sham.go
			o, err := newOSPF(c.OSPF, c.routerID, r.mrib)
			if err == nil {
				o.sr = r.sr // segment routing (sr_ospf.go)
				o.srAttach()
				o.te = r.te // traffic engineering (te_ospf.go)
				o.teAttach()
			}
			return o, err
		},
		func(o *OSPF, b *BFD) { o.mu.Lock(); o.bfd = b; o.mu.Unlock() },
		func(c *OSPFConfig) []string { return append(c.policyRefs(), ospfFilterLists(c)...) })
}

func (r *Router) ospf6Unit(name string, field **OSPF6, v4 bool) *unit {
	return igpUnit(r, name, field, func(c *Config) *OSPF6Config { return c.ospf6In("", v4) }, ospf6RestartReason,
		func(c *Config) (*OSPF6, error) {
			cfg := c.ospf6In("", v4)
			warnDefaultIGPInVRF(c, name, ospf6IfaceRefs(cfg))
			warnPEInDefault(name, cfg.PE, len(cfg.shams()) > 0)
			o, err := newOSPF6(cfg, c.ospf6RouterID("", v4), r.mrib)
			if err == nil {
				if !v4 {
					o.srv6 = r.srv6.Load // srv6_ospf6.go
					r.srv6OSPF6.Store(o)
					r.onStop(name, func() { r.srv6OSPF6.Store(nil) })
				}
				o.sr = r.sr // segment routing (sr_ospf6.go)
				o.srAttach()
			}
			return o, err
		},
		func(o *OSPF6, b *BFD) { o.mu.Lock(); o.bfd = b; o.mu.Unlock() },
		func(c *OSPF6Config) []string { return append(c.policyRefs(), c.filterLists()...) })
}

func (r *Router) isisUnit() *unit {
	return igpUnit(r, "isis", &r.isis, func(c *Config) *ISISConfig {
		if c.ISIS == nil || c.ISIS.NET == "" {
			return nil
		}
		return c.ISIS
	}, isisRestartReason,
		func(c *Config) (*ISIS, error) {
			warnDefaultIGPInVRF(c, "isis", isisIfaceRefs(c.ISIS))
			s, err := newISIS(c.ISIS, c.routerID, r.mrib)
			if err == nil {
				s.srv6 = r.srv6.Load // srv6_isis.go
				r.srv6ISIS.Store(s)
				r.onStop("isis", func() { r.srv6ISIS.Store(nil) })
				s.sr = r.sr // segment routing (sr_isis.go)
				s.srAttach()
				s.te = r.te // traffic engineering (te_isis.go)
				s.teAttach()
			}
			return s, err
		},
		func(s *ISIS, b *BFD) { s.mu.Lock(); s.bfd = b; s.mu.Unlock() },
		isisRouteMaps) // isis_redist.go
}
