package main

import (
	"context"
	"maps"
	"net/netip"
	"slices"
)

// Lifecycle helpers of the BGP, mesh and service units.

// ---- BGP

func (r *Router) bgpUnit() *unit {
	type spec struct {
		B   *BGPConfig
		Pol *PolicyConfig
		ID  netip.Addr
		// where a small anchor listens (wg_anchor.go)
		Listen string `json:",omitempty"`
	}
	u := &unit{name: "bgp", class: classProtocol,
		spec: func(c *Config) any {
			if c.BGP == nil {
				return nil
			}
			return spec{c.BGP, c.Policy, c.routerID, r.anchorListen(c)}
		},
		restart: func(old, new *Config) string {
			if old.routerID != new.routerID {
				return "the router ID changed"
			}
			if r.anchorListen(old) != r.anchorListen(new) {
				return "the site ID changed"
			}
			return bgpRestartReason(old.BGP, new.BGP)
		},
		start: func(c *Config) error {
			// the speaker changes its configuration in place, so it gets its own copy
			cfg := *c.BGP
			listen := r.anchorListen(c)
			if listen != "" {
				cfg.Listen = listen
			}
			b, err := newBGP(&cfg, c.routerID, r.mrib)
			if err != nil {
				return err
			}
			b.socks.early = listen != ""
			if needBFD(c) {
				r.ensureBFD(c)
			}
			b.pol, b.bfd = c.policy, r.bfd
			b.raServed = r.raServes // bgp_unnum.go
			if !r.live {
				r.gr.join(b) // graceful restart (bgp_grrestart.go)
			}
			// BGP's labels come from the router's label space and reach the
			// label table through the single writer (mpls_bgp.go)
			r.labels.SetRange(c.mplsLabelRange())
			b.SetLabelSpace(r.labels)
			b.SetSR(r.sr)                                                                // bgp_prefixsid.go
			b.onSRPolicy = func(n nlri, c *srteBGPCand) { r.sr.setBGPPolicy(n.EVPN, c) } // bgp_srpolicy.go
			r.onStop("bgp", r.sr.clearBGPPolicies)
			lf := newBGPLFIB(r.mrib, mplsFwdLDP{r.mfwd})
			lf.sr = r.sr
			r.bgpLFIBRef.Store(lf)
			r.bgp = b
			r.bgpRef.Store(b)
			r.onStop("bgp", func() {
				r.mrib.Flush("bgp")
				r.bgpRef.Store(nil)
				r.bgp = nil
			})
			r.launch("bgp", "bgp", b.Run)
			r.launch("bgp", "bgp labels", func(ctx context.Context) error { return r.runBGPLabels(ctx, b, lf) })
			r.launch("bgp", "bgp prefix sids", b.runSIDReview)
			r.onStop("bgp", func() { b.ReleaseLabels(); r.bgpLFIBRef.Store(nil) })
			r.onStop("bgp", b.Shutdown) // runs first: tell the peers
			return nil
		},
		update: func(old, c *Config) error {
			r.labels.SetRange(c.mplsLabelRange())
			if needBFD(c) {
				r.ensureBFD(c)
				r.bgp.mu.Lock()
				r.bgp.bfd = r.bfd
				r.bgp.mu.Unlock()
			}
			return r.bgp.reconfigure(c.BGP, c.policy, !jsonEqual(old.Policy, c.Policy))
		}}
	u.stop = func() { r.stopUnit("bgp") }
	return u
}

// ReplayEVPN hands the current best paths to a hook installed late.
func (b *BGP) ReplayEVPN() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.replayEVPN()
}

func (b *BGP) replayEVPN() {
	if b.onEVPN == nil && b.onEVPNMPLS == nil {
		return
	}
	for n, d := range b.dests {
		if n.Fam == famEVPN && d.best != nil {
			if b.onEVPN != nil {
				b.onEVPN(n, d.best)
			}
			if b.onEVPNMPLS != nil {
				b.onEVPNMPLS(n, d.best)
			}
		}
	}
}

// ---- EVPN

// Withdraw removes what a stopped EVPN instance advertised and programmed, and the
// VXLAN devices of VNIs that are not in keep.
func (e *EVPN) Withdraw(keep []uint32) {
	if e.far != nil {
		e.far.Withdraw(nil) // evpn_sites.go
		e.bgp.takeSites(false)
	}
	e.bgp.mu.Lock()
	if e.mpls != nil {
		e.bgp.onEVPNMPLS = nil
	} else {
		e.bgp.onEVPN = nil
	}
	e.bgp.mu.Unlock()
	e.mcast.halt(keep)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.leaveGateways() // evpn_multisite.go
	e.ms.stop()
	e.mh.stopAdverts()
	for _, v := range e.sortedVNIs() {
		for m := range v.local {
			e.dropLocal(v, m)
		}
		for m := range v.statics {
			e.dropStatic(v, m)
		}
		for a, h := range v.hosts {
			e.dropHost(v, a, h)
		}
	}
	for k, p := range e.progs {
		delete(e.progs, k)
		e.unprogram(k.n, p)
	}
	clear(e.used)
	e.irb.stop()
	e.mh.stop()
	if e.mpls != nil {
		e.mpls.stop()
		return
	}
	for _, v := range e.sortedVNIs() {
		e.bgp.RemoveLocal(e.imetNLRI(v))
		if d, ok := e.dp.(interface{ DeleteVNI(*evpnVNI) error }); ok && !slices.Contains(keep, v.vni) {
			if err := d.DeleteVNI(v); err != nil {
				e.log.Warn("remove vni", "vni", v.vni, "err", err)
			}
		}
	}
}

// ---- DHCP

// adopt takes over the leases of the server this one replaces, for addresses its pools
// still serve.
func (d *DHCPServer) adopt(old *DHCPServer) {
	if old == nil {
		return
	}
	for _, p := range d.all() {
		for _, o := range old.all() {
			if o.name != p.name {
				continue
			}
			o.mu.Lock()
			leases := maps.Clone(o.leases)
			o.mu.Unlock()
			p.mu.Lock()
			for a, l := range leases {
				if p.prefix.Contains(a) {
					p.leases[a] = l
				}
			}
			p.mu.Unlock()
		}
	}
}

// ---- WAN

// upstreamDNS is what the uplink has learned, for a forwarder that starts later.
func (w *WAN) upstreamDNS() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.servers()
}

// wanVRF is the VRF the uplink lives in, "" for the default one.
func (c *Config) wanVRF() string {
	if c.WAN == nil {
		return ""
	}
	name := c.interfaceVRF(c.WAN.Interface)
	for _, p := range c.PPPoE {
		if p.Device == c.WAN.Interface && p.VRF != "" {
			name = p.VRF
		}
	}
	return name
}

// ---- mDNS

func mdnsSpec(c *Config) any {
	type iface struct {
		Group   int
		In, Out []string
	}
	s := struct {
		Lists  []MDNSServiceList
		Ifaces map[string]iface
		All    bool
		Peers  []string
	}{Lists: c.MDNSLists, Ifaces: map[string]iface{}}
	for _, ic := range c.Interfaces {
		if ic.MDNSGroup != 0 || len(ic.MDNSIn) > 0 || len(ic.MDNSOut) > 0 {
			s.Ifaces[ic.Name] = iface{ic.MDNSGroup, ic.MDNSIn, ic.MDNSOut}
		}
	}
	if c.BGP != nil {
		s.All = c.BGP.MDNSAll
		for a, n := range effectiveNeighbors(c.BGP) {
			if n.MDNS {
				s.Peers = append(s.Peers, a.String())
			}
		}
		slices.Sort(s.Peers)
	}
	if len(s.Ifaces) == 0 && !c.BGP.mdnsActive() {
		return nil
	}
	return s
}

// ---- WireGuard mesh

func (r *Router) meshUnit() *unit {
	type meshVRF struct {
		Name, RD string
		RT       []string
		WG       any
		Table    uint32
	}
	u := &unit{name: "wireguard-mesh", class: classProtocol, deps: []string{"bgp", "vrfs"},
		spec: func(c *Config) any {
			if c.WGMesh == nil || c.BGP == nil {
				return nil
			}
			var vrfs []meshVRF
			for _, v := range c.VRFs {
				vrfs = append(vrfs, meshVRF{v.Name, v.RD, append(slices.Clone(v.ImportRT), v.ExportRT...), v.WG, v.tableID()})
			}
			return struct {
				M    *WGMeshConfig
				VRFs []meshVRF
				ID   netip.Addr
			}{c.WGMesh, vrfs, c.routerID}
		},
		restart: func(old, new *Config) string {
			if old.WGMesh.SiteID != new.WGMesh.SiteID {
				return "the site ID changed"
			}
			if old.WGMesh.MetricsListen != new.WGMesh.MetricsListen {
				return "the metrics listener changed"
			}
			return ""
		}}
	u.stop = func() { r.stopUnit("wireguard-mesh") }
	bfd := func(c *Config) { // a first overlay may need it, too
		if needBFD(c) {
			r.ensureBFD(c)
			r.bgp.mu.Lock()
			r.bgp.bfd = r.bfd
			r.bgp.mu.Unlock()
		}
	}
	u.start = func(c *Config) error {
		bfd(c)
		m := newWGMesh(c, r.bgp, r.vrfs, keyStoreFor(r.cfgPath))
		m.underlay.Store(wgUnderlayMark(c.vrfTable(c.WGMesh.VRF)))
		b := r.bgp
		b.attachMesh(m)
		ctx, cancel := context.WithCancel(r.ctx)
		done := make(chan struct{})
		go m.run(ctx, done)
		r.onStop("wireguard-mesh", func() {
			cancel()
			<-done
			b.detachMesh()
		})
		return nil
	}
	u.update = func(_, c *Config) error {
		bfd(c)
		r.bgp.mesh.underlay.Store(wgUnderlayMark(c.vrfTable(c.WGMesh.VRF)))
		r.bgp.mesh.reconfigure(c, keyStoreFor(r.cfgPath))
		return nil
	}
	return u
}
