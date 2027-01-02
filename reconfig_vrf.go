package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
)

// VRF units: the leaker (shared), one device per VRF and one instance (RIB, BGP) per VRF.

func fmtVRFIface(vrf, ifname string, err error) error {
	return fmt.Errorf("vrf %s interface %s: %w", vrf, ifname, err)
}

// vrfDP opens the netlink handle VRF devices are managed through.
func (r *Router) vrfDP() (vrfDataplane, error) {
	if r.vrfdp == nil {
		dp, err := newVRFDataplane()
		if err != nil {
			return nil, err
		}
		r.vrfdp = dp
		if r.vppdp != nil {
			// L3VNIs reach VPP too, which uses them while EVPN runs there
			r.vrfdp = &vppVRFDataplane{vrfDataplane: dp, d: r.vppdp, vnis: map[int]uint32{}}
		}
	}
	return r.vrfdp, nil
}

// startVRFs creates the route leaker. It hooks into the default BGP instance.
func (r *Router) startVRFs(c *Config) error {
	var vtep netip.Addr
	if c.EVPN != nil {
		vtep, _ = netip.ParseAddr(c.EVPN.VTEP)
	}
	dp, err := r.vrfDP()
	if err != nil {
		return err
	}
	m := newVRFs(r.bgp, c.policy, dp, vtep)
	m.followHosts(r.st.hosts)
	m.srv6 = r.srv6.Load // srv6_vrf.go
	r.srv6VRFs.Store(m)
	r.onStop("vrfs", func() { r.srv6VRFs.Store(nil); r.srv6.Load().setRemote("bgp", nil) })
	if !r.mplsOn.Load() {
		for _, v := range c.VRFs {
			if v.RD != "" {
				m.log.Warn("kernel MPLS routing not available: VPNv4/VPNv6 routes are exchanged but not forwarded until it is", "reason", r.mplsWhy.Load())
				break
			}
		}
	}
	r.vrfs = m
	r.onStop("vrfs", func() { m.stop(); r.vrfs = nil })
	if g := r.gr; g != nil {
		g.vrfs.Store(m)
		r.onStop("vrfs", func() { g.vrfs.Store(nil) })
	}
	r.launch("vrfs", "vrf route leaking", m.Run)
	// VPN routes follow the default table (their transport) and the kernel's
	// MPLS, which may come up later (mpls_bgp.go)
	changed := r.mrib.Subscribe()
	r.onStop("vrfs", func() { r.mrib.Unsubscribe(changed) })
	r.launch("vrfs", "vrf label transport", func(ctx context.Context) error { m.watchTransport(ctx, changed); return nil })
	return nil
}

// vrfSpec is what one VRF instance is built from.
type vrfSpec struct {
	V     VRFConfig
	BGP   *BGPConfig
	ASN   uint32
	ID    netip.Addr
	Pol   *PolicyConfig
	Table uint32 // also when the configuration does not say it
	Label uint32
	MPLS  []string // interfaces that accept labelled packets
	Hosts bool     // vrfHostRoutes
	GW    vrfGateways
	Bord  borderPlan
}

func (r *Router) vrfSpecOf(c *Config, name string) *vrfSpec {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
	if i < 0 {
		return nil
	}
	s := &vrfSpec{V: c.VRFs[i], ID: c.routerID, Pol: c.Policy, Hosts: c.vrfHostRoutes(name), GW: c.vrfGateways(name), Bord: c.borderPlan(),
		Table: c.VRFs[i].tableID(), Label: c.VRFs[i].labelID()}
	s.V.OSPF, s.V.OSPF6, s.V.ISIS = nil, nil, nil // their own units (igp_vrf.go)
	s.V.RIP, s.V.RIPng = nil, nil                 // rip_config.go
	s.V.Babel = nil                               // babel_config.go
	if c.BGP != nil {
		s.ASN, s.BGP = c.BGP.ASN, c.vrfBGPConfig(&c.VRFs[i])
	}
	for _, ic := range c.Interfaces {
		if ic.VRF == "" {
			s.MPLS = append(s.MPLS, ic.Name)
		}
	}
	return s
}

// identity is the part of a VRF that cannot change under its routes: the RD, route
// targets, label, table and VNI.
func (r *Router) identity(c *Config, name string) string {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
	v := c.VRFs[i]
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	p, err := v.params(asn, c.routerID)
	if err != nil {
		return err.Error()
	}
	if localTargetsOnly(&v) {
		p.importRT, p.exportRT = nil, nil
	}
	b, _ := json.Marshal([]any{p.table, p.label, p.rd.String(), p.vpn, p.evpnRD.String(), rtStrings(p.exportRT),
		rtStrings(p.evpnExportRT), fmt.Sprint(p.importRT), fmt.Sprint(p.evpnImportRT), v.VNI, c.routerID, asn, p.fabric.identity()})
	return string(b)
}

// localTargetsOnly: the VRF has no RD, VNI or WireGuard mesh, so its route targets only
// say what VRFs of this router leak to each other (the vrf-leak unit) and which VPN
// routes it imports. They change in place: restarting the VRF would drop its routes and
// redial its PPPoE sessions.
func localTargetsOnly(v *VRFConfig) bool { return v.RD == "" && v.VNI == 0 && v.WG == nil }

func (r *Router) vrfUnit(name string) *unit {
	uname := "vrf " + name
	u := &unit{name: uname, class: classResource,
		spec: func(c *Config) any {
			if s := r.vrfSpecOf(c, name); s != nil {
				return s
			}
			return nil
		},
		restart: func(old, new *Config) string {
			if r.identity(old, name) != r.identity(new, name) {
				return "the VRF's RD, route targets, label, table or VNI changed"
			}
			if a, b := r.vrfSpecOf(old, name), r.vrfSpecOf(new, name); a.BGP != nil && b.BGP != nil {
				return bgpRestartReason(a.BGP, b.BGP)
			}
			return ""
		}}
	u.stop = func() { r.stopUnit(uname) }
	u.start = func(c *Config) error { return r.startVRF(uname, name, c) }
	u.update = func(old, c *Config) error {
		v := r.vrfs.lookup(name)
		if v == nil {
			return fmt.Errorf("vrf %s is not running", name)
		}
		i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
		vc := c.VRFs[i]
		p := v.p
		if localTargetsOnly(&vc) {
			np, err := vc.params(0, c.routerID)
			if err != nil {
				return err
			}
			p = np
			r.vrfs.global.rtcVRF(p.importRT, 1)
			r.vrfs.global.rtcVRF(v.p.importRT, -1)
		}
		r.vrfs.mu.Lock()
		v.cfg, v.p, v.hostRoutes, v.gw, v.border = &vc, p, c.vrfHostRoutes(name), c.vrfGateways(name), c.borderPlan()
		r.vrfs.syncFabricHosts()
		r.vrfs.mu.Unlock()
		r.vrfStaticBFD(r.st.vrfStatic[name], c)
		r.st.vrfStatic[name].set(vc.StaticRoutes)
		policyChanged := !jsonEqual(old.Policy, c.Policy)
		if v.bgp != nil && c.BGP != nil {
			r.vrfs.setPolicy(c.policy)
			if needBFD(c) {
				r.ensureBFD(c)
				v.bgp.mu.Lock()
				v.bgp.bfd = r.bfd
				v.bgp.mu.Unlock()
			}
			if err := v.bgp.reconfigure(c.vrfBGPConfig(&vc), c.policy, policyChanged); err != nil {
				return err
			}
			r.vrfs.releak() // import and export maps may differ
		}
		return nil
	}
	return u
}

func (r *Router) startVRF(uname, name string, c *Config) (err error) {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
	vc := c.VRFs[i]
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	p, err := vc.params(asn, c.routerID)
	if err != nil {
		return fmt.Errorf("vrf %s: %w", name, err)
	}
	m := r.vrfs
	defer func() {
		if err != nil {
			r.stopUnit(uname)
		}
	}()
	idx := r.st.vrfIdx[name]
	v := &VRF{cfg: &vc, p: p, name: name, idx: idx, rmac: routerMAC(c.routerID), hostRoutes: c.vrfHostRoutes(name), gw: c.vrfGateways(name), border: c.borderPlan()}
	if vc.VNI != 0 {
		var vtep netip.Addr
		if c.EVPN != nil {
			vtep, _ = netip.ParseAddr(c.EVPN.VTEP)
		}
		device := func(vni uint32) (br, vx int, err error) {
			if br, vx, err = m.dp.EnsureL3VNI(idx, p.table, vni, vtep, v.rmac); err != nil {
				return 0, 0, fmt.Errorf("vrf %s l3vni %d: %w", name, vni, err)
			}
			r.onStop(uname, func() {
				if !grExiting.Load() { // kept by a graceful BGP restart (bgp_grrestart.go)
					_ = m.dp.DeleteL3VNI(vni)
				}
			})
			return br, vx, nil
		}
		if v.brIdx, v.vxIdx, err = device(vc.VNI); err != nil {
			return err
		}
		if p.fabric != nil { // evpn_fabricvni.go
			if v.brExt, v.vxExt, err = device(p.fabric.vni); err != nil {
				return err
			}
		}
	}
	var fib FIB
	if *c.InstallRoutes {
		if inner, err := newTableFIB(p.table); err != nil {
			m.log.Warn("vrf route installation disabled", "vrf", name, "err", err)
		} else {
			fib = &vrfFIB{inner: r.vppTee(newLateFIB(inner), p.table), global: r.mrib, on: &r.mplsOn, srv6: r.srv6.Load, name: name}
		}
	}
	v.mrib = newMainRIB(fib)
	v.mrib.name = name
	v.mrib.reach = r.mrib.Reaches // rib_pic.go
	v.mrib.reachSID = func(h PathNH) bool {
		if _, ok := r.srv6.Load().state().policy(h.Color, h.Addr, h.SID); ok {
			return true
		}
		return r.mrib.Reaches(h.SID, false)
	}
	v.mrib.connected = func(ifn string) bool { return ifaceMaster(ifn) == name }
	vctx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	go func() { defer close(done); v.mrib.runConnected(vctx.Done()) }()
	r.onStop(uname, func() { cancel(); <-done; v.mrib.Close() })
	r.publishVRFRIB(name, v.mrib)
	r.onStop(uname, func() { r.publishVRFRIB(name, nil) })
	statics := r.newStatics(v.mrib, name)
	r.vrfStaticBFD(statics, c)
	statics.set(vc.StaticRoutes)
	stop := statics.follow(vctx)
	r.st.vrfStatic[name] = statics
	r.onStop(uname, func() { stop(); delete(r.st.vrfStatic, name) })
	if r.bgp != nil {
		if v.bgp, err = newBGP(c.vrfBGPConfig(&vc), c.routerID, v.mrib); err != nil {
			return fmt.Errorf("vrf %s: %w", name, err)
		}
		v.bgp.vrf = name
		if !r.live {
			r.gr.join(v.bgp) // graceful restart (bgp_grrestart.go)
		}
		v.bgp.pol = c.policy
		if needBFD(c) {
			r.ensureBFD(c)
		}
		v.bgp.bfd = r.bfd
		v.bgp.raServed, v.bgp.listenVia = r.raServes, r.bgp // bgp_unnum.go
		if md := r.bgp.mdns.Load(); md != nil {
			md.attach(v.bgp)
		}
	}
	// the VPN label belongs to the VRF in the router's label space; the kernel
	// pops it now or when MPLS comes up (mpls_bgp.go)
	if !r.labels.Reserve(labelOwnerVRF(name), p.label) {
		owner, _ := r.labels.Owner(p.label)
		m.log.Warn("vrf label is already in use", "vrf", name, "label", p.label, "owner", owner)
	}
	r.onStop(uname, func() { r.labels.FreeOwner(labelOwnerVRF(name)) })
	if r.mplsOn.Load() && p.vpn {
		r.addVPNPop(name, p.label, idx, p.table)
	}
	r.onStop(uname, func() { r.delVPNPop(name) })
	m.add(v)
	r.onStop(uname, func() { m.remove(v) })
	m.mu.Lock()
	m.syncFabricHosts()
	m.mu.Unlock()
	if b := v.bgp; b != nil {
		r.launch(uname, "bgp vrf "+name, b.Run)
		r.onStop(uname, b.Shutdown)
		r.publishVRFBGP(name, b) // protocols area: local leaking (vrfleak_bgp.go)
		r.onStop(uname, func() { r.publishVRFBGP(name, nil) })
	}
	m.releak() // VPN routes already known may belong to this VRF
	return nil
}
