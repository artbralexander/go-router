package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"time"
)

// The router's units, in dependency order: kernel links first, then the RIB and the
// protocols, then the services. See reconcile.go for how they are used.

// unitState is what the units keep between changes. It is only touched by a
// reconciliation (one at a time).
type unitState struct {
	stops        map[string]func() // how to stop each running unit
	vrfIdx       map[string]int    // VRF devices
	vrfNums      map[string]int    // the numbers of the VRFs, also of those that are gone (vrf_number.go)
	ifaces       map[string]appliedIface
	member       memberOps         // VRF membership in the kernel (vrf_member.go)
	keepAddr     map[string]string // keep_addr_on_down before the router set it
	dad          map[string]string // duplicate address detection of anycast gateways, likewise (evpn_irb_config.go)
	hosts        *localHosts       // hosts in VNIs that are on this VTEP: from EVPN to the VRFs (evpn_irb.go)
	static       *staticState
	vrfStatic    map[string]*staticLinks
	vrfOwn       *ownSync     // the router's own addresses in other VRFs (vrf_own.go)
	prevDHCP     *DHCPServer  // leases survive a restart of the DHCP server
	prevDH6      []dh6Binding // DHCP area: DHCPv6 bindings survive a restart of the server
	pppoe        map[string][]*pppoeWorker
	pd           map[string]func()           // the delegated prefixes per WAN and LAN interface, to replay (mwan_pd.go)
	pdDown       map[string]bool             // WAN interfaces whose LAN prefixes are deprecated (mwan_pd.go)
	ipsec        atomic.Pointer[ipsecRunner] // IKE and its SAs (ipsec_run.go)
	vpdn         atomic.Pointer[vpdnRunner]  // L2TP version 2 (vpdn_run.go)
	ppp          atomic.Pointer[pppAAA]      // AAA for PPP users (ppp_aaa_run.go)
	cmapShield   atomic.Pointer[cmapShield]  // nftables behind crypto maps (cmap_shield.go)
	gkm          atomic.Pointer[gkmRunner]   // GETVPN (gkm_run.go)
	gkmShield    atomic.Pointer[gkmShield]
	ipsecProblem atomic.Value // string: why there is none
	// reinstall: VPP's mirrors were recreated, and the kernel dropped every route
	// through them; the next applyIfaces programs all routes again
	reinstall bool
	// the devices the routed interfaces are set up on (iface_keeper.go)
	routed *portWatch
	links  func() map[string]int
}

func newUnitState() *unitState {
	return &unitState{stops: map[string]func(){}, vrfIdx: map[string]int{},
		ifaces: map[string]appliedIface{}, member: kernelMember{}, keepAddr: map[string]string{}, dad: map[string]string{}, hosts: newLocalHosts(), vrfStatic: map[string]*staticLinks{},
		pppoe: map[string][]*pppoeWorker{}, pd: map[string]func(){},
		routed: newPortWatch("interface"), links: linkIndexes}
}

// launch runs a component under the supervisor as (part of) a unit.
func (r *Router) launch(unit, component string, run func(context.Context) error) {
	stop := r.super.start(r.ctx, component, run)
	prev := r.st.stops[unit]
	r.st.stops[unit] = func() {
		stop()
		if prev != nil {
			prev()
		}
	}
}

// onStop adds work to do when the unit stops; the last added runs first.
func (r *Router) onStop(unit string, f func()) {
	prev := r.st.stops[unit]
	r.st.stops[unit] = func() {
		f()
		if prev != nil {
			prev()
		}
	}
}

func (r *Router) stopUnit(unit string) {
	if f := r.st.stops[unit]; f != nil {
		delete(r.st.stops, unit)
		f()
	}
}

// optional lets a service that cannot be created at boot stay off instead of stopping
// the router. After boot a failure rolls the change back.
func (r *Router) optional(name string, err error) error {
	if err == nil {
		return nil
	}
	if r.live {
		return err
	}
	return r.super.unavailable(name, err)
}

func (r *Router) units(old, target *Config) []*unit {
	var list []*unit
	add := func(u *unit) *unit {
		if u.stop == nil {
			name := u.name
			u.stop = func() { r.stopUnit(name) }
		}
		list = append(list, u)
		return u
	}
	// same makes start double as the in-place update
	same := func(u *unit) *unit {
		u.update = func(_, c *Config) error { return u.start(c) }
		return add(u)
	}
	names := func(f func(*Config) []string) []string {
		set := map[string]bool{}
		for _, c := range []*Config{old, target} {
			if c != nil {
				for _, n := range f(c) {
					set[n] = true
				}
			}
		}
		return slices.Sorted(maps.Keys(set))
	}
	vrfNames := names(func(c *Config) (out []string) {
		for _, v := range c.VRFs {
			out = append(out, v.Name)
		}
		return
	})
	greNames := names(func(c *Config) (out []string) {
		for _, ic := range c.Interfaces {
			if ic.GRE != nil {
				out = append(out, ic.Name)
			}
		}
		return
	})

	// ---- kernel links

	add(r.cmapShieldUnit()) // before anything is up that may have a crypto map (cmap_shield.go)
	add(r.gkmShieldUnit())  // the same for GETVPN groups (gkm_run.go)

	// Forwarding off means "leave it as the system has it", at boot and live:
	// turning it off restores the values from before the router first turned
	// it on, so removing it ends in the state a fresh boot would have.
	// The saved values live on the Router: units are rebuilt for every change.
	fwdKeys := []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"}
	same(&unit{name: "forwarding", class: classResource,
		spec: func(c *Config) any { return c.IPForwarding },
		start: func(c *Config) error {
			if !*c.IPForwarding {
				for k, v := range r.fwdSaved {
					if err := writeSysctl(k, v); err != nil {
						slog.Warn("restore forwarding", "sysctl", k, "err", err)
					}
				}
				r.fwdSaved = nil
				return nil
			}
			if r.fwdSaved == nil {
				r.fwdSaved = map[string]string{}
				for _, k := range fwdKeys {
					if v, err := readSysctl(k); err == nil {
						r.fwdSaved[k] = v
					}
				}
			}
			for _, k := range fwdKeys {
				if err := writeSysctl(k, "1"); err != nil {
					slog.Warn("set forwarding", "sysctl", k, "err", err)
				}
			}
			return nil
		}})

	// whether sockets outside VRFs get what arrives in a VRF (l3mdev.go); before
	// everything that listens
	same(&unit{name: "l3mdev-accept", class: classResource,
		spec: func(c *Config) any { return l3mdevNeeds(c) },
		start: func(c *Config) error {
			if r.l3mdevSaved == nil {
				r.l3mdevSaved = map[string]string{}
			}
			l3mdevApply(l3mdevNeeds(c), r.l3mdevSaved, readSysctl, writeSysctl)
			return nil
		}})

	// VPP forwards for its ports, which Linux sees as TAP mirrors: it starts
	// before everything that configures interfaces, and a restart of it (any
	// change to "dataplane vpp") rebuilds the mirrors, so those units follow it.
	// Port tables, addresses and MTUs are set in VPP live by "interfaces" and
	// "mtu" (syncVPPIfaces).
	add(&unit{name: "vpp", class: classProtocol,
		spec: func(c *Config) any {
			if c.VPP == nil {
				return nil
			}
			return struct {
				V *VPPConfig
				P []string
			}{c.VPP, vppPlugins(c)}
		},
		start: r.startVPPUnit})

	loopbacks := &unit{name: "loopbacks", class: classResource,
		spec: func(c *Config) any {
			names := []string{}
			for _, ic := range c.Interfaces {
				if loopbackRE.MatchString(ic.Name) {
					names = append(names, ic.Name)
				}
			}
			return struct{ N []string }{names}
		},
		start: func(c *Config) error {
			stop, err := startLoopbacks(c.Interfaces, execRunner)
			if err != nil {
				return fmt.Errorf("loopback: %w", err)
			}
			r.onStop("loopbacks", stop)
			return nil
		},
		update: func(_, c *Config) error {
			if err := syncLoopbacks(c.Interfaces, execRunner); err != nil {
				return fmt.Errorf("loopback: %w", err)
			}
			return nil
		}}
	add(loopbacks)

	// interface pw-etherN: the veth pairs exist before their addresses are set
	add(&unit{name: "pw-ether", class: classResource,
		spec: func(c *Config) any { return struct{ N []string }{pwEtherNames(c.Interfaces)} },
		start: func(c *Config) error {
			stop, err := startPWEthers(c.Interfaces, execRunner)
			if err != nil {
				return fmt.Errorf("pw-ether: %w", err)
			}
			r.onStop("pw-ether", stop)
			return nil
		},
		update: func(_, c *Config) error {
			if err := syncPWEthers(c.Interfaces, execRunner); err != nil {
				return fmt.Errorf("pw-ether: %w", err)
			}
			return nil
		}})

	var vrfDevices []string
	for _, name := range vrfNames {
		uname := "vrf-device " + name
		vrfDevices = append(vrfDevices, uname)
		add(&unit{name: uname, class: classResource,
			spec: func(c *Config) any {
				i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
				if i < 0 {
					return nil
				}
				return struct{ Table uint32 }{c.VRFs[i].tableID()}
			},
			start: func(c *Config) error {
				i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
				dp, err := r.vrfDP()
				if err != nil {
					return err
				}
				table := c.VRFs[i].tableID()
				idx, err := dp.EnsureVRF(name, table)
				if err != nil {
					return err
				}
				r.st.vrfIdx[name] = idx
				r.onStop(uname, func() {
					// a graceful BGP restart keeps the VRF's table (bgp_grrestart.go): deleting the
					// device detaches its ports, and the kernel flushes their routes
					if !grExiting.Load() && !ipsecHeld(name) { // or a protected tunnel in it (ipsec_run.go)
						_ = dp.DeleteVRF(name)
						r.forgetVRFZone(table)
					}
					delete(r.st.vrfIdx, name)
				})
				return nil
			}})
	}

	tunnels := []string{"loopbacks", "pw-ether"} // and the other links made here
	for _, name := range greNames {
		uname := "gre " + name
		tunnels = append(tunnels, uname)
		find := func(c *Config) *InterfaceConf {
			i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name && ic.GRE != nil })
			if i < 0 {
				return nil
			}
			return &c.Interfaces[i]
		}
		// only the VRFs this tunnel uses, in either configuration: removing or
		// renumbering another VRF must not restart it
		deps := []string{"vpp"}
		for _, c := range []*Config{old, target} {
			if c == nil {
				continue
			}
			if ic := find(c); ic != nil {
				for _, v := range []string{ic.VRF, ic.GRE.VRF} {
					if d := "vrf-device " + v; v != "" && slices.Contains(vrfDevices, d) && !slices.Contains(deps, d) {
						deps = append(deps, d)
					}
				}
			}
		}
		add(&unit{name: uname, class: classResource, deps: deps,
			spec: func(c *Config) any {
				ic := find(c)
				if ic == nil {
					return nil
				}
				if ic.GRE.access() { // v6access.go: the runner follows the rest of the configuration
					return ic.GRE.accessSpec(c)
				}
				if isIPsecMode(ic.GRE.Mode) { // ipsec_run.go: the ipsec unit does the rest
					return struct {
						IfID uint32
						FVRF string
					}{ipsecIfIDs(c)[name], ic.GRE.VRF}
				}
				if c.VPP != nil && vppTunnelModes(c)[name] == "" {
					// VPP carries it: what it gets, MTU included
					return struct{ VPP *vppTunnel }{vppGRETunnel(c, *ic, c.vrfTable)}
				}
				g := ic.GRE.unitSpec() // ipsec_gre.go
				if g.MTU == 0 {
					g.MTU = ic.MTU
				}
				// "tunnel source <interface>": the tunnel follows that interface's address
				if source, err := g.resolveSource(c.Interfaces); err == nil {
					g.Source = source
				}
				return struct {
					G   GREConfig
					Dev string // a VXLAN group's underlay device (tunnel_l2.go)
				}{g, vxlanMcastDev(c, &g)}
			},
			start: func(c *Config) error {
				ic := find(c)
				if ic.GRE.access() {
					return r.startAccess(uname, name, *ic.GRE)
				}
				if isIPsecMode(ic.GRE.Mode) {
					return r.startIPsecLink(uname, c, ic)
				}
				if c.VPP != nil && vppTunnelModes(c)[name] == "" {
					t := vppGRETunnel(c, *ic, c.vrfTable)
					if err := r.vppdp.setTunnel(name, t); err != nil {
						_ = r.vppdp.setTunnel(name, nil)
						return fmt.Errorf("GRE: %w", err)
					}
					r.onStop(uname, func() { _ = r.vppdp.setTunnel(name, nil) })
					return nil
				}
				g := *ic.GRE
				if g.MTU == 0 {
					g.MTU = ic.MTU
				}
				if err := g.prepare(c); err != nil { // tunnels area, wave B (tunnel_monitor.go)
					return fmt.Errorf("GRE: %w", err)
				}
				unshield, err := r.startGREProtection(c, *ic, &g) // ipsec_gre.go
				if err != nil {
					return fmt.Errorf("GRE: %w", err)
				}
				if err := g.create(name, execRunner); err != nil {
					_ = greLink(execRunner, "delete", "dev", name)
					unshield()
					return fmt.Errorf("GRE: %w", err)
				}
				r.onStop(uname, func() {
					defer unshield()
					if t := r.target; g.greProtected() && t != nil && slices.Contains(ipsecProtected(t), name) {
						r.ipsecGuard([]string{name}) // the device is about to be made again
					}
					if err := greLink(execRunner, "delete", "dev", name); err != nil {
						slog.Warn("GRE cleanup", "if", name, "err", err)
					}
				})
				r.startTunnelExtras(uname, name, *ic.GRE, g) // keepalive, host name, NHRP
				return nil
			}})
	}

	wireguardUnit := &unit{name: "wireguard", class: classResource, deps: []string{"vpp"},
		spec: func(c *Config) any {
			type wg struct {
				Name  string
				MTU   int
				W     any
				Mode  string // "kernel", or "vpp SOURCE"
				Table uint32 // of the underlay VRF (wg_underlay.go)
			}
			var out []wg
			modes := vppTunnelModes(c)
			for _, ic := range c.Interfaces {
				if ic.WireGuard != nil {
					mode := "kernel"
					if m, ok := modes[ic.Name]; ok && m == "" {
						src, _ := vppWGSource(c, ic.WireGuard)
						mode = "vpp " + src.String()
					}
					out = append(out, wg{ic.Name, ic.MTU, ic.WireGuard, mode, c.vrfTable(ic.WireGuard.VRF)})
				}
			}
			return out
		}}
	wireguardUnit.start = func(c *Config) error {
		keys := keyStoreFor(r.cfgPath)
		modes := vppTunnelModes(c)
		inVPP := func(ic InterfaceConf) bool {
			m, ok := modes[ic.Name]
			return ic.WireGuard != nil && c.VPP != nil && ok && m == ""
		}
		// VPP's that are no longer VPP's go first, so that the kernel can take the name
		for _, n := range r.vppdp.tunnelNames("wireguard") {
			if !slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == n && inVPP(ic) }) {
				_ = r.vppdp.setTunnel(n, nil)
			}
		}
		// the kernel's: created or updated in place, and ones no longer configured
		// removed (those VPP now carries included)
		kernel := slices.DeleteFunc(slices.Clone(c.Interfaces), inVPP)
		stop, err := startWireGuard(kernel, keys, execRunner,
			func() (wgDataplane, error) { return newWGKernelAs(wgIfAlias) }, restarting.Load,
			c.vrfTable)
		if err != nil {
			return fmt.Errorf("WireGuard: %w", err)
		}
		for _, ic := range c.Interfaces {
			if !inVPP(ic) {
				continue
			}
			t, err := vppWGTunnel(c, ic, keys, c.vrfTable)
			if err != nil {
				slog.Warn("WireGuard interface left out", "if", ic.Name, "err", err)
				continue
			}
			if err := r.vppdp.setTunnel(ic.Name, t); err != nil {
				return fmt.Errorf("WireGuard: %w", err)
			}
		}
		delete(r.st.stops, "wireguard")
		r.onStop("wireguard", func() {
			stop()
			if !restarting.Load() {
				for _, n := range r.vppdp.tunnelNames("wireguard") {
					_ = r.vppdp.setTunnel(n, nil)
				}
			}
		})
		return nil
	}
	same(wireguardUnit)
	tunnels = append(tunnels, "wireguard")

	// WireGuard over a VRF (wg_underlay.go): the ip rules that send the marked packets
	// of WireGuard devices (plain and mesh) to their underlay VRF's table
	same(&unit{name: "wg-underlay", class: classResource,
		spec: func(c *Config) any {
			var tables []uint32
			for _, v := range wgUnderlayVRFs(c) {
				tables = append(tables, c.vrfTable(v))
			}
			if len(tables) == 0 {
				return nil
			}
			return tables
		},
		start: func(c *Config) error {
			var tables []uint32
			for _, v := range wgUnderlayVRFs(c) {
				tables = append(tables, c.vrfTable(v))
			}
			delete(r.st.stops, "wg-underlay")
			r.onStop("wg-underlay", func() {
				if !restarting.Load() { // devices outlive a restart, and so do their rules
					_ = syncWGUnderlay(nil, runIP)
				}
			})
			return syncWGUnderlay(tables, runIP)
		}})

	// parser views, privilege levels of commands and enable secrets (roles.go)
	roles := &unit{name: "roles", class: classUpdate, spec: rolesSpec,
		start: func(c *Config) error { roleRT.Store(compileRoles(c)); telemetryLogins.Add(1); return nil },
		stop:  func() { roleRT.Store(nil) }}
	roles.update = func(_, c *Config) error { return roles.start(c) }
	add(roles)
	// AAA area: the engine the web UI, the CLI sessions and port access control ask
	// (aaa_session.go). It opens nothing itself; port access control needs its lists when
	// it takes the sessions of the previous run over.
	aaaUnit := &unit{name: "aaa", class: classUpdate, spec: aaaSpec,
		start: func(c *Config) error { aaaRT.configure(c); return nil },
		stop:  func() { aaaRT.configure(nil) }}
	aaaUnit.update = func(_, c *Config) error { return aaaUnit.start(c) }
	add(aaaUnit)

	add(r.dot1xUnit())      // before the ports join the switch (dot1x_unit.go)
	add(r.macsecUnit())     // likewise (macsec.go)
	add(r.subscriberUnit()) // likewise (subscriber_show.go)

	same(&unit{name: "layer2", class: classResource, deps: append([]string{"vpp"}, l2TunnelUnits(old, target)...), // after the tunnels that are bridge ports (tunnel_l2.go)
		spec: func(c *Config) any {
			ics := slices.Clone(c.Interfaces)
			for i := range ics {
				ics[i].Description, ics[i].MacroDescription = "", ""
			}
			return struct {
				L2    *L2Config
				Ifacs []InterfaceConf
				Rings map[string]bool // ports of ring protection (erps_run.go)
			}{c.L2, ics, c.ERPS.ports()}
		},
		drift: r.l2Drift,
		start: r.startL2}) // l2_keeper.go

	// the bridges of VNIs the router has an address in, which the EVPN unit fills later
	same(&unit{name: "evpn-svi", class: classResource, deps: []string{"layer2", "vpp"},
		spec: func(c *Config) any { return struct{ S []sviWant }{wantSVIs(c)} },
		start: func(c *Config) error {
			if runtime.GOOS != "linux" {
				return nil
			}
			_, err := r.ensureSVIs(c)
			return r.optional("evpn-svi", err)
		}})

	same(&unit{name: "interfaces", class: classResource, resync: true, deps: append(append(slices.Clone(vrfDevices), tunnels...), "vpp", "evpn-svi"),
		spec:  func(c *Config) any { return struct{ I map[string]appliedIface }{r.wantIfaces(c)} },
		drift: r.ifaceDrift,
		start: r.applyIfaces})

	same(&unit{name: "mtu", class: classResource, resync: true, deps: append(slices.Clone(tunnels), "vpp"),
		// with VPP, also the ports' modes: a change elsewhere (NAT, zones, DHCP, QoS...)
		// that moves a port between VPP and the kernel must reach VPP live
		// (syncVPPIfaces), as it does at startup
		spec: func(c *Config) any {
			return struct {
				M map[string]int
				S map[string]bool
				P map[string]string
				N []string // ports that take IPv4 without an address (bgp_unnum.go)
				B map[string]uint32
				R []string
			}{c.kernelMTUs(), c.selfManaged(), vppPortModes(c), c.vppInterfaceNeighbors(), vppL2Access(c), vppL2Mirrors(c)}
		},
		start: func(c *Config) error {
			if runtime.GOOS != "linux" {
				return nil
			}
			r.stopUnit("mtu")
			mtus, own := c.kernelMTUs(), c.selfManaged()
			kernelMTU.adoptMACsec(c)
			kernelMTU.apply(mtus, own)
			r.syncVPPIfaces(c)
			if len(mtus) > 0 {
				r.launch("mtu", "mtu", func(ctx context.Context) error { kernelMTU.watch(ctx, mtus, own); return nil })
			}
			return nil
		}})

	add(r.ipsecGuardUnit()) // before a protected tunnel is shut (ipsec_run.go)

	// interfaces area: administrative state, MAC addresses, link speed and duplex after
	// everything that creates or brings up devices; proxy ARP/ND and static neighbors
	// once the addresses are set (iface_links.go, iface_neigh.go)
	same(&unit{name: "links", class: classResource, resync: true,
		deps: append(slices.Clone(tunnels), "layer2", "loopbacks", "pw-ether", "interfaces", "vpp"),
		// always running, so that removing the last setting is an update that restores
		// the devices, not a stop reported as disruptive
		spec: func(c *Config) any {
			return struct {
				L     map[string]linkWant
				Quiet map[string][]uint32 // the tables of shut interfaces' addresses
			}{wantLinks(c), quietLinks(c, c.vrfTable)}
		},
		start: r.startLinks})
	same(&unit{name: "neighbors", class: classResource, resync: true, deps: []string{"interfaces", "links", "vpp"},
		spec:  func(c *Config) any { return wantNeighbors(c) },
		start: r.startNeighbors})

	same(&unit{name: "link-monitor", class: classResource, // always on: counters, rates, link history (iface_stats.go)
		spec: func(*Config) any { return struct{}{} },
		start: func(*Config) error {
			if r.st.stops["link-monitor"] == nil {
				r.launch("link-monitor", "link-monitor", func(ctx context.Context) error {
					runIfStats(ctx, r.allInterfaceViews, r.linkChanged)
					return nil
				})
			}
			return nil
		}})

	// ---- routing

	add(r.slaKeyUnit())
	add(r.trackUnit()) // before what follows a track object (routing.go)

	// protocols area: the key chains OSPF reads per packet (keychain.go)
	keyChains := &unit{name: "key-chains", class: classUpdate, spec: func(c *Config) any { return c.KeyChains },
		start: func(c *Config) error { setKeyChains(c.KeyChains); return nil },
		stop:  func() { setKeyChains(nil) }}
	keyChains.update = func(_, c *Config) error { return keyChains.start(c) }
	add(keyChains)
	// LDP-IGP synchronization settings OSPF reads (ldp_igp_sync.go)
	ldpSync := &unit{name: "ldp-igp-sync", class: classUpdate, spec: ldpSyncSpec,
		start: func(c *Config) error { setLDPSyncConf(c.MPLS); return nil },
		stop:  func() { setLDPSyncConf(nil) }}
	ldpSync.update = func(_, c *Config) error { return ldpSync.start(c) }
	add(ldpSync)

	add(r.srv6Unit(vrfDevices)) // before BGP and IS-IS, which announce its SIDs (srv6.go)

	add(&unit{name: "static", class: classResource,
		spec: func(c *Config) any { return struct{ R []StaticRoute }{c.StaticRoutes} },
		start: func(c *Config) error {
			r.applyStatic(c)
			r.onStop("static", r.dropStatic)
			return nil
		},
		update: func(_, c *Config) error { r.applyStatic(c); return nil }})
	add(r.pbrUnit()) // policy routing (pbr.go)

	add(&unit{name: "bfd", class: classProtocol,
		// once it runs it stays: its clients hold on to it
		spec: func(c *Config) any {
			if !needBFD(c) && r.bfd == nil {
				return nil
			}
			return struct{ B *BFDConfig }{c.BFD}
		},
		start: func(c *Config) error {
			r.ensureBFD(c)
			return nil
		},
		update: func(_, c *Config) error { r.bfd.Reconfigure(c.BFD); return nil }})

	add(r.mplsKernelUnit()) // the kernel's label table, for LDP, BGP and the VRFs (mpls_bgp.go)
	add(r.bgpUnit())

	add(&unit{name: "evpn", class: classProtocol, deps: []string{"bgp", "vpp"},
		spec: func(c *Config) any {
			if !c.vxlanEVPN() || c.BGP == nil {
				return nil
			}
			return struct {
				E   evpnBase
				GW  []gwPlan
				S   uint64
				MH  mhPlan
				IRB irbPlan
				Mob mobilityPlan
				Mc  mcPlan
			}{evpnBaseOf(c), planGateways(c), c.EVPN.Site, planMH(c), planIRB(c), planMobility(c), planMcast(c)}
		},
		// the segments change in place (evpn_mh.go)
		restart: func(old, new *Config) string {
			if !jsonEqual(evpnBaseOf(old), evpnBaseOf(new)) {
				return "the VNIs or the VTEP changed"
			}
			return ""
		},
		update: func(_, c *Config) error {
			if r.evpn != nil {
				r.evpn.SetGateways(planGateways(c), c.EVPN.Site)
				pairGateways(r.evpn, r.evpnMPLS)
				r.evpn.SetMH(planMH(c))
				r.evpn.SetIRB(planIRB(c)) // gateways and hosts (evpn_irb.go)
				r.evpn.SetMobility(planMobility(c))
				r.evpn.SetMcast(planMcast(c))
				r.bgp.ReplayEVPN()
			}
			return nil
		},
		start: func(c *Config) error {
			var dp evpnDataplane
			var err error
			inVPP, why := vppEVPN(c)
			if inVPP {
				// VPP forwards the VNIs (vpp_evpn.go)
				dp = &vppEVPNDataplane{d: r.vppdp, mac: vppL2BVIMAC(c.routerID)}
			} else {
				if c.VPP != nil {
					slog.Info("evpn stays in the kernel", "proto", "evpn", "reason", why)
				}
				dp, err = newEVPNDataplane()
			}
			var e *EVPN
			if err == nil {
				cfg := *c.EVPN
				cfg.VNIs = c.evpnVNIs()
				e, err = newEVPN(&cfg, r.bgp, c.routerID, dp)
			}
			if err != nil {
				return r.optional("evpn", fmt.Errorf("evpn: %w", err))
			}
			e.mh.setPlan(planMH(c))
			e.irb.plan, e.irb.local = planIRB(c), r.st.hosts
			e.mobil = planMobility(c)
			e.mcast.plan, e.mcast.toRouter = planMcast(c), r.mcToPIM
			e.mh.watch = (&leaseWatch{r: r}).end
			e.mh.speaks, e.mh.starting = r.speaksVXLAN(c), routerStarting.Load()
			if e.far != nil { // it renews a lease of its own
				e.far.mh.watch = (&leaseWatch{r: r}).end
			}
			if !inVPP {
				// after a change from VPP the bridges are new
				if made, err := r.ensureSVIs(c); err != nil {
					slog.Warn("evpn", "err", err)
				} else if made {
					if err := r.applyIfaces(c); err != nil {
						slog.Warn("evpn: interfaces in VNIs", "err", err)
					}
				}
			}
			r.shareEVPN(e, r.evpnMPLS)
			e.SetGateways(planGateways(c), c.EVPN.Site)
			r.evpn = e
			pairGateways(e, r.evpnMPLS)
			r.onStop("evpn", func() {
				e.Withdraw(evpnKeep(inVPP, r.target))
				if !inVPP && evpnChangesDP(inVPP, r.target) {
					e.releaseBridges(c.EVPN.VNIs)
				}
				if next := r.target; next != nil && (!next.vxlanEVPN() || next.BGP == nil) {
					e.mh.releaseLinks()
				}
				r.evpn = nil
			})
			r.launch("evpn", "evpn", e.Run)
			r.bgp.ReplayEVPN()
			return nil
		}})

	// before everything that takes labels, so that the global block is free (sr_unit.go)
	add(r.srUnit())
	add(r.teUnit()) // te_unit.go
	add(r.evpnMPLSUnit())

	add(&unit{name: "mpls", class: classProtocol, deps: []string{"mpls-kernel"},
		spec: func(c *Config) any {
			if c.MPLS == nil {
				return nil
			}
			// not the forwarding backend: changing it must not restart LDP
			return struct {
				M  *MPLSConfig
				ID netip.Addr
			}{ldpRestartSpec(c.MPLS), c.routerID}
		},
		start: func(c *Config) error {
			stop, err := r.startMPLS(c)
			if err != nil {
				return err
			}
			r.onStop("mpls", func() { stop(); r.ldp = nil; r.sr.setLDP(nil); r.mrib.SetLabeler(nil); r.mrib.Relabel() })
			return nil
		}})

	// LDP session protection, changed in place on the running LDP (ldp_protect.go)
	ldpProt := &unit{name: "ldp-session-protection", class: classUpdate, deps: []string{"mpls"}, spec: ldpProtSpec,
		start: func(c *Config) error {
			if r.ldp != nil {
				r.ldp.setProtection(compileLDPProt(c))
			}
			return nil
		},
		stop: func() {
			if r.ldp != nil {
				r.ldp.setProtection(nil)
			}
		}}
	ldpProt.update = func(_, c *Config) error { return ldpProt.start(c) }
	add(ldpProt)

	// LDP label allocation filter, changed in place on the running LDP (ldp_label.go)
	ldpAlloc := &unit{name: "ldp-label-allocation", class: classUpdate, deps: []string{"mpls"}, spec: ldpAllocSpec,
		start: func(c *Config) error {
			if r.ldp != nil {
				r.ldp.setAllocation(compileLDPAlloc(c))
			}
			return nil
		},
		stop: func() {
			if r.ldp != nil {
				r.ldp.setAllocation(nil)
			}
		}}
	ldpAlloc.update = func(_, c *Config) error { return ldpAlloc.start(c) }
	add(ldpAlloc)

	add(r.l2vpnXDPUnit())

	// L2VPN: pseudowires and VPLS over the MPLS core, and L2TPv3 pseudowires over IP,
	// which need neither MPLS nor LDP. Restarted with LDP or BGP, updated in place
	// otherwise.
	add(&unit{name: "l2vpn", class: classProtocol, deps: []string{"mpls", "bgp", "pw-ether"},
		spec: func(c *Config) any {
			if c.L2VPN == nil || c.MPLS == nil && !c.L2VPN.usesL2TP() && !c.vniBridges() || c.evpnBridgesOnly() {
				return nil
			}
			return l2vpnSpecOf(c)
		},
		start: func(c *Config) error {
			if r.ldp == nil && c.L2VPN.usesMPLS() {
				return r.optional("l2vpn", fmt.Errorf("l2vpn: LDP is not running"))
			}
			dp, err := r.l2share.open()
			if err != nil {
				return r.optional("l2vpn", fmt.Errorf("l2vpn dataplane: %w", err))
			}
			l := newL2VPN(c, r.ldp, r.bgp, r.mrib, dp, slog.Default().With("proto", "l2vpn"))
			l.gates = r.gates
			l.gates.attach(l.Kick)
			r.l2vpn = l
			r.onStop("l2vpn", func() {
				if l.bgp != nil {
					l.bgp.mu.Lock()
					l.bgp.onVPLS = nil
					l.bgp.mu.Unlock()
				}
				l.Stop()
				r.l2vpn = nil
			})
			if r.bgp != nil {
				r.bgp.mu.Lock()
				r.bgp.onVPLS = l.onVPLS
				for n, d := range r.bgp.dests {
					if n.Fam == famVPLS && d.best != nil {
						l.onVPLS(n, d.best)
					}
				}
				r.bgp.mu.Unlock()
			}
			r.launch("l2vpn", "l2vpn", l.Run)
			return nil
		},
		update: func(_, c *Config) error {
			if l := r.l2vpn; l != nil {
				l.configure(c)
			}
			return nil
		}})

	// The MPLS forwarding backend: attaches the eBPF fast path and fills its maps
	// from the label table. Updated in place; LDP and the VRFs never restart for it.
	add(&unit{name: "mpls-forwarding", class: classResource, deps: []string{"vpp"},
		spec: func(c *Config) any {
			if c.MPLS == nil {
				return nil
			}
			p := planMPLSAccel(c)
			if p == nil {
				return nil
			}
			return struct {
				Backend string
				Plan    *mplsAccelPlan
			}{c.MPLS.backend(), p}
		},
		start: func(c *Config) error {
			r.mfwd.configure(c.MPLS.backend(), planMPLSAccel(c))
			r.onStop("mpls-forwarding", func() { r.mfwd.configure(mplsBackendLinux, nil) })
			return nil
		},
		restart: func(_, _ *Config) string { return "" },
		update: func(_, c *Config) error {
			r.mfwd.configure(c.MPLS.backend(), planMPLSAccel(c))
			return nil
		}})

	add(&unit{name: "vrfs", class: classProtocol, deps: []string{"bgp"},
		spec: func(c *Config) any {
			if len(c.VRFs) == 0 {
				return nil
			}
			var vtep string
			if c.EVPN != nil {
				vtep = c.EVPN.VTEP
			}
			return struct{ VTEP string }{vtep}
		},
		start: r.startVRFs})

	var vrfUnits []string
	for _, name := range vrfNames {
		u := r.vrfUnit(name)
		u.deps = []string{"bgp", "vrfs", "vrf-device " + name}
		vrfUnits = append(vrfUnits, u.name)
		add(u)
	}
	add(r.vrfLeakUnit(vrfUnits)) // routing: local leaking between VRFs (vrfleak.go)
	add(r.vrfOwnUnit(vrfUnits))  // routing: the router's own addresses in other VRFs (vrf_own.go)

	add(r.meshUnit())
	add(r.relayUnit())
	add(r.ospfUnit())
	add(r.ospf6Unit("ospf6", &r.ospf6, false))
	add(r.ospf6Unit(ospf6IPv4, &r.ospf6v4, true)) // OSPFv3's IPv4 address family
	add(r.isisUnit())
	add(r.babelUnit(""))                                            // babel_config.go
	add(r.linkStateUnit())                                          // their databases as BGP routes (bgp_ls.go)
	for _, u := range append(r.ripUnits(""), r.eigrpUnits("")...) { // rip_config.go, eigrp_config.go
		add(u)
	}
	for _, name := range vrfNames { // IGP instances in VRFs (igp_vrf.go)
		for _, u := range append(slices.Concat(r.vrfIGPUnits(name), r.ripUnits(name), r.eigrpUnits(name)), r.babelUnit(name)) {
			add(u)
		}
	}

	for _, u := range r.pimUnits(append([]string{""}, vrfNames...)) { // multicast (pim_unit.go)
		add(u)
	}
	add(r.mvpnUnit(vrfUnits)) // multicast VPNs (mvpn_unit.go)

	// ---- services

	// firewall area: address lists from URLs; before the firewall, which uses the saved
	// copies (addrlist.go)
	add(r.addrListUnit())
	// firewall area: DNS names in network object groups (fw_fqdn.go)
	add(&unit{name: "fqdn-groups", class: classResource, spec: fqdnSpec, start: r.startFQDN,
		update: func(_, c *Config) error { return updateFQDN(c) }})

	same(&unit{name: "firewall", class: classResource,
		spec: firewallSpec,
		start: func(c *Config) error {
			if err := syncFirewall(c); err != nil {
				return fmt.Errorf("firewall: %w", err)
			}
			if c.Firewall != nil {
				slog.Info("firewall applied", "rules", len(c.Firewall.Rules), "source_nat", len(c.Firewall.SourceNAT),
					"port_forwards", len(c.Firewall.PortForwards))
			}
			return nil
		}})

	// NAT area: logs statements whose answers have no way back (nat_check.go)
	add(&unit{name: "nat-check", class: classResource, spec: natCheckSpec, start: r.startNATCheck})

	// NAT area: carrier-grade NAT (cgnat_run.go); after the firewall, whose NAT table has
	// the zones and marks of VRFs
	add(r.cgnUnit())

	// NAT area: checksum-neutral NPTv6 (npt.go), eBPF on the nat66 outside interfaces
	add(&unit{name: "nptv6", class: classResource, spec: nptUnitSpec,
		start:  func(c *Config) error { return nptSync(nptUnitSpec(c).(nptSpec)) },
		update: func(_, c *Config) error { return nptSync(nptUnitSpec(c).(nptSpec)) },
		stop: func() {
			if err := nptSync(nptSpec{}); err != nil {
				slog.Warn("nptv6 stop", "err", err)
			}
		}})

	// NAT area: ip nat outside source (nat_outside.go), eBPF on the outside interfaces
	add(&unit{name: "nat-outside", class: classResource, spec: natOutUnitSpec,
		start:  func(c *Config) error { return natOut.sync(natOutUnitSpec(c).(natOutSpec)) },
		update: func(_, c *Config) error { return natOut.sync(natOutUnitSpec(c).(natOutSpec)) },
		stop: func() {
			if err := natOut.sync(natOutSpec{}); err != nil {
				slog.Warn("nat outside stop", "err", err)
			}
		}})

	// tunnels area: TCP MSS clamping (tcp_mss.go); always present, so that a table an
	// earlier process left is removed
	same(&unit{name: "tcp-mss", class: classResource,
		spec:  func(c *Config) any { return struct{ Script string }{tcpMSSScript(c)} },
		start: r.startTCPMSS})

	// QoS area (qos_unit.go): always present, so that queues and the table an
	// earlier process left are removed
	same(&unit{name: "qos", class: classResource,
		spec: func(c *Config) any {
			s, err := qosNftScript(c)
			e := ""
			if err != nil {
				e = err.Error()
			}
			return struct {
				Q      *QoSConfig
				Script string
				Err    string
				VLAN   map[string]*qosVLANMap // follows the interfaces' VLANs too
			}{c.QoS, s, e, qosVLANMaps(c)}
		},
		start: r.startQoS})

	// connection tracking settings (ct_config.go): always present, so that removing
	// them puts back what the kernel had
	same(&unit{name: "conntrack", class: classResource,
		spec: func(c *Config) any {
			return struct {
				C *ConntrackConfig
				S map[string]string // SYN proxy (fw_synproxy.go)
			}{c.Conntrack, synproxySysctls(c)}
		},
		start: func(c *Config) error { ctApplyExtra(c.Conntrack, synproxySysctls(c)); return nil }})

	// services: ip forward-protocol udp with the helper addresses (udp_forward.go)
	add(&unit{name: "udp-forward", class: classResource, deps: vrfUnits,
		spec: func(c *Config) any { return planUDPForward(c) },
		start: func(c *Config) error {
			p := planUDPForward(c)
			if p == nil {
				return nil
			}
			f := newUDPForwarder(p)
			r.udpFwd.Store(f)
			r.onStop("udp-forward", func() { r.udpFwd.Store(nil) })
			r.launch("udp-forward", "udp-forward", f.Run)
			return nil
		}})

	// kernel parameters (sysctl.go): always present, so that removing one puts
	// back the value it replaced; after the interfaces, whose parameters it may set
	same(&unit{name: "sysctl", class: classResource,
		spec:  func(c *Config) any { return struct{ S []SysctlSetting }{c.Sysctls} },
		start: func(c *Config) error { sysctlUseAPI(c.API); sysctlApply(c.Sysctls); return nil }})

	r.serviceUnits(add, old, target, vrfUnits)
	return list
}

// firewallSpec is the ruleset itself: whatever changes it, loads it again, atomically.
func firewallSpec(c *Config) any {
	s := struct {
		On     bool
		Script string
		Err    string
		QoS    any // what service policies keep from the flowtable (qos_offload.go)
		NAT    any
		NBAR   any               // what recognition keeps from the flowtable (nbar_config.go)
		UTD    map[string]string // and intrusion detection (utd_config.go)
	}{On: c.Firewall != nil}
	if c.Firewall != nil {
		var err error
		if s.Script, err = compileRouterFirewall(c); err != nil {
			s.Err = err.Error()
		}
		s.NAT = c.Firewall
		if a := c.Firewall.Acceleration; a != nil && a.Flowtable {
			s.QoS = qosNoOffload(c)
		}
		if nbarActive(c) {
			s.NBAR = nbarNoOffload(c)
		}
		s.UTD = utdNoOffload(c)
	}
	return s
}

func (r *Router) serviceUnits(add func(*unit) *unit, old, target *Config, vrfUnits []string) {
	// DHCP area: prefix delegation routes go into the pools' VRFs, and pools change in
	// place (dhcp6_server.go, dhcp6_pd.go)
	add(&unit{name: "dhcp6", class: classResource, deps: vrfUnits,
		spec: func(c *Config) any {
			if c.DHCP6 == nil {
				return nil
			}
			return struct {
				D    *DHCP6Config
				Keys []string
			}{c.DHCP6, dhcp6SocketKeys(c)}
		},
		start: func(c *Config) error {
			s, err := startDH6(c.DHCP6, dh6Env{vrfOf: c.interfaceVRF, route: r.dhcp6PDRoute, prev: r.st.prevDH6})
			if err != nil {
				return r.optional("dhcp6", fmt.Errorf("dhcp6: %w", err))
			}
			r.st.prevDH6 = nil
			r.setService(func() { r.dhcp6 = s })
			r.onStop("dhcp6", func() { r.setService(func() { r.dhcp6 = nil }); r.st.prevDH6 = s.close() })
			r.replayPD()
			return nil
		},
		restart: dhcp6RestartReason,
		update: func(_, c *Config) error {
			r.svcMu.Lock()
			s := r.dhcp6
			r.svcMu.Unlock()
			if s != nil {
				s.reconfigure(c.DHCP6, c.interfaceVRF)
				r.replayPD()
			}
			return nil
		}})

	add(&unit{name: "dhcp", class: classResource,
		spec: func(c *Config) any {
			if c.DHCP == nil {
				return nil
			}
			return struct {
				D     *DHCPConfig
				DNS   bool
				NoDNS []string
				Addrs map[string][]string
				VRFs  map[string]string
			}{c.DHCP, c.DNS != nil, dhcpNoRouterDNS(c), dhcpServedAddrs(c), dhcpVRFs(c)}
		},
		start: func(c *Config) error {
			d, err := newDHCPServer(c.DHCP, dhcpEnvFrom(c))
			if err != nil {
				return r.optional("dhcp", err)
			}
			d.adopt(r.st.prevDHCP)
			r.setService(func() { r.dhcp = d })
			r.onStop("dhcp", func() { r.st.prevDHCP = d; r.setService(func() { r.dhcp = nil }) })
			r.launch("dhcp", "dhcp", d.Run)
			return nil
		},
		// DHCP area: ranges, options and reservations change in place (dhcp_server.go)
		restart: dhcpRestartReason,
		update: func(_, c *Config) error {
			d := r.dhcpServer()
			if d == nil {
				return nil
			}
			n, err := newDHCPServer(c.DHCP, dhcpEnvFrom(c))
			if err != nil {
				return err
			}
			d.reconfigure(n)
			return nil
		}})

	// DHCP area: relay agents (ip helper-address, ipv6 dhcp relay destination)
	add(&unit{name: "dhcp-relay", class: classResource, deps: vrfUnits,
		spec: dhcpRelaySpec,
		start: func(c *Config) error {
			rl := newDHCPRelay(c.DHCPRelay, dhcpRemoteID(c), c.interfaceVRF)
			rl.route = r.pdRoute // routes to prefixes delegated through the agent (dhcp6_relay_pd.go)
			r.setService(func() { r.dhcpRelay = rl })
			r.onStop("dhcp-relay", func() { r.setService(func() { r.dhcpRelay = nil }) })
			r.launch("dhcp-relay", "dhcp-relay", rl.Run)
			return nil
		}})

	// PPPoE server: "username X password" in the secrets files pppd reads (pppoe_server.go)
	pppUsers := add(&unit{name: "ppp-users", class: classUpdate,
		spec: func(c *Config) any { return c.PPPUsers },
		start: func(c *Config) error {
			if err := writePPPSecrets(c.PPPUsers); err != nil {
				return r.optional("ppp-users", err)
			}
			r.onStop("ppp-users", func() {
				if err := writePPPSecrets(nil); err != nil {
					slog.Warn("PPP users not removed from the secrets files", "err", err)
				}
			})
			return nil
		}})
	pppUsers.update = func(_, c *Config) error { return writePPPSecrets(c.PPPUsers) }

	add(r.pppAAAUnit()) // method lists for PPP users (ppp_aaa_unit.go)

	seen := map[string]bool{}
	for _, c := range []*Config{old, target} {
		if c == nil {
			continue
		}
		for _, p := range c.PPPoE {
			name := p.Interface
			if seen[name] {
				continue
			}
			seen[name] = true
			uname := "pppoe " + name
			find := func(c *Config) *PPPoEConfig {
				entries, err := c.pppSessions()
				if err != nil {
					return nil
				}
				i := slices.IndexFunc(entries, func(e PPPoEConfig) bool { return e.Interface == name })
				if i < 0 {
					return nil
				}
				return &entries[i]
			}
			add(&unit{name: uname, class: classResource, deps: pppoeUnitDeps(name, old, target),
				spec: func(c *Config) any {
					p := find(c)
					if p == nil {
						return nil
					}
					p.PPPLists = PPPLists{} // other lists end no session (ppp_aaa_run.go)
					// the session MTU is derived from "mtu" lines and not part of the JSON
					return struct {
						P     *PPPoEConfig
						MTU   int
						Addrs []netip.Addr // the pool's addresses (pppoe_server.go)
						AAA   bool         `json:",omitempty"`
					}{p, p.MTU, p.poolAddrs, p.aaa}
				},
				start: func(c *Config) error {
					p := *find(c)
					p.pppdDefault = c.InstallRoutes != nil && !*c.InstallRoutes
					unrelay := func() {}
					if p.VPDNGroup != "" {
						var err error
						if p.relay, unrelay, err = r.startVPDNRelay(p); err != nil { // vpdn_run.go
							return r.optional("pppoe", err)
						}
					}
					closeLine := func() {}
					if p.aaa {
						line, err := r.openPPPLine(p.Interface)
						if err != nil {
							return r.optional("pppoe", err)
						}
						p.line, closeLine = line, line.close
					}
					workers, stop, err := startPPPoE(r.ctx, []PPPoEConfig{p})
					if err != nil {
						unrelay()
						closeLine()
						return r.optional("pppoe", err)
					}
					r.setService(func() { r.st.pppoe[name] = workers; r.collectPPPoE() })
					withdraw := r.followPPPDefault(p) // pppoe_route.go
					r.onStop(uname, func() {
						withdraw()
						stop()
						unrelay()
						closeLine()
						r.setService(func() { delete(r.st.pppoe, name); r.collectPPPoE() })
					})
					return nil
				}})
		}
	}

	add(&unit{name: "lldp", class: classResource,
		spec: func(c *Config) any {
			if c.L2 == nil || c.L2.LLDP == nil {
				return nil
			}
			desc := map[string]string{}
			for _, ic := range c.Interfaces {
				if ic.Description != "" {
					desc[ic.Name] = ic.Description
				}
			}
			// the devices behind the VRFs are not ports
			return struct {
				L     *LLDPConfig
				Skip  []string
				Ports []L2Port
				Host  string
				Desc  map[string]string
			}{c.L2.LLDP, slices.Sorted(maps.Keys(c.internalDevices())), c.L2.Ports, c.Hostname, desc}
		},
		start: func(c *Config) error {
			l := newLLDP(c)
			r.lldp = l
			r.onStop("lldp", func() { r.lldp = nil })
			r.launch("lldp", "lldp", l.Run)
			return nil
		},
		restart: func(old, new *Config) string {
			if *old.L2.LLDP != *new.L2.LLDP || !maps.Equal(old.internalDevices(), new.internalDevices()) {
				return "LLDP timers or devices changed"
			}
			return ""
		},
		// names and port settings are advertised: take them up without saying goodbye
		update: func(_, c *Config) error { r.lldp.setConfig(c); return nil }})

	add(vrfGroupUnit()) // warnings only (bgp_vrfgroup.go)
	add(r.svcVRFUnit()) // before the services it guards (svc_vrf.go)
	add(r.slaResponderUnit())
	add(r.twampUnit())   // TWAMP server and reflector (twamp_unit.go)
	add(r.ptpUnit())     // PTP (ptp_unit.go)
	add(r.lispUnit())    // router lisp (lisp_run.go)
	add(r.portMapUnit()) // NAT: after the firewall, whose sets it fills (portmap_run.go)

	add(&unit{name: "tftp-server", class: classResource,
		spec: func(c *Config) any {
			if c.TFTPServer == nil || len(c.TFTPServer.Files) == 0 {
				return nil
			}
			return struct {
				T    *TFTPServerConfig
				ACLs any
			}{c.TFTPServer, tftpACLs(c)}
		},
		start: func(c *Config) error {
			s := newTFTPServer(c, tftpListen)
			r.tftp.Store(s)
			r.onStop("tftp-server", func() { r.tftp.Store(nil) })
			r.launch("tftp-server", "tftp-server", s.Run)
			return nil
		},
		update: func(_, c *Config) error { // files, access lists and VRFs change under running transfers
			if s := r.tftp.Load(); s != nil {
				s.reconfigure(c)
			}
			return nil
		}})

	add(&unit{name: "spanning-tree", class: classProtocol,
		spec: func(c *Config) any {
			l := c.L2
			if !l.engineSTP() {
				return nil
			}
			return stpSpec(c)
		},
		restart: func(old, new *Config) string {
			if old.L2.STP.Mode != new.L2.STP.Mode {
				return "spanning-tree mode changed"
			}
			return ""
		},
		update: func(_, c *Config) error { // priorities, timers, ports, VLANs and the region
			if r.rstp != nil {
				r.rstp.reconfigure(r.ctx, c)
			}
			return nil
		},
		start: func(c *Config) error {
			h := newRealRSTPHost(switchBridge)
			if h == nil {
				return nil
			}
			s := newRSTP(c, h)
			r.rstp = s
			errDisabled.onRecover(errBPDU, s.Recover)
			r.onStop("spanning-tree", func() { r.rstp = nil; releaseBPDUGuard(nil) })
			r.launch("spanning-tree", "spanning-tree", s.Run)
			return nil
		}})

	ssh := &unit{name: "ssh", class: classResource, // follows its VRF devices by itself (startSSH)
		spec: func(c *Config) any {
			if s := sshWithBanner(c); s != nil {
				return struct {
					S      *SSHConfig
					Banner bool
					NC     int
				}{s, s.LoginBanner, s.Netconf}
			}
			return struct{ S *SSHConfig }{nil}
		},
		start: func(c *Config) error {
			setSSHPrivileges(c.SSH) // system area: read-only CLI users (mgmt.go)
			r.startSSH(sshWithBanner(c))
			return nil
		}}
	ssh.update = func(_, c *Config) error { r.stopUnit("ssh"); return ssh.start(c) }
	add(ssh)

	add(&unit{name: "mdns", class: classResource, deps: append([]string{"bgp"}, vrfUnits...),
		spec: mdnsSpec,
		start: func(c *Config) error {
			md := newMDNS(c)
			if md == nil {
				return nil
			}
			if r.bgp != nil {
				md.attach(r.bgp)
			}
			for _, v := range r.vrfs.list() {
				if v.bgp != nil {
					md.attach(v.bgp)
				}
			}
			r.onStop("mdns", md.detach)
			r.launch("mdns", "mdns", md.run)
			return nil
		}})

	// DNS blocklists from URLs; before the forwarder, which starts with the saved copies
	// (dns_block.go)
	add(r.blocklistUnit())
	// DNS forwarder and dynamic DNS client (dns_unit.go)
	add(&unit{name: "dns", class: classResource, deps: append(dnsVRFDeps(old), dnsVRFDeps(target)...), resync: true,
		spec:   dnsSpec,
		start:  r.startDNS,
		update: r.updateDNS})
	add(&unit{name: "ddns", class: classResource,
		spec:   ddnsSpec,
		start:  r.startDDNS,
		update: r.updateDDNS})

	add(&unit{name: "ra", class: classResource, deps: []string{"dhcp6"},
		spec: func(c *Config) any {
			if c.RA == nil {
				return nil
			}
			return struct {
				R   *RAConfig
				DNS []string
			}{c.RA, dnsRDNSSInterfaces(c)}
		},
		start: func(c *Config) error {
			ra := *c.RA // copy: the running config must not show derived settings
			ra.Interfaces = slices.Clone(c.RA.Interfaces)
			for i, iface := range ra.Interfaces {
				if r.dhcp6 != nil && r.dhcp6.servesAddresses(iface.Name) {
					ra.Interfaces[i].Managed = true
				}
				if len(iface.RDNSS) == 0 && slices.Contains(dnsRDNSSInterfaces(c), iface.Name) {
					ra.Interfaces[i].RDNSSSelf = true
				}
			}
			d, err := newRADaemon(&ra)
			if err != nil {
				return r.optional("ra", err)
			}
			r.setService(func() { r.ra = d })
			r.setRAIfaces(&ra)
			r.onStop("ra", func() { r.setRAIfaces(nil); r.setService(func() { r.ra = nil }) })
			r.launch("ra", "ra", d.Run)
			r.replayPD()
			return nil
		}})

	wanVRF := func(c *Config) []string {
		if c == nil || c.WAN == nil {
			return nil
		}
		return []string{"vrf " + c.wanVRF()}
	}
	add(&unit{name: "wan", class: classResource, deps: append(wanVRF(old), wanVRF(target)...),
		spec: func(c *Config) any {
			if c.WAN == nil {
				return nil
			}
			// reject-dns and the parent port come from the PPPoE settings
			return struct {
				W         *WANConfig
				VRF       string
				RejectDNS bool
				Parent    string
			}{c.WAN, c.wanVRF(), c.WAN.rejectDNS, c.WAN.pppParent}
		},
		start: func(c *Config) error {
			w := r.newRouterWAN(c)
			w.setAddr, w.delAddr = r.learned.replace, r.learned.remove
			w.onDNS = func([]netip.Addr) { r.refreshUpstreams() } // with the other WAN clients' (ha.go)
			w.noDefault.Store(mwanDHCP(c, c.WAN.Interface))       // multi-WAN installs the default route (ha.go)
			w.onPD = r.delegatedFrom(c.WAN.Interface, true)
			w.release = func() bool { return r.ctx.Err() == nil } // DHCP area: release when removed, not at shutdown
			w.follow(&r.access)                                   // v6access.go
			r.wan = w
			r.onStop("wan", func() {
				if w.cfg.Mode == "static" {
					w.mrib.Delete("static", netip.MustParsePrefix("0.0.0.0/0"))
				}
				w.mrib.Flush("dhcp")
				r.wan = nil
				r.forgetPD(w.cfg.Interface)
				r.learned.forgetIPv4(w.cfg.Interface)
			})
			r.launch("wan", "wan", w.Run)
			return nil
		}})

	// PKI: the trustpoints the web UI and syslog look up, expiry warnings (pki_api.go)
	pki := add(&unit{name: "pki", class: classUpdate,
		spec:  pkiSpec,
		start: r.startPKI})
	pki.update = func(_, c *Config) error { return r.startPKI(c) }
	add(r.ipsecUnit())              // IPsec: IKEv2 and the ESP SAs (ipsec_run.go)
	add(r.gkmUnit())                // GETVPN (gkm_run.go)
	add(r.vpdnUnit(vrfUnits))       // L2TP version 2 (vpdn_run.go)
	r.systemUnits(old, target, add) // system area: clock, NTP, logging, banners, resolver (system_unit.go)
	r.haUnits(old, target, add)     // multi-WAN and HA: further WAN clients, multi-wan, vrrp (ha.go)
	// monitoring: SNMP agent, flow export (mon_unit.go)
	r.monitoringUnits(old, target, add)
	add(r.eemUnit()) // monitoring: event manager applets (eem_unit.go)
	// layer 2: port security (portsec.go)
	add(r.portSecUnit())
	add(r.pvlanUnit())              // layer 2: private VLANs (pvlan.go)
	add(r.vpcUnit())                // layer 2: multichassis port-channels (mlag_run.go)
	add(r.errDisableUnit())         // layer 2: err-disabled ports (errdisable.go)
	add(r.stormUnit())              // layer 2: storm control (storm.go)
	add(r.erpsUnit())               // Ethernet ring protection, before spanning tree looks at the ports again (erps_run.go)
	add(r.linkOAMUnit())            // Ethernet OAM: 802.3ah (linkoam_run.go)
	add(r.cfmUnit())                // Ethernet OAM: connectivity fault management (cfm_run.go)
	add(r.snapUnit())               // layer 2: CDP and UDLD (snap.go)
	add(r.monitorUnit(old, target)) // layer 2: port mirroring (span.go)
	// layer 2: LAN guard (languard.go)
	add(r.lanGuardUnit())
	// AAA: RFC 5176 requests (dot1x_unit.go)
	add(r.dot1xRunUnit())
	add(r.subscriberRunUnit())
	add(r.dynAuthorUnit())
	add(r.supplicantUnit()) // the router logs in at its switch (dot1x_supp.go)
	// monitoring: sFlow agent (sflow_unit.go)
	add(r.sflowUnit(old, target))
	add(r.nbarUnit())     // monitoring: application recognition (nbar_unit.go)
	add(r.utdUnit())      // intrusion detection with Suricata (utd_unit.go)
	add(r.callHomeUnit()) // monitoring: alerts by webhook and e-mail (callhome_unit.go)
	add(r.historyUnit())  // monitoring: history graphs (history_unit.go)
	add(restconfUnit())   // management: RESTCONF, model-driven telemetry (telemetry_unit.go)
	add(r.telemetryUnit(old, target))
	add(r.netconfUnit()) // management: NETCONF over the SSH server (netconf_unit.go)
	add(r.gnmiUnit())    // management: gNMI (gnmi_unit.go)

	web := &unit{name: "web", class: classResource,
		spec:  func(c *Config) any { return c.Web },
		start: r.startWeb,
		// users, privileges and access classes change in place (system area, mgmt.go)
		restart: webRestartReason,
		update:  func(_, c *Config) error { return r.updateWeb(c) }}
	add(web)
}

// startWeb serves the web UI. The listener is retried: its address may appear later.
func (r *Router) startWeb(c *Config) error {
	web := &http.Server{Addr: c.Web.Listen, Handler: acmeHTTPHandler(r.webHandler(c.Web)), ReadHeaderTimeout: 10 * time.Second}
	_ = r.updateWeb(c) // system area: access classes (mgmt.go)
	b := newVRFBinder("web", c.Web.bind(), func(dev string, failed func(error)) (func(), error) {
		l, err := webListen(c, dev)
		if err != nil {
			return nil, fmt.Errorf("http %s: %w", web.Addr, err)
		}
		go func() {
			if err := web.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed(err)
			}
		}()
		return func() { _ = l.Close() }, nil
	})
	if err := b.sync(); err != nil && (r.live || r.super.strict) {
		b.closeAll()
		return err
	}
	r.webBind.Store(b)
	if host, _, _ := net.SplitHostPort(web.Addr); !c.Web.TLS && !isLoopbackHost(host) {
		slog.Warn("web UI over plain HTTP: its password crosses the network unencrypted; use \"ip http secure-server\"",
			"listen", web.Addr)
	}
	r.onStop("web", func() {
		// the request that changes the web UI may have come through it: let it finish
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if web.Shutdown(ctx) != nil {
				_ = web.Close()
			}
		}()
	})
	// stop accepting before the replacement listens. While the address cannot be bound
	// the component counts as failed and is retried by the supervisor.
	stop := r.super.start(r.ctx, "web", func(ctx context.Context) error {
		if err := b.sync(); err != nil {
			return err
		}
		return b.run(ctx)
	})
	r.onStop("web", func() {
		stop()
		r.webBind.Store(nil)
		b.closeAll()
	})
	return nil
}

// setService changes a pointer that goroutines of other services read.
func (r *Router) setService(f func()) {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	f()
}

func (r *Router) dhcpServer() *DHCPServer {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	return r.dhcp
}

func (r *Router) dnsServer() *DNSServer {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	return r.dns
}

func (r *Router) replayPD() {
	r.svcMu.Lock()
	all := slices.Collect(maps.Values(r.st.pd))
	r.svcMu.Unlock()
	for _, deliver := range all {
		deliver()
	}
}

func (r *Router) collectPPPoE() {
	var all []*pppoeWorker
	for _, name := range slices.Sorted(maps.Keys(r.st.pppoe)) {
		all = append(all, r.st.pppoe[name]...)
	}
	r.pppoe = all
}
