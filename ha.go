package main

// Multi-WAN and HA glue: the router's runtime state of the area, the
// reconciler units (further WAN DHCP clients, multi-WAN, VRRP), the DHCP
// gateway hooks and the API.

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync"
)

type haRuntime struct {
	mu    sync.Mutex
	extra map[string]*WAN // DHCP clients of further uplinks, by interface
	mwan  *mwanManager
	vrrp  *vrrpManager
	hsrp  *hsrpManager

	ctsync *ctSync // conntrack synchronisation (ctsync_unit.go)

	cfgsync *cfgSync // configuration synchronisation (cfgsync_unit.go)
}

func (r *Router) haState() *haRuntime {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	if r.ha == nil {
		r.ha = &haRuntime{extra: map[string]*WAN{}}
	}
	return r.ha
}

// wanOf is the running DHCP client of an interface, or nil.
func (r *Router) wanOf(iface string) *WAN {
	h := r.haState()
	h.mu.Lock()
	w := h.extra[iface]
	h.mu.Unlock()
	if w != nil {
		return w
	}
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	if r.wan != nil && r.wan.cfg.Interface == iface {
		return r.wan
	}
	return nil
}

// wanUpstreams are the DNS servers of every WAN client: the first's, then the others'.
func (r *Router) wanUpstreams() []netip.Addr {
	var out []netip.Addr
	if w := r.wan; w != nil {
		out = append(out, w.upstreamDNS()...)
	}
	h := r.haState()
	h.mu.Lock()
	names := make([]string, 0, len(h.extra))
	for n := range h.extra {
		names = append(names, n)
	}
	slices.Sort(names)
	ws := make([]*WAN, 0, len(names))
	for _, n := range names {
		ws = append(ws, h.extra[n])
	}
	h.mu.Unlock()
	for _, w := range ws {
		for _, a := range w.upstreamDNS() {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

func (r *Router) refreshUpstreams() {
	if d := r.dnsServer(); d != nil {
		d.SetUpstreams(r.wanUpstreams())
	}
}

// gateway is the router the DHCP lease names (or its classless default route), or none.
func (w *WAN) gateway() netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	l := w.lease
	if l == nil {
		return netip.Addr{}
	}
	for _, r := range l.Routes {
		if r.Prefix.Bits() == 0 && !r.Gateway.IsUnspecified() {
			return r.Gateway
		}
	}
	if len(l.Routes) > 0 {
		return netip.Addr{} // option 121 without a default route: none (RFC 3442)
	}
	return l.Router
}

// setNoDefault hands the default route of the lease to multi-WAN (v) or back.
func (w *WAN) setNoDefault(v bool) {
	if w.noDefault.Swap(v) == v {
		return
	}
	w.mu.Lock()
	l := w.lease
	w.mu.Unlock()
	if l == nil {
		return
	}
	if v {
		w.mrib.Delete("dhcp", netip.MustParsePrefix("0.0.0.0/0"))
		return
	}
	for _, rt := range w.dhcpRouteSet(l) {
		if rt.Prefix.Bits() == 0 {
			w.mrib.Set(rt)
		}
	}
}

// mwanDHCP tells whether a multi-WAN uplink takes the default route of iface's DHCP client.
func mwanDHCP(c *Config, iface string) bool {
	if c.MultiWAN == nil {
		return false
	}
	for _, u := range c.MultiWAN.Uplinks {
		if u.Interface == iface && u.NextHop == "dhcp" {
			return true
		}
	}
	return false
}

// haUnits are the area's units, after the WAN client.
func (r *Router) haUnits(old, target *Config, add func(*unit) *unit) {
	// DHCP clients of further uplinks, one unit each
	names := map[string]bool{}
	for _, c := range []*Config{old, target} {
		if c == nil {
			continue
		}
		for _, w := range c.WANExtra {
			names[w.Interface] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	vrfDep := func(c *Config, iface string) []string {
		if c == nil {
			return nil
		}
		if v := c.interfaceVRF(iface); v != "" {
			return []string{"vrf " + v}
		}
		return nil
	}
	for _, iface := range sorted {
		add(&unit{name: "wan-uplink " + iface, class: classResource,
			deps: append(vrfDep(old, iface), vrfDep(target, iface)...),
			spec: func(c *Config) any {
				for _, w := range c.WANExtra {
					if w.Interface == iface {
						return struct {
							W   *WANConfig
							VRF string
						}{w, c.interfaceVRF(iface)}
					}
				}
				return nil
			},
			start: func(c *Config) error {
				var cfg *WANConfig
				for _, w := range c.WANExtra {
					if w.Interface == iface {
						cfg = w
					}
				}
				rib := r.mrib
				if v := c.interfaceVRF(iface); v != "" {
					rib = r.vrfs.lookup(v).mrib
				}
				w := newWAN(cfg, rib)
				w.setAddr, w.delAddr = r.learned.replace, r.learned.remove
				w.noDefault.Store(true)
				w.onDNS = func([]netip.Addr) { r.refreshUpstreams() }
				w.onPD = r.delegatedFrom(iface, false) // mwan_pd.go
				w.onLease = func() {
					if m := r.haState().mwan; m != nil {
						m.poke()
					}
				}
				w.release = func() bool { return r.ctx.Err() == nil }
				w.follow(&r.access) // v6access.go
				h := r.haState()
				h.mu.Lock()
				h.extra[iface] = w
				h.mu.Unlock()
				r.onStop("wan-uplink "+iface, func() {
					h.mu.Lock()
					delete(h.extra, iface)
					h.mu.Unlock()
					r.forgetPD(iface)
					r.learned.forgetIPv4(iface)
					r.refreshUpstreams()
				})
				r.launch("wan-uplink "+iface, "wan "+iface, w.Run)
				return nil
			}})
	}

	vrfDeps := func(c *Config) []string {
		if c == nil {
			return nil
		}
		return vrfDep(c, firstUplink(c))
	}
	add(&unit{name: "multi-wan", class: classResource, deps: append(vrfDeps(old), vrfDeps(target)...),
		spec: func(c *Config) any {
			if c.MultiWAN == nil {
				return nil
			}
			// what the planner reads: the uplinks, the VRF and its table, the interfaces of other VRFs
			type spec struct {
				M       *MultiWANConfig
				VRF     string
				Exclude []string
				Tables  []VRFConfig
				Main    uint32
			}
			return spec{c.MultiWAN, c.mwanVRF(), mwanExclude(c), c.VRFs, pbrVRFTable(c, c.mwanVRF())}
		},
		start: func(c *Config) error {
			m := newMWANManager(newMWANBackend())
			m.trackUp = func(id int) bool { return r.tracker().Up(id) }
			m.sub = func(id int, cb func(bool)) func() { return r.tracker().Subscribe(id, "multi-wan", cb) }
			m.watch = watchLinks
			m.rib = r.ribOf
			m.counter = mwanCounters
			m.pdPrefix = r.pdPrefixOf // mwan_pd.go
			m.onPDDown = r.setPDDown
			m.dhcpGW = func(iface string) netip.Addr {
				if w := r.wanOf(iface); w != nil {
					return w.gateway()
				}
				return netip.Addr{}
			}
			h := r.haState()
			h.mu.Lock()
			h.mwan = m
			h.mu.Unlock()
			r.mwanDHCPHooks(c, m)
			r.onStop("multi-wan", func() {
				m.stop()
				h.mu.Lock()
				h.mwan = nil
				h.mu.Unlock()
				r.setPDDown(nil) // every LAN prefix preferred again
				if r.wan != nil {
					r.wan.setNoDefault(false)
					r.wan.onLease = nil
				}
			})
			return m.configure(r.ctx, c)
		},
		update: func(_, c *Config) error {
			m := r.haState().mwan
			if m == nil {
				return fmt.Errorf("multi-wan is not running")
			}
			r.mwanDHCPHooks(c, m)
			return m.configure(r.ctx, c)
		}})

	vrrpDeps := func(c *Config) []string {
		if c == nil {
			return nil
		}
		var out []string
		for _, g := range c.VRRP {
			out = append(out, vrfDep(c, g.Interface)...)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	add(&unit{name: "vrrp", class: classProtocol, deps: append(vrrpDeps(old), vrrpDeps(target)...),
		spec: func(c *Config) any {
			if len(c.VRRP) == 0 {
				return nil
			}
			type g struct {
				G      VRRPGroup
				VRF    string
				Local6 bool
				V2     bool
			}
			var out []g
			for i := range c.VRRP {
				out = append(out, g{c.VRRP[i], c.interfaceVRF(c.VRRP[i].Interface), vrrpOverlaps6(c, &c.VRRP[i]), vrrpV2(c, &c.VRRP[i])})
			}
			if c.Redundancy != nil && len(c.Redundancy.VRRPDelays) > 0 {
				return struct {
					G []g
					D []VRRPDelay // vrrp delay (vrrp_ha.go)
				}{out, c.Redundancy.VRRPDelays}
			}
			return out
		},
		start: func(c *Config) error {
			if err := cleanVRRP(); err != nil {
				slog.Warn("VRRP: stale macvlan cleanup", "err", err)
			}
			m := newVRRPManager(r.ctx, func(id int) bool { return r.tracker().Up(id) })
			r.fhrpHooks(&m.ha) // conntrack sync (ctsync_unit.go)
			h := r.haState()
			h.mu.Lock()
			h.vrrp = m
			h.mu.Unlock()
			r.onStop("vrrp", func() {
				m.stop()
				h.mu.Lock()
				h.vrrp = nil
				h.mu.Unlock()
			})
			m.configure(c)
			return nil
		},
		update: func(_, c *Config) error {
			m := r.haState().vrrp
			if m == nil {
				return fmt.Errorf("vrrp is not running")
			}
			m.configure(c)
			return nil
		}})

	r.hsrpUnit(old, target, add, vrfDep)    // HSRP (hsrp_run.go)
	r.ctSyncUnit(old, target, add, vrfDep)  // conntrack synchronisation (ctsync_unit.go)
	r.cfgSyncUnit(old, target, add, vrfDep) // configuration synchronisation (cfgsync_unit.go)
}

// mwanDHCPHooks hands the default routes of the DHCP clients the uplinks use to multi-WAN.
func (r *Router) mwanDHCPHooks(c *Config, m *mwanManager) {
	if w := r.wan; w != nil {
		w.setNoDefault(mwanDHCP(c, w.cfg.Interface))
		w.onLease = m.poke
	}
}

func firstUplink(c *Config) string {
	if c.MultiWAN == nil || len(c.MultiWAN.Uplinks) == 0 {
		return ""
	}
	return c.MultiWAN.Uplinks[0].Interface
}

// haAPI registers the area's endpoints.
func (r *Router) haAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/multi-wan", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.haState().mwan.status())
	})
	mux.HandleFunc("/api/vrrp", func(w http.ResponseWriter, req *http.Request) {
		js(w, r.haState().vrrp.status(req.URL.Query().Get("vrf")))
	})
	mux.HandleFunc("/api/hsrp", func(w http.ResponseWriter, req *http.Request) {
		js(w, r.haState().hsrp.status(req.URL.Query().Get("vrf")))
	})
	r.ctSyncAPI(mux, js) // /api/redundancy, /api/conntrack/sync (ctsync_unit.go)
	r.modeAPI(mux, js)   // /api/system/mode (maintenance.go)
	r.vpcAPI(mux, js)    // /api/vpc (mlag_run.go)
	mux.HandleFunc("/api/wan/uplinks", func(w http.ResponseWriter, _ *http.Request) {
		// the DHCP clients of further uplinks
		h := r.haState()
		h.mu.Lock()
		ws := make([]*WAN, 0, len(h.extra))
		for _, x := range h.extra {
			ws = append(ws, x)
		}
		h.mu.Unlock()
		out := []WANStatus{}
		for _, x := range ws {
			out = append(out, x.Status())
		}
		slices.SortFunc(out, func(a, b WANStatus) int { return compareIfnames(a.Interface, b.Interface) })
		js(w, out)
	})
}
