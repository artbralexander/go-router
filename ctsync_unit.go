package main

// The conntrack synchronisation unit, its hooks into VRRP, and its API.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type ctsBackendCloser interface {
	ctsBackend
	close()
}

// ctsConn is the sync socket (ctsync_linux.go).
type ctsConn interface {
	send(b []byte) error
	recv(ctx context.Context, input func(b []byte, from string)) error
	close()
}

// ctsLocalAddrs tells whether an address is the router's, from a list of the
// interfaces' addresses refreshed every few seconds.
func ctsLocalAddrs() func(netip.Addr) bool {
	var mu sync.Mutex
	var at time.Time
	set := map[netip.Addr]bool{}
	return func(a netip.Addr) bool {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > 3*time.Second {
			at = time.Now()
			set = map[netip.Addr]bool{}
			as, _ := net.InterfaceAddrs()
			for _, x := range as {
				if p, err := netip.ParsePrefix(x.String()); err == nil {
					set[p.Addr().Unmap()] = true
				}
			}
		}
		return set[a.Unmap()]
	}
}

// ctSyncUnit adds the "conntrack-sync" unit.
func (r *Router) ctSyncUnit(old, target *Config, add func(*unit) *unit, vrfDep func(*Config, string) []string) {
	cfgOf := func(c *Config) *CTSyncConfig {
		if c == nil || c.Redundancy == nil {
			return nil
		}
		return c.Redundancy.ConntrackSync
	}
	deps := func(c *Config) []string {
		if s := cfgOf(c); s != nil {
			return vrfDep(c, s.Interface)
		}
		return nil
	}
	add(&unit{name: "conntrack-sync", class: classProtocol, deps: append(deps(old), deps(target)...),
		spec: func(c *Config) any {
			s := cfgOf(c)
			if s == nil {
				return nil
			}
			return struct {
				S    *CTSyncConfig
				VRF  string
				Auto []string
			}{s, c.interfaceVRF(s.Interface), ctsAutoZones(c)}
		},
		restart: func(o, n *Config) string {
			a, b := cfgOf(o), cfgOf(n)
			if a == nil || b == nil || a.Interface != b.Interface || a.Peer != b.Peer || a.port() != b.port() ||
				o.interfaceVRF(a.Interface) != n.interfaceVRF(b.Interface) {
				return "sync link changed"
			}
			return ""
		},
		start: func(c *Config) error {
			cfg := cfgOf(c)
			warnCTSZones(c)
			be, err := newCTSKernel()
			if err != nil {
				return err
			}
			conn, err := ctsListen(cfg)
			if err != nil {
				be.close()
				return err
			}
			h := r.haState()
			group := cfg.Group
			s := newCTSync(newCTSSettings(cfg), be, conn.send, func() bool { return h.groupMaster(group) })
			s.local = ctsLocalAddrs()
			h.mu.Lock()
			h.ctsync = s
			h.mu.Unlock()
			// registered first, so it runs after the components below have stopped
			r.onStop("conntrack-sync", func() {
				h.mu.Lock()
				h.ctsync = nil
				h.mu.Unlock()
				conn.close()
				s.close()
				be.close()
			})
			r.launch("conntrack-sync", "conntrack-sync events", func(ctx context.Context) error { return runCTSyncEvents(ctx, s) })
			r.launch("conntrack-sync", "conntrack-sync socket", func(ctx context.Context) error { return conn.recv(ctx, s.input) })
			r.launch("conntrack-sync", "conntrack-sync timer", s.run)
			return nil
		},
		update: func(old, c *Config) error {
			if !slices.Equal(ctsAutoZones(old), ctsAutoZones(c)) {
				warnCTSZones(c)
			}
			s := r.haState().syncEngine()
			if s == nil {
				return fmt.Errorf("conntrack sync is not running")
			}
			s.reconfigure(newCTSSettings(cfgOf(c)))
			return nil
		}})
}

func (h *haRuntime) syncEngine() *ctSync {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ctsync
}

// fhrpHooks connects a VRRP or HSRP manager to conntrack synchronisation.
func (r *Router) fhrpHooks(ha *vrrpHA) {
	h := r.haState()
	ha.onTransition = func(group string, master bool) {
		if s := h.syncEngine(); s != nil {
			s.transition(group, master)
		}
	}
	ha.syncSplit = func(group string) bool {
		s := h.syncEngine()
		if s == nil {
			return false
		}
		st := s.status()
		return st.SplitBrain && (st.Group == "" || st.Group == group)
	}
}

// RedundancyStatus is "show redundancy" and /api/redundancy.
type RedundancyStatus struct {
	Groups      []VRRPStatus     `json:"vrrp"`
	HSRP        []VRRPStatus     `json:"hsrp,omitempty"`
	SyncGroups  []SyncGroupState `json:"sync_groups,omitempty"`
	Sync        *CTSyncStatus    `json:"conntrack_sync,omitempty"`
	Delays      []VRRPDelay      `json:"vrrp_delays,omitempty"`
	BootTime    time.Time        `json:"boot_time"`
	Transitions []VRRPTransition `json:"transitions"`
	ConfigSync  *CfgSyncBrief    `json:"config_sync,omitempty"` // cfgsync_unit.go
}

// SyncGroupState is a VRRP sync group as a whole.
type SyncGroupState struct {
	Name    string   `json:"name"`
	State   string   `json:"state"` // Master, Backup, Mixed
	Members []string `json:"members"`
}

func (r *Router) redundancyStatus() RedundancyStatus {
	h := r.haState()
	h.mu.Lock()
	m, hs := h.vrrp, h.hsrp
	h.mu.Unlock()
	st := RedundancyStatus{Groups: m.status(""), HSRP: hs.redundancy(), BootTime: vrrpBoot, Transitions: []VRRPTransition{}}
	if m != nil {
		st.Transitions = m.ha.history()
	}
	if hs != nil {
		st.Transitions = append(st.Transitions, hs.ha.history()...)
		slices.SortStableFunc(st.Transitions, func(a, b VRRPTransition) int { return a.Time.Compare(b.Time) })
	}
	sg := map[string]*SyncGroupState{}
	var names []string
	for _, g := range st.Groups {
		if g.SyncGroup == "" {
			continue
		}
		x := sg[g.SyncGroup]
		if x == nil {
			x = &SyncGroupState{Name: g.SyncGroup, State: g.State}
			sg[g.SyncGroup] = x
			names = append(names, g.SyncGroup)
		} else if x.State != g.State {
			x.State = "Mixed"
		}
		x.Members = append(x.Members, fmt.Sprintf("%s/%d/%s", g.Interface, g.ID, famShort(g.Family)))
	}
	for _, n := range names {
		st.SyncGroups = append(st.SyncGroups, *sg[n])
	}
	if c := r.config(); c != nil && c.Redundancy != nil {
		st.Delays = c.Redundancy.VRRPDelays
	}
	if s := r.ctSyncStatus(); s != nil {
		st.Sync = s
	}
	if cs := r.cfgSyncStatus(); cs != nil {
		st.ConfigSync = &CfgSyncBrief{State: cs.State, Detail: cs.Detail, Interface: cs.Interface, Peer: cs.Peer}
	}
	return st
}

// ctSyncStatus is the engine's status with its configuration, or nil when not configured.
func (r *Router) ctSyncStatus() *CTSyncStatus {
	c := r.config()
	if c == nil || c.Redundancy == nil || c.Redundancy.ConntrackSync == nil {
		return nil
	}
	cfg := c.Redundancy.ConntrackSync
	var st CTSyncStatus
	if s := r.haState().syncEngine(); s != nil {
		st = s.status()
	} else {
		st.Error, st.Peer = "not running (see the log)", "unknown"
	}
	st.Interface, st.VRF, st.Port, st.Group = cfg.Interface, c.interfaceVRF(cfg.Interface), cfg.port(), cfg.Group
	st.Transport = "multicast " + ctsMulticast
	if cfg.Peer != "" {
		st.Transport = "unicast " + cfg.Peer
	}
	return &st
}

// ctSyncAPI registers /api/redundancy and /api/conntrack/sync[/cache|/clear].
func (r *Router) ctSyncAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/redundancy", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.redundancyStatus())
	})
	mux.HandleFunc("/api/conntrack/sync", func(w http.ResponseWriter, _ *http.Request) {
		st := r.ctSyncStatus()
		if st == nil {
			http.Error(w, "conntrack sync is not configured", http.StatusNotFound)
			return
		}
		js(w, st)
	})
	mux.HandleFunc("/api/conntrack/sync/cache", func(w http.ResponseWriter, _ *http.Request) {
		s := r.haState().syncEngine()
		if s == nil {
			http.Error(w, "conntrack sync is not running", http.StatusNotFound)
			return
		}
		es := s.cacheEntries()
		if c := r.config(); c != nil {
			natVRFNames(c, es)
		}
		js(w, es)
	})
	mux.HandleFunc("/api/conntrack/sync/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		s := r.haState().syncEngine()
		if s == nil {
			http.Error(w, "conntrack sync is not running", http.StatusNotFound)
			return
		}
		s.clear(req.URL.Query().Get("what") == "statistics")
		js(w, map[string]string{"status": "ok"})
	})
}

// conntrackSync accepts the sync messages on the sync interface (firewall_allow.go).
func (a *allowList) conntrackSync() {
	if a.c.Redundancy == nil || a.c.Redundancy.ConntrackSync == nil {
		return
	}
	s := a.c.Redundancy.ConntrackSync
	a.add("conntrack sync", "%sudp dport %d", a.ifaces([]string{s.Interface}), s.port())
}

// haVPPModes keeps the sync interface in the kernel: the sync socket is the
// kernel's, and the connections it synchronises are the kernel's (vpp_config.go).
func haVPPModes(c *Config, set func(name, why string)) {
	if c.Redundancy != nil && c.Redundancy.ConntrackSync != nil {
		set(c.Redundancy.ConntrackSync.Interface, "conntrack sync")
	}
	if s := cfgSyncOf(c); s != nil && s.Interface != "" {
		set(s.Interface, "config sync") // the TCP sockets are the kernel's (cfgsync_net.go)
	}
}

// ctsAutoZones are the VRFs with NAT statements whose table, the zone of their
// connections, the router chose itself: the peer may have chosen another one.
func ctsAutoZones(c *Config) (out []string) {
	tables := natVRFTables(c)
	for i := range c.VRFs {
		if v := &c.VRFs[i]; v.Table == 0 && slices.Contains(tables, v.tableID()) {
			out = append(out, v.Name)
		}
	}
	return out
}

func warnCTSZones(c *Config) {
	if l := ctsAutoZones(c); len(l) > 0 {
		slog.Warn("conntrack sync: give these VRFs the same \"table N\" on both routers: NAT connections are synchronised by table number, and each router chooses its own",
			"vrfs", l)
	}
}
