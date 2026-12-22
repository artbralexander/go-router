package main

// The configuration synchronisation unit, its hooks into configuration management, the
// firewall and VPP, and its API.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// syncStore is what this configuration file's router remembers; it outlives the unit.
func (cm *cfgManager) syncStore() *csStore {
	cm.syncOnce.Do(func() { cm.syncSt = newCSStore(cm.path) })
	return cm.syncSt
}

// noteSync tells configuration synchronisation about a change of the running or saved
// configuration. Called with cm.mu held (or, after a confirmation, without a change).
func (cm *cfgManager) noteSync(r *Router) {
	st := cm.syncStore()
	c := r.config()
	cfg := cfgSyncOf(c)
	if c == nil || cfg == nil && !st.exists() {
		return
	}
	e := r.haState().cfgSyncEngine()
	src := false
	if e != nil {
		src = e.source()
	}
	st.observe(c, src, cm.trialInfo() != nil)
	if e != nil {
		e.poke()
	}
}

func (h *haRuntime) cfgSyncEngine() *cfgSync {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cfgsync
}

// cfgSyncUnit adds the "config-sync" unit (from haUnits).
func (r *Router) cfgSyncUnit(old, target *Config, add func(*unit) *unit, vrfDep func(*Config, string) []string) {
	deps := func(c *Config) []string {
		if s := cfgSyncOf(c); s != nil && s.Interface != "" {
			return vrfDep(c, s.Interface)
		}
		return nil
	}
	add(&unit{name: "config-sync", class: classProtocol, deps: append(deps(old), deps(target)...),
		spec: func(c *Config) any {
			s := cfgSyncOf(c)
			if s == nil || csIncomplete(c) != "" {
				return nil
			}
			return struct {
				S   *CfgSyncConfig
				VRF string
			}{s, c.interfaceVRF(s.Interface)}
		},
		restart: func(o, n *Config) string {
			a, b := cfgSyncOf(o), cfgSyncOf(n)
			if a == nil || b == nil || a.Interface != b.Interface || a.Peer != b.Peer || a.Key != b.Key || a.port() != b.port() ||
				o.interfaceVRF(a.Interface) != n.interfaceVRF(b.Interface) {
				return "sync link or key changed"
			}
			return ""
		},
		start: func(c *Config) error {
			cfg := cfgSyncOf(c)
			e := newCfgSync(r, cfg, cfgMgr(r.cfgPath).syncStore())
			call, err := csCaller(cfg, csPeerAddr(cfg), cfg.Interface)
			if err != nil {
				return err
			}
			e.call = call
			// the binder of the VRF services (svc_vrf.go), on the link instead of a VRF: it
			// follows an interface that vanishes and returns
			b := newVRFBinder("config sync", svcVRFs{cfg.Interface}, func(dev string, failed func(error)) (func(), error) {
				ln, err := csListen(cfg, dev)
				if err != nil {
					return nil, err
				}
				return e.serve(ln, cfg, failed)
			})
			b.index = func(dev string) int {
				if i, err := net.InterfaceByName(dev); err == nil {
					return i.Index
				}
				return 0
			}
			e.listen = func() string {
				for _, l := range b.listeners(svcVRFs{cfg.Interface}) {
					if l.State != "listening" {
						return strings.Replace(l.State, "no such VRF", "no such interface", 1)
					}
				}
				return ""
			}
			h := r.haState()
			h.mu.Lock()
			h.cfgsync = e
			h.mu.Unlock()
			r.onStop("config-sync", func() {
				h.mu.Lock()
				h.cfgsync = nil
				h.mu.Unlock()
				e.st.flush(2 * time.Second)
			})
			if err := r.startBinder("config-sync", b); err != nil {
				return err
			}
			r.launch("config-sync", "config-sync", e.run)
			return nil
		},
		update: func(_, c *Config) error {
			e := r.haState().cfgSyncEngine()
			if e == nil {
				return errors.New("config sync is not running")
			}
			e.cfg.Store(cfgSyncOf(c))
			e.poke()
			return nil
		}})
}

// configSync accepts the peer's connections (firewall_allow.go).
func (a *allowList) configSync() {
	s := cfgSyncOf(a.c)
	if s == nil || csIncomplete(a.c) != "" {
		return
	}
	fam := "ip"
	if strings.Contains(s.Peer, ":") {
		fam = "ip6"
	}
	a.add("config sync", "%s%s saddr %s tcp dport %d", a.ifaces([]string{s.Interface}), fam, s.Peer, s.port())
}

// ---------------------------------------------------------------- status

// CfgSyncStatus is "show redundancy config-sync".
type CfgSyncStatus struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`

	Interface string `json:"interface"`
	VRF       string `json:"vrf,omitempty"`
	Peer      string `json:"peer"`
	Port      int    `json:"port"`
	Listener  string `json:"listener,omitempty"` // "" when it listens
	Source    string `json:"source"`             // configured: vrrp-master, local, peer
	Group     string `json:"group,omitempty"`
	IsSource  bool   `json:"is_source"`
	Manual    bool   `json:"manual,omitempty"`
	Version   string `json:"version"`

	PeerUp        bool      `json:"peer_up"`
	PeerError     string    `json:"peer_error,omitempty"`
	PeerHost      string    `json:"peer_host,omitempty"`
	PeerVersion   string    `json:"peer_version,omitempty"`
	PeerIsSource  bool      `json:"peer_is_source,omitempty"`
	PeerLastHeard time.Time `json:"peer_last_heard"`

	Last         *CfgSyncLast           `json:"last_sync,omitempty"`
	Sections     []CfgSyncSectionStatus `json:"sections"`
	AuthFailures uint64                 `json:"auth_failures"`
	Events       []CfgSyncEvent         `json:"events"`
}

// CfgSyncBrief is its line in "show redundancy".
type CfgSyncBrief struct {
	State     string `json:"state"`
	Detail    string `json:"detail,omitempty"`
	Interface string `json:"interface"`
	Peer      string `json:"peer"`
}

// CfgSyncSectionStatus says for one section whether it is synchronised, and how it is.
type CfgSyncSectionStatus struct {
	Name         string `json:"name"`
	Synchronised bool   `json:"synchronised"`
	// Why it is not: "not included", "excluded", "not synchronised on the peer",
	// "belongs to each router"
	Why    string `json:"why,omitempty"`
	Status string `json:"status,omitempty"`
	// Saved: the startup configurations hold it too (here, on the peer).
	Saved     bool              `json:"saved"`
	PeerSaved bool              `json:"peer_saved"`
	Items     map[string]string `json:"items,omitempty"` // interfaces that are not in sync
	Help      string            `json:"help"`
}

func (r *Router) cfgSyncStatus() *CfgSyncStatus {
	c := r.config()
	cfg := cfgSyncOf(c)
	if cfg == nil {
		return nil
	}
	st := &CfgSyncStatus{Interface: cfg.Interface, VRF: c.interfaceVRF(cfg.Interface), Peer: cfg.Peer, Port: cfg.port(), Source: orStr(cfg.Source, "vrrp-master"),
		Group: cfg.Group, Manual: cfg.Manual, IsSource: cfgSyncSource(r, cfg), Version: version, Events: []CfgSyncEvent{}}
	cm := cfgMgr(r.cfgPath)
	store := cm.syncStore()
	st.Last = store.last()
	e := r.haState().cfgSyncEngine()
	var here, there *csHello
	switch why := csIncomplete(c); {
	case why != "":
		st.State, st.Detail = "incomplete", why
	case e == nil:
		st.State, st.Detail = "stopped", "not running (see the log)"
	default:
		// the store's own lock only: a status must not wait for a change
		snap, items := store.observe(c, st.IsSource, true) // records nothing
		here = &csHello{Version: version, Sections: cfg.sections(), Items: map[string]csItemState{}, snap: snap}
		for item, s := range items {
			if slices.Contains(here.Sections, csItemSection(item)) {
				here.Items[item] = s
			}
		}
		e.mu.Lock()
		st.State, st.Detail = e.state, e.detail
		there = e.peer
		st.PeerError, st.PeerLastHeard = e.peerErr, e.peerAt
		st.Events = slices.Clone(e.events)
		e.mu.Unlock()
		st.AuthFailures = e.auth.Load()
		st.Listener = e.listen()
		if there != nil {
			st.PeerHost, st.PeerVersion, st.PeerIsSource = there.Host, there.Version, there.Source
			st.PeerUp = st.PeerError == "" && time.Since(st.PeerLastHeard) < 4*csPoll
		}
	}
	st.Sections = cfgSyncSections(cfg, here, there, e)
	return st
}

func cfgSyncSections(cfg *CfgSyncConfig, here, there *csHello, e *cfgSync) []CfgSyncSectionStatus {
	var rows []csRow
	if here != nil && there != nil {
		rows = csRows(here, there)
	}
	on := cfg.sections()
	var out []CfgSyncSectionStatus
	for _, s := range csSections {
		x := CfgSyncSectionStatus{Name: s.name, Help: s.help, Synchronised: slices.Contains(on, s.name)}
		if !x.Synchronised {
			x.Why = "not included"
			if s.on {
				x.Why = "excluded"
			}
		} else if there != nil && !slices.Contains(there.Sections, s.name) {
			x.Synchronised, x.Why = false, "not synchronised on the peer"
		}
		if x.Synchronised && there != nil {
			x.Status, x.Saved, x.PeerSaved = csInSync, true, true
			for _, w := range rows {
				if csItemSection(w.item) != s.name {
					continue
				}
				stat := w.status
				if stat != csOnlyHere && stat != csOnlyThere {
					x.Saved = x.Saved && w.here.Saved == w.here.Hash
					x.PeerSaved = x.PeerSaved && w.there.Saved == w.there.Hash
				}
				e.mu.Lock()
				if u, ok := e.unread[w.item]; ok && u.hash == w.here.Hash && stat == csHere {
					stat = csUnread
				}
				e.mu.Unlock()
				if stat == csInSync {
					continue
				}
				if ifn := csItemIface(w.item); ifn != "" {
					if x.Items == nil {
						x.Items = map[string]string{}
					}
					x.Items[ifn] = stat
					if stat == csOnlyHere || stat == csOnlyThere {
						continue // nothing to copy
					}
				}
				if x.Status == csInSync || stat == csConflict {
					x.Status = stat
				}
			}
		}
		out = append(out, x)
	}
	for _, s := range csLocal {
		out = append(out, CfgSyncSectionStatus{Name: s.name, Help: s.help, Why: "belongs to each router"})
	}
	return out
}

// ---------------------------------------------------------------- API

// registerCfgSyncAPI registers /api/redundancy/config-sync. It is outside the API read
// lock, because push and pull change configurations.
func (r *Router) registerCfgSyncAPI(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) {
		code := http.StatusBadGateway // the peer
		var ce *cfgError
		if errors.As(err, &ce) {
			code = ce.code
		}
		js(w, code, map[string]any{"ok": false, "error": err.Error()})
	}
	running := func(w http.ResponseWriter) *cfgSync {
		e := r.haState().cfgSyncEngine()
		if e == nil {
			why := csIncomplete(r.config())
			if why == "" {
				why = "not running (see the log)"
			}
			js(w, http.StatusNotFound, map[string]any{"ok": false, "error": "config sync: " + why})
		}
		return e
	}
	mux.HandleFunc("GET /api/redundancy/config-sync", func(w http.ResponseWriter, _ *http.Request) {
		st := r.cfgSyncStatus()
		if st == nil {
			http.Error(w, "config sync is not configured", http.StatusNotFound)
			return
		}
		js(w, 200, st)
	})
	mux.HandleFunc("GET /api/redundancy/config-sync/diff", func(w http.ResponseWriter, req *http.Request) {
		if e := running(w); e != nil {
			d, err := e.diff(req.Context(), req.URL.Query().Get("section"))
			if err != nil {
				fail(w, err)
				return
			}
			js(w, 200, map[string]any{"ok": true, "diff": d})
		}
	})
	act := func(pull bool) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			e := running(w)
			if e == nil {
				return
			}
			q := req.URL.Query()
			user, _ := requestIdentity(req)
			// a pull that has started must not stop half way because the client left
			ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 3*time.Minute)
			defer cancel()
			res, err := e.copyNow(ctx, pull, q.Get("section"), q.Get("force") == "1", q.Get("dry-run") == "1", user)
			if err != nil {
				fail(w, err)
				return
			}
			code := 200
			if res.Kind != "" {
				code = http.StatusConflict
			}
			js(w, code, struct {
				OK bool `json:"ok"`
				csResult
			}{res.Kind == "", res})
		}
	}
	mux.HandleFunc("POST /api/redundancy/config-sync/push", act(false))
	mux.HandleFunc("POST /api/redundancy/config-sync/pull", act(true))
	mux.HandleFunc("POST /api/redundancy/config-sync/clear", func(w http.ResponseWriter, _ *http.Request) {
		st := cfgMgr(r.cfgPath).syncStore()
		st.forget()
		st.flush(2 * time.Second) // "ok" means that a restart keeps the new identity
		if e := r.haState().cfgSyncEngine(); e != nil {
			e.mu.Lock()
			e.peer, e.refused, e.unread = nil, "", map[string]csRefusal{}
			e.mu.Unlock()
			e.poke()
		}
		js(w, 200, map[string]any{"ok": true})
	})
}
