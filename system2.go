package main

// Units and API of the system area's wave B settings: the watchdog (watchdog.go).

import (
	"encoding/json"
	"net/http"
)

func (r *Router) system2Units(add func(*unit) *unit) {
	wdu := &unit{name: "watchdog", class: classUpdate, deps: []string{"bgp"}, resync: true,
		spec: func(c *Config) any {
			if c.System == nil || c.System.Watchdog == nil {
				return nil
			}
			return *c.System.Watchdog
		},
		start: func(c *Config) error {
			if err := wd.start(c.System.Watchdog, r.watchdogChecks()); err != nil {
				return r.optional("watchdog", err)
			}
			r.onStop("watchdog", wd.stop)
			return nil
		},
		restart: func(old, new *Config) string {
			if old.System.Watchdog.device() != new.System.Watchdog.device() {
				return "watchdog device changed"
			}
			return ""
		}}
	wdu.update = func(_, c *Config) error { return wd.update(c.System.Watchdog, r.watchdogChecks()) }
	add(wdu)

	lb := &unit{name: "login-block", class: classUpdate,
		spec: func(c *Config) any {
			if c.System == nil || c.System.LoginBlock == nil {
				return nil
			}
			return *c.System.LoginBlock
		},
		start: func(c *Config) error {
			l := *c.System.LoginBlock
			loginBlockCfg.Store(&l)
			r.onStop("login-block", func() { loginBlockCfg.Store(nil) })
			return nil
		}}
	lb.update = func(_, c *Config) error { l := *c.System.LoginBlock; loginBlockCfg.Store(&l); return nil }
	add(lb)

	ts := &unit{name: "log-timestamps", class: classUpdate,
		spec: func(c *Config) any {
			if c.System == nil || len(c.System.Timestamps) == 0 {
				return nil
			}
			return c.System.Timestamps
		},
		start: func(c *Config) error {
			setLogTimestamps(c.System.Timestamps)
			r.onStop("log-timestamps", func() { setLogTimestamps(nil) })
			return nil
		}}
	ts.update = func(_, c *Config) error { setLogTimestamps(c.System.Timestamps); return nil }
	add(ts)

	kr := &unit{name: "kron", class: classUpdate,
		spec: func(c *Config) any {
			if c.System == nil || c.System.Kron == nil || len(c.System.Kron.Occurrences) == 0 {
				return nil
			}
			return struct {
				K   KronConfig
				API string
			}{*c.System.Kron, c.API}
		},
		start: func(c *Config) error {
			kron.configure(c.System.Kron, kronCLI(orStr(c.API, defaultAPISocket)))
			r.onStop("kron", func() { kron.configure(nil, nil) })
			return nil
		}}
	kr.update = func(_, c *Config) error {
		kron.configure(c.System.Kron, kronCLI(orStr(c.API, defaultAPISocket)))
		return nil
	}
	add(kr)
}

func (r *Router) registerSystem2API(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/system/watchdog", func(w http.ResponseWriter, _ *http.Request) { js(w, wd.status()) })
	r.registerLoginAPI(mux)
	mux.HandleFunc("GET /api/system/kron", func(w http.ResponseWriter, _ *http.Request) { js(w, kron.status()) })
}
