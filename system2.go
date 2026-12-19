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
}

func (r *Router) registerSystem2API(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/system/watchdog", func(w http.ResponseWriter, _ *http.Request) { js(w, wd.status()) })
}
