package main

// The event manager's unit and endpoints (eem.go).

import (
	"encoding/json"
	"net/http"
)

func (r *Router) eemUnit() *unit {
	cfg := func(c *Config) {
		eem.configure(c.EventManager, cliRunAs(orStr(c.API, defaultAPISocket), "eem"),
			func(id int, who string, cb func(up bool)) func() { return r.tracker().Subscribe(id, who, cb) })
	}
	u := &unit{name: "event-manager", class: classUpdate, deps: []string{"track"},
		spec: func(c *Config) any {
			if c.EventManager == nil || len(c.EventManager.Applets) == 0 {
				return nil
			}
			return struct {
				K   EEMConfig
				API string
			}{*c.EventManager, c.API}
		},
		start: func(c *Config) error {
			cfg(c)
			r.onStop("event-manager", func() { eem.configure(nil, nil, nil) })
			return nil
		}}
	u.update = func(_, c *Config) error { cfg(c); return nil }
	return u
}

func registerEEMAPI(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/event-manager", func(w http.ResponseWriter, _ *http.Request) { js(w, eem.status()) })
	mux.HandleFunc("GET /api/event-manager/history", func(w http.ResponseWriter, _ *http.Request) { js(w, eem.history()) })
	mux.Handle("POST /api/event-manager/run", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if err := eem.runByHand(req.URL.Query().Get("name")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, "ok")
	}))
}
