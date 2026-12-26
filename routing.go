package main

import (
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
)

// The routing area's glue to the Router: its runtime state, units, API and the
// validation that spans sections (static routes naming tracks and VRFs).

// routingRuntime is the routing area's state on the Router.
type routingRuntime struct {
	mu      sync.Mutex
	tracker *Tracker
	// ribs maps a VRF name to its RIB, for lookups across tables from goroutines that
	// must not wait for a reconciliation (which holds stateMu while it runs).
	ribs atomic.Pointer[map[string]*MainRIB]
	pbr  *pbrManager                     // policy routing, while it runs (pbr.go)
	leak *vrfLeaker                      // local leaking between VRFs (vrfleak.go)
	bgps atomic.Pointer[map[string]*BGP] // protocols area: each VRF's BGP instance (vrfleak_bgp.go)
}

// tracker returns the router's track engine, starting it the first time.
func (r *Router) tracker() *Tracker {
	r.rtg.mu.Lock()
	defer r.rtg.mu.Unlock()
	if r.rtg.tracker == nil {
		r.rtg.tracker = newTracker(r.ctx, r.ribOf)
	}
	return r.rtg.tracker
}

// trackerIfRunning returns the engine without starting it.
func (r *Router) trackerIfRunning() *Tracker {
	r.rtg.mu.Lock()
	defer r.rtg.mu.Unlock()
	return r.rtg.tracker
}

// ribOf returns the RIB of a VRF ("" or "default": the global one), or nil.
func (r *Router) ribOf(vrf string) *MainRIB {
	if vrf == "" || vrf == "default" {
		return r.mrib
	}
	if m := r.rtg.ribs.Load(); m != nil {
		return (*m)[vrf]
	}
	return nil
}

// publishVRFRIB records (m != nil) or forgets a VRF's RIB for ribOf.
func (r *Router) publishVRFRIB(name string, m *MainRIB) {
	r.rtg.mu.Lock()
	defer r.rtg.mu.Unlock()
	next := map[string]*MainRIB{}
	if cur := r.rtg.ribs.Load(); cur != nil {
		next = maps.Clone(*cur)
	}
	if m == nil {
		delete(next, name)
	} else {
		next[name] = m
	}
	r.rtg.ribs.Store(&next)
}

// trackUnit runs the "ip sla" operations and "track" objects. It changes in place:
// an operation or object whose lines did not change keeps its state.
func (r *Router) trackUnit() *unit {
	return &unit{name: "track", class: classResource,
		spec: func(c *Config) any {
			if len(c.IPSLA) == 0 && len(c.Tracks) == 0 {
				return nil
			}
			return struct {
				S []IPSLAConfig
				T []TrackConfig
				R []SLAReaction
				G []SLATrigger
			}{c.IPSLA, c.Tracks, c.SLAReactions, c.SLATriggers}
		},
		start: func(c *Config) error {
			r.configureTracker(c)
			r.onStop("track", func() { r.configureTracker(&Config{}) })
			return nil
		},
		update: func(_, c *Config) error {
			r.configureTracker(c)
			return nil
		}}
}

// configureTracker applies the operations, reactions and objects of a configuration. The
// reactions come first: the first result of a new operation counts for them.
func (r *Router) configureTracker(c *Config) {
	r.tracker().ConfigureReactions(c.SLAReactions, c.SLATriggers)
	r.tracker().Configure(c.IPSLA, c.Tracks)
}

// routingAPI registers the routing area's endpoints.
func (r *Router) routingAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/ip-sla", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.trackerIfRunning().SLAStatus())
	})
	r.slaAPI(mux, js) // statistics, history, reactions and the responder (sla_responder.go)
	mux.HandleFunc("/api/pbr", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.pbrStatus())
	})
	mux.HandleFunc("/api/vrf-leak", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.leakStatus())
	})
	mux.HandleFunc("/api/vrf-leak/routes", func(w http.ResponseWriter, req *http.Request) {
		js(w, r.leakRoutes(req.URL.Query().Get("vrf"))) // protocols area (vrfleak_bgp.go)
	})
	mux.HandleFunc("/api/track", func(w http.ResponseWriter, _ *http.Request) {
		js(w, r.trackerIfRunning().TrackStatus())
	})
	// the static route lines of a table and what became of each (the API handler
	// runs with stateMu held for reading, so the managers do not change under it)
	mux.HandleFunc("/api/static", func(w http.ResponseWriter, req *http.Request) {
		out := []lineView{}
		var s *staticLinks
		if vrf := req.URL.Query().Get("vrf"); vrf == "" || vrf == "default" {
			if r.st != nil && r.st.static != nil {
				s = r.st.static.links
			}
		} else if r.st != nil {
			if s = r.st.vrfStatic[vrf]; s == nil && r.vrfs.lookup(vrf) == nil {
				http.Error(w, "vrf "+vrf+" not found", 404)
				return
			}
		}
		if s != nil {
			out = append(out, s.status()...)
		}
		js(w, out)
	})
}

// validateRouting checks what spans the routing area's sections.
func validateRouting(c *Config) error {
	if err := validateTracking(c); err != nil {
		return err
	}
	if err := validateSLA(c); err != nil {
		return err
	}
	if err := c.validateTWAMP(); err != nil { // twamp_config.go
		return err
	}
	if err := validateStatic(c); err != nil {
		return err
	}
	return validatePBR(c)
}
