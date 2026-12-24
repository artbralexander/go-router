package main

// Port access control in the router: its units and its HTTP API.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"sync/atomic"
)

// dot1xEngine is the AAA engine in force, for the RADIUS client.
var dot1xRT = newDot1x(openDot1xBackend, newDot1xClient(func() *aaaEngine { return aaaRT.engine() }))

var dynAuthorRT atomic.Pointer[dynAuthor]

func init() {
	dot1xRT.relearn = lanGuardRT.reapply
	errDisabled.mayUp = func(name string) bool { return dot1xRT.mayUp(name, sysfsIfindex(name)) }
	errDisabled.onRecover(errDot1x, dot1xRT.recovered)
	errDisabled.onRecover(errCoA, dot1xRT.recovered)
}

// dot1xSpec is what the ports depend on: their own settings, and what a RADIUS server
// may name (VLANs, access lists).
type dot1xSpec struct {
	D      *Dot1xConfig
	Ports  []L2Port
	VLANs  []VLANConf
	Shut   []string
	Ifaces []string
	FW     *FirewallConfig
	Groups []ObjectGroup
	Method bool // a list for the warnings
}

func (r *Router) dot1xUnit() *unit {
	u := &unit{name: "dot1x", class: classUpdate,
		spec: func(c *Config) any {
			if c.Dot1x == nil {
				return nil
			}
			s := dot1xSpec{D: c.Dot1x}
			names := dot1xEnforced(c)
			for _, n := range names {
				if p := c.L2.port(n); p != nil {
					s.Ports = append(s.Ports, *p)
				}
			}
			if len(names) > 0 {
				if c.L2 != nil {
					s.VLANs = c.L2.VLANs
				}
				for _, ic := range c.Interfaces {
					if sviRE.MatchString(ic.Name) {
						s.Ifaces = append(s.Ifaces, ic.Name)
					}
					if ic.Shutdown && slices.Contains(names, ic.Name) {
						s.Shut = append(s.Shut, ic.Name)
					}
				}
				if f := c.Firewall; f != nil {
					s.FW = &FirewallConfig{AccessLists: f.AccessLists, ExtAccessLists: f.ExtAccessLists, IPv6AccessLists: f.IPv6AccessLists,
						TimeRanges: f.TimeRanges, LogLevel: f.LogLevel}
					s.Groups = c.ObjectGroups
				}
			}
			s.Method = c.AAA != nil && c.AAA.NewModel && len(c.AAA.Dot1x) > 0
			return s
		},
		start: func(c *Config) error {
			// a kernel that cannot enforce it must not stop the router: the ports are
			// kept down, and the error is logged and shown
			dot1xRT.mu.Lock()
			dot1xRT.early = true // until dot1xRunUnit starts
			dot1xRT.mu.Unlock()
			if err := dot1xRT.configure(c); err != nil {
				slog.Error("dot1x: ports are not under control", "err", err)
			}
			// no target: the router stops, and the ports stay closed
			r.onStop("dot1x", func() { dot1xRT.shutdown(r.target == nil || restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error {
		if err := dot1xRT.configure(c); err != nil {
			slog.Error("dot1x: ports are not under control", "err", err)
		}
		return nil
	}
	return u
}

// dot1xRunUnit talks to the hosts and the servers. It comes long after the ports are
// closed: a server may be reached through an interface or a VRF that is created later,
// and asked too early it would seem dead, which puts hosts into the critical VLAN.
func (r *Router) dot1xRunUnit() *unit {
	return &unit{name: "dot1x-authenticator", class: classUpdate, deps: []string{"dot1x"},
		spec: func(c *Config) any {
			if c.Dot1x == nil {
				return nil
			}
			return true
		},
		start: func(*Config) error { dot1xRT.start(); return nil },
		stop:  dot1xRT.halt}
}

// dynAuthorUnit is the RFC 5176 listener.
func (r *Router) dynAuthorUnit() *unit {
	u := &unit{name: "radius-dynamic-author", class: classUpdate, deps: []string{"dot1x-authenticator"},
		spec: func(c *Config) any {
			if d := c.dynAuthor(); d != nil {
				return d
			}
			return nil
		},
		start: func(c *Config) error {
			s := newDynAuthor(c.dynAuthor(), dot1xRT.dynRequest)
			dynAuthorRT.Store(s)
			r.onStop("radius-dynamic-author", func() { dynAuthorRT.CompareAndSwap(s, nil) })
			return r.startBinder("radius-dynamic-author", s.bind)
		}}
	u.restart = func(o, c *Config) string {
		if o.dynAuthor().port() != c.dynAuthor().port() {
			return "another port"
		}
		return ""
	}
	u.update = func(_, c *Config) error {
		if s := dynAuthorRT.Load(); s != nil {
			s.conf.Store(c.dynAuthor())
			s.bind.set(c.dynAuthor().bind())
		}
		return nil
	}
	return u
}

func registerDot1xAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/dot1x", func(w http.ResponseWriter, _ *http.Request) {
		st := dot1xRT.status()
		if s := dynAuthorRT.Load(); s != nil {
			st.DynAuthor = s.status()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	act := func(reauth bool) http.Handler {
		return localOnly(func(w http.ResponseWriter, req *http.Request) {
			q := req.URL.Query()
			n, err := dot1xRT.clear(q.Get("interface"), q.Get("mac"), reauth)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
		})
	}
	mux.Handle("POST /api/dot1x/clear", act(false))
	mux.Handle("POST /api/dot1x/reauthenticate", act(true))
}

// dynAuthor lets the servers of "aaa server radius dynamic-author" in.
func (a *allowList) dynAuthor() {
	d := a.c.dynAuthor()
	if d == nil {
		return
	}
	for _, x := range d.Clients {
		in := ""
		if x.VRF != "" {
			in = "iifname " + nftNames([]string{x.VRF}) + " "
		}
		if m, ok := fromPeer(x.Address); ok {
			a.add("radius dynamic-author", "%s%sudp dport %d", in, m, d.port())
		}
	}
}
