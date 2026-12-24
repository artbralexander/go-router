package main

// The units, endpoint and show commands of RESTCONF and telemetry (restconf.go,
// telemetry.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// restconfUnit has nothing to start: the web server asks the configuration. It makes the
// change show in plans, and ends the event streams when RESTCONF is turned off.
func restconfUnit() *unit {
	u := &unit{name: "restconf", class: classUpdate,
		spec: func(c *Config) any {
			if !c.RESTCONF {
				return nil
			}
			return true
		},
		start: func(*Config) error { return nil },
		stop:  func() { telemetryLogins.Add(1) }}
	u.update = func(_, _ *Config) error { return nil }
	return u
}

func (r *Router) telemetryUnit(old, target *Config) *unit {
	// after the VRFs whose devices the connections are bound to
	var deps []string
	for _, c := range []*Config{old, target} {
		if c == nil {
			continue
		}
		for _, s := range c.Telemetry {
			if s.SourceVRF != "" && s.SourceVRF != "default" {
				deps = appendUnique(deps, "vrf "+s.SourceVRF)
			}
		}
	}
	configure := func(c *Config) {
		ctx := r.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		telemetry.configure(ctx, c, func() *yangData { return &yangData{r: r, api: r.webMux()} })
	}
	u := &unit{name: "telemetry", class: classUpdate, deps: deps,
		spec: func(c *Config) any {
			if len(c.Telemetry) == 0 {
				return nil
			}
			return struct {
				S    []TelemetrySub
				Host string
			}{c.Telemetry, c.Hostname}
		},
		start: func(c *Config) error {
			configure(c)
			r.onStop("telemetry", func() { configure(&Config{}) })
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

func (r *Router) registerTelemetryAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/telemetry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(telemetry.status())
	})
	mux.HandleFunc("GET /api/restconf", func(w http.ResponseWriter, _ *http.Request) {
		c := r.config()
		st := RESTCONFStatus{Enabled: c.RESTCONF, HTTPS: c.Web != nil && c.Web.TLS, Modules: len(yangSchemaOf().mods), Streams: telemetry.open()}
		if c.Web != nil {
			st.Listen = c.Web.Listen
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
}

// RESTCONFStatus is GET /api/restconf.
type RESTCONFStatus struct {
	Enabled bool   `json:"enabled"`
	HTTPS   bool   `json:"https"` // the web server speaks HTTPS, which RESTCONF needs
	Listen  string `json:"listen,omitempty"`
	Modules int    `json:"yang_modules"`
	Streams int    `json:"open_streams"`
}

func (e *telEngine) open() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.streams
}

func telemetryShowNodes() []*cliNode {
	show := func(detail, receivers bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			id := 0
			if len(a) > 0 {
				id, _ = strconv.Atoi(a[0])
			}
			return c.showTelemetry(id, detail, receivers)
		}
	}
	more := func() []*cliNode {
		return []*cliNode{
			kw("detail", "Filter, policy, counters and errors").do(show(true, false)),
			kw("receiver", "State of the receivers").do(show(false, true)),
		}
	}
	return []*cliNode{
		kw("restconf", "RESTCONF: whether it answers, and where").do(func(c *cliCtx, _ []string) error { return c.showRESTCONF() }),
		kw("telemetry", "Model-driven telemetry",
			kw("ietf", "Subscriptions to YANG data",
				kw("subscription", "Subscriptions",
					kw("all", "All subscriptions", more()...).do(show(false, false)),
					param("<1-2147483647>", "Subscription number", more()...).do(show(false, false))).do(show(false, false)))),
	}
}

func (c *cliCtx) showRESTCONF() error {
	var st RESTCONFStatus
	if err := c.get("/api/restconf", &st); err != nil {
		return err
	}
	w := c.out
	switch {
	case !st.Enabled:
		fmt.Fprintln(w, "RESTCONF is off (restconf).")
		return nil
	case st.Listen == "":
		fmt.Fprintln(w, "RESTCONF is configured, but there is no web server (ip http server ADDRESS:PORT).")
	case !st.HTTPS:
		fmt.Fprintln(w, "RESTCONF is configured, but does not answer: it needs HTTPS (ip http secure-server).")
	default:
		fmt.Fprintf(w, "RESTCONF answers on https://%s%s\n", st.Listen, restconfRoot)
	}
	fmt.Fprintf(w, "  YANG modules: %d\n  Open event streams: %d of %d\n", st.Modules, st.Streams, telMaxStreams)
	return nil
}

func (c *cliCtx) showTelemetry(id int, detail, receivers bool) error {
	var all []TelemetryStatus
	if err := c.get("/api/telemetry", &all); err != nil {
		return err
	}
	w := c.out
	var subs []TelemetryStatus
	for _, s := range all {
		if id == 0 || s.ID == id {
			subs = append(subs, s)
		}
	}
	if len(subs) == 0 {
		fmt.Fprintln(w, "No such telemetry subscription.")
		return nil
	}
	policy := func(s TelemetryStatus) string {
		switch {
		case s.OnChange:
			return "on-change"
		case s.Period > 0:
			return fmt.Sprintf("periodic %d", s.Period)
		}
		return "none"
	}
	if !detail && !receivers {
		fmt.Fprintf(w, "%-10s %-8s %-18s %-9s %s\n", "ID", "State", "Update policy", "Receivers", "Filter")
		for _, s := range subs {
			fmt.Fprintf(w, "%-10d %-8s %-18s %-9d %s\n", s.ID, s.State, policy(s), len(s.Receivers), s.Filter)
		}
		return nil
	}
	for i, s := range subs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "Telemetry subscription %d: %s\n", s.ID, s.State)
		if s.Reason != "" {
			fmt.Fprintf(w, "  Reason: %s\n", s.Reason)
		}
		if detail {
			fmt.Fprintf(w, "  Filter: %s\n  Update policy: %s\n", orStr(s.Filter, "none"), policy(s))
			if s.Encoding != "" {
				fmt.Fprintf(w, "  Encoding: %s\n", s.Encoding)
			}
			if s.SourceVRF != "" || s.SourceAddress != "" {
				fmt.Fprintf(w, "  Source: address %s, VRF %s\n", orStr(s.SourceAddress, "any"), orStr(s.SourceVRF, "default"))
			}
			fmt.Fprintf(w, "  Updates: %d, failed: %d, last took %d ms\n  Event stream clients: %d\n", s.Updates, s.Failed, s.BuildMS, s.StreamClients)
			if s.LastError != "" {
				fmt.Fprintf(w, "  Last error: %s\n", s.LastError)
			}
		}
		for _, r := range s.Receivers {
			prof := ""
			if r.Profile != "" {
				prof = " profile " + r.Profile
			}
			fmt.Fprintf(w, "  Receiver %s port %d, %s%s: %s for %s\n", r.Address, r.Port, r.Protocol, prof, r.State, time.Since(r.Since).Round(time.Second))
			fmt.Fprintf(w, "    Sent: %d messages, %d bytes; dropped: %d messages\n", r.Sent, r.SentBytes, r.Dropped)
			if r.LastError != "" {
				fmt.Fprintf(w, "    Last error: %s\n", strings.TrimSpace(r.LastError))
			}
		}
	}
	return nil
}
