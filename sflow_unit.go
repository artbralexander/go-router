package main

// The sFlow agent's unit, endpoint and show command (sflow.go).

import (
	"encoding/json"
	"fmt"
	"net/http"
)

func (r *Router) sflowUnit(old, target *Config) *unit {
	// after the collector's VRF, whose device the socket is bound to
	var deps []string
	for _, c := range []*Config{old, target} {
		if c != nil && c.SFlow != nil && c.SFlow.VRF != "" && c.SFlow.VRF != "default" {
			deps = append(deps, "vrf "+c.SFlow.VRF)
		}
	}
	u := &unit{name: "sflow", class: classUpdate, deps: deps,
		spec: func(c *Config) any {
			if !c.SFlow.active() {
				return nil
			}
			return *c.SFlow
		},
		start: func(c *Config) error {
			sflow.configure(c)
			r.onStop("sflow", func() { sflow.configure(&Config{}) })
			return nil
		}}
	u.update = func(_, c *Config) error { sflow.configure(c); return nil }
	return u
}

func registerSFlowAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sflow", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sflow.status())
	})
}

func sflowShowNodes() []*cliNode {
	return []*cliNode{
		kw("sflow", "sFlow agent: collector, sampling and counters").do(func(c *cliCtx, _ []string) error { return c.showSFlow() }),
	}
}

func (c *cliCtx) showSFlow() error {
	var st SFlowStatus
	if err := c.get("/api/sflow", &st); err != nil {
		return err
	}
	w := c.out
	if !st.Running {
		fmt.Fprintln(w, "sFlow is not running (it needs sflow collector-ip and an sflow data-source).")
		return nil
	}
	vrf := st.VRF
	if vrf == "" {
		vrf = "default"
	}
	fmt.Fprintf(w, "sflow collector-ip %s vrf %s, port %d\n", st.Collector, vrf, st.Port)
	fmt.Fprintf(w, "sflow agent-ip %s\n", st.AgentIP)
	fmt.Fprintf(w, "sflow sampling-rate %d\n", st.SamplingRate)
	fmt.Fprintf(w, "sflow counter-poll-interval %d\n", st.PollInterval)
	fmt.Fprintf(w, "sflow max-sampled-size %d\n", st.MaxHeader)
	if st.Error != "" {
		fmt.Fprintf(w, "%% %s\n", st.Error)
	}
	fmt.Fprintf(w, "Datagrams sent %d, flow samples %d, counter samples %d, send errors %d\n", st.Datagrams, st.FlowSamples, st.CtrSamples, st.SendErrors)
	fmt.Fprintln(w, "Data sources:")
	for _, s := range st.Sources {
		line := fmt.Sprintf("  %-16s ifindex %-5d samples %d", s.Interface, s.IfIndex, s.Samples)
		if s.Error != "" {
			line += "  % " + s.Error
		}
		fmt.Fprintln(w, line)
	}
	return nil
}
