package main

// ============================================================================
// "system mode maintenance" (after NX-OS): the router keeps forwarding, but asks
// everybody to use other paths, so that it can be restarted or replaced without loss
// when there is a second one. It is an overlay on the configuration the units see; the
// configuration itself, and what is saved, only has this one line. Saved, it holds
// over a restart: the router comes back without taking traffic until "no system mode
// maintenance".
//
// All of it is done by settings that exist and change in place: BGP graceful shutdown
// (RFC 8326), the maximum metric of OSPF and OSPFv3 (RFC 6987), the overload bit of
// IS-IS, the lowest priority of VRRP and HSRP.
// ============================================================================

import (
	"fmt"
	"net/http"
	"slices"
)

// maintain changes c, which must not be shared, when the router is in maintenance mode.
func maintain(c *Config) {
	if c.System == nil || !c.System.Maintenance {
		return
	}
	if c.BGP != nil {
		c.BGP.GracefulShutdown = true
	}
	metric := func(m *OSPFMaxMetric, v2 bool) *OSPFMaxMetric {
		var n OSPFMaxMetric
		if m != nil {
			n = *m
		}
		n.Administrative, n.OnStartup = true, 0
		if v2 { // what this router attaches for others, too
			most := uint32(ospfMaxMetricLSA)
			n.External, n.Summary = &most, &most
		}
		return &n
	}
	for _, i := range c.igpInstances() {
		if i.OSPF != nil {
			i.OSPF.MaxMetric = metric(i.OSPF.MaxMetric, true)
		}
		for _, o := range []*OSPF6Config{i.OSPF6, i.OSPF6v4} {
			if o != nil {
				o.MaxMetric = metric(o.MaxMetric, false)
			}
		}
		if i.ISIS != nil {
			i.ISIS.SetOverload, i.ISIS.OverloadOnStartup = true, 0
		}
	}
	for i := range c.VRRP {
		c.VRRP[i].Priority = 1
	}
	for i := range c.HSRP {
		none := 0
		c.HSRP[i].Priority = &none
	}
}

// SystemMode is GET /api/system/mode.
type SystemMode struct {
	Mode    string   `json:"mode"` // normal, maintenance
	Drained []string `json:"drained"`
	// Holds is what still brings traffic here.
	Holds []string `json:"holds"`
}

func systemMode(c *Config, vrrp []VRRPStatus, hsrp []HSRPStatus) SystemMode {
	s := SystemMode{Mode: "normal", Drained: []string{}, Holds: []string{}}
	if c.System == nil || !c.System.Maintenance {
		return s
	}
	s.Mode = "maintenance"
	did := func(on bool, what string) {
		if on {
			s.Drained = append(s.Drained, what)
		}
	}
	holds := func(on bool, f string, a ...any) {
		if on {
			s.Holds = append(s.Holds, fmt.Sprintf(f, a...))
		}
	}
	var v2, v3, is bool
	for _, i := range c.igpInstances() {
		v2, v3, is = v2 || i.OSPF != nil, v3 || i.OSPF6 != nil || i.OSPF6v4 != nil, is || i.ISIS != nil && i.ISIS.NET != ""
	}
	did(c.BGP != nil, "BGP: graceful shutdown to every external neighbor")
	did(v2, "OSPF: maximum metric")
	did(v3, "OSPFv3: maximum metric")
	did(is, "IS-IS: overload bit")
	did(len(c.VRRP) > 0, "VRRP: priority 1")
	did(len(c.HSRP) > 0, "HSRP: priority 0")
	for _, g := range vrrp {
		holds(g.State == "Master", "VRRP group %d on %s: no other router has taken over", g.ID, g.Interface)
	}
	for _, g := range hsrp {
		holds(g.State == "Active", "HSRP group %d on %s: no other router has taken over (it needs \"standby %d preempt\")", g.ID, g.Interface, g.ID)
	}
	holds(maintainOther(c), "RIP, EIGRP and Babel have no way to ask for other paths")
	return s
}

func maintainOther(c *Config) bool {
	return c.RIP != nil || len(c.EIGRP) > 0 || c.Babel != nil ||
		slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.RIP != nil || v.Babel != nil })
}

func (r *Router) modeAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/system/mode", func(w http.ResponseWriter, _ *http.Request) {
		h := r.haState()
		js(w, systemMode(r.config(), h.vrrp.status(""), h.hsrp.status("")))
	})
}

func (c *cliCtx) showSystemMode() error {
	var s SystemMode
	if err := c.get("/api/system/mode", &s); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "System mode: %s\n", s.Mode)
	for _, d := range s.Drained {
		fmt.Fprintf(c.out, "  %s\n", d)
	}
	for _, h := range s.Holds {
		fmt.Fprintf(c.out, "%% %s\n", h)
	}
	return nil
}

// systemModeNode is "system mode maintenance" in configuration mode.
func systemModeNode() *cliNode {
	return kw("system", "The router as a whole",
		kw("mode", "How the router takes part in the network",
			kw("maintenance", "Keep forwarding, but ask the other routers to use other paths").set(func(b *iosB, _ []string) error {
				b.sysCfg().Maintenance = true
				return nil
			})))
}
