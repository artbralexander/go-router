package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// MPLS traffic engineering: the configuration model. See docs/mpls-te.md.

const (
	modeMPLSTE = "mpls-te" // GREConfig.Mode of "tunnel mode mpls traffic-eng"

	teMaxKbps      = 1_000_000_000 // 1 Tb/s, far within what a TE link TLV can say exactly enough
	teDefaultPrio  = 7
	teDefaultReopt = 3600
	teMaxHops      = 64
)

// TEConfig is everything about traffic engineering that is not a tunnel's or an IGP's.
type TEConfig struct {
	Tunnels bool `json:"tunnels,omitempty"` // mpls traffic-eng tunnels
	// Reopt is "mpls traffic-eng reoptimize timers frequency": seconds, 0 never; nil is an hour.
	Reopt *int `json:"reoptimize_seconds,omitempty"`
	// RefreshMS and Misses are "ip rsvp signalling refresh interval|misses" (30000 and 4).
	RefreshMS int  `json:"rsvp_refresh_ms,omitempty"`
	Misses    int  `json:"rsvp_refresh_misses,omitempty"`
	Reduction bool `json:"rsvp_refresh_reduction,omitempty"` // RFC 2961
	Hello     bool `json:"rsvp_hello,omitempty"`

	Interfaces []TEIface `json:"interfaces,omitempty"`
	Paths      []TEPath  `json:"explicit_paths,omitempty"`
}

// TEIface is one physical interface.
type TEIface struct {
	Name    string `json:"name"`
	Tunnels bool   `json:"tunnels,omitempty"`
	RSVP    bool   `json:"rsvp,omitempty"`           // ip rsvp bandwidth
	Kbps    int    `json:"bandwidth_kbps,omitempty"` // 0: three quarters of the link
	FlowMax int    `json:"flow_max_kbps,omitempty"`  // of a single reservation; 0: no limit
	// Weight is the TE metric (nil: the IGP's), Flags the attribute flags (link colours).
	Weight *uint32 `json:"administrative_weight,omitempty"`
	Flags  uint32  `json:"attribute_flags,omitempty"`
	// Backup are the tunnels that protect LSPs over this link (RFC 4090).
	Backup []string `json:"backup_tunnels,omitempty"`
}

func (i *TEIface) empty() bool {
	return !i.Tunnels && !i.RSVP && i.Weight == nil && i.Flags == 0 && len(i.Backup) == 0
}

// TEPath is "ip explicit-path name NAME".
type TEPath struct {
	Name string  `json:"name"`
	Hops []TEHop `json:"hops,omitempty"`
}

// TEHop is one line of it: an address to pass next, to pass somewhere later, or to avoid.
type TEHop struct {
	Index   int    `json:"index"`
	Addr    string `json:"address"`
	Loose   bool   `json:"loose,omitempty"`
	Exclude bool   `json:"exclude,omitempty"`
}

// TETunnel is "tunnel mpls traffic-eng ..." of a tunnel interface.
type TETunnel struct {
	Options   []TEPathOption `json:"path_options,omitempty"`
	Kbps      int            `json:"bandwidth_kbps,omitempty"`
	Setup     *int           `json:"setup_priority,omitempty"` // nil: 7
	Hold      *int           `json:"hold_priority,omitempty"`  // nil: the setup priority
	Affinity  *TEAffinity    `json:"affinity,omitempty"`       // nil: 0x0 mask 0xFFFF
	Metric    string         `json:"path_metric,omitempty"`    // igp; "" is te
	Autoroute bool           `json:"autoroute_announce,omitempty"`
	ARMetric  *TEAutoMetric  `json:"autoroute_metric,omitempty"`
	Record    bool           `json:"record_route,omitempty"`
	FRR       bool           `json:"fast_reroute,omitempty"`
}

type TEAffinity struct {
	Value uint32 `json:"value"`
	Mask  uint32 `json:"mask"`
}

// TEAutoMetric is "autoroute metric": the cost of the tunnel instead of the path's, or
// what to add to that.
type TEAutoMetric struct {
	Relative bool `json:"relative,omitempty"`
	Value    int  `json:"value"`
}

// TEPathOption is "path-option N ...": tried in the order of the numbers.
type TEPathOption struct {
	Pref     int    `json:"preference"`
	Explicit string `json:"explicit,omitempty"` // the name of a path; "" is dynamic
	Lockdown bool   `json:"lockdown,omitempty"` // no reoptimization
}

// TEIGPConfig is "mpls traffic-eng ..." of router ospf and router isis.
type TEIGPConfig struct {
	RouterID string   `json:"router_id,omitempty"` // the interface whose address names this router
	Areas    []string `json:"areas,omitempty"`     // OSPF
	Levels   []int    `json:"levels,omitempty"`    // IS-IS
}

func (c *TEIGPConfig) on() bool { return c != nil && len(c.Areas)+len(c.Levels) > 0 }

func (c *Config) teOn() bool { return c.TE != nil && c.TE.Tunnels }

func (t *TEConfig) iface(name string) *TEIface {
	if t == nil {
		return nil
	}
	for i := range t.Interfaces {
		if t.Interfaces[i].Name == name {
			return &t.Interfaces[i]
		}
	}
	return nil
}

func (t *TEConfig) path(name string) *TEPath {
	if t == nil {
		return nil
	}
	for i := range t.Paths {
		if t.Paths[i].Name == name {
			return &t.Paths[i]
		}
	}
	return nil
}

// teIfaces lists the interfaces traffic engineering runs on.
func (c *Config) teIfaces() []string {
	if !c.teOn() {
		return nil
	}
	var out []string
	for _, i := range c.TE.Interfaces {
		if i.Tunnels {
			out = append(out, i.Name)
		}
	}
	return out
}

func (t *TETunnel) prio() (setup, hold uint8) {
	setup, hold = teDefaultPrio, teDefaultPrio
	if t != nil && t.Setup != nil {
		setup, hold = uint8(*t.Setup), uint8(*t.Setup)
		if t.Hold != nil {
			hold = uint8(*t.Hold)
		}
	}
	return setup, hold
}

func (t *TETunnel) affinity() TEAffinity {
	if t == nil || t.Affinity == nil {
		return TEAffinity{0, 0xffff}
	}
	return *t.Affinity
}

// teTunnelProblem says why a tunnel cannot come up whatever the network does, or "".
func (c *Config) teTunnelProblem(ic *InterfaceConf) string {
	g := ic.GRE
	switch {
	case !c.teOn():
		return "mpls traffic-eng tunnels is not configured"
	case ic.Shutdown:
		return "administratively down"
	case ic.VRF != "" || g.VRF != "":
		return "traffic engineering tunnels in a VRF are not supported"
	case g.Destination == "":
		return "no tunnel destination"
	case g.TE == nil || len(g.TE.Options) == 0:
		return "no path option"
	}
	if a, err := netip.ParseAddr(g.Destination); err != nil || !a.Is4() {
		return "the tunnel destination must be the IPv4 router ID of the tail"
	}
	if (c.OSPF == nil || !c.OSPF.TE.on()) && (c.ISIS == nil || !c.ISIS.TE.on()) {
		return "no IGP has mpls traffic-eng area or level"
	}
	return ""
}

// validateTE checks what no later line can repair, and brings the lists into one order.
func (c *Config) validateTE() error {
	for _, ic := range c.Interfaces {
		if ic.GRE == nil || ic.GRE.TE == nil {
			continue
		}
		if err := ic.GRE.TE.validate(); err != nil {
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
	}
	for _, x := range []struct {
		n string
		t *TEIGPConfig
	}{{"ospf", c.teOSPF()}, {"isis", c.teISIS()}} {
		if x.t == nil {
			continue
		}
		for _, l := range x.t.Levels {
			if l != 1 && l != 2 {
				return fmt.Errorf("%s: mpls traffic-eng level %d", x.n, l)
			}
		}
		for i, a := range x.t.Areas {
			v, err := netip.ParseAddr(a)
			if err != nil || !v.Is4() {
				return fmt.Errorf("%s: mpls traffic-eng area %q", x.n, a)
			}
			x.t.Areas[i] = v.String()
		}
		slices.Sort(x.t.Levels)
		slices.SortFunc(x.t.Areas, func(a, b string) int { return netip.MustParseAddr(a).Compare(netip.MustParseAddr(b)) })
		x.t.Levels, x.t.Areas = slices.Compact(x.t.Levels), slices.Compact(x.t.Areas)
	}
	t := c.TE
	if t == nil {
		return nil
	}
	if t.Reopt != nil && (*t.Reopt < 0 || *t.Reopt > 604800) {
		return fmt.Errorf("mpls traffic-eng reoptimize timers frequency must be 0-604800")
	}
	if t.RefreshMS != 0 && (t.RefreshMS < 1000 || t.RefreshMS > 600000) {
		return fmt.Errorf("ip rsvp signalling refresh interval must be 1000-600000 ms")
	}
	if t.Misses != 0 && (t.Misses < 2 || t.Misses > 10) {
		return fmt.Errorf("ip rsvp signalling refresh misses must be 2-10")
	}
	seen := map[string]bool{}
	t.Interfaces = slices.DeleteFunc(t.Interfaces, func(i TEIface) bool { return i.empty() })
	for _, i := range t.Interfaces {
		if err := validIfname(i.Name); err != nil {
			return fmt.Errorf("mpls traffic-eng: %w", err)
		}
		if seen[i.Name] {
			return fmt.Errorf("mpls traffic-eng: interface %s appears twice", i.Name)
		}
		seen[i.Name] = true
		if i.Kbps < 0 || i.Kbps > teMaxKbps || i.FlowMax < 0 || i.FlowMax > teMaxKbps {
			return fmt.Errorf("interface %s: ip rsvp bandwidth must be 1-%d", i.Name, teMaxKbps)
		}
		slices.Sort(i.Backup)
	}
	slices.SortFunc(t.Interfaces, func(a, b TEIface) int { return cmp.Compare(a.Name, b.Name) })
	clear(seen)
	for _, p := range t.Paths {
		if p.Name == "" || seen[p.Name] {
			return fmt.Errorf("ip explicit-path name %q: empty or used twice", p.Name)
		}
		seen[p.Name] = true
		if len(p.Hops) > teMaxHops {
			return fmt.Errorf("ip explicit-path name %s: more than %d lines", p.Name, teMaxHops)
		}
		for i, h := range p.Hops {
			if a, err := netip.ParseAddr(h.Addr); err != nil || !a.Is4() {
				return fmt.Errorf("ip explicit-path name %s: %q is no IPv4 address", p.Name, h.Addr)
			}
			if h.Index < 1 || h.Index > 65535 || slices.ContainsFunc(p.Hops[:i], func(o TEHop) bool { return o.Index == h.Index }) {
				return fmt.Errorf("ip explicit-path name %s: index %d is out of range or used twice", p.Name, h.Index)
			}
		}
		slices.SortFunc(p.Hops, func(a, b TEHop) int { return a.Index - b.Index })
	}
	slices.SortFunc(t.Paths, func(a, b TEPath) int { return cmp.Compare(a.Name, b.Name) })
	if jsonEqual(t, &TEConfig{}) {
		c.TE = nil
	}
	return nil
}

func (c *Config) teOSPF() *TEIGPConfig {
	if c.OSPF == nil {
		return nil
	}
	return c.OSPF.TE
}

func (c *Config) teISIS() *TEIGPConfig {
	if c.ISIS == nil {
		return nil
	}
	return c.ISIS.TE
}

func (t *TETunnel) validate() error {
	if t.Kbps < 0 || t.Kbps > teMaxKbps {
		return fmt.Errorf("tunnel mpls traffic-eng bandwidth must be 0-%d", teMaxKbps)
	}
	for _, p := range []*int{t.Setup, t.Hold} {
		if p != nil && (*p < 0 || *p > 7) {
			return fmt.Errorf("tunnel mpls traffic-eng priority must be 0-7")
		}
	}
	if s, h := t.prio(); h > s {
		// it would preempt itself, over and over (RFC 3209 4.7.3)
		return fmt.Errorf("tunnel mpls traffic-eng priority: the hold priority %d must not be worse than the setup priority %d", h, s)
	}
	if t.Metric != "" && t.Metric != "igp" {
		return fmt.Errorf("tunnel mpls traffic-eng path-selection metric must be igp or te")
	}
	if m := t.ARMetric; m != nil && (m.Relative && (m.Value < -10 || m.Value > 10) || !m.Relative && (m.Value < 1 || m.Value > 0x00ffffff)) {
		return fmt.Errorf("tunnel mpls traffic-eng autoroute metric is out of range")
	}
	for i, o := range t.Options {
		if o.Pref < 1 || o.Pref > 1000 || slices.ContainsFunc(t.Options[:i], func(x TEPathOption) bool { return x.Pref == o.Pref }) {
			return fmt.Errorf("tunnel mpls traffic-eng path-option %d is out of range or used twice", o.Pref)
		}
	}
	slices.SortFunc(t.Options, func(a, b TEPathOption) int { return a.Pref - b.Pref })
	return nil
}
