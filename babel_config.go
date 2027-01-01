package main

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

// Configuration of Babel. Config.Babel is "router babel" and VRFConfig.Babel "router babel
// vrf NAME"; the interface commands are in Config.BabelIfaces, whatever table the interface
// is in. An instance runs in every table that has an interface with "babel enable", whether
// it has a router block or not.

// BabelConfig is one instance.
type BabelConfig struct {
	RouterID       string               `json:"router_id,omitempty"` // 8 octets; none: random, new at every start
	PassiveDefault bool                 `json:"passive_interface_default,omitempty"`
	Passive        []string             `json:"passive_interfaces,omitempty"`
	NonPassive     []string             `json:"no_passive_interfaces,omitempty"`
	Redistribute   []string             `json:"redistribute,omitempty"`
	RedistOptions  map[string]IGPRedist `json:"redistribute_options,omitempty"`
	DefaultInfo    *IGPDefaultInfo      `json:"default_information,omitempty"`
	DefaultMetric  int                  `json:"default_metric,omitempty"` // of redistributed routes
	Distance       int                  `json:"distance,omitempty"`       // 0 is 100
	Filters        []BabelFilter        `json:"distribute_lists,omitempty"`
	BFD            bool                 `json:"bfd,omitempty"` // bfd all-interfaces
}

// BabelFilter is "distribute-list prefix NAME in|out [IF]". The name is that of an IPv4
// prefix list, an IPv6 one, or both.
type BabelFilter struct {
	Prefix    string `json:"prefix_list"`
	Out       bool   `json:"out,omitempty"`
	Interface string `json:"interface,omitempty"`
}

// BabelIface is the "babel ..." lines of an interface.
type BabelIface struct {
	Name           string        `json:"name"`
	Enable         bool          `json:"enable,omitempty"`
	LinkType       string        `json:"link_type,omitempty"` // wired, wireless or tunnel; "": found out
	Cost           int           `json:"cost,omitempty"`
	HelloInterval  int           `json:"hello_interval_ms,omitempty"`
	UpdateInterval int           `json:"update_interval,omitempty"` // seconds
	SplitHorizon   *bool         `json:"split_horizon,omitempty"`
	RTT            *BabelRTTCost `json:"rtt_cost,omitempty"`
	AuthMode       string        `json:"authentication_mode,omitempty"`
	KeyChain       string        `json:"authentication_key_chain,omitempty"`
	AuthOptional   bool          `json:"authentication_accept_unauthenticated,omitempty"`
	BFD            string        `json:"bfd,omitempty"` // "", enable or disable
}

// BabelRTTCost is "babel rtt-cost PENALTY [min MS max MS]" (RFC 9616): what a slow link costs
// on top. Min 0 and Max 0 are 10 and 120.
type BabelRTTCost struct {
	Penalty int `json:"penalty"` // 0: none
	Min     int `json:"min_ms,omitempty"`
	Max     int `json:"max_ms,omitempty"`
}

const (
	distBabel        = 100 // as FRR
	babelHoldDist    = 254 // the unreachable route of a prefix that was just lost
	babelWired       = "wired"
	babelWireless    = "wireless"
	babelTunnel      = "tunnel"
	babelMaxInterval = 600 // seconds: the wire has 16 bits of centiseconds
)

func (b *BabelConfig) routeMaps() []string {
	var out []string
	for _, o := range b.RedistOptions {
		if o.RouteMap != "" {
			out = append(out, o.RouteMap)
		}
	}
	if b.DefaultInfo != nil && b.DefaultInfo.RouteMap != "" {
		out = append(out, b.DefaultInfo.RouteMap)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// babelConf is the instance of a table, nil when it has no router block.
func (c *Config) babelConf(vrf string) *BabelConfig {
	if vrf == "" {
		return c.Babel
	}
	if v := c.vrfConf(vrf); v != nil {
		return v.Babel
	}
	return nil
}

// validateBabel checks every instance and interface (called by parseConfig).
func (c *Config) validateBabel() error {
	c.settleBabelIfaces()
	tables := []string{""}
	for _, v := range c.VRFs {
		tables = append(tables, v.Name)
	}
	for _, vrf := range tables {
		if b := c.babelConf(vrf); b != nil {
			if err := b.validate(c); err != nil {
				return fmt.Errorf("babel%s: %w", vrfNote(vrf), err)
			}
		}
	}
	seen := map[string]bool{}
	for i := range c.BabelIfaces {
		f := &c.BabelIfaces[i]
		if f.Name == "" || seen[f.Name] {
			return fmt.Errorf("babel_interfaces: empty or repeated interface name %q", f.Name)
		}
		seen[f.Name] = true
		if err := f.validate(); err != nil {
			return fmt.Errorf("interface %s: babel: %w", f.Name, err)
		}
	}
	return nil
}

func (b *BabelConfig) validate(c *Config) error {
	if b.RouterID != "" {
		id, err := parseBabelID(b.RouterID)
		if err != nil {
			return err
		}
		b.RouterID = id.String()
	}
	for _, p := range b.Redistribute {
		if !slices.Contains(redistProtos, p) || p == "babel" {
			return fmt.Errorf("redistribute %s: unknown protocol", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(b.RedistOptions)) {
		o := b.RedistOptions[p]
		if !slices.Contains(b.Redistribute, p) {
			return fmt.Errorf("redistribute %s: options without the protocol", p)
		}
		if o.MetricType != 0 {
			return fmt.Errorf("redistribute %s: metric-type is not supported", p)
		}
		if o.Metric != nil && *o.Metric >= babelInfinity {
			return fmt.Errorf("redistribute %s: metric must be 0-65534", p)
		}
	}
	if d := b.DefaultInfo; d != nil && (d.MetricType != 0 || d.Metric != nil && *d.Metric >= babelInfinity) {
		return fmt.Errorf("default-information: the metric must be 0-65534, without a metric-type")
	}
	for _, rm := range b.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("route-map %q is not defined", rm)
		}
	}
	if b.DefaultMetric < 0 || b.DefaultMetric >= babelInfinity {
		return fmt.Errorf("default-metric must be 0-65534")
	}
	if b.Distance < 0 || b.Distance > 255 {
		return fmt.Errorf("distance must be 1-255")
	}
	for _, f := range b.Filters {
		if f.Prefix == "" {
			return fmt.Errorf("distribute-list needs a prefix list")
		}
	}
	return nil
}

func (f *BabelIface) validate() error {
	if !slices.Contains([]string{"", babelWired, babelWireless, babelTunnel}, f.LinkType) {
		return fmt.Errorf("link-type must be wired, wireless or tunnel")
	}
	if f.Cost < 0 || f.Cost >= babelInfinity {
		return fmt.Errorf("cost must be 1-65534")
	}
	if f.HelloInterval != 0 && (f.HelloInterval < 50 || f.HelloInterval > babelMaxInterval*1000/3) { // an IHU promises three times this
		return fmt.Errorf("hello-interval must be 50 ms to %d seconds", babelMaxInterval/3)
	}
	if f.UpdateInterval < 0 || f.UpdateInterval > babelMaxInterval {
		return fmt.Errorf("update-interval must be 1-%d seconds", babelMaxInterval)
	}
	if r := f.RTT; r != nil {
		lo, hi := r.bounds()
		if r.Penalty < 0 || r.Penalty >= babelInfinity || r.Min < 0 || r.Max < 0 || lo >= hi || r.Max > 60000 {
			return fmt.Errorf("rtt-cost needs a penalty of 0-65534 and a minimum below the maximum")
		}
	}
	if !slices.Contains([]string{"", babelHMACSHA256, babelBLAKE2s}, f.AuthMode) {
		return fmt.Errorf("authentication mode must be %s or %s", babelHMACSHA256, babelBLAKE2s)
	}
	if !slices.Contains([]string{"", "enable", "disable"}, f.BFD) {
		return fmt.Errorf("bfd must be enable or disable")
	}
	return nil
}

func (r *BabelRTTCost) bounds() (lo, hi int) { return cmp.Or(r.Min, 10), cmp.Or(r.Max, 120) }

// settleBabelIfaces drops entries that say nothing and orders the rest, so that the text
// and the JSON form of a configuration agree.
func (c *Config) settleBabelIfaces() {
	c.BabelIfaces = slices.DeleteFunc(c.BabelIfaces, func(f BabelIface) bool { return f.Name != "" && len(babelIfaceLines(&f)) == 0 })
	slices.SortStableFunc(c.BabelIfaces, func(a, b BabelIface) int {
		switch {
		case ifaceLess(a.Name, b.Name):
			return -1
		case ifaceLess(b.Name, a.Name):
			return 1
		}
		return 0
	})
	if len(c.BabelIfaces) == 0 {
		c.BabelIfaces = nil
	}
}

// ---- the running configuration

// babelRun is what an instance runs on: its block and the interfaces of its table.
type babelRun struct {
	Conf   BabelConfig
	Ifaces map[string]BabelIface
}

// babelRunOf is nil when nothing runs in the table.
func babelRunOf(c *Config, vrf string) *babelRun {
	run := &babelRun{Ifaces: map[string]BabelIface{}}
	for _, f := range c.BabelIfaces {
		if v, _ := c.ifaceRefVRF(f.Name, ""); f.Enable && v == vrf {
			run.Ifaces[f.Name] = f
		}
	}
	if len(run.Ifaces) == 0 {
		return nil
	}
	if b := c.babelConf(vrf); b != nil {
		run.Conf = *b
	}
	return run
}

func (r *babelRun) policyRefs() []string {
	out := r.Conf.routeMaps()
	for _, f := range r.Conf.Filters {
		out = append(out, f.Prefix)
	}
	return out
}

func (r *babelRun) distance() uint8 { return uint8(cmp.Or(r.Conf.Distance, distBabel)) }

func (r *babelRun) passive(d *babelLink) bool {
	return d.Loop || slices.Contains(r.Conf.Passive, d.Name) || r.Conf.PassiveDefault && !slices.Contains(r.Conf.NonPassive, d.Name)
}

func (r *babelRun) bfdOn(f BabelIface) bool {
	return f.BFD == "enable" || r.Conf.BFD && f.BFD != "disable"
}

func babelWantsBFD(c *Config) bool {
	for _, t := range append([]VRFConfig{{}}, c.VRFs...) {
		if run := babelRunOf(c, t.Name); run != nil {
			for _, f := range run.Ifaces {
				if run.bfdOn(f) {
					return true
				}
			}
		}
	}
	return false
}

// babelParams are an interface's settings with the defaults filled in.
type babelParams struct {
	Type          string
	Cost          uint16
	Hello, Update time.Duration
	Split         bool
	Penalty       int
	RTTMin        time.Duration
	RTTMax        time.Duration
}

func (f BabelIface) params(wireless bool) babelParams {
	p := babelParams{Type: f.LinkType, Cost: uint16(f.Cost), Hello: time.Duration(cmp.Or(f.HelloInterval, 4000)) * time.Millisecond}
	if p.Type == "" {
		p.Type = babelWired
		if wireless {
			p.Type = babelWireless
		}
	}
	p.Split = p.Type != babelWireless
	if f.SplitHorizon != nil {
		p.Split = *f.SplitHorizon
	}
	if p.Cost == 0 {
		p.Cost = 96
		if p.Type == babelWireless {
			p.Cost = 256
		}
	}
	p.Update = time.Duration(f.UpdateInterval) * time.Second
	if p.Update == 0 {
		p.Update = min(max(4*p.Hello, time.Second), babelMaxInterval*time.Second)
	}
	rtt := f.RTT
	if rtt == nil {
		rtt = &BabelRTTCost{}
		if p.Type == babelTunnel {
			rtt.Penalty = 150
		}
	}
	lo, hi := rtt.bounds()
	p.Penalty, p.RTTMin, p.RTTMax = rtt.Penalty, time.Duration(lo)*time.Millisecond, time.Duration(hi)*time.Millisecond
	return p
}

// ---- interfaces

// babelLink is an interface of the instance's table.
type babelLink struct {
	Name     string
	Index    int
	MTU      int
	Up       bool
	Loop     bool
	Wireless bool
	V4, V6   []netip.Prefix // address/length; V6 without link-local ones
	LL       netip.Addr
}

func (d *babelLink) equal(o *babelLink) bool {
	return d.Name == o.Name && d.Index == o.Index && d.MTU == o.MTU && d.Up == o.Up && d.LL == o.LL && d.Wireless == o.Wireless &&
		slices.Equal(d.V4, o.V4) && slices.Equal(d.V6, o.V6)
}

// babelScan finds the named interfaces in a table (vrf "" is the default one).
func babelScan(vrf string, names []string) []babelLink {
	var out []babelLink
	for _, n := range names {
		ifc, err := net.InterfaceByName(n)
		if err != nil || ifaceMaster(n) != vrf {
			continue
		}
		d := babelLink{Name: n, Index: ifc.Index, MTU: ifc.MTU, Loop: isLoopback(n),
			Up: ifc.Flags&net.FlagUp != 0 && (ifc.Flags&net.FlagRunning != 0 || isLoopback(n))}
		if _, err := os.Stat("/sys/class/net/" + n + "/wireless"); err == nil {
			d.Wireless = true
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			switch {
			case err != nil || p.Addr().IsLoopback():
			case p.Addr().Is4():
				d.V4 = append(d.V4, p)
			case p.Addr().IsLinkLocalUnicast():
				if !d.LL.IsValid() {
					d.LL = p.Addr()
				}
			default:
				d.V6 = append(d.V6, p)
			}
		}
		out = append(out, d)
	}
	return out
}

// ---- units

// babelUnit is the instance of a table.
// babelLeftover tells whether a route of a RTM_NEWROUTE dump is a Babel route in table, and
// gives the message that deletes it. A process that crashed leaves its routes in the kernel:
// nobody would ever withdraw those whose destination has gone meanwhile, and the others would
// be used while the new process still listens (startQuiet).
func babelLeftover(d []byte, table uint32) ([]byte, bool) {
	if len(d) < 12 || d[5] != routeProto("babel") {
		return nil, false
	}
	c := slices.Clone(d)
	c[5] = rtprotBGPNum // the rest of the checks are BGP's (bgp_grrestart.go)
	k, ok := parseGRRoute(c, []uint32{table})
	if !ok {
		return nil, false
	}
	return igpDeleteMsg("babel", k), true
}

func (r *Router) babelUnit(vrf string) *unit {
	name, field := "babel", &r.babel
	if vrf != "" {
		name, field = "babel vrf "+vrf, &r.vrfIGPOf(vrf).babel
	}
	conf := func(c *Config) *babelRun { return babelRunOf(c, vrf) }
	u := igpUnit(r, name, field, conf,
		func(old, new *babelRun) string { return "" },
		func(c *Config) (*Babel, error) {
			rib := r.mrib
			if vrf != "" {
				var err error
				if rib, err = r.vrfRIBFor(vrf); err != nil {
					return nil, err
				}
			}
			table := uint32(rtTableMain)
			if vrf != "" {
				table = c.vrfTable(vrf)
			}
			p := newBabel(vrf, conf(c), rib)
			if p.live = takeLiveState(name); p.live == nil || p.live.sweep == nil { // dv_live.go
				babelDropLeftovers(table)
			}
			return p, nil
		},
		func(p *Babel, b *BFD) { p.mu.Lock(); p.bfd = b; p.mu.Unlock() },
		func(run *babelRun) []string { return run.policyRefs() })
	u.spec = func(c *Config) any { // not the router ID of the other protocols
		run := conf(c)
		if run == nil {
			return nil
		}
		return struct {
			Run *babelRun
			Pol string
		}{run, igpPolicySpec(c, run.policyRefs())}
	}
	u.restart = func(old, new *Config) string {
		if a, b := conf(old), conf(new); a.Conf.RouterID != b.Conf.RouterID {
			return "the router-id changed"
		}
		return ""
	}
	if vrf != "" {
		u.deps = []string{"vrf " + vrf}
	}
	return u
}
