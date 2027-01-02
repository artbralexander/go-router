package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Configuration of EIGRP. Config.EIGRP mirrors the text: one entry per "router eigrp ..."
// (or "ipv6 router eigrp ..."), each with its address families. A process with a number is
// classic mode: the first address family is the router mode itself, the others its
// "address-family ipv4 vrf". A process with a name is named mode, where everything is
// inside address families. One autonomous system runs per address family and routing table.

// EIGRPProcess is one "router eigrp AS|NAME" or "ipv6 router eigrp AS".
type EIGRPProcess struct {
	Name     string    `json:"name"` // the AS number in classic mode
	V6       bool      `json:"ipv6,omitempty"`
	Shutdown bool      `json:"shutdown,omitempty"`
	AFs      []EIGRPAF `json:"address_families,omitempty"`
}

func (p *EIGRPProcess) classic() bool { return isDigits(p.Name) }

// EIGRPAF is one instance: an address family in a routing table.
type EIGRPAF struct {
	V6       bool   `json:"ipv6,omitempty"`
	VRF      string `json:"vrf,omitempty"`
	AS       int    `json:"as,omitempty"` // classic VRF families may lack it: then they do not run
	Shutdown bool   `json:"shutdown,omitempty"`
	RouterID string `json:"router_id,omitempty"`

	Networks       []string        `json:"networks,omitempty"` // IPv4
	PassiveDefault bool            `json:"passive_interface_default,omitempty"`
	Passive        []string        `json:"passive_interfaces,omitempty"`
	NonPassive     []string        `json:"no_passive_interfaces,omitempty"`
	Neighbors      []EIGRPNeighbor `json:"neighbors,omitempty"`
	Ifaces         []EIGRPIface    `json:"interfaces,omitempty"` // af-interface

	Redistribute  []string               `json:"redistribute,omitempty"`
	RedistOptions map[string]EIGRPRedist `json:"redistribute_options,omitempty"`
	DefaultMetric *EIGRPMetric           `json:"default_metric,omitempty"`

	Distance        int              `json:"distance_internal,omitempty"` // 90
	DistanceExt     int              `json:"distance_external,omitempty"` // 170
	DistributeLists []DistributeList `json:"distribute_lists,omitempty"`
	OffsetLists     []OffsetList     `json:"offset_lists,omitempty"`

	Variance     int      `json:"variance,omitempty"`      // 1
	MaximumPaths int      `json:"maximum_paths,omitempty"` // 4
	MaximumHops  int      `json:"maximum_hops,omitempty"`  // 100
	Weights      []int    `json:"metric_weights,omitempty"`
	RIBScale     int      `json:"rib_scale,omitempty"`   // named mode: 128
	ActiveTime   *int     `json:"active_time,omitempty"` // minutes, 3; 0 never gives up
	Stub         []string `json:"stub,omitempty"`
	AutoSummary  bool     `json:"auto_summary,omitempty"`
	BFD          bool     `json:"bfd,omitempty"`
}

// EIGRPNeighbor is "neighbor A.B.C.D IF": unicast instead of the group on that interface.
type EIGRPNeighbor struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
}

// EIGRPRedist holds the options of a redistribute line.
type EIGRPRedist struct {
	Metric   *EIGRPMetric `json:"metric,omitempty"`
	RouteMap string       `json:"route_map,omitempty"`
}

// EIGRPMetric is "BANDWIDTH DELAY RELIABILITY LOAD MTU", the delay in tens of microseconds.
type EIGRPMetric struct {
	Bandwidth   int `json:"bandwidth"`
	Delay       int `json:"delay"`
	Reliability int `json:"reliability"`
	Load        int `json:"load"`
	MTU         int `json:"mtu"`
}

func (m *EIGRPMetric) vec() eVec {
	return eVec{BW: uint64(max(m.Bandwidth, 1)), Delay: uint64(max(m.Delay, 1)) * eigrpTens, Rel: uint8(m.Reliability), Load: uint8(m.Load), MTU: uint32(m.MTU)}
}

func (m *EIGRPMetric) words() string {
	return fmt.Sprintf("%d %d %d %d %d", m.Bandwidth, m.Delay, m.Reliability, m.Load, m.MTU)
}

// EIGRPSummary is a summary address; its distance is that of the discard route.
type EIGRPSummary struct {
	Prefix   string `json:"prefix"`
	Distance int    `json:"distance,omitempty"` // 5; 255 installs none
}

// EIGRPIface is what an interface's commands say: those of classic mode with the AS they
// name, or an af-interface of named mode. A nil field is not configured.
type EIGRPIface struct {
	Name string `json:"name,omitempty"` // af-interface
	AS   int    `json:"as,omitempty"`   // classic
	V6   bool   `json:"ipv6,omitempty"` // classic

	Enable       bool           `json:"enable,omitempty"` // "ipv6 eigrp AS"
	Hello        int            `json:"hello_interval,omitempty"`
	Hold         int            `json:"hold_time,omitempty"`
	AuthMode     string         `json:"authentication_mode,omitempty"` // md5 or hmac-sha-256
	KeyChain     string         `json:"authentication_key_chain,omitempty"`
	Key          string         `json:"authentication_key,omitempty"` // of hmac-sha-256
	SplitHorizon *bool          `json:"split_horizon,omitempty"`
	NextHopSelf  *bool          `json:"next_hop_self,omitempty"`
	Passive      *bool          `json:"passive,omitempty"`  // named mode
	Shutdown     *bool          `json:"shutdown,omitempty"` // named mode
	BFD          *bool          `json:"bfd,omitempty"`      // named mode
	Summaries    []EIGRPSummary `json:"summary_addresses,omitempty"`
}

// over is the interface's settings on top of the "af-interface default" ones.
func (i EIGRPIface) over(d EIGRPIface) EIGRPIface {
	out := i
	out.Hello, out.Hold = cmp.Or(i.Hello, d.Hello), cmp.Or(i.Hold, d.Hold)
	if i.AuthMode == "" {
		out.AuthMode, out.Key = d.AuthMode, d.Key
	}
	out.KeyChain = cmp.Or(i.KeyChain, d.KeyChain)
	or := func(a, b *bool) *bool {
		if a != nil {
			return a
		}
		return b
	}
	out.SplitHorizon, out.NextHopSelf = or(i.SplitHorizon, d.SplitHorizon), or(i.NextHopSelf, d.NextHopSelf)
	out.Passive, out.Shutdown, out.BFD = or(i.Passive, d.Passive), or(i.Shutdown, d.Shutdown), or(i.BFD, d.BFD)
	return out
}

func isOff(b *bool) bool { return b != nil && !*b }
func isOn(b *bool) bool  { return b != nil && *b }

func (i EIGRPIface) hello() time.Duration { return time.Duration(cmp.Or(i.Hello, 5)) * time.Second }
func (i EIGRPIface) hold() uint16         { return uint16(cmp.Or(i.Hold, 15)) }

func (a *EIGRPAF) routeMaps() []string {
	var out []string
	for _, o := range a.RedistOptions {
		if o.RouteMap != "" {
			out = append(out, o.RouteMap)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (a *EIGRPAF) proto() string {
	if a.V6 {
		return "eigrp6"
	}
	return "eigrp"
}

func (a *EIGRPAF) maxPaths() int { return cmp.Or(a.MaximumPaths, 4) }
func (a *EIGRPAF) maxHops() int  { return cmp.Or(a.MaximumHops, eigrpMaxHops) }

var eigrpStubWords = []string{"receive-only", "connected", "static", "summary", "redistributed"}

func (a *EIGRPAF) stubFlags() (f uint16) {
	for _, w := range a.Stub {
		f |= map[string]uint16{"receive-only": eigrpStubRecvOnly, "connected": eigrpStubConnected, "static": eigrpStubStatic,
			"summary": eigrpStubSummary, "redistributed": eigrpStubRedist}[w]
	}
	return f
}

// ---- validation

// validateEIGRP checks every process (called by parseConfig after validateRIP, which
// settles the interface entries).
func (c *Config) validateEIGRP() error {
	at := map[string]string{}
	names := map[string]bool{}
	for k := range c.EIGRP {
		p := &c.EIGRP[k]
		key := fmt.Sprintf("%s %v", p.Name, p.V6)
		if names[key] {
			return fmt.Errorf("eigrp %s is configured twice", p.Name)
		}
		names[key] = true
		if !validProcessName(p.Name) || !p.classic() && p.V6 {
			return fmt.Errorf("eigrp: bad process name %q", p.Name)
		}
		if p.classic() {
			as := atoi(p.Name)
			if as < 1 || as > 65535 {
				return fmt.Errorf("eigrp: the AS number must be 1-65535, not %s", p.Name)
			}
			if len(p.AFs) == 0 || p.AFs[0].VRF != "" {
				p.AFs = slices.Insert(p.AFs, 0, EIGRPAF{})
			}
			p.AFs[0].AS, p.AFs[0].V6 = as, p.V6
		}
		slices.SortStableFunc(p.AFs, func(a, b EIGRPAF) int {
			return cmp.Or(int(btou(a.V6))-int(btou(b.V6)), cmp.Compare(a.VRF, b.VRF))
		})
		for n := range p.AFs {
			a := &p.AFs[n]
			where := "eigrp " + p.Name
			if a.VRF != "" {
				where += " vrf " + a.VRF
			}
			if a.V6 {
				where += " ipv6"
			}
			if err := a.validate(p, c); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if p.classic() && a.empty() {
				continue // "router eigrp 1" that only holds families of VRFs
			}
			t := a.VRF + " " + a.proto()
			if at[t] != "" {
				return fmt.Errorf("%s: this routing table already runs eigrp %s, and there is one per address family and table", where, at[t])
			}
			at[t] = p.Name
		}
	}
	slices.SortStableFunc(c.EIGRP, func(a, b EIGRPProcess) int {
		return cmp.Or(cmp.Compare(btou(!a.classic()), btou(!b.classic())), cmp.Compare(btou(a.V6), btou(b.V6)),
			cmp.Compare(len(a.Name), len(b.Name))*int(btou(a.classic())), cmp.Compare(a.Name, b.Name))
	})
	for _, i := range c.RoutingIfaces {
		for n := range i.EIGRP {
			if err := i.EIGRP[n].validate(false); err != nil {
				return fmt.Errorf("interface %s: %w", i.Name, err)
			}
		}
		if i.Bandwidth < 0 || i.Bandwidth > 1<<31-1 || i.Delay < 0 || i.Delay > 1<<24-1 {
			return fmt.Errorf("interface %s: bandwidth or delay out of range", i.Name)
		}
	}
	return nil
}

// empty reports a classic IPv4 address family that enables nothing.
func (a *EIGRPAF) empty() bool { return !a.V6 && len(a.Networks) == 0 }

func (a *EIGRPAF) validate(p *EIGRPProcess, c *Config) error {
	if a.AS < 0 || a.AS > 65535 || a.AS == 0 && !(p.classic() && a.VRF != "") {
		return fmt.Errorf("the autonomous system must be 1-65535")
	}
	if p.classic() && (a.V6 != p.V6 || len(a.Ifaces) > 0 || a.RIBScale != 0) {
		return fmt.Errorf("a setting that only named mode has")
	}
	if !p.classic() && (a.PassiveDefault || len(a.Passive)+len(a.NonPassive) > 0) {
		return fmt.Errorf("passive interfaces are set in af-interface")
	}
	if a.RouterID != "" {
		if r, err := netip.ParseAddr(a.RouterID); err != nil || !r.Is4() || r.IsUnspecified() {
			return fmt.Errorf("bad router-id %q", a.RouterID)
		}
	}
	for i, n := range a.Networks {
		x, err := netip.ParsePrefix(n)
		if err != nil || !x.Addr().Is4() || a.V6 {
			return fmt.Errorf("network %q is not an IPv4 prefix", n)
		}
		a.Networks[i] = x.Masked().String()
	}
	for _, n := range slices.Concat(a.Passive, a.NonPassive) {
		if n == "" || strings.ContainsAny(n, " \t") {
			return fmt.Errorf("bad interface name %q in passive-interface", n)
		}
	}
	for _, n := range a.Neighbors {
		if x, err := netip.ParseAddr(n.Address); err != nil || x.Is6() != a.V6 || x.IsMulticast() || a.V6 && !x.IsLinkLocalUnicast() || n.Interface == "" {
			return fmt.Errorf("neighbor %s %s: needs an address of the family (IPv6: link-local) and an interface", n.Address, n.Interface)
		}
	}
	for _, x := range a.Redistribute {
		if !slices.Contains(redistProtos, x) || x == a.proto() {
			return fmt.Errorf("redistribute %s: unknown protocol", x)
		}
	}
	for _, x := range slices.Sorted(maps.Keys(a.RedistOptions)) {
		if !slices.Contains(a.Redistribute, x) {
			return fmt.Errorf("redistribute %s: options without the protocol", x)
		}
		if err := a.RedistOptions[x].Metric.validate(); err != nil {
			return fmt.Errorf("redistribute %s: %w", x, err)
		}
	}
	for _, rm := range a.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("route-map %q is not defined", rm)
		}
	}
	if err := a.DefaultMetric.validate(); err != nil {
		return fmt.Errorf("default-metric: %w", err)
	}
	if a.Distance < 0 || a.Distance > 255 || a.DistanceExt < 0 || a.DistanceExt > 255 || (a.Distance == 0) != (a.DistanceExt == 0) {
		return fmt.Errorf("distance eigrp needs two values of 1-255")
	}
	for _, l := range a.DistributeLists {
		if l.Gateway != "" {
			return fmt.Errorf("distribute-list gateway is supported for RIP only")
		}
		if (l.List == "") == (l.Prefix == "") || a.V6 && l.List != "" {
			return fmt.Errorf("distribute-list needs an access list (IPv4) or a prefix list")
		}
	}
	for _, o := range a.OffsetLists {
		if o.List == "" || o.Offset < 0 || o.Offset > 1<<31-1 || a.V6 {
			return fmt.Errorf("offset-list (IPv4) needs a list and an offset of 0-2147483647")
		}
	}
	if a.Variance < 0 || a.Variance > 128 || a.MaximumPaths < 0 || a.MaximumPaths > ospfMaxPaths || a.MaximumHops < 0 || a.MaximumHops > 255 || a.RIBScale < 0 || a.RIBScale > 255 {
		return fmt.Errorf("variance is 1-128, maximum-paths 1-%d, metric maximum-hops 1-255, metric rib-scale 1-255", ospfMaxPaths)
	}
	if len(a.Weights) > 6 || slices.ContainsFunc(a.Weights, func(k int) bool { return k < 0 || k > 254 }) {
		return fmt.Errorf("metric weights are 0-254")
	}
	if len(a.Weights) > 0 && slices.Max(a.Weights) == 0 {
		return fmt.Errorf("metric weights are all 0")
	}
	if a.ActiveTime != nil && (*a.ActiveTime < 0 || *a.ActiveTime > 65535) {
		return fmt.Errorf("timers active-time is 1-65535 minutes or disabled")
	}
	for _, w := range a.Stub {
		if !slices.Contains(eigrpStubWords, w) || w == "receive-only" && len(a.Stub) > 1 {
			return fmt.Errorf("eigrp stub: bad option %q", w)
		}
	}
	slices.SortFunc(a.Stub, func(x, y string) int { return slices.Index(eigrpStubWords, x) - slices.Index(eigrpStubWords, y) })
	seen := map[string]bool{}
	for n := range a.Ifaces {
		i := &a.Ifaces[n]
		if i.Name == "" || seen[i.Name] {
			return fmt.Errorf("af-interface: empty or repeated name %q", i.Name)
		}
		seen[i.Name] = true
		if err := i.validate(true); err != nil {
			return fmt.Errorf("af-interface %s: %w", i.Name, err)
		}
		for _, s := range i.Summaries {
			if x, _ := netip.ParsePrefix(s.Prefix); x.Addr().Is6() != a.V6 {
				return fmt.Errorf("af-interface %s: summary-address %s is of the other family", i.Name, s.Prefix)
			}
		}
	}
	var dflt EIGRPIface
	for n := range a.Ifaces {
		if a.Ifaces[n].Name == "default" {
			a.Ifaces[n].settle(EIGRPIface{})
			dflt = a.Ifaces[n]
		}
	}
	for n := range a.Ifaces {
		if a.Ifaces[n].Name != "default" {
			a.Ifaces[n].settle(dflt)
		}
	}
	slices.SortStableFunc(a.Ifaces, func(x, y EIGRPIface) int {
		if x.Name == "default" || y.Name == "default" {
			return int(btou(y.Name == "default")) - int(btou(x.Name == "default"))
		}
		return int(btou(ifaceLess(y.Name, x.Name))) - int(btou(ifaceLess(x.Name, y.Name)))
	})
	return nil
}

func (m *EIGRPMetric) validate() error {
	if m == nil {
		return nil
	}
	if m.Bandwidth < 1 || m.Delay < 0 || m.Reliability < 0 || m.Reliability > 255 || m.Load < 1 || m.Load > 255 || m.MTU < 1 || m.MTU > 65535 {
		return fmt.Errorf("the metric is BANDWIDTH (1-) DELAY (0-) RELIABILITY (0-255) LOAD (1-255) MTU (1-65535)")
	}
	return nil
}

func (i *EIGRPIface) validate(named bool) error {
	if !named && (i.AS < 1 || i.AS > 65535 || i.Name != "" || i.Key != "" || i.Passive != nil || i.Shutdown != nil || i.BFD != nil || i.Enable && !i.V6) {
		return fmt.Errorf("eigrp: needs an AS number of 1-65535 and classic settings")
	}
	if named && (i.AS != 0 || i.V6 || i.Enable) {
		return fmt.Errorf("classic settings in an af-interface")
	}
	if i.Hello < 0 || i.Hello > 65535 || i.Hold < 0 || i.Hold > 65535 {
		return fmt.Errorf("eigrp: timers are 1-65535 seconds")
	}
	switch {
	case i.AuthMode != "" && i.AuthMode != "md5" && !(named && i.AuthMode == "hmac-sha-256"):
		return fmt.Errorf("eigrp: unknown authentication mode %q", i.AuthMode)
	case i.AuthMode == "hmac-sha-256" && i.Key == "", i.AuthMode != "hmac-sha-256" && i.Key != "":
		return fmt.Errorf("eigrp: hmac-sha-256 authentication needs a password")
	}
	for k := range i.Summaries {
		s := &i.Summaries[k]
		p, err := netip.ParsePrefix(s.Prefix)
		if err != nil || !named && p.Addr().Is6() != i.V6 || s.Distance < 0 || s.Distance > 255 {
			return fmt.Errorf("eigrp: bad summary address %q", s.Prefix)
		}
		s.Prefix = p.Masked().String()
	}
	return nil
}

// ---- the running configuration

// eigrpRun is what an instance runs on: its address family and what that refers to elsewhere.
type eigrpRun struct {
	Process string
	Named   bool
	AF      EIGRPAF
	RID     netip.Addr
	Ifaces  map[string]EIGRPIface // by configured name, which may be an address of the interface
	Default EIGRPIface
	Links   map[string][2]int // bandwidth and delay configured on interfaces
	ACLs    map[string][]ACLEntry
}

// eigrpRunOf builds an instance's running configuration, nil when it has none.
func eigrpRunOf(c *Config, vrf string, v6 bool) *eigrpRun {
	if vrf != "" && c.vrfConf(vrf) == nil {
		return nil
	}
	for _, p := range c.EIGRP {
		for _, a := range p.AFs {
			if a.VRF != vrf || a.V6 != v6 || a.AS == 0 || a.Shutdown || p.Shutdown || a.empty() {
				continue
			}
			run := &eigrpRun{Process: p.Name, Named: !p.classic(), AF: a, RID: effectiveRID(a.RouterID, c.routerID),
				Ifaces: map[string]EIGRPIface{}, Links: map[string][2]int{}}
			for _, i := range a.Ifaces {
				if i.Name == "default" {
					run.Default = i
				} else {
					run.Ifaces[i.Name] = i
				}
			}
			for _, i := range c.RoutingIfaces {
				if v, _ := c.ifaceRefVRF(i.Name, ""); v != vrf {
					continue
				}
				if i.Bandwidth != 0 || i.Delay != 0 {
					run.Links[i.Name] = [2]int{i.Bandwidth, i.Delay}
				}
				for _, x := range i.EIGRP {
					if !run.Named && x.AS == a.AS && x.V6 == v6 {
						run.Ifaces[i.Name] = x
					}
				}
			}
			var lists []string
			for _, l := range a.DistributeLists {
				lists = append(lists, l.List)
			}
			for _, l := range a.OffsetLists {
				lists = append(lists, l.List)
			}
			run.ACLs = standardACLs(c, lists)
			return run
		}
	}
	return nil
}

func (r *eigrpRun) metric() eMetric {
	m := eMetric{Wide: r.Named, K: eigrpDefaultK}
	if len(r.AF.Weights) > 0 {
		m.K = [6]uint8{}
		for i, k := range r.AF.Weights {
			m.K[i] = uint8(k)
		}
	}
	return m
}

// policyRefs lists the route-maps and prefix lists used, so that editing one is seen.
func (r *eigrpRun) policyRefs() []string {
	out := r.AF.routeMaps()
	for _, l := range r.AF.DistributeLists {
		if l.Prefix != "" {
			out = append(out, l.Prefix)
		}
	}
	return out
}

func (r *eigrpRun) covers(a netip.Addr) bool {
	return slices.ContainsFunc(r.AF.Networks, func(n string) bool {
		p, err := netip.ParsePrefix(n)
		return err == nil && p.Contains(a)
	})
}

// iface is an interface's settings; ok is false when the protocol does not run on it.
func (r *eigrpRun) iface(d *dvIface) (conf EIGRPIface, passive, ok bool) {
	for n, x := range r.Ifaces {
		if d.refersTo(n) {
			conf = x
		}
	}
	conf = conf.over(r.Default)
	switch {
	case !r.AF.V6:
		ok = slices.ContainsFunc(d.V4, func(p netip.Prefix) bool { return r.covers(p.Addr()) })
	case r.Named:
		ok = d.LL.IsValid() || d.Loop && len(d.V6) > 0 // every IPv6 interface, as on IOS
	default:
		ok = conf.Enable
	}
	if isOn(conf.Shutdown) {
		ok = false
	}
	if r.Named {
		return conf, d.Loop || isOn(conf.Passive), ok
	}
	return conf, dvPassive(d, r.AF.PassiveDefault, r.AF.Passive, r.AF.NonPassive), ok
}

func (r *eigrpRun) bfdOn(i EIGRPIface) bool { return r.AF.BFD || isOn(i.BFD) }

func (r *eigrpRun) anyBFD() bool {
	if r.bfdOn(r.Default) {
		return true
	}
	for _, i := range r.Ifaces {
		if isOn(i.BFD) {
			return true
		}
	}
	return false
}

func eigrpWantsBFD(c *Config) bool {
	for _, vrf := range c.routingTables() {
		for _, v6 := range []bool{false, true} {
			if run := eigrpRunOf(c, vrf, v6); run != nil && run.anyBFD() {
				return true
			}
		}
	}
	return false
}

// offset is what the offset lists add; one for the interface goes before a general one.
func (r *eigrpRun) offset(out bool, ifn string, p netip.Prefix) uint64 {
	x := ripRun{Conf: RIPConfig{OffsetLists: r.AF.OffsetLists}, ACLs: r.ACLs}
	return uint64(x.offset(out, ifn, p))
}

func (r *eigrpRun) distance(ext bool) uint8 {
	if ext {
		return uint8(cmp.Or(r.AF.DistanceExt, distEIGRPExt))
	}
	return uint8(cmp.Or(r.AF.Distance, distEIGRP))
}

func eigrpRestartReason(old, new *eigrpRun) string {
	switch {
	case old.AF.AS != new.AF.AS:
		return "the autonomous system changed"
	case old.RID != new.RID:
		return "the router ID changed"
	case old.metric() != new.metric():
		return "the metric changed"
	}
	return ""
}

// eigrpUnits are the EIGRP instances of a table.
func (r *Router) eigrpUnits(vrf string) []*unit {
	h := &r.dvIGP
	if vrf != "" {
		h = &r.vrfIGPOf(vrf).dv
	}
	mk := func(proto string, field **EIGRP, v6 bool) *unit {
		name := proto
		if vrf != "" {
			name += " vrf " + vrf
		}
		u := igpUnit(r, name, field, func(c *Config) *eigrpRun { return eigrpRunOf(c, vrf, v6) }, eigrpRestartReason,
			func(c *Config) (*EIGRP, error) {
				rib := r.mrib
				if vrf != "" {
					var err error
					if rib, err = r.vrfRIBFor(vrf); err != nil {
						return nil, err
					}
				}
				p := newEIGRP(vrf, eigrpRunOf(c, vrf, v6), rib)
				p.live = dvLiveState(c, proto, vrf) // dv_live.go
				return p, nil
			},
			func(p *EIGRP, b *BFD) { p.mu.Lock(); p.bfd = b; p.mu.Unlock() },
			func(run *eigrpRun) []string { return run.policyRefs() })
		u.restart = func(old, new *Config) string {
			return eigrpRestartReason(eigrpRunOf(old, vrf, v6), eigrpRunOf(new, vrf, v6))
		}
		u.spec = func(c *Config) any {
			run := eigrpRunOf(c, vrf, v6)
			if run == nil {
				return nil
			}
			return struct {
				Run *eigrpRun
				Pol string
			}{run, igpPolicySpec(c, run.policyRefs())}
		}
		if vrf != "" {
			u.deps = []string{"vrf " + vrf}
		}
		return u
	}
	return []*unit{mk("eigrp", &h.eigrp, false), mk("eigrp6", &h.eigrp6, true)}
}
