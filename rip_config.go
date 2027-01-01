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

// Configuration of RIP and RIPng. Config.RIP is "router rip" and VRFConfig.RIP its
// "address-family ipv4 vrf NAME"; Config.RIPng is "ipv6 router rip NAME" and
// VRFConfig.RIPng the same with "vrf NAME". The interface commands live in
// Config.RoutingIfaces, whatever table the interface is in.

// RIPConfig configures one instance. Fields that only one of the protocols has are
// marked with it.
type RIPConfig struct {
	Name     string   `json:"name,omitempty"`     // RIPng: the process name
	Version  int      `json:"version,omitempty"`  // RIP: 1 or 2; 0 sends version 1 and receives both
	Networks []string `json:"networks,omitempty"` // RIP: classful networks (or any prefix)

	PassiveDefault bool     `json:"passive_interface_default,omitempty"`
	Passive        []string `json:"passive_interfaces,omitempty"`
	NonPassive     []string `json:"no_passive_interfaces,omitempty"`
	Neighbors      []string `json:"neighbors,omitempty"` // RIP: updates by unicast

	Redistribute  []string             `json:"redistribute,omitempty"`
	RedistOptions map[string]IGPRedist `json:"redistribute_options,omitempty"`
	DefaultInfo   *RIPDefaultInfo      `json:"default_information,omitempty"` // RIP
	DefaultMetric int                  `json:"default_metric,omitempty"`

	Distance        int              `json:"distance,omitempty"` // 0 is 120
	Distances       []RIPDistance    `json:"distances,omitempty"`
	DistributeLists []DistributeList `json:"distribute_lists,omitempty"`
	OffsetLists     []OffsetList     `json:"offset_lists,omitempty"`

	Timers       *RIPTimers `json:"timers,omitempty"`
	MaximumPaths int        `json:"maximum_paths,omitempty"` // 0: 4 (RIPng 16, as on IOS)
	AutoSummary  bool       `json:"auto_summary,omitempty"`

	NoValidateSource bool `json:"no_validate_update_source,omitempty"`
	BFD              bool `json:"bfd,omitempty"`              // bfd all-interfaces
	PoisonReverse    bool `json:"poison_reverse,omitempty"`   // RIPng
	NoSplitHorizon   bool `json:"no_split_horizon,omitempty"` // RIPng
}

// RIPDefaultInfo is "default-information originate [route-map NAME]".
type RIPDefaultInfo struct {
	RouteMap string `json:"route_map,omitempty"`
}

// RIPDistance is "distance N A.B.C.D WILDCARD [ACL]": the distance of what some
// neighbors advertise.
type RIPDistance struct {
	Distance int    `json:"distance"`
	Source   string `json:"source"` // a prefix
	List     string `json:"list,omitempty"`
}

// DistributeList is "distribute-list ACL|prefix NAME in|out [IF]", for RIP also "... [prefix
// NAME] gateway NAME in [IF]": updates of the neighbors a prefix list permits.
type DistributeList struct {
	List      string `json:"list,omitempty"`        // a standard access list
	Prefix    string `json:"prefix_list,omitempty"` // or a prefix list
	Gateway   string `json:"gateway,omitempty"`     // a prefix list for the sender's address
	Out       bool   `json:"out,omitempty"`
	Interface string `json:"interface,omitempty"`
}

// OffsetList is "offset-list ACL|0 in|out N [IF]".
type OffsetList struct {
	List      string `json:"list"` // "0": every route
	Out       bool   `json:"out,omitempty"`
	Offset    int    `json:"offset"`
	Interface string `json:"interface,omitempty"`
}

// RIPTimers is "timers basic UPDATE INVALID HOLDDOWN FLUSH" ("timers" for RIPng), in seconds.
type RIPTimers struct {
	Update   int `json:"update"`
	Invalid  int `json:"invalid"`
	Holddown int `json:"holddown"`
	Flush    int `json:"flush"`
}

// RoutingIface holds the interface commands of the distance vector protocols.
type RoutingIface struct {
	Name      string       `json:"name"`
	Bandwidth int          `json:"bandwidth,omitempty"` // kbit/s, for the EIGRP metric
	Delay     int          `json:"delay,omitempty"`     // tens of microseconds, for the EIGRP metric
	RIP       *RIPIface    `json:"rip,omitempty"`
	RIPng     []RIPngIface `json:"ripng,omitempty"`
	EIGRP     []EIGRPIface `json:"eigrp,omitempty"` // eigrp_config.go
}

// RIPIface is "ip rip ..." and "ip summary-address rip ..." on an interface.
type RIPIface struct {
	Send           []int    `json:"send_version,omitempty"`
	Receive        []int    `json:"receive_version,omitempty"`
	V2Broadcast    bool     `json:"v2_broadcast,omitempty"`
	AuthMode       string   `json:"authentication_mode,omitempty"` // text (default) or md5
	KeyChain       string   `json:"authentication_key_chain,omitempty"`
	NoSplitHorizon bool     `json:"no_split_horizon,omitempty"` // no ip split-horizon
	PoisonReverse  bool     `json:"poison_reverse,omitempty"`   // ip rip split-horizon poisoned-reverse
	Summaries      []string `json:"summary_addresses,omitempty"`
	BFD            string   `json:"bfd,omitempty"` // "", enable or disable
}

// RIPngIface is "ipv6 rip NAME ..." on an interface.
type RIPngIface struct {
	Process          string   `json:"process"`
	Enable           bool     `json:"enable,omitempty"`
	MetricOffset     int      `json:"metric_offset,omitempty"` // 0 is 1
	Summaries        []string `json:"summary_addresses,omitempty"`
	DefaultOriginate bool     `json:"default_originate,omitempty"`
	DefaultOnly      bool     `json:"default_only,omitempty"`
	DefaultMetric    int      `json:"default_metric,omitempty"`
}

func (r *RIPConfig) routeMaps() []string {
	var out []string
	for _, o := range r.RedistOptions {
		if o.RouteMap != "" {
			out = append(out, o.RouteMap)
		}
	}
	if r.DefaultInfo != nil && r.DefaultInfo.RouteMap != "" {
		out = append(out, r.DefaultInfo.RouteMap)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ---- validation

// validateRIP checks every RIP and RIPng instance (called by parseConfig).
func (c *Config) validateRIP() error {
	c.settleRoutingIfaces()
	for i := range c.VRFs {
		if c.VRFs[i].RIP != nil && c.RIP == nil {
			c.RIP = &RIPConfig{} // the VRFs' address families are written inside "router rip"
		}
	}
	for _, x := range c.ripInstances() {
		where := x.proto
		if x.vrf != "" {
			where += " vrf " + x.vrf
		}
		if err := x.conf.validate(x.proto == "ripng", c); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	seen := map[string]bool{}
	for _, i := range c.RoutingIfaces {
		if i.Name == "" || seen[i.Name] {
			return fmt.Errorf("routing_interfaces: empty or repeated interface name %q", i.Name)
		}
		seen[i.Name] = true
		if err := i.validate(); err != nil {
			return fmt.Errorf("interface %s: %w", i.Name, err)
		}
	}
	// one RIPng process per table: the one configured, or the one the interfaces name
	names := map[string]string{}
	for _, x := range c.ripInstances() {
		if x.proto == "ripng" {
			names[x.vrf] = x.conf.Name
		}
	}
	for _, i := range c.RoutingIfaces {
		for _, n := range i.RIPng {
			vrf, _ := c.ifaceRefVRF(i.Name, "")
			if !n.Enable {
				continue
			}
			if have := names[vrf]; have != "" && have != n.Process {
				return fmt.Errorf("interface %s: ipv6 rip %s: this routing table runs process %s, and there is one RIPng process per table", i.Name, n.Process, have)
			}
			names[vrf] = n.Process
		}
	}
	return nil
}

type ripInstance struct {
	vrf, proto string
	conf       *RIPConfig
}

// ripInstances lists the configured instances, the default table's first.
func (c *Config) ripInstances() []ripInstance {
	var out []ripInstance
	add := func(vrf string, v4, v6 *RIPConfig) {
		if v4 != nil {
			out = append(out, ripInstance{vrf, "rip", v4})
		}
		if v6 != nil {
			out = append(out, ripInstance{vrf, "ripng", v6})
		}
	}
	add("", c.RIP, c.RIPng)
	for i := range c.VRFs {
		add(c.VRFs[i].Name, c.VRFs[i].RIP, c.VRFs[i].RIPng)
	}
	return out
}

func ripWantsBFD(c *Config) bool {
	for _, vrf := range c.routingTables() {
		for _, ng := range []bool{false, true} {
			if run := ripRunOf(c, vrf, ng); run != nil && run.anyBFD() {
				return true
			}
		}
	}
	return false
}

// routingTables lists the default table ("") and the VRFs.
func (c *Config) routingTables() []string {
	out := []string{""}
	for _, v := range c.VRFs {
		out = append(out, v.Name)
	}
	return out
}

func validProcessName(s string) bool { return validISISTag(s) }

func (r *RIPConfig) validate(ng bool, c *Config) error {
	self := "rip"
	if ng {
		self = "ripng"
		if !validProcessName(r.Name) {
			return fmt.Errorf("bad process name %q", r.Name)
		}
		if r.Version != 0 || len(r.Networks) > 0 || len(r.Neighbors) > 0 || len(r.OffsetLists) > 0 || len(r.Distances) > 0 ||
			r.DefaultInfo != nil || r.AutoSummary || r.PassiveDefault || len(r.Passive)+len(r.NonPassive) > 0 || r.NoValidateSource {
			return fmt.Errorf("a setting that only RIP for IPv4 has")
		}
	} else if r.Name != "" || r.PoisonReverse || r.NoSplitHorizon {
		return fmt.Errorf("a setting that only RIPng has")
	}
	if r.Version < 0 || r.Version > 2 {
		return fmt.Errorf("version must be 1 or 2")
	}
	for i, n := range r.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("network %q is not an IPv4 prefix", n)
		}
		r.Networks[i] = p.Masked().String()
	}
	for _, n := range r.Neighbors {
		if a, err := netip.ParseAddr(n); err != nil || !a.Is4() || a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("neighbor %q is not an IPv4 address", n)
		}
	}
	for _, n := range slices.Concat(r.Passive, r.NonPassive) {
		if n == "" || strings.ContainsAny(n, " \t") {
			return fmt.Errorf("bad interface name %q in passive-interface", n)
		}
	}
	for _, p := range r.Redistribute {
		if !slices.Contains(redistProtos, p) || p == self {
			return fmt.Errorf("redistribute %s: unknown protocol", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(r.RedistOptions)) {
		o := r.RedistOptions[p]
		if !slices.Contains(r.Redistribute, p) {
			return fmt.Errorf("redistribute %s: options without the protocol", p)
		}
		if o.MetricType != 0 {
			return fmt.Errorf("redistribute %s: metric-type is not supported", p)
		}
		if o.Metric != nil && *o.Metric > ripInfinity {
			return fmt.Errorf("redistribute %s: metric must be 0-16", p)
		}
	}
	for _, rm := range r.routeMaps() {
		if c.Policy == nil || c.Policy.RouteMaps[rm] == nil {
			return fmt.Errorf("route-map %q is not defined", rm)
		}
	}
	if r.DefaultMetric < 0 || r.DefaultMetric > ripInfinity {
		return fmt.Errorf("default-metric must be 1-16")
	}
	if r.Distance < 0 || r.Distance > 255 {
		return fmt.Errorf("distance must be 1-255")
	}
	for _, d := range r.Distances {
		if p, err := netip.ParsePrefix(d.Source); err != nil || !p.Addr().Is4() || d.Distance < 1 || d.Distance > 255 {
			return fmt.Errorf("distance %d %s: needs 1-255 and an IPv4 prefix", d.Distance, d.Source)
		}
	}
	for _, l := range r.DistributeLists {
		if l.Gateway != "" {
			if ng || l.Out || l.List != "" {
				return fmt.Errorf("distribute-list gateway is for incoming updates of RIP for IPv4, alone or with a prefix list")
			}
			continue
		}
		if (l.List == "") == (l.Prefix == "") || ng && l.List != "" {
			return fmt.Errorf("distribute-list needs an access list (IPv4) or a prefix list")
		}
	}
	for _, o := range r.OffsetLists {
		if o.List == "" || o.Offset < 0 || o.Offset > ripInfinity {
			return fmt.Errorf("offset-list needs a list and an offset of 0-16")
		}
	}
	if t := r.Timers; t != nil {
		if t.Update < 1 || t.Invalid < 1 || t.Holddown < 0 || t.Flush < 1 || max(t.Update, t.Invalid, t.Holddown, t.Flush) > 1<<31-1 {
			return fmt.Errorf("timers must be at least 1 second (holddown 0)")
		}
		if t.Invalid <= t.Update {
			return fmt.Errorf("timers: invalid (%d) must be longer than update (%d)", t.Invalid, t.Update)
		}
		if !ng && t.Flush < t.Invalid {
			return fmt.Errorf("timers: flush (%d) must not be shorter than invalid (%d)", t.Flush, t.Invalid)
		}
	}
	if r.MaximumPaths < 0 || r.MaximumPaths > ospfMaxPaths {
		return fmt.Errorf("maximum-paths must be 1-%d", ospfMaxPaths)
	}
	return nil
}

func (i *RoutingIface) validate() error {
	if x := i.RIP; x != nil {
		for _, l := range [][]int{x.Send, x.Receive} {
			if len(l) > 2 || slices.ContainsFunc(l, func(v int) bool { return v != 1 && v != 2 }) {
				return fmt.Errorf("ip rip: versions are 1 and 2")
			}
		}
		if x.AuthMode != "" && x.AuthMode != "text" && x.AuthMode != "md5" {
			return fmt.Errorf("ip rip authentication mode must be text or md5")
		}
		if x.BFD != "" && x.BFD != "enable" && x.BFD != "disable" {
			return fmt.Errorf("ip rip bfd must be enable or disable")
		}
		if err := checkSummaries(x.Summaries, false); err != nil {
			return err
		}
	}
	for _, n := range i.RIPng {
		if !validProcessName(n.Process) {
			return fmt.Errorf("ipv6 rip: bad process name %q", n.Process)
		}
		if n.MetricOffset < 0 || n.MetricOffset > ripInfinity || n.DefaultMetric < 0 || n.DefaultMetric > 15 {
			return fmt.Errorf("ipv6 rip %s: metric out of range", n.Process)
		}
		if n.DefaultOriginate && n.DefaultOnly {
			return fmt.Errorf("ipv6 rip %s: default-information is originate or only", n.Process)
		}
		if err := checkSummaries(n.Summaries, true); err != nil {
			return err
		}
	}
	return nil
}

func checkSummaries(l []string, v6 bool) error {
	for k, s := range l {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is6() != v6 {
			return fmt.Errorf("bad summary address %q", s)
		}
		l[k] = p.Masked().String()
	}
	return nil
}

// ---- the running configuration

type ripIfRun struct {
	RIPIface
	MetricOffset                  int
	DefaultOriginate, DefaultOnly bool
	DefaultMetric                 int
}

// ripRun is what an instance runs on: its configuration and what it refers to elsewhere.
type ripRun struct {
	NG     bool
	Conf   RIPConfig
	Ifaces map[string]ripIfRun // by configured name, which may be an address of the interface
	ACLs   map[string][]ACLEntry
}

func (r *ripRun) proto() string {
	if r.NG {
		return "ripng"
	}
	return "rip"
}

// ripRunOf builds an instance's running configuration, nil when it has none. A RIPng
// process exists as soon as an interface enables it, as on IOS.
func ripRunOf(c *Config, vrf string, ng bool) *ripRun {
	conf := c.RIP
	if ng {
		conf = c.RIPng
	}
	if vrf != "" {
		v := c.vrfConf(vrf)
		if v == nil {
			return nil
		}
		conf = v.RIP
		if ng {
			conf = v.RIPng
		}
	}
	run := &ripRun{NG: ng, Ifaces: map[string]ripIfRun{}}
	for _, i := range c.RoutingIfaces {
		if v, _ := c.ifaceRefVRF(i.Name, ""); v != vrf {
			continue
		}
		if !ng {
			if i.RIP != nil {
				run.Ifaces[i.Name] = ripIfRun{RIPIface: *i.RIP}
			}
			continue
		}
		for _, n := range i.RIPng {
			if !n.Enable || conf != nil && conf.Name != n.Process {
				continue
			}
			if conf == nil {
				conf = &RIPConfig{Name: n.Process}
			}
			run.Ifaces[i.Name] = ripIfRun{RIPIface: RIPIface{Summaries: n.Summaries}, MetricOffset: n.MetricOffset,
				DefaultOriginate: n.DefaultOriginate, DefaultOnly: n.DefaultOnly, DefaultMetric: n.DefaultMetric}
		}
	}
	if conf == nil || !ng && len(conf.Networks) == 0 {
		return nil // nothing to run on
	}
	run.Conf = *conf
	var lists []string
	for _, l := range conf.DistributeLists {
		lists = append(lists, l.List)
	}
	for _, l := range conf.OffsetLists {
		lists = append(lists, l.List)
	}
	for _, d := range conf.Distances {
		lists = append(lists, d.List)
	}
	run.ACLs = standardACLs(c, lists)
	return run
}

// standardACLs picks the standard access lists named in lists.
func standardACLs(c *Config, lists []string) map[string][]ACLEntry {
	out := map[string][]ACLEntry{}
	if c.Firewall == nil {
		return out
	}
	for _, l := range c.Firewall.AccessLists {
		if slices.Contains(lists, l.Name) {
			out[l.Name] = l.Entries
		}
	}
	return out
}

// aclPermitsNet matches a network address against a standard access list, as IOS does for
// routing updates. A list that is not defined permits everything.
func aclPermitsNet(acls map[string][]ACLEntry, name string, a netip.Addr) bool {
	l, ok := acls[name]
	if !ok {
		return true
	}
	for _, e := range l {
		if e.Action != "permit" && e.Action != "deny" {
			continue
		}
		hit := e.Source == "any"
		if p, err := netip.ParsePrefix(e.Source); err == nil {
			hit = p.Contains(a)
		} else if h, err := netip.ParseAddr(e.Source); err == nil {
			hit = h == a
		}
		if hit {
			return e.Action == "permit"
		}
	}
	return false
}

func (r *ripRun) aclPermits(name string, a netip.Addr) bool { return aclPermitsNet(r.ACLs, name, a) }

// policyRefs lists the route-maps and prefix lists used, so that editing one is seen.
func (r *ripRun) policyRefs() []string {
	out := r.Conf.routeMaps()
	for _, l := range r.Conf.DistributeLists {
		for _, n := range []string{l.Prefix, l.Gateway} {
			if n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

type ripTimes struct{ update, invalid, holddown, flush time.Duration }

func (r *ripRun) defaultTimers() RIPTimers {
	if r.NG {
		return RIPTimers{30, 180, 0, 120}
	}
	return RIPTimers{30, 180, 180, 240}
}

func (r *ripRun) timerConf() RIPTimers {
	if r.Conf.Timers != nil {
		return *r.Conf.Timers
	}
	return r.defaultTimers()
}

func (r *ripRun) timers() ripTimes {
	t := r.timerConf()
	s := func(n int) time.Duration { return time.Duration(n) * time.Second }
	return ripTimes{s(t.Update), s(t.Invalid), s(t.Holddown), s(t.Flush)}
}

func (r *ripRun) maxPaths() int {
	switch {
	case r.Conf.MaximumPaths > 0:
		return r.Conf.MaximumPaths
	case r.NG:
		return 16
	}
	return 4
}

// covers reports whether a network statement matches an address.
func (r *ripRun) covers(a netip.Addr) bool {
	return slices.ContainsFunc(r.Conf.Networks, func(n string) bool {
		p, err := netip.ParsePrefix(n)
		return err == nil && p.Contains(a)
	})
}

// refersTo reports whether a configured name means this interface: its name or address.
func (d *dvIface) refersTo(name string) bool {
	if d.Name == name {
		return true
	}
	a, err := netip.ParseAddr(name)
	return err == nil && d.owns(a)
}

// iface is an interface's settings; ok is false when the protocol does not run on it.
func (r *ripRun) iface(d *dvIface) (conf ripIfRun, passive, ok bool) {
	named := false
	for n, x := range r.Ifaces {
		if d.refersTo(n) {
			conf, named = x, true
		}
	}
	if r.NG {
		return conf, false, named
	}
	ok = slices.ContainsFunc(d.V4, func(p netip.Prefix) bool { return r.covers(p.Addr()) })
	return conf, dvPassive(d, r.Conf.PassiveDefault, r.Conf.Passive, r.Conf.NonPassive), ok
}

func dvPassive(d *dvIface, dflt bool, passive, active []string) bool {
	in := func(l []string) bool { return slices.ContainsFunc(l, d.refersTo) }
	return d.Loop || in(passive) || dflt && !in(active)
}

func (r *ripRun) sendVersions(i ripIfRun) []int {
	switch {
	case r.NG:
		return []int{1}
	case len(i.Send) > 0:
		return i.Send
	case r.Conf.Version == 2:
		return []int{2}
	}
	return []int{1}
}

func (r *ripRun) recvVersions(i ripIfRun) []int {
	switch {
	case len(i.Receive) > 0:
		return i.Receive
	case r.Conf.Version != 0:
		return []int{r.Conf.Version}
	}
	return []int{1, 2}
}

func (r *ripRun) splitHorizon(i ripIfRun) bool { return !i.NoSplitHorizon && !r.Conf.NoSplitHorizon }

// poison: learned routes go back over their own link with metric 16 instead of not at all.
func (r *ripRun) poison(i ripIfRun) bool {
	return i.PoisonReverse && !i.NoSplitHorizon || r.Conf.PoisonReverse
}

func (r *ripRun) bfdOn(i ripIfRun) bool {
	return i.BFD == "enable" || r.Conf.BFD && i.BFD != "disable"
}

func (r *ripRun) anyBFD() bool {
	if r.Conf.BFD {
		return true
	}
	for _, i := range r.Ifaces {
		if i.BFD == "enable" {
			return true
		}
	}
	return false
}

// distanceOf is the administrative distance of a prefix from a neighbor; 255 means that
// it is not used. The first matching "distance N SOURCE WILDCARD [ACL]" decides.
func (r *ripRun) distanceOf(from netip.Addr, p netip.Prefix) uint8 {
	for _, d := range r.Conf.Distances {
		if s, err := netip.ParsePrefix(d.Source); err == nil && s.Contains(from) && (d.List == "" || r.aclPermits(d.List, p.Addr())) {
			return uint8(d.Distance)
		}
	}
	return uint8(cmp.Or(r.Conf.Distance, distRIP))
}

// offset is what the offset lists add; one for the interface goes before a general one.
func (r *ripRun) offset(out bool, ifn string, p netip.Prefix) uint32 {
	var general, own *OffsetList
	for k := range r.Conf.OffsetLists {
		o := &r.Conf.OffsetLists[k]
		if o.Out != out || o.Interface != "" && o.Interface != ifn || o.List != "0" && !r.aclPermits(o.List, p.Addr()) {
			continue
		}
		if o.Interface != "" && own == nil {
			own = o
		} else if o.Interface == "" && general == nil {
			general = o
		}
	}
	switch {
	case own != nil:
		return uint32(own.Offset)
	case general != nil:
		return uint32(general.Offset)
	}
	return 0
}

func (i ripIfRun) metricOffset() int { return max(i.MetricOffset, 1) }

func (i ripIfRun) authMode() int {
	switch {
	case i.KeyChain == "":
		return 0
	case i.AuthMode == "md5":
		return ripAuthMD5
	}
	return ripAuthText
}

// summaryFor is the longest summary address that covers p.
func (i ripIfRun) summaryFor(p netip.Prefix) (best netip.Prefix, ok bool) {
	for _, s := range i.Summaries {
		q, err := netip.ParsePrefix(s)
		if err == nil && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (!ok || q.Bits() > best.Bits()) {
			best, ok = q, true
		}
	}
	return
}

// ---- units

// ripUnits are the RIP and RIPng instances of a table.
func (r *Router) ripUnits(vrf string) []*unit {
	h := &r.dvIGP
	if vrf != "" {
		h = &r.vrfIGPOf(vrf).dv
	}
	mk := func(proto string, field **RIP, ng bool) *unit {
		name := proto
		if vrf != "" {
			name += " vrf " + vrf
		}
		u := igpUnit(r, name, field, func(c *Config) *ripRun { return ripRunOf(c, vrf, ng) },
			func(_, _ *ripRun) string { return "" },
			func(c *Config) (*RIP, error) {
				rib := r.mrib
				if vrf != "" {
					var err error
					if rib, err = r.vrfRIBFor(vrf); err != nil {
						return nil, err
					}
				}
				p := newRIP(vrf, ripRunOf(c, vrf, ng), rib)
				p.live = dvLiveState(c, proto, vrf) // dv_live.go
				return p, nil
			},
			func(p *RIP, b *BFD) { p.mu.Lock(); p.bfd = b; p.mu.Unlock() },
			func(run *ripRun) []string { return run.policyRefs() })
		// nothing here depends on the router ID
		u.restart = func(_, _ *Config) string { return "" }
		u.spec = func(c *Config) any {
			run := ripRunOf(c, vrf, ng)
			if run == nil {
				return nil
			}
			return struct {
				Run *ripRun
				Pol string
			}{run, igpPolicySpec(c, run.policyRefs())}
		}
		if vrf != "" {
			u.deps = []string{"vrf " + vrf}
		}
		return u
	}
	return []*unit{mk("rip", &h.rip, false), mk("ripng", &h.ripng, true)}
}

// coppPeers are the neighbors that the control plane guard accepts (copp.go).
func (d dvIGP) coppPeers() (out []coppPeer) {
	for _, p := range []*RIP{d.rip, d.ripng} {
		if p == nil {
			continue
		}
		p.mu.Lock()
		for k := range p.nbrs {
			out = append(out, coppPeer{addr: k.addr, port: p.port()})
		}
		p.mu.Unlock()
	}
	for _, p := range []*EIGRP{d.eigrp, d.eigrp6} {
		if p == nil {
			continue
		}
		p.mu.Lock()
		for k, n := range p.nbrs {
			if n.up {
				out = append(out, coppPeer{addr: k.Addr, proto: 88})
			}
		}
		p.mu.Unlock()
	}
	return out
}

// eachDV collects from the default table's instances and those of the VRFs.
func (r *Router) eachDV(f func(dvIGP) []coppPeer) []coppPeer {
	out := f(r.dvIGP)
	for _, h := range r.vrfIGPs {
		out = append(out, f(h.dv)...)
	}
	return out
}

// dvIGP holds the running distance vector instances of one table.
type dvIGP struct {
	rip, ripng    *RIP
	eigrp, eigrp6 *EIGRP
}

func (d dvIGP) linkFollowers() (out []linkFollower) {
	for _, p := range []*RIP{d.rip, d.ripng} {
		if p != nil {
			out = append(out, p)
		}
	}
	for _, p := range []*EIGRP{d.eigrp, d.eigrp6} {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}
