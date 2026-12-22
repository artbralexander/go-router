package main

// ============================================================================
// LAN guard: protection against rogue or misbehaving hosts on switch ports and
// bridge-group ports (IOS DHCP snooping, dynamic ARP inspection, IP source guard
// and IPv6 first hop security). See docs/lan-guard.md.
//
//	ip dhcp snooping
//	ip dhcp snooping vlan 10
//	ip arp inspection vlan 10
//	vlan configuration 10
//	 ipv6 nd raguard
//	interface eth1
//	 ip dhcp snooping trust
//	 ip arp inspection trust
//	interface eth2
//	 ip verify source
//
// This file holds the model, its validation and planGuard, which works out what
// applies to each (port, VLAN) pair. The kernel program is languard_bpf.go, the
// binding table and what it learns from languard_bind.go, the runtime languard.go.
// ============================================================================

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// LANGuardConfig is everything the LAN guard is configured with.
type LANGuardConfig struct {
	Snooping     bool   `json:"dhcp_snooping,omitempty"` // "ip dhcp snooping"
	SnoopVLANs   string `json:"dhcp_snooping_vlans,omitempty"`
	SnoopBridges string `json:"dhcp_snooping_bridges,omitempty"` // bridge groups
	NoVerifyMAC  bool   `json:"dhcp_snooping_no_verify_mac,omitempty"`
	AllowOpt82   bool   `json:"dhcp_snooping_allow_untrusted_option82,omitempty"`

	ARPVLANs    string          `json:"arp_inspection_vlans,omitempty"`
	ARPBridges  string          `json:"arp_inspection_bridges,omitempty"`
	ARPValidate []string        `json:"arp_inspection_validate,omitempty"` // src-mac, dst-mac, ip, allow-zeros
	ARPFilters  []ARPFilter     `json:"arp_inspection_filters,omitempty"`
	ARPLists    []ARPAccessList `json:"arp_access_lists,omitempty"`

	Bindings []GuardStatic `json:"static_bindings,omitempty"`
	Policies []GuardPolicy `json:"ipv6_policies,omitempty"`
	Ports    []GuardPort   `json:"ports,omitempty"`
	VLANs    []GuardVLAN   `json:"vlan_configuration,omitempty"`

	// monitoring mode: count and log, never drop
	Monitor        bool   `json:"monitor,omitempty"`
	MonitorVLANs   string `json:"monitor_vlans,omitempty"`
	MonitorBridges string `json:"monitor_bridges,omitempty"`
}

// ARPAccessList is "arp access-list NAME".
type ARPAccessList struct {
	Name    string   `json:"name"`
	Entries []ARPACE `json:"entries,omitempty"`
}

// ARPACE is "permit|deny ip SENDER-IP mac SENDER-MAC": IP and MAC are "any",
// "host X" or "X WILDCARD".
type ARPACE struct {
	Action string `json:"action"`
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
}

func (e ARPACE) text() string { return e.Action + " ip " + e.IP + " mac " + e.MAC }

// ARPFilter is "ip arp inspection filter NAME vlan LIST [static]".
type ARPFilter struct {
	List    string `json:"list"`
	VLANs   string `json:"vlans,omitempty"`
	Bridges string `json:"bridges,omitempty"`
	Static  bool   `json:"static,omitempty"` // no fallback to the bindings
}

// GuardStatic is a configured binding: "ip source binding MAC vlan N IP interface IF"
// or "ipv6 neighbor binding vlan N IP interface IF MAC".
type GuardStatic struct {
	MAC       string `json:"mac"`
	VLAN      int    `json:"vlan,omitempty"`
	Bridge    int    `json:"bridge,omitempty"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
}

func (s GuardStatic) domain() guardDomain { return guardDomainOf(s.VLAN, s.Bridge) }

// Kinds of IPv6 policies.
const (
	guardRA     = "raguard"
	guardDHCP6  = "dhcp-guard"
	guardND     = "nd-inspection"
	guardSource = "source-guard"

	guardDefaultPolicy = "default" // what the bare command attaches
)

// GuardPolicy is an "ipv6 nd raguard|dhcp guard|nd inspection|source-guard policy".
type GuardPolicy struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Role    string `json:"device_role,omitempty"` // raguard: router; dhcp-guard: server
	Trusted bool   `json:"trusted,omitempty"`
	// raguard with device-role router: what the RA must look like
	HopMin  int    `json:"hop_limit_min,omitempty"`
	HopMax  int    `json:"hop_limit_max,omitempty"`
	Managed string `json:"managed_config_flag,omitempty"` // on, off
	Other   string `json:"other_config_flag,omitempty"`
	PrefMax string `json:"router_preference_max,omitempty"` // high, medium, low
	// nd-inspection: addresses one port may hold
	MaxAddrs int `json:"address_count,omitempty"`
	// source-guard: link-local sources need no binding
	PermitLL bool `json:"permit_link_local,omitempty"`
}

// GuardAttach names the policies attached to an interface or to VLANs.
type GuardAttach struct {
	RAGuard      string `json:"ra_guard,omitempty"`
	DHCPGuard    string `json:"dhcp_guard,omitempty"`
	NDInspection string `json:"nd_inspection,omitempty"`
	SourceGuard  string `json:"source_guard,omitempty"`
}

func (a *GuardAttach) field(kind string) *string {
	switch kind {
	case guardRA:
		return &a.RAGuard
	case guardDHCP6:
		return &a.DHCPGuard
	case guardND:
		return &a.NDInspection
	}
	return &a.SourceGuard
}

var guardKinds = []string{guardRA, guardDHCP6, guardND, guardSource}

// GuardPort holds an interface's lines.
type GuardPort struct {
	Interface string `json:"interface"`
	Trust     bool   `json:"dhcp_snooping_trust,omitempty"`
	DHCPRate  int    `json:"dhcp_snooping_rate,omitempty"` // packets per second
	ARPTrust  bool   `json:"arp_inspection_trust,omitempty"`
	ARPRate   int    `json:"arp_inspection_rate,omitempty"` // packets per second
	ARPBurst  int    `json:"arp_inspection_burst,omitempty"`
	Verify    string `json:"verify_source,omitempty"` // ip, ip-mac
	GuardAttach
}

// GuardVLAN is "vlan configuration LIST" with the policies for every port in it.
type GuardVLAN struct {
	VLANs string `json:"vlans"`
	GuardAttach
}

func (g *LANGuardConfig) policy(kind, name string) *GuardPolicy {
	for i := range g.Policies {
		if g.Policies[i].Kind == kind && g.Policies[i].Name == name {
			return &g.Policies[i]
		}
	}
	if name == guardDefaultPolicy {
		return &GuardPolicy{Kind: kind, Name: name}
	}
	return nil
}

func (g *LANGuardConfig) port(name string) *GuardPort {
	for i := range g.Ports {
		if g.Ports[i].Interface == name {
			return &g.Ports[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- domains

// guardDomain is one broadcast domain: a VLAN of the switch, or a bridge group.
type guardDomain uint32

const guardBridgeDomain = 0x10000

func guardDomainOf(vlan, bridge int) guardDomain {
	if bridge != 0 {
		return guardDomain(guardBridgeDomain + bridge)
	}
	return guardDomain(vlan)
}

func (d guardDomain) split() (vlan, bridge int) {
	if d >= guardBridgeDomain {
		return 0, int(d - guardBridgeDomain)
	}
	return int(d), 0
}

func (d guardDomain) String() string {
	if v, b := d.split(); b != 0 {
		return "bridge " + strconv.Itoa(b)
	} else {
		return "vlan " + strconv.Itoa(v)
	}
}

// iface is the routed interface of the domain.
func (d guardDomain) iface() string {
	if v, b := d.split(); b != 0 {
		return bridgeDev(b)
	} else {
		return "vlan" + strconv.Itoa(v)
	}
}

// guardIDList reads "1,5-9" into IDs up to limit; "" is none.
func guardIDList(s string, limit int) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.Atoi(lo)
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(hi)
		}
		if err != nil || a < 1 || b > limit || a > b {
			return nil, fmt.Errorf("bad list %q: numbers and ranges from 1 to %d, as 10,20,30-40", s, limit)
		}
		for v := a; v <= b; v++ {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// guardIDText is the canonical list ("" for none; never "all").
func guardIDText(ids []int) string { return strings.Join(vlanRanges(ids), ",") }

const (
	guardMaxVLAN   = 4094
	guardMaxBridge = 9999
)

type guardScope map[guardDomain]bool

func newGuardScope(vlans, bridges string) (guardScope, error) {
	out := guardScope{}
	v, err := guardIDList(vlans, guardMaxVLAN)
	if err != nil {
		return nil, err
	}
	for _, x := range v {
		out[guardDomainOf(x, 0)] = true
	}
	b, err := guardIDList(bridges, guardMaxBridge)
	if err != nil {
		return nil, err
	}
	for _, x := range b {
		out[guardDomainOf(0, x)] = true
	}
	return out, nil
}

// ---------------------------------------------------------------- validation

// guardL2Ports are the ports the guard can protect: switch ports and bridge-group
// ports (a port-channel's members are not ports of the bridge, the channel is).
func guardL2Ports(c *Config) map[string]*L2Port {
	out := map[string]*L2Port{}
	if c.L2 == nil {
		return out
	}
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		if p.ChannelGroup == 0 && (p.isSwitchport() || p.BridgeGroup != 0) {
			out[p.Name] = p
		}
	}
	return out
}

func guardMAC(s string) ([6]byte, error) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || [6]byte(hw) == [6]byte{} {
		return [6]byte{}, fmt.Errorf("bad unicast MAC address %q", s)
	}
	return [6]byte(hw), nil
}

// guardACE is a compiled ARPACE: value and mask of the sender's address and MAC.
type guardACE struct {
	permit  bool
	ip, ipM [4]byte
	mac, mM [6]byte
}

func compileARPACE(e ARPACE) (guardACE, error) {
	r := guardACE{permit: e.Action == "permit"}
	if !r.permit && e.Action != "deny" {
		return r, fmt.Errorf("bad action %q", e.Action)
	}
	bad := func(what, s string) error {
		return fmt.Errorf("bad sender %s %q: any, host X, or an address and its wildcard bits", what, s)
	}
	f := strings.Fields(e.IP)
	switch {
	case len(f) == 1 && f[0] == "any":
	case len(f) == 2:
		a, w := f[0], f[1]
		if a == "host" {
			a, w = f[1], "0.0.0.0"
		}
		ip, err1 := netip.ParseAddr(a)
		wc, err2 := netip.ParseAddr(w)
		if err1 != nil || err2 != nil || !ip.Is4() || !wc.Is4() {
			return r, bad("IP", e.IP)
		}
		ib, wb := ip.As4(), wc.As4()
		for i := range ib {
			r.ipM[i] = ^wb[i]
			r.ip[i] = ib[i] & r.ipM[i]
		}
	default:
		return r, bad("IP", e.IP)
	}
	f = strings.Fields(e.MAC)
	switch {
	case len(f) == 1 && f[0] == "any":
	case len(f) == 2:
		a, w := f[0], f[1]
		if a == "host" {
			a, w = f[1], "0000.0000.0000"
		}
		hw, err1 := net.ParseMAC(a)
		wc, err2 := net.ParseMAC(w)
		if err1 != nil || err2 != nil || len(hw) != 6 || len(wc) != 6 {
			return r, bad("MAC", e.MAC)
		}
		for i := range hw {
			r.mM[i] = ^wc[i]
			r.mac[i] = hw[i] & r.mM[i]
		}
	default:
		return r, bad("MAC", e.MAC)
	}
	return r, nil
}

func validateLANGuard(c *Config) error {
	g := c.LANGuard
	if g == nil {
		return nil
	}
	if reflect.ValueOf(*g).IsZero() { // a line that only states a default
		c.LANGuard = nil
		return nil
	}
	ports := guardL2Ports(c)
	scope := func(what, vlans, bridges string) error {
		if _, err := newGuardScope(vlans, bridges); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	for _, s := range [][3]string{
		{"ip dhcp snooping", g.SnoopVLANs, g.SnoopBridges},
		{"ip arp inspection", g.ARPVLANs, g.ARPBridges},
		{"first-hop-security monitor", g.MonitorVLANs, g.MonitorBridges},
	} {
		if err := scope(s[0], s[1], s[2]); err != nil {
			return err
		}
	}
	for _, v := range g.ARPValidate {
		if !slices.Contains(guardARPChecks, v) {
			return fmt.Errorf("ip arp inspection validate: %q is not one of %s", v, strings.Join(guardARPChecks, ", "))
		}
	}
	lists, entries := map[string]bool{}, 0
	for _, l := range g.ARPLists {
		if err := validObjName(l.Name); err != nil {
			return fmt.Errorf("arp access-list %q: %w", l.Name, err)
		}
		if lists[l.Name] {
			return fmt.Errorf("arp access-list %s is defined twice", l.Name)
		}
		lists[l.Name] = true
		for _, e := range l.Entries {
			if _, err := compileARPACE(e); err != nil {
				return fmt.Errorf("arp access-list %s: %w", l.Name, err)
			}
		}
	}
	filtered := guardScope{}
	for _, f := range g.ARPFilters {
		for _, l := range g.ARPLists {
			if l.Name == f.List {
				entries += len(l.Entries)
			}
		}
		if !lists[f.List] {
			return fmt.Errorf("ip arp inspection filter %s: no such arp access-list", f.List)
		}
		sc, err := newGuardScope(f.VLANs, f.Bridges)
		if err != nil {
			return fmt.Errorf("ip arp inspection filter %s: %w", f.List, err)
		}
		for d := range sc {
			if filtered[d] {
				return fmt.Errorf("ip arp inspection filter %s: %s has a filter already", f.List, d)
			}
			filtered[d] = true
		}
	}
	// each entry is code in the kernel program, whose jumps reach 32767 instructions
	if len(g.ARPFilters) > 200 || entries > guardMaxACEs {
		return fmt.Errorf("ip arp inspection filter: at most 200 filters with %d access list entries together", guardMaxACEs)
	}
	bound := map[guardKey]bool{}
	for _, b := range g.Bindings {
		if _, err := guardMAC(b.MAC); err != nil {
			return fmt.Errorf("source binding %s: %w", b.Address, err)
		}
		a, err := netip.ParseAddr(b.Address)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() {
			return fmt.Errorf("source binding: bad address %q", b.Address)
		}
		if (b.VLAN == 0) == (b.Bridge == 0) || b.VLAN < 0 || b.VLAN > guardMaxVLAN || b.Bridge < 0 || b.Bridge > guardMaxBridge {
			return fmt.Errorf("source binding %s: one VLAN (1-%d) or bridge group (1-%d)", b.Address, guardMaxVLAN, guardMaxBridge)
		}
		if ports[b.Interface] == nil {
			return fmt.Errorf("source binding %s: %s is not a switch port or bridge-group port", b.Address, b.Interface)
		}
		k := guardKey{b.domain(), netip.PrefixFrom(a, a.BitLen())}
		if bound[k] {
			return fmt.Errorf("source binding %s is configured twice in %s", b.Address, b.domain())
		}
		bound[k] = true
	}
	pols := map[[2]string]bool{}
	for _, p := range g.Policies {
		if !slices.Contains(guardKinds, p.Kind) {
			return fmt.Errorf("lan guard: unknown policy kind %q", p.Kind)
		}
		if err := validObjName(p.Name); err != nil {
			return fmt.Errorf("ipv6 %s policy %q: %w", p.Kind, p.Name, err)
		}
		if pols[[2]string{p.Kind, p.Name}] {
			return fmt.Errorf("ipv6 %s policy %s is defined twice", p.Kind, p.Name)
		}
		pols[[2]string{p.Kind, p.Name}] = true
		if want := map[string]string{guardRA: "router", guardDHCP6: "server"}[p.Kind]; p.Role != "" && p.Role != want {
			return fmt.Errorf("ipv6 %s policy %s: bad device-role %q", p.Kind, p.Name, p.Role)
		}
		if p.HopMin < 0 || p.HopMin > 255 || p.HopMax < 0 || p.HopMax > 255 || p.HopMax != 0 && p.HopMin > p.HopMax {
			return fmt.Errorf("ipv6 nd raguard policy %s: hop-limit 1-255, minimum not above maximum", p.Name)
		}
		if !slices.Contains([]string{"", "on", "off"}, p.Managed) || !slices.Contains([]string{"", "on", "off"}, p.Other) ||
			!slices.Contains([]string{"", "high", "medium", "low"}, p.PrefMax) {
			return fmt.Errorf("ipv6 nd raguard policy %s: flags are on or off, router-preference high, medium or low", p.Name)
		}
		if p.MaxAddrs < 0 || p.MaxAddrs > guardMaxPerPort {
			return fmt.Errorf("ipv6 nd inspection policy %s: limit address-count 1-%d", p.Name, guardMaxPerPort)
		}
	}
	attach := func(where string, a *GuardAttach) error {
		for _, k := range guardKinds {
			if n := *a.field(k); n != "" && g.policy(k, n) == nil {
				return fmt.Errorf("%s: no %s policy %s", where, k, n)
			}
		}
		return nil
	}
	seen := map[string]bool{}
	for i := range g.Ports {
		p := &g.Ports[i]
		if seen[p.Interface] {
			return fmt.Errorf("lan guard: interface %s twice", p.Interface)
		}
		seen[p.Interface] = true
		if err := attach("interface "+p.Interface, &p.GuardAttach); err != nil {
			return err
		}
		if !slices.Contains([]string{"", "ip", "ip-mac"}, p.Verify) {
			return fmt.Errorf("interface %s: ip verify source: bad mode %q", p.Interface, p.Verify)
		}
		if p.DHCPRate < 0 || p.DHCPRate > 100000 || p.ARPRate < 0 || p.ARPRate > 100000 || p.ARPBurst < 0 || p.ARPBurst > 15 {
			return fmt.Errorf("interface %s: limit rate 1-100000 packets per second, burst interval 1-15 seconds", p.Interface)
		}
		// a trust line on another interface does nothing; a guard there would look
		// like protection and be none
		if ports[p.Interface] == nil && (p.Verify != "" || p.GuardAttach != GuardAttach{} || p.DHCPRate != 0 || p.ARPRate != 0) {
			return fmt.Errorf("interface %s: source guard, RA guard, DHCP guard, ND inspection and rate limits need a switch port or bridge-group port", p.Interface)
		}
	}
	vl := map[int]string{}
	for i := range g.VLANs {
		v := &g.VLANs[i]
		ids, err := guardIDList(v.VLANs, guardMaxVLAN)
		if err != nil || len(ids) == 0 {
			return fmt.Errorf("vlan configuration %q: needs VLAN numbers", v.VLANs)
		}
		for _, id := range ids {
			if o, dup := vl[id]; dup {
				return fmt.Errorf("vlan configuration %s: VLAN %d is in vlan configuration %s already", v.VLANs, id, o)
			}
			vl[id] = v.VLANs
		}
		if err := attach("vlan configuration "+v.VLANs, &v.GuardAttach); err != nil {
			return err
		}
	}
	return nil
}

const guardMaxACEs = 1000

var guardARPChecks = []string{"src-mac", "dst-mac", "ip", "allow-zeros"}

// ---------------------------------------------------------------- the plan

// Flags of a (port, domain) pair in the kernel program.
const (
	gfMonitor   = 1 << iota // count and log, do not drop
	gfSnoop                 // DHCPv4: no server messages, client messages checked
	gfVerifyMAC             // chaddr must be the source MAC
	gfAllow82               // relayed messages and option 82 pass
	gfARP                   // ARP inspection
	gfARPSrc                // validate src-mac
	gfARPDst                // validate dst-mac
	gfARPIP                 // validate ip
	gfARPZero               // ... allow zeros
	gfARPStatic             // the filter decides alone
	gfSource                // IPv4 source guard
	gfSourceMAC             // ... with the MAC
	gfRA                    // RA guard
	gfRARouter              // ... the port has a router, whose RAs are checked
	gfDHCP6                 // DHCPv6 guard
	gfND                    // ND inspection
	gfSource6               // IPv6 source guard
	gfSource6LL             // ... link-local sources pass
)

// guardUntagged is the tag key of frames without a VLAN tag.
const guardUntagged = 0xffff

// guardCtx is what applies to one port in one domain.
type guardCtx struct {
	Port     string
	Domain   guardDomain
	Tags     []uint32 // VLAN tags (or guardUntagged) that select it
	Flags    uint32
	HopMin   uint8
	HopMax   uint8
	RAMask   uint8 // flags that must have the value RAVal
	RAVal    uint8
	PrefMax  uint8  // 0 low, 1 medium, 2 high
	ACL      uint8  // 1-based ARP filter, 0 none
	Trust4   bool   // DHCP answers from here are believed
	Trust6   bool   // the same for DHCPv6 and ND
	Learn6   bool   // IPv6 bindings are kept in this domain
	MaxAddrs int    // ND bindings one port may hold
	Verify   string // "ip verify source" as configured
	Inactive string // why it is not enforced
}

// guardFilter is one compiled "ip arp inspection filter".
type guardFilter struct {
	List    string
	Entries []guardACE
}

type guardRate struct {
	Port string
	Kind uint32 // guardRateDHCP, guardRateARP
	Max  uint64 // frames per window
	Secs uint64
}

type guardPlan struct {
	Ctxs    []guardCtx
	Filters []guardFilter
	Rates   []guardRate
	Static  []guardBinding
	// Listen are the ports whose DHCP and ND messages are read, Bridges the bridge
	// devices whose own (the router's) DHCP answers are
	Listen, Bridges []string
}

// enforced lists the ports with something to check.
func (p *guardPlan) enforced() []string {
	var out []string
	for i := range p.Ctxs {
		if p.Ctxs[i].Flags&^gfMonitor != 0 {
			out = append(out, p.Ctxs[i].Port)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (p *guardPlan) lookup(port string, tag uint32) *guardCtx {
	for i := range p.Ctxs {
		if p.Ctxs[i].Port == port && slices.Contains(p.Ctxs[i].Tags, tag) {
			return &p.Ctxs[i]
		}
	}
	return nil
}

// planGuard works out what every port does in every guarded domain. The
// configuration has been validated.
func planGuard(c *Config) *guardPlan {
	pl := &guardPlan{}
	g := c.LANGuard
	if g == nil {
		return pl
	}
	must := func(v, b string) guardScope { s, _ := newGuardScope(v, b); return s }
	snoop := guardScope{}
	if g.Snooping {
		snoop = must(g.SnoopVLANs, g.SnoopBridges)
	}
	arp, monitor := must(g.ARPVLANs, g.ARPBridges), must(g.MonitorVLANs, g.MonitorBridges)
	vlanConf := map[guardDomain]*GuardVLAN{}
	for i := range g.VLANs {
		for d := range must(g.VLANs[i].VLANs, "") {
			vlanConf[d] = &g.VLANs[i]
		}
	}
	acl, aclStatic := map[guardDomain]uint8{}, map[guardDomain]bool{}
	for i, f := range g.ARPFilters {
		gf := guardFilter{List: f.List}
		for _, l := range g.ARPLists {
			if l.Name == f.List {
				for _, e := range l.Entries {
					if x, err := compileARPACE(e); err == nil {
						gf.Entries = append(gf.Entries, x)
					}
				}
			}
		}
		pl.Filters = append(pl.Filters, gf)
		for d := range must(f.VLANs, f.Bridges) {
			acl[d], aclStatic[d] = uint8(i+1), f.Static
		}
	}
	bridges := map[string]bool{}
	ports := guardL2Ports(c)
	names := make([]string, 0, len(ports))
	for n := range ports {
		names = append(names, n)
	}
	slices.Sort(names)

	member := map[guardDomain][]int{} // contexts per domain
	active6 := guardScope{}           // domains that need IPv6 bindings
	for _, name := range names {
		p := ports[name]
		gp := g.port(name)
		if gp == nil {
			gp = &GuardPort{Interface: name}
		}
		tags := map[guardDomain][]uint32{}
		if p.BridgeGroup != 0 && !p.isSwitchport() {
			tags[guardDomainOf(0, p.BridgeGroup)] = []uint32{guardUntagged}
		} else {
			vl, err := desiredVLANs(p)
			if err != nil {
				continue
			}
			for id, fl := range vl {
				d := guardDomainOf(id, 0)
				tags[d] = []uint32{uint32(id)}
				if fl.PVID {
					tags[d] = append(tags[d], guardUntagged)
				}
			}
		}
		doms := make([]guardDomain, 0, len(tags))
		for d := range tags {
			doms = append(doms, d)
		}
		slices.Sort(doms)
		for _, d := range doms {
			x := guardCtx{Port: name, Domain: d, Tags: tags[d], Trust4: gp.Trust, Verify: gp.Verify, HopMax: 255, PrefMax: 2, MaxAddrs: guardDefaultPerPort}
			if snoop[d] && !gp.Trust {
				x.Flags |= gfSnoop
				if !g.NoVerifyMAC {
					x.Flags |= gfVerifyMAC
				}
				if g.AllowOpt82 {
					x.Flags |= gfAllow82
				}
			}
			if arp[d] && !gp.ARPTrust {
				x.Flags |= gfARP
				for i, f := range []uint32{gfARPSrc, gfARPDst, gfARPIP, gfARPZero} {
					if slices.Contains(g.ARPValidate, guardARPChecks[i]) {
						x.Flags |= f
					}
				}
				x.ACL = acl[d]
				if aclStatic[d] {
					x.Flags |= gfARPStatic
				}
			}
			if gp.Verify != "" {
				switch {
				case gp.Trust:
					x.Inactive = "inactive-trust-port"
				case !snoop[d]:
					x.Inactive = "inactive-no-snooping-vlan"
				default:
					x.Flags |= gfSource
					if gp.Verify == "ip-mac" {
						x.Flags |= gfSourceMAC
					}
				}
			}
			for _, k := range guardKinds {
				n := *gp.field(k)
				if v := vlanConf[d]; n == "" && v != nil {
					n = *v.field(k)
				}
				if n == "" {
					continue
				}
				pol := g.policy(k, n)
				if k != guardRA {
					active6[d] = true
				}
				if pol == nil {
					continue
				}
				if pol.Trusted {
					x.Trust6 = true
					continue
				}
				switch k {
				case guardRA:
					x.Flags |= gfRA
					if pol.Role == "router" {
						x.Flags |= gfRARouter
						x.HopMin = uint8(pol.HopMin)
						if pol.HopMax != 0 {
							x.HopMax = uint8(pol.HopMax)
						}
						for _, f := range []struct {
							v   string
							bit uint8
						}{{pol.Managed, 0x80}, {pol.Other, 0x40}} {
							if f.v != "" {
								x.RAMask |= f.bit
							}
							if f.v == "on" {
								x.RAVal |= f.bit
							}
						}
						if i := slices.Index([]string{"low", "medium", "high"}, pol.PrefMax); i >= 0 {
							x.PrefMax = uint8(i)
						}
					}
				case guardDHCP6:
					if pol.Role == "server" {
						x.Trust6 = true
					} else {
						x.Flags |= gfDHCP6
					}
				case guardND:
					x.Flags |= gfND
					if pol.MaxAddrs != 0 {
						x.MaxAddrs = pol.MaxAddrs
					}
				case guardSource:
					x.Flags |= gfSource6
					if pol.PermitLL {
						x.Flags |= gfSource6LL
					}
				}
			}
			// a port without any IPv6 guard is believed like a trusted one
			x.Trust6 = x.Trust6 || x.Flags&(gfRA|gfDHCP6|gfND|gfSource6) == 0
			if g.Monitor || monitor[d] {
				x.Flags |= gfMonitor
			}
			member[d] = append(member[d], len(pl.Ctxs))
			pl.Ctxs = append(pl.Ctxs, x)
		}
		if gp.DHCPRate != 0 {
			pl.Rates = append(pl.Rates, guardRate{name, guardRateDHCP, uint64(gp.DHCPRate), 1})
		}
		if gp.ARPRate != 0 {
			b := uint64(max(1, gp.ARPBurst))
			pl.Rates = append(pl.Rates, guardRate{name, guardRateARP, uint64(gp.ARPRate) * b, b})
		}
	}
	// keep the domains where something is guarded: their other ports are where the
	// answers and the claims to believe come from
	keep := map[int]bool{}
	for d, idx := range member {
		guarded := snoop[d] || active6[d]
		for _, i := range idx {
			guarded = guarded || pl.Ctxs[i].Flags&^gfMonitor != 0
		}
		if !guarded {
			continue
		}
		for _, i := range idx {
			keep[i] = true
			pl.Ctxs[i].Learn6 = active6[d]
			if snoop[d] || active6[d] {
				pl.Listen = append(pl.Listen, pl.Ctxs[i].Port)
				if _, b := d.split(); b != 0 {
					bridges[bridgeDev(b)] = true
				} else {
					bridges[switchBridge] = true
				}
			}
		}
	}
	var ctxs []guardCtx
	for i, x := range pl.Ctxs {
		if keep[i] {
			ctxs = append(ctxs, x)
		}
	}
	pl.Ctxs = ctxs
	slices.Sort(pl.Listen)
	pl.Listen = slices.Compact(pl.Listen)
	for b := range bridges {
		pl.Bridges = append(pl.Bridges, b)
	}
	slices.Sort(pl.Bridges)
	for _, s := range g.Bindings {
		mac, err := guardMAC(s.MAC)
		a, err2 := netip.ParseAddr(s.Address)
		if err != nil || err2 != nil {
			continue
		}
		pl.Static = append(pl.Static, guardBinding{guardKey: guardKey{s.domain(), netip.PrefixFrom(a, a.BitLen())},
			MAC: mac, Port: s.Interface, Source: guardSrcStatic})
	}
	return pl
}
