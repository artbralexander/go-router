package main

// ============================================================================
// Carrier-grade NAT (docs/cgnat.md): many subscribers behind few addresses, so that
// each has a fair share and it can be told later who used an address and port.
//
//   - Pairing ("ip nat settings pap"): a subscriber's connections all leave from the
//     same address of the pool.
//   - Port blocks ("bpa"): each subscriber gets a block of ports of that address, and
//     another one when it fills up. One log line per block says who had which ports.
//   - Deterministic ("ip nat inside source deterministic", RFC 7422): address and ports
//     are computed from the subscriber's address. Nothing has to be logged.
//   - Limits per subscriber and VRF ("ip nat translation max-entries").
//   - Endpoint-independent mapping and filtering ("no ip nat settings support mapping
//     outside", RFC 4787).
//
// How it is divided. The kernel translates: a map in table ip bgprouter_cgn gives the
// subscriber's address and port range to one "snat" rule, so 10000 subscribers cost one
// hash lookup for the first packet of a connection and nothing after it. The router
// decides who has which block (cgnat_alloc.go), follows the connections through ctnetlink
// events to know how full the blocks are, writes the maps by netlink and the log
// (cgnat_log.go). This file has the model, its validation and the rules.
//
// The table is not part of the firewall's ruleset: a change of the firewall or of other NAT
// statements leaves it alone, and its own changes replace the rules but keep the maps
// (cgnat_run.go). It stays when the router stops; established connections live in the
// kernel's connection table in any case.
//
// Its chains come after those of table ip bgprouter_nat (priority srcnat + 1): static
// translations, "nat source rule" and the ordinary dynamic statements win.
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// CGNConfig is "ip nat settings", "ip nat log translations", the limits of
// "ip nat translation max-entries" and "ip nat inside source deterministic".
type CGNConfig struct {
	Mode string  `json:"mode,omitempty"` // "cgn"; without it PAP has no effect
	PAP  *CGNPAP `json:"pap,omitempty"`
	// EndpointIndependent is "no ip nat settings support mapping outside": a mapping
	// does not depend on the outside host, for sending (RFC 4787 EIM) and receiving (EIF)
	EndpointIndependent bool     `json:"endpoint_independent,omitempty"`
	Deterministic       []DetNAT `json:"deterministic,omitempty"`
	// Limits of concurrent translations
	AllHostMax int          `json:"all_host_max_entries,omitempty"`
	HostMax    []CGNHostMax `json:"host_max_entries,omitempty"`
	AllVRFMax  int          `json:"all_vrf_max_entries,omitempty"`
	VRFMax     []CGNVRFMax  `json:"vrf_max_entries,omitempty"`

	LogSyslog bool        `json:"log_syslog,omitempty"`
	LogExport []CGNExport `json:"log_export,omitempty"`
}

// CGNPAP is "ip nat settings pap [limit N] [bpa [set-size N] [step-size 1] [max-sets N|single-set]]".
type CGNPAP struct {
	Limit   int  `json:"limit,omitempty"`    // subscribers per address; 0 means 120, as IOS
	BPA     bool `json:"bpa,omitempty"`      // port blocks
	SetSize int  `json:"set_size,omitempty"` // ports of a block; 0 means 512, as IOS
	MaxSets int  `json:"max_sets,omitempty"` // blocks of one subscriber; 0 means 4 (1: single-set)
}

// DetNAT is "ip nat inside source deterministic PREFIX pool NAME [vrf V] [set-size N]".
type DetNAT struct {
	Prefix  string `json:"prefix"`
	Pool    string `json:"pool"`
	VRF     string `json:"vrf,omitempty"`
	SetSize int    `json:"set_size,omitempty"` // ports per subscriber; 0: as many as fit
}

type CGNHostMax struct {
	Host    string `json:"host"`
	Entries int    `json:"entries"`
}

type CGNVRFMax struct {
	VRF     string `json:"vrf"`
	Entries int    `json:"entries"`
}

// CGNExport is "ip nat log translations flow-export v9|ipfix udp destination A PORT [vrf V] [source IF]".
type CGNExport struct {
	Protocol    string `json:"protocol"` // netflow-v9 or ipfix
	Destination string `json:"destination"`
	Port        int    `json:"port"`
	VRF         string `json:"vrf,omitempty"`
	Source      string `json:"source,omitempty"`
}

const (
	cgnTable      = "bgprouter_cgn"
	cgnFirstPort  = 1024 // the ports below are never given to subscribers (RFC 6888, REQ-9)
	cgnPorts      = 65536 - cgnFirstPort
	cgnMinSet     = 64
	cgnDetMinBits = 16 // the largest deterministic inside prefix
	cgnMaxHosts   = 1 << 20
	// cgnMapTimeout is how long an endpoint-independent mapping outlives its last
	// outbound packet (RFC 4787 REQ-5 wants two minutes, and recommends five)
	cgnMapTimeout = 300 * time.Second
	// cgnHold is how long a block without connections stays with its subscriber. It must
	// be longer than cgnMapTimeout: then no mapping of the old owner is left in the kernel.
	cgnHold = cgnMapTimeout + 30*time.Second
	// cgnCoolDown keeps a released block from being given to someone else at once
	cgnCoolDown = 10 * time.Second
)

var (
	cgnLimits   = []int{30, 60, 120, 250, 500, 1000}
	cgnSetSizes = []int{64, 128, 256, 512, 1024, 2048}
)

func (p *CGNPAP) limit() int   { return orInt(p.Limit, 120) }
func (p *CGNPAP) setSize() int { return orInt(p.SetSize, 512) }
func (p *CGNPAP) maxSets() int { return orInt(p.MaxSets, 4) }

// cgnPaired tells whether pool statements are translated by the port block allocator.
func (f *FirewallConfig) cgnPaired() bool {
	return f != nil && f.CGN != nil && f.CGN.Mode == "cgn" && f.CGN.PAP != nil
}

// cgnStatement tells whether a dynamic statement is one of them.
func (f *FirewallConfig) cgnStatement(r SourceNAT) bool {
	return f.cgnPaired() && r.Pool != "" && !r.NoOverload
}

// ---------------------------------------------------------------- deterministic

// detMap is the algorithm of a deterministic statement (RFC 7422, 2.2, "sequential"): the
// first Ratio subscribers share the first address, each with Size ports, and so on.
type detMap struct {
	In    netip.Prefix
	Outs  []netip.Addr
	Ratio int // subscribers per address
	Size  int // ports per subscriber
}

func newDetMap(d DetNAT, outs []netip.Addr) (*detMap, error) {
	where := fmt.Sprintf("ip nat inside source deterministic %s pool %s", d.Prefix, d.Pool)
	p, err := netip.ParsePrefix(d.Prefix)
	if err != nil || !p.Addr().Is4() || p != p.Masked() {
		return nil, fmt.Errorf("%s: %q is not an IPv4 prefix", where, d.Prefix)
	}
	if p.Bits() < cgnDetMinBits {
		return nil, fmt.Errorf("%s: at most a /%d; use one statement and pool per /%d", where, cgnDetMinBits, cgnDetMinBits)
	}
	if len(outs) == 0 {
		return nil, fmt.Errorf("%s: the pool is empty", where)
	}
	n := 1 << (32 - p.Bits())
	m := &detMap{In: p, Outs: outs, Ratio: (n + len(outs) - 1) / len(outs)}
	most := cgnPorts / m.Ratio
	if most < cgnMinSet {
		return nil, fmt.Errorf("%s: %d hosts on %d addresses leave %d ports for each; at least %d are needed", where, n, len(outs), most, cgnMinSet)
	}
	if m.Size = most; d.SetSize != 0 {
		if d.SetSize < cgnMinSet || d.SetSize > most {
			return nil, fmt.Errorf("%s: set-size %d: %d hosts on %d addresses can have %d-%d ports each", where, d.SetSize, n, len(outs), cgnMinSet, most)
		}
		m.Size = d.SetSize
	}
	return m, nil
}

func u32Addr(n uint32) netip.Addr {
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, n)))
}

// Hosts is the number of inside addresses.
func (m *detMap) Hosts() int { return 1 << (32 - m.In.Bits()) }

// Outside is the address and the ports of an inside host.
func (m *detMap) Outside(in netip.Addr) (g netip.Addr, lo, hi int, ok bool) {
	if !m.In.Contains(in) {
		return g, 0, 0, false
	}
	i := int(addrToU32(in) - addrToU32(m.In.Addr()))
	lo = cgnFirstPort + i%m.Ratio*m.Size
	return m.Outs[i/m.Ratio], lo, lo + m.Size - 1, true
}

// Inside is the host that has a port of an outside address.
func (m *detMap) Inside(g netip.Addr, port int) (netip.Addr, bool) {
	a := slices.Index(m.Outs, g)
	n := (port - cgnFirstPort) / m.Size
	if a < 0 || port < cgnFirstPort || n >= m.Ratio || a*m.Ratio+n >= m.Hosts() {
		return netip.Addr{}, false
	}
	return u32Addr(addrToU32(m.In.Addr()) + uint32(a*m.Ratio+n)), true
}

// ---------------------------------------------------------------- the plan

// cgnView is one map in the kernel: the subscribers of one VRF in one pool, or of one
// deterministic statement.
type cgnView struct {
	ID   string // names the map m_ID, the request set w_ID and the chain s_ID
	Pool string
	VRF  string
	Zone uint16
	Det  *detMap `json:",omitempty"`
}

// cgnPoolPlan is a pool that the allocator hands out.
type cgnPoolPlan struct {
	Name     string
	Addrs    []netip.Addr
	Size     int // ports of a block; 0: pairing without blocks
	Limit    int
	MaxSets  int
	Reserved []cgnReserved // ports that static translations use
	Random   bool          // the pool's fully-random option
}

// cgnReserved are ports of an address that no subscriber may get.
type cgnReserved struct {
	Addr   netip.Addr
	Lo, Hi int
}

type cgnZoneLimit struct {
	Zone uint16
	VRF  string
	Max  int
}

// cgnPlan is everything the cgnat unit is built from.
type cgnPlan struct {
	Views      []cgnView
	Pools      []cgnPoolPlan
	EIM        bool
	ZoneLimits []cgnZoneLimit
	Syslog     bool
	Exports    []CGNExport
	Zones      map[uint16]string // names of the VRFs whose zones appear
	Sets       []cgnSet
	Rules      string // the chains
}

// cgnSet is a set or map of the table. The name says what it is for and how it is
// declared, so one that is there already can be kept.
type cgnSet struct{ Name, Kind, Decl string }

func (p *cgnPlan) empty() bool {
	return p == nil || p.Rules == "" && !p.Syslog && len(p.Exports) == 0
}

// blocks tells whether the pool has port blocks.
func (p *cgnPoolPlan) blocks() bool { return p.Size > 0 }

func cgnID(parts ...any) string {
	h := fnv.New32a()
	fmt.Fprint(h, parts...)
	return fmt.Sprintf("%08x", h.Sum32())
}

// cgnViewID names the view of a pool and VRF. The declaration of its map depends on
// whether there are port ranges, so that is in it.
func cgnViewID(pool, vrf string, blocks bool) string { return cgnID(pool, "\x00", vrf, "\x00", blocks) }

func detViewID(m *detMap, d DetNAT) string {
	return cgnID("det", "\x00", d.Pool, "\x00", d.VRF, "\x00", m.In, m.Outs, m.Ratio, "\x00", m.Size)
}

func (f *FirewallConfig) natPoolAddrs(name string) []netip.Addr {
	for _, p := range f.NATPools {
		if p.Name == name {
			a, _ := poolAddrs(p)
			return a
		}
	}
	return nil
}

// cgnReservedPorts are what the static translations use of a pool's addresses.
func (f *FirewallConfig) cgnReservedPorts(addrs []netip.Addr) []cgnReserved {
	var out []cgnReserved
	for _, s := range f.PortForwards {
		g, ok := ipv4Addr(s.Glob)
		if !ok || !slices.Contains(addrs, g) {
			continue
		}
		if s.Proto == "" {
			out = append(out, cgnReserved{g, 0, 65535})
		} else {
			out = append(out, cgnReserved{g, s.DPort, s.lastPort()})
		}
	}
	return out
}

// validateCGN checks what does not need the rules: values and references.
func (f *FirewallConfig) validateCGN() error {
	g := f.CGN
	if g == nil {
		return nil
	}
	if g.Mode != "" && g.Mode != "cgn" {
		return fmt.Errorf("ip nat settings mode %s: only cgn is supported", g.Mode)
	}
	if p := g.PAP; p != nil {
		if !slices.Contains(cgnLimits, p.limit()) {
			return fmt.Errorf("ip nat settings pap limit %d: use %s", p.Limit, intList(cgnLimits))
		}
		if !slices.Contains(cgnSetSizes, p.setSize()) {
			return fmt.Errorf("ip nat settings pap bpa set-size %d: use %s", p.SetSize, intList(cgnSetSizes))
		}
		if p.MaxSets < 0 || p.MaxSets > 64 {
			return fmt.Errorf("ip nat settings pap bpa max-sets %d: 1-64", p.MaxSets)
		}
		if !p.BPA && (p.SetSize != 0 || p.MaxSets != 0) {
			return fmt.Errorf("ip nat settings pap: set-size and max-sets need bpa")
		}
	}
	entries := func(what string, n int) error {
		if n < 1 || n > 1<<31-1 {
			return fmt.Errorf("ip nat translation max-entries %s: %d is out of range", what, n)
		}
		return nil
	}
	if g.AllHostMax != 0 {
		if err := entries("all-host", g.AllHostMax); err != nil {
			return err
		}
	}
	if g.AllVRFMax != 0 {
		if err := entries("all-vrf", g.AllVRFMax); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, h := range g.HostMax {
		if _, ok := ipv4Addr(h.Host); !ok || seen[h.Host] {
			return fmt.Errorf("ip nat translation max-entries host %s: not an IPv4 address, or given twice", h.Host)
		}
		seen[h.Host] = true
		if err := entries("host "+h.Host, h.Entries); err != nil {
			return err
		}
	}
	for _, v := range g.VRFMax {
		if seen["vrf "+v.VRF] {
			return fmt.Errorf("ip nat translation max-entries vrf %s is given twice", v.VRF)
		}
		seen["vrf "+v.VRF] = true
		if err := entries("vrf "+v.VRF, v.Entries); err != nil {
			return err
		}
	}
	for _, x := range g.LogExport {
		if a, ok := ipv4Addr(x.Destination); !ok || a.IsUnspecified() || x.Port < 1 || x.Port > 65535 || x.Protocol != "netflow-v9" && x.Protocol != "ipfix" {
			return fmt.Errorf("ip nat log translations flow-export: bad destination %s port %d (%s)", x.Destination, x.Port, x.Protocol)
		}
		if x.Source != "" {
			if err := validIfname(x.Source); err != nil {
				return err
			}
		}
	}
	// a pool belongs to the allocator, to one deterministic statement or to the others
	det := map[string]bool{}
	for _, d := range g.Deterministic {
		where := fmt.Sprintf("ip nat inside source deterministic %s pool %s", d.Prefix, d.Pool)
		if det[d.Pool] || slices.ContainsFunc(f.SourceNAT, func(r SourceNAT) bool { return r.Pool == d.Pool }) ||
			slices.ContainsFunc(f.OutsideNAT, func(o OutsideNAT) bool { return o.Pool == d.Pool }) {
			return fmt.Errorf("%s: another statement uses the pool", where)
		}
		det[d.Pool] = true
		outs := f.natPoolAddrs(d.Pool)
		if outs == nil {
			// typed line by line: nothing happens until the pool is there
			if _, err := netip.ParsePrefix(d.Prefix); err != nil {
				return fmt.Errorf("%s: bad prefix", where)
			}
			continue
		}
		m, err := newDetMap(d, outs)
		if err != nil {
			return err
		}
		for _, r := range f.cgnReservedPorts(outs) {
			if r.Hi >= cgnFirstPort {
				return fmt.Errorf("%s: a static translation uses %s, which would take ports from a subscriber: give it another address", where, r.Addr)
			}
		}
		for _, o := range f.NATPools { // two pools with one address would hand its ports out twice
			if o.Name == d.Pool {
				continue
			}
			for _, a := range f.natPoolAddrs(o.Name) {
				if slices.Contains(m.Outs, a) {
					return fmt.Errorf("%s: pool %s has %s too", where, o.Name, a)
				}
			}
		}
	}
	if !f.cgnPaired() {
		return nil
	}
	var pools []string
	for _, r := range f.SourceNAT {
		if f.cgnStatement(r) && !slices.Contains(pools, r.Pool) {
			pools = append(pools, r.Pool)
		}
	}
	for _, name := range pools {
		addrs := f.natPoolAddrs(name)
		for _, o := range f.NATPools {
			if o.Name == name {
				continue
			}
			for _, a := range f.natPoolAddrs(o.Name) {
				if slices.Contains(addrs, a) {
					return fmt.Errorf("ip nat settings mode cgn: pools %s and %s both have %s", name, o.Name, a)
				}
			}
		}
	}
	return nil
}

func intList(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s[:len(s)-1], ", ") + " or " + s[len(s)-1]
}

// cgnStaticGroups refuses object groups whose members change while the router runs: only
// the firewall's tables are brought up to date then.
func (f *FirewallConfig) cgnStaticGroups(names []string) error {
	for _, n := range names {
		g, err := f.objGroups().Network(n)
		if err == nil && (len(g.FQDNs) > 0 || len(g.Lists) > 0 || g.Learned) {
			return fmt.Errorf("ip nat settings mode cgn: object-group %s has DNS names, address lists or learned members; an access list of a port block statement cannot use it", n)
		}
	}
	return nil
}

// cgnCompiled is what compileNAT leaves for the CGN table.
type cgnCompiled struct {
	vrf    []string // the VRFs' statements, before the global ones: those take every inside interface
	post   []string // rules that send packets to the statements' chains
	hair   []string // the same for hairpin traffic
	lists  []string // the statements' access lists, as chains
	groups []string // object groups they use
	views  []cgnView
	zones  map[uint16]string // of the statements, with the VRF's name
}

// view adds the view of a statement and returns the chain that translates it.
func (o *cgnCompiled) view(v cgnView) string {
	if !slices.ContainsFunc(o.views, func(x cgnView) bool { return x.ID == v.ID }) {
		o.views = append(o.views, v)
	}
	if o.zones == nil {
		o.zones = map[uint16]string{}
	}
	o.zones[v.Zone] = v.VRF
	return "s_" + v.ID
}

// compileDet adds the deterministic statements to the rules; from writes a rule for the
// inside interfaces, vrf one for a VRF's.
func (f *FirewallConfig) compileDet(o *cgnCompiled, wan string, from func(rest string) error, vrf func(name, rest string) (uint16, bool, error)) error {
	if f.CGN == nil || wan == "" {
		return nil
	}
	for i, d := range f.CGN.Deterministic {
		outs := f.natPoolAddrs(d.Pool)
		if outs == nil {
			continue
		}
		m, err := newDetMap(d, outs)
		if err != nil {
			return err
		}
		v := cgnView{ID: detViewID(m, d), Pool: d.Pool, VRF: d.VRF, Det: m}
		rule := natRule("ip saddr "+m.In.String(), "goto s_"+v.ID, fmt.Sprintf("det %d out", i+1))
		if d.VRF != "" {
			zone, ok, err := vrf(d.VRF, "oifname "+wan+" "+rule)
			if err != nil {
				return fmt.Errorf("ip nat inside source deterministic %s: %w", d.Prefix, err)
			}
			if !ok {
				continue
			}
			v.Zone = zone
		} else {
			if err := from("oifname " + wan + " " + rule); err != nil {
				return err
			}
			o.hair = append(o.hair, rule)
		}
		o.view(v)
	}
	return nil
}

// planCGN works out the table and the allocator's pools. nil when nothing is configured.
func planCGN(c *Config) (*cgnPlan, error) {
	f := c.Firewall
	if f == nil || f.CGN == nil {
		return nil, nil
	}
	if err := bindObjectGroups(c); err != nil {
		return nil, err
	}
	bindNATVRFs(c)
	tr, err := compileNAT(f, func(n string) bool { return c.vrfOf(n) != "" })
	if err != nil {
		return nil, err
	}
	g, o := f.CGN, &tr.cgn
	p := &cgnPlan{Views: o.views, Syslog: g.LogSyslog, Exports: g.LogExport, Zones: map[uint16]string{}}
	p.EIM = g.EndpointIndependent && len(p.Views) > 0
	for _, v := range p.Views {
		if v.Det != nil || slices.ContainsFunc(p.Pools, func(x cgnPoolPlan) bool { return x.Name == v.Pool }) {
			continue
		}
		pp := cgnPoolPlan{Name: v.Pool, Addrs: f.natPoolAddrs(v.Pool), Limit: g.PAP.limit(), MaxSets: g.PAP.maxSets()}
		if g.PAP.BPA {
			pp.Size = g.PAP.setSize()
		}
		pp.Reserved = f.cgnReservedPorts(pp.Addrs)
		for _, x := range f.NATPools {
			pp.Random = pp.Random || x.Name == v.Pool && x.Random == "fully-random"
		}
		p.Pools = append(p.Pools, pp)
	}
	// the zones with translations: the global table, and the VRFs statements name
	zones := []uint16{0}
	for _, t := range natVRFTables(c) {
		zones = append(zones, uint16(t))
	}
	names := natVRFZones(c)
	for _, z := range zones {
		p.Zones[z] = names[z]
	}
	max := func(vrf string) int {
		for _, v := range g.VRFMax {
			if v.VRF == vrf {
				return v.Entries
			}
		}
		return g.AllVRFMax
	}
	for _, z := range zones {
		if n := max(names[z]); z != 0 && n > 0 {
			p.ZoneLimits = append(p.ZoneLimits, cgnZoneLimit{z, names[z], n})
		}
	}
	if err := p.compile(f, o, zones); err != nil {
		return nil, err
	}
	return p, nil
}

// cgnRanges is the addresses of the views as a set, without overlaps; one zone, or all (-1).
func (p *cgnPlan) cgnRanges(zone int) string {
	var n []uint32
	for _, v := range p.Views {
		if zone >= 0 && int(v.Zone) != zone {
			continue
		}
		if v.Det != nil {
			for _, a := range v.Det.Outs {
				n = append(n, addrToU32(a))
			}
			continue
		}
		for _, x := range p.Pools {
			if x.Name == v.Pool {
				for _, a := range x.Addrs {
					n = append(n, addrToU32(a))
				}
			}
		}
	}
	slices.Sort(n)
	n = slices.Compact(n)
	var out []string
	for i := 0; i < len(n); {
		j := i
		for j+1 < len(n) && n[j+1] == n[j]+1 {
			j++
		}
		if i == j {
			out = append(out, u32Addr(n[i]).String())
		} else {
			out = append(out, u32Addr(n[i]).String()+"-"+u32Addr(n[j]).String())
		}
		i = j + 1
	}
	return "{ " + strings.Join(out, ", ") + " }"
}

// compile writes the sets and chains.
func (p *cgnPlan) compile(f *FirewallConfig, o *cgnCompiled, zones []uint16) error {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	set := func(kind, name, decl string) string {
		p.Sets = append(p.Sets, cgnSet{Name: name, Kind: kind, Decl: decl})
		return name
	}
	chain := func(name, hook string, rules []string) {
		w("  chain %s {", name)
		if hook != "" {
			w("    type %s; policy accept;", hook)
		}
		for _, r := range rules {
			w("    %s", r)
		}
		w("  }")
	}
	g := f.CGN
	limits := g.AllHostMax > 0 || len(g.HostMax) > 0 || len(p.ZoneLimits) > 0
	if len(p.Views) == 0 && !limits {
		return nil
	}
	if err := f.cgnStaticGroups(o.groups); err != nil {
		return err
	}
	if len(o.groups) > 0 {
		f.objGroups().NftDecls(w, o.groups, "ip")
	}

	for _, v := range p.Views {
		var pool *cgnPoolPlan
		for i := range p.Pools {
			if v.Det == nil && p.Pools[i].Name == v.Pool {
				pool = &p.Pools[i]
			}
		}
		id := "cgn " + v.ID
		var rules []string
		if v.Zone == 0 && len(zones) > 1 {
			// a host of a VRF with statements of its own that none of them took: its address
			// may be that of a subscriber here
			rules = append(rules, "ct original zone != 0 return")
		}
		if p.EIM {
			// the mapping the host's port has already, also in a block that is not the current one
			rules = append(rules, fmt.Sprintf("meta l4proto { tcp, udp } snat ip to ip saddr . meta l4proto . th sport map @eim_%d", v.Zone))
		}
		if pool != nil && !pool.blocks() {
			m := set("map", "p_"+v.ID, "type ipv4_addr : ipv4_addr;")
			rules = append(rules, "snat to ip saddr map @"+m)
		} else {
			m := set("map", "m_"+v.ID, "type ipv4_addr : interval ipv4_addr . inet_service;")
			flags := ""
			if pool != nil && pool.Random && !p.EIM {
				flags = " fully-random"
			}
			rules = append(rules,
				"meta l4proto { tcp, udp } snat ip to ip saddr map @"+m+flags,
				"meta l4proto icmp snat ip to ip saddr map @"+m,
				natRule("meta l4proto != { tcp, udp, icmp }", "drop", id+" portless"))
		}
		if v.Det == nil {
			s := set("set", "w_"+v.ID, fmt.Sprintf("type ipv4_addr; flags dynamic,timeout; timeout 1s; size %d;", cgnMaxHosts))
			rules = append(rules, fmt.Sprintf("update @%s { ip saddr }", s))
		}
		chain("s_"+v.ID, "", append(rules, natRule("", "drop", id+" miss")))
	}
	b.WriteString("  " + strings.Join(o.lists, "\n  "))
	if len(o.lists) > 0 {
		w("")
	}
	if len(p.Views) > 0 {
		post := append(slices.Clone(o.vrf), o.post...)
		// "exclude" leaves a connection untranslated here too
		var excl []NATSourceRule
		for _, r := range f.NATSourceRules {
			if r.Exclude {
				excl = append(excl, r)
			}
		}
		lines, err := natSourceRules(excl)
		if err != nil {
			return err
		}
		for _, l := range lines { // counted in the NAT table
			l, _, _ = strings.Cut(l, "counter ")
			post = append([]string{l + "accept"}, post...)
		}
		chain("post", "nat hook postrouting priority srcnat + 1", post)
	}
	if p.EIM {
		for _, z := range zones {
			if !slices.ContainsFunc(p.Views, func(v cgnView) bool { return v.Zone == z }) {
				continue
			}
			decl := fmt.Sprintf("type ipv4_addr . inet_proto . inet_service : ipv4_addr . inet_service; flags dynamic,timeout; size %d;", cgnMaxHosts)
			in, out := set("map", fmt.Sprintf("eim_%d", z), decl), set("map", fmt.Sprintf("eif_%d", z), decl)
			t := int(cgnMapTimeout / time.Second)
			chain(fmt.Sprintf("refresh_%d", z), "", []string{
				fmt.Sprintf("update @%s { ct original ip saddr . meta l4proto . ct original proto-src timeout %ds : ip saddr . th sport }", in, t),
				fmt.Sprintf("update @%s { ip saddr . meta l4proto . th sport timeout %ds : ct original ip saddr . ct original proto-src }", out, t),
			})
			chain(fmt.Sprintf("learn_%d", z), "", []string{
				fmt.Sprintf("ct original ip saddr . meta l4proto . ct original proto-src @%s goto refresh_%d", in, z),
				// the kernel chose a port that is the mapping of another host's port: that one keeps it
				fmt.Sprintf("ip saddr . meta l4proto . th sport @%s ct state new counter return comment \"cgn shared\"", out),
				fmt.Sprintf("ip saddr . meta l4proto . th sport @%s return", out),
				fmt.Sprintf("goto refresh_%d", z),
			})
		}
		// from the outside: whoever sends to a mapping reaches its host. Only for hosts of the
		// global table: a VRF's connection zone would have to be known before the lookup.
		wan, err := nftIfset(f.WAN)
		if err != nil {
			return err
		}
		if pools := p.cgnRanges(0); pools != "{  }" {
			dnat := "ip daddr " + pools + " meta l4proto { tcp, udp } dnat ip to ip daddr . meta l4proto . th dport map @eif_0"
			pre := []string{"iifname " + wan + " " + dnat}
			if f.NATHairpin && len(f.LAN) > 0 {
				lan, err := nftIfset(f.LAN)
				if err != nil {
					return err
				}
				pre = append(pre, "iifname "+lan+" "+dnat)
				var hair []string
				for _, r := range o.hair {
					hair = append(hair, "iifname "+lan+" oifname "+lan+" ct status dnat ct original ip daddr "+pools+" "+r)
				}
				// before "ip nat hairpin" gives the connection the router's own address
				chain("hairpin", "nat hook postrouting priority srcnat - 1", hair)
			}
			// after the ports that hosts have opened (portmap_engine.go, dstnat + 5)
			chain("pre", "nat hook prerouting priority dstnat + 6", pre)
		}
	}
	var track []string
	if limits {
		var hosts []string
		for _, h := range g.HostMax {
			hosts = append(hosts, h.Host)
		}
		for _, z := range zones {
			var rules []string
			for _, l := range p.ZoneLimits {
				if l.Zone == z {
					s := set("set", fmt.Sprintf("full_%d", z), "type ipv4_addr; flags interval;")
					rules = append(rules, natRule("ct original ip saddr @"+s, "drop", fmt.Sprintf("cgn vrf-limit %d", z)))
				}
			}
			count := func(n int) string {
				s := fmt.Sprintf("lim_%d_%d", z, n)
				if !slices.ContainsFunc(p.Sets, func(x cgnSet) bool { return x.Name == s }) {
					set("set", s, fmt.Sprintf("type ipv4_addr; flags dynamic; size %d;", cgnMaxHosts))
				}
				return natRule(fmt.Sprintf("add @%s { ct original ip saddr ct count over %d }", s, n), "drop", "cgn host-limit")
			}
			for _, h := range g.HostMax {
				rules = append(rules, "ct original ip saddr "+h.Host+" "+count(h.Entries))
			}
			if g.AllHostMax > 0 {
				if len(hosts) > 0 {
					rules = append(rules, "ct original ip saddr { "+strings.Join(hosts, ", ")+" } return")
				}
				rules = append(rules, count(g.AllHostMax))
			}
			if len(rules) > 0 {
				chain(fmt.Sprintf("limits_%d", z), "", rules)
				track = append(track, fmt.Sprintf("ct state new ct status snat ct original zone %d jump limits_%d", z, z))
				if p.EIM && z == 0 { // connections from the outside to a mapping count for its host
					for i := range rules {
						rules[i] = strings.ReplaceAll(rules[i], "ct original ip saddr", "ct reply ip saddr")
					}
					chain("limits_in", "", rules)
					track = append(track, "ct state new ct status dnat ct status & snat == 0 ip protocol { tcp, udp } jump limits_in")
				}
			}
		}
	}
	if p.EIM {
		for _, z := range zones {
			if r := p.cgnRanges(int(z)); r != "{  }" {
				track = append(track, fmt.Sprintf("ct direction original ct original zone %d ip saddr %s meta l4proto { tcp, udp } jump learn_%d", z, r, z))
			}
		}
	}
	if len(track) > 0 {
		chain("track", "filter hook postrouting priority srcnat + 10", track)
	}
	p.Rules = b.String()
	return nil
}
