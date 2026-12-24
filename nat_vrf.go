package main

// VRF-aware NAT, as on IOS: "ip nat inside source list L interface X vrf NAME
// overload" and "ip nat inside source static ... vrf NAME" translate hosts of
// the VRF NAME to an outside interface in another routing table (usually the
// global one). Two VRFs may use the same inside addresses.
//
// Connection tracking keys connections by their tuples, so two hosts with the
// same address in two VRFs would collide. Each such VRF therefore has a
// conntrack zone, its kernel table id, set before tracking (prerouting,
// priority raw):
//
//   - A packet from an inside interface of the VRF gets the zone in the
//     original direction only ("ct original zone set"). The reply direction
//     stays in zone 0, where the translated reply tuples (the outside address and
//     a port masquerade picks) are unique anyway. So replies from the outside,
//     which carry no zone, still find their connection, and connections that
//     never leave the VRF behave as before.
//   - A static translation is reached from the outside, where nothing tells the
//     VRF but the translation itself: packets to its global address (and port)
//     get the zone in the reply direction, and packets from its local address
//     (and port) on their way to an outside interface get it in both directions.
//     Every connection between the local address and the outside then has the
//     reply zone of its VRF, whichever side opened it. "On their way to an
//     outside interface" is a fib lookup in the global table ("fib daddr
//     oifname"): with the iif flag nftables would only answer with the input
//     interface. So the outside interface must be in the global table, as it is
//     on IOS, for static translations; the dynamic ones do not care.
//
// A translated reply (or the first packet of a static translation) arrives on
// the outside interface and must be routed in the VRF's table, which the
// outside interface's own table cannot do: the VRFs' subnets overlap. A
// prerouting rule (priority mangle) copies the zone into the packet mark, and
// an ip rule (preference natVRFPref, before the l3mdev rule) sends packets with
// that mark to the VRF's table.
//
// The ip rules are the only state outside the ruleset; syncNATVRFRules keeps
// them in step with the configuration.

import (
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	natVRFMark = 0x08000000 // packet mark bit of a VRF translation; the table id is in the low 16 bits
	natVRFMask = 0x0800ffff
	natVRFPref = "990" // ip rule preference: before the l3mdev rule (1000)
)

// natVRF is a VRF as the NAT statements see it.
type natVRF struct {
	table   uint32   // kernel table, also the conntrack zone
	inside  []string // the inside interfaces (ip nat inside) in the VRF
	outside []string // the outside ones, for match-in-vrf (nat_outside.go)
}

// bindNATVRFs gives the firewall section the VRFs its statements can name.
func bindNATVRFs(c *Config) {
	if c.Firewall == nil {
		return
	}
	m := map[string]natVRF{}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		nv := natVRF{table: v.tableID(i)}
		for _, n := range c.Firewall.LAN {
			if c.vrfOf(n) == v.Name {
				nv.inside = append(nv.inside, n)
			}
		}
		for _, n := range c.Firewall.WAN {
			if c.vrfOf(n) == v.Name {
				nv.outside = append(nv.outside, n)
			}
		}
		m[v.Name] = nv
	}
	c.Firewall.natVRFs = m
}

// natVRFOf is the VRF a statement names.
func (f *FirewallConfig) natVRFOf(name string) (natVRF, error) {
	v, ok := f.natVRFs[name]
	if !ok {
		return v, fmt.Errorf("vrf %s is not configured", name)
	}
	if v.table == 0 || v.table > 0xffff {
		return v, fmt.Errorf("vrf %s: NAT uses the table id as the conntrack zone, so it must be 1-65535, not %d", name, v.table)
	}
	return v, nil
}

func (v natVRF) zone() string { return strconv.FormatUint(uint64(v.table), 10) }

// natVRFRules collects the rules of the statements with a VRF while compileNAT runs.
type natVRFRules struct {
	static []string // zone rules of static translations: they go first
	inside []string // one zone rule per VRF for everything from its inside interfaces
	route  []string // mark rules for packets from the outside
	snat   []string // postrouting rules, before those of the global statements
	used   map[uint32]bool
}

// use adds the rules every VRF with a statement needs. wan is the set of outside interfaces.
func (r *natVRFRules) use(v natVRF, wan string) error {
	if r.used == nil {
		r.used = map[uint32]bool{}
	}
	if r.used[v.table] {
		return nil
	}
	r.used[v.table] = true
	in, err := nftIfset(v.inside)
	if err != nil {
		return err
	}
	r.inside = append(r.inside, fmt.Sprintf("iifname %s ct original zone set %s", in, v.zone()))
	mark := fmt.Sprintf("meta mark set meta mark and %#x or %#x", ^uint32(natVRFMask), natVRFMark|v.table)
	for _, dir := range []string{"original", "reply"} {
		r.route = append(r.route, fmt.Sprintf("iifname %s ct %s zone %s %s", wan, dir, v.zone(), mark))
	}
	return nil
}

// staticZone adds the zone rules of a static translation: outside is the
// match on packets to its global side (after the input interface), local the
// match on packets from its local side.
func (r *natVRFRules) staticZone(v natVRF, wan, outside, local string, outsideLocals []string) error {
	in, err := nftIfset(v.inside)
	if err != nil {
		return err
	}
	r.static = append(r.static,
		fmt.Sprintf("iifname %s %s ct reply zone set %s", wan, outside, v.zone()),
		fmt.Sprintf("iifname %s %s fib daddr oifname %s ct zone set %s", in, local, wan, v.zone()))
	if len(outsideLocals) > 0 { // routed in the VRF, not in the global table (nat_outside.go)
		r.static = append(r.static, fmt.Sprintf("iifname %s %s ip daddr { %s } ct zone set %s", in, local, strings.Join(outsideLocals, ", "), v.zone()))
	}
	return nil
}

// finish puts the collected rules into out.
func (r *natVRFRules) finish(out *natRules) {
	out.zones = append(r.static, r.inside...)
	out.routing = r.route
	out.snat4 = append(r.snat, out.snat4...)
}

// natVRFChains writes the two prerouting chains of the ip NAT table.
func natVRFChains(tr natRules, w func(string, ...any)) {
	for _, ch := range []struct {
		name, prio string
		rules      []string
	}{{"zones", "raw", tr.zones}, {"vrf_routing", "mangle", tr.routing}} {
		if len(ch.rules) == 0 {
			continue
		}
		w("  chain %s {", ch.name)
		w("    type filter hook prerouting priority %s; policy accept;", ch.prio)
		for _, l := range ch.rules {
			w("    %s", l)
		}
		w("  }")
	}
}

// natVRFTables are the tables the ip rules send translated packets to: those of
// the VRFs that have a statement in effect.
func natVRFTables(c *Config) []uint32 {
	f := c.Firewall
	if f == nil {
		return nil
	}
	if f.natVRFs == nil {
		bindNATVRFs(c)
	}
	var out []uint32
	add := func(name string) {
		if v, err := f.natVRFOf(name); err == nil && len(v.inside) > 0 && len(f.WAN) > 0 && !slices.Contains(out, v.table) {
			out = append(out, v.table)
		}
	}
	for _, r := range f.SourceNAT {
		if r.VRF != "" {
			add(r.VRF)
		}
	}
	if f.CGN != nil {
		for _, d := range f.CGN.Deterministic {
			if d.VRF != "" && f.natPoolAddrs(d.Pool) != nil {
				add(d.VRF)
			}
		}
	}
	for _, s := range f.PortForwards {
		if s.VRF != "" {
			add(s.VRF)
		}
	}
	slices.Sort(out)
	return out
}

var natVRFRuleState struct {
	sync.Mutex
	synced bool
	tables []uint32
}

// syncNATVRFRules installs one ip rule per VRF with translations and removes
// those of VRFs that no longer have any. The first call also removes what an
// earlier run left at the preference.
func syncNATVRFRules(c *Config) {
	st := &natVRFRuleState
	st.Lock()
	defer st.Unlock()
	want := natVRFTables(c)
	if st.synced && slices.Equal(want, st.tables) {
		return
	}
	for range 256 {
		if runIP("-4", "rule", "del", "pref", natVRFPref) != nil {
			break
		}
	}
	st.synced, st.tables = true, nil
	for _, t := range want {
		if err := runIP(natVRFRuleArgs("add", t)...); err != nil {
			slog.Warn("nat: vrf translation rule not installed", "table", t, "err", err)
			st.synced = false // try again with the next change
			continue
		}
		st.tables = append(st.tables, t)
	}
}

func natVRFRuleArgs(verb string, table uint32) []string {
	return []string{"-4", "rule", verb, "pref", natVRFPref, "fwmark", fmt.Sprintf("%#x/%#x", natVRFMark|table, natVRFMask),
		"lookup", strconv.FormatUint(uint64(table), 10)}
}

// natVRFZones maps conntrack zones to the VRFs whose table ids they are.
func natVRFZones(c *Config) map[uint16]string {
	m := map[uint16]string{}
	for i := range c.VRFs {
		if t := c.VRFs[i].tableID(i); t > 0 && t <= 0xffff {
			m[uint16(t)] = c.VRFs[i].Name
		}
	}
	return m
}

// natVRFNames fills in the VRF of connections in a VRF's zone.
func natVRFNames(c *Config, es []CTEntry) {
	zones := natVRFZones(c)
	for i := range es {
		if z := es[i].zoneID(); z != 0 {
			es[i].VRF = zones[z]
		}
	}
}

// ctFilter is parseCTFilter plus "vrf": the connections in the VRF's zone, and
// its static translations. "default" selects those of no VRF.
func (r *Router) ctFilter(q url.Values) (CTFilter, error) {
	f, err := parseCTFilter(q)
	if err != nil {
		return f, err
	}
	f.outside = natOutViewOf(r.config().Firewall)
	name := q.Get("vrf")
	if name == "" {
		return f, nil
	}
	if f.Zone >= 0 {
		return f, fmt.Errorf("give vrf or zone, not both")
	}
	f.VRF, f.Zone = name, 0
	if name == "default" {
		return f, nil
	}
	for z, n := range natVRFZones(r.config()) {
		if n == name {
			f.Zone = int(z)
			return f, nil
		}
	}
	return f, fmt.Errorf("vrf %s is not configured, or its table id is not a conntrack zone (1-65535)", name)
}
