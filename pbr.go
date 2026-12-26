package main

// Policy-based routing (docs/policy-routing.md#policy-based-routing): a route-map
// applied to the packets that arrive on an interface ("ip policy route-map") or
// that the router sends itself ("ip local policy route-map") chooses where they go,
// in place of the destination lookup.
//
// The kernel does it with three standard parts:
//
//   - table inet bgprouter_pbr, replaced as a whole with one nft script, matches the
//     packets (route-map entries, their access lists and lengths) and sets a mark in
//     bits 16-23 of the packet mark (one value per forwarding action);
//   - one ip rule per mark (priority from "ip policy rule-priority", default 500,
//     below the l3mdev rule of the VRFs at 1000) looks the packet up in a table;
//   - that table holds one default route: through the next hop or interface the
//     entry sets. "set vrf" and "set table" look up the existing table instead.
//
// The nft script depends on the configuration only, so the counters survive changes
// of state. Next hops, tracks and links are followed by a loop that changes rules and
// routes only, like IOS: when no next hop of an entry is usable, the packet is routed
// normally.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PBRConfig binds route-maps to interfaces and to the router's own traffic.
type PBRConfig struct {
	Interfaces []PBRInterface `json:"interfaces,omitempty"`
	Local      string         `json:"local,omitempty"`    // ip local policy route-map
	Local6     string         `json:"local_v6,omitempty"` // ipv6 local policy route-map
	// RulePriority is the priority of the first ip rule (ip policy rule-priority);
	// 0 means 500. Each forwarding action takes two priorities from there.
	RulePriority int `json:"rule_priority,omitempty"`
}

// PBRInterface is "ip policy route-map" and "ipv6 policy route-map" of one interface.
type PBRInterface struct {
	Name      string `json:"name"`
	RouteMap  string `json:"route_map,omitempty"`
	RouteMap6 string `json:"route_map_v6,omitempty"`
}

// PBRVerifyHop is "set ip next-hop verify-availability ADDR SEQ track N".
type PBRVerifyHop struct {
	Seq   int    `json:"seq"`
	Addr  string `json:"addr"`
	Track int    `json:"track"`
}

const (
	pbrDefaultPriority        = 500
	pbrMarkShift              = 16
	pbrMarkMask        uint32 = 0x00ff0000
	pbrMaxActions             = 255
	// pbrTableBase + mark is the table of a next-hop or interface action
	pbrTableBase uint32 = 1000000
	pbrTableMain uint32 = 254
	pbrNftTable         = "bgprouter_pbr"
)

func (p *PBRConfig) priority() int {
	if p == nil || p.RulePriority == 0 {
		return pbrDefaultPriority
	}
	return p.RulePriority
}

// ---------------------------------------------------------------------------
// route-map entries for policy routing

// pbrRouteMapLines renders the policy routing clauses of a route-map entry.
func pbrRouteMapLines(e RouteMapEntry) []string {
	var out []string
	m, s := e.Match, e.Set
	if len(m.IPAddress) > 0 {
		out = append(out, "match ip address "+strings.Join(m.IPAddress, " "))
	}
	if m.IPv6Address != "" {
		out = append(out, "match ipv6 address "+m.IPv6Address)
	}
	if m.LengthMax > 0 {
		out = append(out, fmt.Sprintf("match length %d %d", m.LengthMin, m.LengthMax))
	}
	if len(m.Protocol) > 0 {
		out = append(out, "match protocol "+strings.Join(m.Protocol, " "))
	}
	if len(m.Interface) > 0 {
		out = append(out, "match interface "+strings.Join(m.Interface, " "))
	}
	hops := slices.Clone(s.NextHopVerify)
	slices.SortFunc(hops, func(a, b PBRVerifyHop) int { return a.Seq - b.Seq })
	for _, h := range hops {
		out = append(out, fmt.Sprintf("set ip next-hop verify-availability %s %d track %d", h.Addr, h.Seq, h.Track))
	}
	if s.DefaultNextHop != "" {
		out = append(out, "set ip default next-hop "+s.DefaultNextHop)
	}
	if s.DefaultNextHop6 != "" {
		out = append(out, "set ipv6 default next-hop "+s.DefaultNextHop6)
	}
	if s.Interface != "" {
		out = append(out, "set interface "+s.Interface)
	}
	if s.VRF != "" {
		out = append(out, "set vrf "+s.VRF)
	}
	if s.Table != 0 {
		out = append(out, fmt.Sprintf("set table %d", s.Table))
	}
	return out
}

// pbrOnlyClause says why a route-map cannot be used to filter or change routes:
// it has clauses only policy routing understands. "" when it has none.
func pbrOnlyClause(p *PolicyConfig, name string) string {
	if p == nil || name == "" {
		return ""
	}
	for _, e := range bySeq(p.RouteMaps[name], func(e RouteMapEntry) int { return e.Seq }) {
		if l := pbrRouteMapLines(e); len(l) > 0 {
			return fmt.Sprintf("sequence %d: %q is only supported for packets (ip policy route-map, NAT), not routes", e.Seq, l[0])
		}
	}
	return ""
}

// pbrStrip returns the entry without what policy routing uses, so that what is
// left is what it does not support.
func pbrStrip(e RouteMapEntry) RouteMapEntry {
	e.Seq, e.Action = 0, ""
	m, s := &e.Match, &e.Set
	m.IPAddress, m.IPv6Address, m.LengthMin, m.LengthMax, m.Protocol = nil, "", 0, 0, nil
	if a, err := netip.ParseAddr(s.NextHop); err == nil && a.Is4() {
		s.NextHop = ""
	}
	s.NextHop6 = ""
	s.NextHopVerify, s.DefaultNextHop, s.DefaultNextHop6 = nil, "", ""
	s.Interface, s.VRF, s.Table = "", "", 0
	return e
}

// pbrEntryCheck validates one route-map entry for use in policy routing.
func pbrEntryCheck(c *Config, name string, e RouteMapEntry) error {
	where := fmt.Sprintf("route-map %s sequence %d", name, e.Seq)
	if rest := pbrStrip(e); !reflect.DeepEqual(rest, RouteMapEntry{}) {
		what := "a clause"
		if l := routeMapLines(rest); len(l) > 0 {
			what = strconv.Quote(l[0])
		}
		return fmt.Errorf("%s: %s is not supported in policy routing", where, what)
	}
	m, s := e.Match, e.Set
	for _, n := range m.IPAddress {
		if !pbrACLExists(c, n, false) {
			return fmt.Errorf("%s: access list %s is not defined", where, n)
		}
	}
	if m.IPv6Address != "" && !pbrACLExists(c, m.IPv6Address, true) {
		return fmt.Errorf("%s: IPv6 access list %s is not defined", where, m.IPv6Address)
	}
	if m.LengthMin < 0 || m.LengthMax < 0 || m.LengthMax > 0xffff || (m.LengthMin > m.LengthMax && m.LengthMax > 0) ||
		(m.LengthMax == 0 && m.LengthMin != 0) {
		return fmt.Errorf("%s: match length needs 0 <= minimum <= maximum <= 65535", where)
	}
	if len(m.Protocol) > 32 {
		return fmt.Errorf("%s: match protocol takes at most 32 applications", where)
	}
	for _, p := range m.Protocol {
		if err := nbarKnown(c, p); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	addr := func(what, v string, v6 bool) error {
		if v == "" {
			return nil
		}
		a, err := netip.ParseAddr(v)
		if err != nil || a.Is6() != v6 || a.Is4In6() || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
			fam := "IPv4"
			if v6 {
				fam = "IPv6"
			}
			return fmt.Errorf("%s: %s %q is not an %s unicast address", where, what, v, fam)
		}
		return nil
	}
	if s.NextHop != "" {
		if _, err := netip.ParseAddr(s.NextHop); err != nil {
			return fmt.Errorf("%s: set ip next-hop %s is not supported in policy routing", where, s.NextHop)
		}
	}
	for _, err := range []error{addr("set ip next-hop", s.NextHop, false), addr("set ipv6 next-hop", s.NextHop6, true),
		addr("set ip default next-hop", s.DefaultNextHop, false), addr("set ipv6 default next-hop", s.DefaultNextHop6, true)} {
		if err != nil {
			return err
		}
	}
	seqs := map[int]bool{}
	for _, h := range s.NextHopVerify {
		if err := addr("set ip next-hop verify-availability", h.Addr, false); err != nil {
			return err
		}
		if h.Seq < 1 || h.Seq > 65535 || seqs[h.Seq] {
			return fmt.Errorf("%s: verify-availability sequence %d must be 1-65535 and unique", where, h.Seq)
		}
		seqs[h.Seq] = true
		if !slices.ContainsFunc(c.Tracks, func(t TrackConfig) bool { return t.ID == h.Track }) {
			return fmt.Errorf("%s: track %d is not configured", where, h.Track)
		}
	}
	if s.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == s.VRF }) {
		return fmt.Errorf("%s: vrf %s is not defined", where, s.VRF)
	}
	if t := s.Table; t != 0 && (t == 255 || t >= pbrTableBase && t <= pbrTableBase+pbrMaxActions) {
		return fmt.Errorf("%s: table %d is reserved (255 is the local table, %d-%d are the policy tables)", where, t, pbrTableBase, pbrTableBase+pbrMaxActions)
	}
	if s.Interface != "" && (strings.ContainsAny(s.Interface, " \"\\") || len(s.Interface) > 15) {
		return fmt.Errorf("%s: bad interface name %q", where, s.Interface)
	}
	// one forwarding action per family, as each is one ip rule
	for _, v6 := range []bool{false, true} {
		var n []string
		if (!v6 && (s.NextHop != "" || len(s.NextHopVerify) > 0)) || (v6 && s.NextHop6 != "") {
			n = append(n, "next-hop")
		}
		if (!v6 && s.DefaultNextHop != "") || (v6 && s.DefaultNextHop6 != "") {
			n = append(n, "default next-hop")
		}
		if s.Interface != "" {
			n = append(n, "interface")
		}
		if s.VRF != "" {
			n = append(n, "vrf")
		}
		if s.Table != 0 {
			n = append(n, "table")
		}
		if len(n) > 1 {
			return fmt.Errorf("%s: set %s cannot be combined in policy routing", where, strings.Join(n, " and "))
		}
	}
	if s.NextHop != "" && len(s.NextHopVerify) > 0 {
		return fmt.Errorf("%s: set ip next-hop and verify-availability cannot be combined", where)
	}
	return nil
}

func pbrACLExists(c *Config, name string, v6 bool) bool {
	f := c.Firewall
	if f == nil {
		return false
	}
	if v6 {
		return slices.ContainsFunc(f.IPv6AccessLists, func(l IPv6AccessList) bool { return l.Name == name })
	}
	return slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name }) ||
		slices.ContainsFunc(f.ExtAccessLists, func(l ExtAccessList) bool { return l.Name == name })
}

// validatePBR checks the bindings and every route-map they use.
func validatePBR(c *Config) error {
	p := c.PBR
	if p == nil {
		return nil
	}
	if p.RulePriority != 0 && (p.RulePriority < 1 || p.RulePriority > 31000) {
		return fmt.Errorf("ip policy rule-priority %d: must be 1-31000", p.RulePriority)
	}
	maps := map[string]bool{}
	used := func(where, name string) error {
		if name == "" {
			return nil
		}
		if c.Policy == nil || c.Policy.RouteMaps[name] == nil {
			return fmt.Errorf("%s: route-map %q is not defined", where, name)
		}
		maps[name] = true
		return nil
	}
	seen := map[string]bool{}
	for _, i := range p.Interfaces {
		if i.Name == "" || seen[i.Name] {
			return fmt.Errorf("ip policy: interface %q is empty or bound twice", i.Name)
		}
		seen[i.Name] = true
		if err := used("interface "+i.Name+" ip policy", i.RouteMap); err != nil {
			return err
		}
		if err := used("interface "+i.Name+" ipv6 policy", i.RouteMap6); err != nil {
			return err
		}
	}
	if err := used("ip local policy", p.Local); err != nil {
		return err
	}
	if err := used("ipv6 local policy", p.Local6); err != nil {
		return err
	}
	for _, name := range sortedKeys(maps) {
		for _, e := range c.Policy.RouteMaps[name] {
			if err := pbrEntryCheck(c, name, e); err != nil {
				return err
			}
		}
	}
	for _, v := range c.VRFs {
		if t := v.Table; t >= pbrTableBase && t <= pbrTableBase+pbrMaxActions {
			return fmt.Errorf("vrf %s: table %d is in the range of the policy routing tables", v.Name, t)
		}
	}
	prog, err := compilePBR(c)
	if err != nil {
		return err
	}
	// the rules of traffic that arrives in a VRF must come before its l3mdev rule
	last := p.priority() + 2*len(prog.marked())
	for _, b := range prog.Bindings {
		if b.VRF != "" && last > 1000 {
			return fmt.Errorf("ip policy rule-priority %d: the policy rules (up to %d) must stay below 1000, the VRFs' rule, for interface %s in vrf %s",
				p.priority(), last, b.Interface, b.VRF)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// compiling: the nft script and the forwarding actions

// pbrHop is a next hop candidate; Track 0 means not tracked.
type pbrHop struct {
	Addr  netip.Addr
	Track int
}

// pbrAction is one route-map entry for the traffic of one family and VRF.
type pbrAction struct {
	Policy    int // index of the policy chain
	V6        bool
	VRF       string // VRF of the traffic ("" default)
	RouteMap  string
	Seq       int
	Permit    bool
	Kind      string // next-hop, default-next-hop, interface, vrf, table; "" routes normally
	Hops      []pbrHop
	Interface string
	Table     uint32 // vrf and table kinds: the table to look up
	Main      uint32 // the table of VRF, for default-next-hop
	Mark      uint32 // 1-255 when Kind != "" and Permit; 0 otherwise
	Set       string // the action as configured
}

// pbrBinding is one policy applied to traffic.
type pbrBinding struct {
	Interface string // "" for the router's own traffic
	VRF       string
	V6        bool
	RouteMap  string
	Policy    int
}

// pbrProgram is everything policy routing derives from the configuration.
type pbrProgram struct {
	Script string
	// ScriptNoFib is Script for a kernel without nft_fib: the router's own
	// addresses are those of the configuration
	ScriptNoFib string
	Actions     []pbrAction
	Bindings    []pbrBinding
	Priority    int
}

func (p *pbrProgram) marked() []pbrAction {
	var out []pbrAction
	if p == nil {
		return nil
	}
	for _, a := range p.Actions {
		if a.Mark != 0 {
			out = append(out, a)
		}
	}
	return out
}

func (a pbrAction) prio(base int) int { return base + 2*int(a.Mark-1) }

func (a pbrAction) table() uint32 { return pbrTableBase + a.Mark }

func (a pbrAction) tag() string { return fmt.Sprintf("p%d %d", a.Policy, a.Seq) }

func pbrVRFTable(c *Config, name string) uint32 {
	if t := c.vrfTable(name); t != 0 {
		return t
	}
	return pbrTableMain
}

func pbrIfaceVRF(c *Config, name string) string {
	for _, i := range c.Interfaces {
		if i.Name == name {
			return i.VRF
		}
	}
	return ""
}

// compilePBR builds the program; nil when nothing is bound.
func compilePBR(c *Config) (*pbrProgram, error) {
	p := c.PBR
	if p == nil {
		return nil, nil
	}
	prog := &pbrProgram{Priority: p.priority()}
	type polKey struct {
		v6      bool
		rm, vrf string
	}
	pols := map[polKey]int{}
	var polKeys []polKey
	bind := func(iface, vrf, rm string, v6 bool) {
		if rm == "" {
			return
		}
		k := polKey{v6, rm, vrf}
		idx, ok := pols[k]
		if !ok {
			idx = len(polKeys)
			pols[k] = idx
			polKeys = append(polKeys, k)
		}
		prog.Bindings = append(prog.Bindings, pbrBinding{Interface: iface, VRF: vrf, V6: v6, RouteMap: rm, Policy: idx})
	}
	ifs := slices.Clone(p.Interfaces)
	slices.SortFunc(ifs, func(a, b PBRInterface) int { return strings.Compare(a.Name, b.Name) })
	for _, i := range ifs {
		vrf := pbrIfaceVRF(c, i.Name)
		bind(i.Name, vrf, i.RouteMap, false)
		bind(i.Name, vrf, i.RouteMap6, true)
	}
	bind("", "", p.Local, false)
	bind("", "", p.Local6, true)
	if len(prog.Bindings) == 0 {
		prog.Script = pbrEmptyScript
		return prog, nil
	}
	var f *FirewallConfig
	if c.Firewall != nil {
		f = c.Firewall
	} else {
		f = &FirewallConfig{}
	}
	var chains, groups []string
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	var policies strings.Builder
	mark := uint32(0)
	for idx, k := range polKeys {
		fmt.Fprintf(&policies, "  chain p%d {\n", idx)
		fmt.Fprintf(&policies, "    # %s policy route-map %s%s\n", map[bool]string{false: "ip", true: "ipv6"}[k.v6], k.rm, map[bool]string{true: ", vrf " + k.vrf, false: ""}[k.vrf != ""])
		for _, e := range bySeq(c.Policy.RouteMaps[k.rm], func(e RouteMapEntry) int { return e.Seq }) {
			var acls []string
			if k.v6 {
				if e.Match.IPv6Address != "" {
					acls = []string{e.Match.IPv6Address}
				} else if len(e.Match.IPAddress) > 0 {
					continue // matches IPv4 traffic only
				}
			} else {
				if len(e.Match.IPAddress) > 0 {
					acls = e.Match.IPAddress
				} else if e.Match.IPv6Address != "" {
					continue
				}
			}
			a := pbrAction{Policy: idx, V6: k.v6, VRF: k.vrf, RouteMap: k.rm, Seq: e.Seq, Permit: e.Action != "deny",
				Main: pbrVRFTable(c, k.vrf)}
			pbrSetAction(c, &a, e)
			if a.Permit && a.Kind != "" {
				mark++
				if mark > pbrMaxActions {
					return nil, fmt.Errorf("policy routing: more than %d forwarding actions", pbrMaxActions)
				}
				a.Mark = mark
			}
			prog.Actions = append(prog.Actions, a)
			verdict := "accept"
			if a.Mark != 0 {
				verdict = fmt.Sprintf("meta mark set meta mark and %#x or %#x accept", ^pbrMarkMask, a.Mark<<pbrMarkShift)
			}
			tail := "counter " + verdict + " comment " + nftQuote(a.tag())
			length := ""
			if e.Match.LengthMax > 0 {
				length = fmt.Sprintf("meta length %d-%d ", e.Match.LengthMin, e.Match.LengthMax)
			}
			if len(e.Match.Protocol) > 0 { // the application expected at the first packet
				length += nbarExpr(nbarIDsOf(c, e.Match.Protocol), false, true) + " "
			}
			all := len(acls) == 0
			var jumps []string
			for j, name := range acls {
				acl, err := lookupACL(f, name, k.v6)
				if err == nil {
					err = checkFirewallOnly(acl, "policy routing")
				}
				if err != nil {
					return nil, fmt.Errorf("route-map %s sequence %d: %w", k.rm, e.Seq, err)
				}
				if acl == nil {
					all = true // an empty list matches everything
					break
				}
				chain := fmt.Sprintf("p%d_%d_%d", idx, e.Seq, j)
				var cb strings.Builder
				fmt.Fprintf(&cb, "  chain %s {\n", chain)
				for i, r := range acl.Rules {
					if r.Implicit {
						continue
					}
					for _, line := range nftACLRule(acl, i) {
						m := pbrACLMatch(line)
						if r.Permit {
							fmt.Fprintf(&cb, "    %s%s\n", m, tail)
						} else {
							fmt.Fprintf(&cb, "    %sreturn\n", m)
						}
					}
				}
				cb.WriteString("  }\n")
				chains = append(chains, cb.String())
				groups = append(groups, acl.groupNames()...)
				jumps = append(jumps, fmt.Sprintf("    %sjump %s\n", length, chain))
			}
			if all {
				fmt.Fprintf(&policies, "    %s%s\n", length, tail)
			} else {
				for _, j := range jumps {
					policies.WriteString(j)
				}
			}
		}
		policies.WriteString("  }\n")
	}
	w("table inet %s {}", pbrNftTable)
	w("delete table inet %s", pbrNftTable)
	w("table inet %s {", pbrNftTable)
	f.objGroups().NftDecls(w, groups, "inet")
	for _, ch := range chains {
		b.WriteString(ch)
	}
	b.WriteString(policies.String())
	var pre, out []string
	for _, bd := range prog.Bindings {
		fam := "ipv4"
		if bd.V6 {
			fam = "ipv6"
		}
		if bd.Interface == "" {
			out = append(out, fmt.Sprintf("    meta nfproto %s jump p%d", fam, bd.Policy))
		} else {
			pre = append(pre, fmt.Sprintf("    iifname %s meta nfproto %s jump p%d", nftQuote(bd.Interface), fam, bd.Policy))
		}
	}
	// traffic to the router itself, broadcasts and multicast are never policy
	// routed. The fib expression knows every local address; a kernel without
	// nft_fib gets the addresses the configuration gives the interfaces.
	var own4, own6 []string
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				if p.Addr().Is4() {
					own4 = append(own4, p.Addr().String())
				} else {
					own6 = append(own6, p.Addr().String())
				}
			}
		}
	}
	slices.Sort(own4)
	slices.Sort(own6)
	own4, own6 = slices.Compact(own4), slices.Compact(own6)
	head := b.String()
	tail := func(fib bool) string {
		var t strings.Builder
		tw := func(format string, a ...any) { fmt.Fprintf(&t, format+"\n", a...) }
		local := func(iif string) {
			tw("    meta pkttype { broadcast, multicast } return")
			if fib {
				tw("    fib daddr%s type { local, broadcast, multicast } return", iif)
				return
			}
			if len(own4) > 0 {
				tw("    ip daddr { %s } return", strings.Join(own4, ", "))
			}
			if len(own6) > 0 {
				tw("    ip6 daddr { %s } return", strings.Join(own6, ", "))
			}
		}
		if len(pre) > 0 {
			tw("  chain prerouting {")
			tw("    type filter hook prerouting priority mangle; policy accept;")
			local(" . iif")
			for _, l := range pre {
				tw("%s", l)
			}
			tw("  }")
		}
		if len(out) > 0 {
			tw("  chain output {")
			tw("    type route hook output priority mangle; policy accept;")
			local("")
			for _, l := range out {
				tw("%s", l)
			}
			tw("  }")
		}
		tw("}")
		return t.String()
	}
	prog.Script = head + tail(true)
	prog.ScriptNoFib = head + tail(false)
	return prog, nil
}

const pbrEmptyScript = "table inet " + pbrNftTable + " {}\ndelete table inet " + pbrNftTable + "\n"

// pbrACLMatch is the match part of an access list rule nftACLRule rendered,
// without its log, counter, verdict and comment; "" matches everything.
func pbrACLMatch(line string) string {
	cut := func(s, sep string) string {
		if strings.HasPrefix(s, strings.TrimPrefix(sep, " ")) {
			return ""
		}
		if i := strings.Index(s, sep); i >= 0 {
			return s[:i]
		}
		return s
	}
	m := cut(cut(line, " log prefix "), " counter ")
	if m == "" {
		return ""
	}
	return m + " "
}

// pbrSetAction fills in the forwarding action of an entry for a's family.
func pbrSetAction(c *Config, a *pbrAction, e RouteMapEntry) {
	s := e.Set
	hop := func(v string, track int) {
		if ad, err := netip.ParseAddr(v); err == nil {
			a.Hops = append(a.Hops, pbrHop{Addr: ad, Track: track})
		}
	}
	var set []string
	switch {
	case !a.V6 && len(s.NextHopVerify) > 0:
		a.Kind = "next-hop"
		hops := slices.Clone(s.NextHopVerify)
		slices.SortFunc(hops, func(x, y PBRVerifyHop) int { return x.Seq - y.Seq })
		for _, h := range hops {
			hop(h.Addr, h.Track)
			set = append(set, fmt.Sprintf("ip next-hop verify-availability %s %d track %d", h.Addr, h.Seq, h.Track))
		}
	case !a.V6 && s.NextHop != "":
		a.Kind = "next-hop"
		hop(s.NextHop, 0)
		set = append(set, "ip next-hop "+s.NextHop)
	case a.V6 && s.NextHop6 != "":
		a.Kind = "next-hop"
		hop(s.NextHop6, 0)
		set = append(set, "ipv6 next-hop "+s.NextHop6)
	case !a.V6 && s.DefaultNextHop != "":
		a.Kind = "default-next-hop"
		hop(s.DefaultNextHop, 0)
		set = append(set, "ip default next-hop "+s.DefaultNextHop)
	case a.V6 && s.DefaultNextHop6 != "":
		a.Kind = "default-next-hop"
		hop(s.DefaultNextHop6, 0)
		set = append(set, "ipv6 default next-hop "+s.DefaultNextHop6)
	case s.Interface != "":
		a.Kind, a.Interface = "interface", s.Interface
		set = append(set, "interface "+s.Interface)
	case s.VRF != "":
		a.Kind, a.Table = "vrf", pbrVRFTable(c, s.VRF)
		set = append(set, "vrf "+s.VRF)
	case s.Table != 0:
		a.Kind, a.Table = "table", s.Table
		set = append(set, fmt.Sprintf("table %d", s.Table))
	}
	a.Set = strings.Join(set, "; ")
}

// ---------------------------------------------------------------------------
// resolving: from the actions and the router's state to rules and routes

// pbrRule is one ip rule: packets with the mark look up the table.
type pbrRule struct {
	V6       bool
	Prio     int
	Mark     uint32 // the action's number; the rule matches Mark<<16 under pbrMarkMask
	Table    uint32
	Suppress bool // suppress_prefixlength 0: ignore the default route of the table
}

// pbrRoute is the default route of a policy table.
type pbrRoute struct {
	V6    bool
	Table uint32
	Via   netip.Addr // invalid for an interface route
	Dev   string
}

// pbrEnv is what resolving looks at.
type pbrEnv struct {
	connected func(vrf string, a netip.Addr) (string, bool) // interface of a directly connected next hop
	trackUp   func(id int) bool
	linkUp    func(name string) bool
}

// pbrResolved is what an action does now.
type pbrResolved struct {
	Rules []pbrRule
	Route *pbrRoute
	State string // active, or why not
	Via   string
	Dev   string
}

func (a pbrAction) resolve(env pbrEnv, base int) pbrResolved {
	if !a.Permit {
		return pbrResolved{State: "deny: routed normally"}
	}
	if a.Mark == 0 {
		return pbrResolved{State: "no set clause: routed normally"}
	}
	rule := pbrRule{V6: a.V6, Prio: a.prio(base), Mark: a.Mark, Table: a.table()}
	switch a.Kind {
	case "vrf", "table":
		rule.Table = a.Table
		return pbrResolved{Rules: []pbrRule{rule}, State: "active"}
	case "interface":
		if env.linkUp == nil || !env.linkUp(a.Interface) {
			return pbrResolved{State: "interface " + a.Interface + " down: routed normally"}
		}
		return pbrResolved{Rules: []pbrRule{rule}, Route: &pbrRoute{V6: a.V6, Table: a.table(), Dev: a.Interface},
			State: "active", Dev: a.Interface}
	}
	why := "no next hop"
	for _, h := range a.Hops {
		if h.Track != 0 && (env.trackUp == nil || !env.trackUp(h.Track)) {
			why = fmt.Sprintf("track %d down", h.Track)
			continue
		}
		dev, ok := "", false
		if env.connected != nil {
			dev, ok = env.connected(a.VRF, h.Addr)
		}
		if !ok {
			why = h.Addr.String() + " not directly connected"
			continue
		}
		r := pbrResolved{Route: &pbrRoute{V6: a.V6, Table: a.table(), Via: h.Addr, Dev: dev}, State: "active",
			Via: h.Addr.String(), Dev: dev}
		if a.Kind == "default-next-hop" {
			// routes of the traffic's table first, except its default route
			r.Rules = []pbrRule{{V6: a.V6, Prio: rule.Prio, Mark: a.Mark, Table: a.Main, Suppress: true},
				{V6: a.V6, Prio: rule.Prio + 1, Mark: a.Mark, Table: a.table()}}
		} else {
			r.Rules = []pbrRule{rule}
		}
		return r
	}
	return pbrResolved{State: why + ": routed normally"}
}

// ---------------------------------------------------------------------------
// the runtime

// pbrBackend changes the kernel (pbr_linux.go); tests use a fake.
type pbrBackend interface {
	Load(script string) error
	Rules() ([]pbrRule, error) // the rules with the policy routing mark mask
	AddRule(r pbrRule) error
	DelRule(r pbrRule) error
	SetRoute(r pbrRoute) error
	ClearTable(v6 bool, table uint32) error
	Counters() (map[string][2]uint64, error) // by rule comment: packets, bytes
}

type pbrTableKey struct {
	V6    bool
	Table uint32
}

// pbrManager keeps the kernel in step with the program and the router's state.
type pbrManager struct {
	mu        sync.Mutex
	be        pbrBackend
	env       pbrEnv
	prog      *pbrProgram
	loaded    string
	noFib     string // why the script without the fib expression is loaded
	routes    map[pbrTableKey]pbrRoute
	lost      atomic.Bool // the kernel may have dropped routes: write them again
	resolved  []pbrResolved
	err       error
	subs      []func()
	kick      chan struct{}
	cancel    context.CancelFunc
	done      chan struct{}
	subscribe func(id int, cb func(up bool)) (cancel func())
	log       *slog.Logger
}

func newPBRManager(be pbrBackend, env pbrEnv) *pbrManager {
	return &pbrManager{be: be, env: env, routes: map[pbrTableKey]pbrRoute{}, kick: make(chan struct{}, 1),
		log: slog.With("proto", "pbr")}
}

// configure loads a new program; the first call also starts following state.
func (p *pbrManager) configure(ctx context.Context, prog *pbrProgram) error {
	p.mu.Lock()
	for _, c := range p.subs {
		c()
	}
	p.subs = nil
	p.prog = prog
	var err error
	if prog.Script != p.loaded && (prog.ScriptNoFib == "" || prog.ScriptNoFib != p.loaded) {
		if err = p.be.Load(prog.Script); err == nil {
			p.loaded, p.noFib = prog.Script, ""
		} else if prog.ScriptNoFib != "" && strings.Contains(err.Error(), "fib") {
			if err2 := p.be.Load(prog.ScriptNoFib); err2 == nil {
				p.log.Warn("policy routing without the nft fib expression: the router's own addresses are those configured", "err", err)
				p.loaded, p.noFib, err = prog.ScriptNoFib, "the kernel has no nft fib expression: the router's own addresses are those configured", nil
			}
		}
	}
	if p.subscribe != nil {
		tracks := map[int]bool{}
		for _, a := range prog.Actions {
			for _, h := range a.Hops {
				if h.Track != 0 && !tracks[h.Track] {
					tracks[h.Track] = true
					p.subs = append(p.subs, p.subscribe(h.Track, func(bool) { p.poke() }))
				}
			}
		}
	}
	p.mu.Unlock()
	if err != nil {
		return fmt.Errorf("policy routing: %w", err)
	}
	p.sync()
	if p.cancel == nil && ctx != nil {
		ctx, p.cancel = context.WithCancel(ctx)
		p.done = make(chan struct{})
		go p.follow(ctx)
	}
	return nil
}

func (p *pbrManager) poke() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

func (p *pbrManager) follow(ctx context.Context) {
	defer close(p.done)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.kick:
		}
		p.sync()
	}
}

func ruleKey(r pbrRule) string {
	return fmt.Sprintf("%v/%d/%d/%d/%v", r.V6, r.Prio, r.Mark, r.Table, r.Suppress)
}

// sync resolves every action and changes what differs: new routes before the
// rules that use them, rules removed before their routes.
func (p *pbrManager) sync() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.prog == nil {
		return
	}
	var want []pbrRule
	wantRoutes := map[pbrTableKey]pbrRoute{}
	p.resolved = p.resolved[:0]
	for _, a := range p.prog.Actions {
		r := a.resolve(p.env, p.prog.Priority)
		p.resolved = append(p.resolved, r)
		want = append(want, r.Rules...)
		if r.Route != nil {
			wantRoutes[pbrTableKey{r.Route.V6, r.Route.Table}] = *r.Route
		}
	}
	var errs []string
	note := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	again := p.lost.Swap(false)
	for k, rt := range wantRoutes {
		if cur, ok := p.routes[k]; !ok || cur != rt || again {
			if err := p.be.SetRoute(rt); err != nil {
				note(err)
				if again {
					p.lost.Store(true)
				}
				continue
			}
			p.routes[k] = rt
		}
	}
	have, err := p.be.Rules()
	note(err)
	wantKeys := map[string]bool{}
	for _, r := range want {
		wantKeys[ruleKey(r)] = true
	}
	haveKeys := map[string]bool{}
	for _, r := range have {
		k := ruleKey(r)
		if wantKeys[k] && !haveKeys[k] {
			haveKeys[k] = true
			continue
		}
		note(p.be.DelRule(r))
		// a rule left from an earlier run: its table goes too
		if t := (pbrTableKey{r.V6, r.Table}); r.Table > pbrTableBase && r.Table <= pbrTableBase+pbrMaxActions {
			if _, ok := wantRoutes[t]; !ok {
				if _, mine := p.routes[t]; !mine {
					note(p.be.ClearTable(r.V6, r.Table))
				}
			}
		}
	}
	for _, r := range want {
		if !haveKeys[ruleKey(r)] {
			note(p.be.AddRule(r))
		}
	}
	for k := range p.routes {
		if _, ok := wantRoutes[k]; !ok {
			note(p.be.ClearTable(k.V6, k.Table))
			delete(p.routes, k)
		}
	}
	if len(errs) > 0 {
		e := fmt.Errorf("%s", strings.Join(errs, "; "))
		if p.err == nil || p.err.Error() != e.Error() {
			p.log.Warn("policy routing not fully installed", "err", e)
		}
		p.err = e
	} else {
		p.err = nil
	}
}

// stop removes the table, the rules and the routes.
func (p *pbrManager) stop() {
	if p.cancel != nil {
		p.cancel()
		<-p.done
		p.cancel = nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.subs {
		c()
	}
	p.subs = nil
	if err := p.be.Load(pbrEmptyScript); err != nil {
		p.log.Warn("policy routing table not removed", "err", err)
	}
	p.loaded = ""
	if have, err := p.be.Rules(); err == nil {
		for _, r := range have {
			_ = p.be.DelRule(r)
		}
	}
	for k := range p.routes {
		_ = p.be.ClearTable(k.V6, k.Table)
	}
	p.routes = map[pbrTableKey]pbrRoute{}
	p.prog = nil
}

// PBRStatus is the API's view (/api/pbr).
type PBRStatus struct {
	Bindings     []PBRBindingStatus `json:"bindings"`
	Clauses      []PBRClauseStatus  `json:"clauses"`
	RulePriority int                `json:"rule_priority,omitempty"`
	Error        string             `json:"error,omitempty"`
	Note         string             `json:"note,omitempty"`
}

type PBRBindingStatus struct {
	Interface string `json:"interface"` // "" for the router's own traffic
	VRF       string `json:"vrf,omitempty"`
	Family    string `json:"family"`
	RouteMap  string `json:"route_map"`
}

type PBRClauseStatus struct {
	RouteMap string `json:"route_map"`
	Seq      int    `json:"seq"`
	Action   string `json:"action"`
	Family   string `json:"family"`
	VRF      string `json:"vrf,omitempty"`
	Set      string `json:"set,omitempty"`
	State    string `json:"state"`
	NextHop  string `json:"next_hop,omitempty"`
	Iface    string `json:"interface,omitempty"`
	Table    uint32 `json:"table,omitempty"`
	Mark     uint32 `json:"mark,omitempty"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

func pbrFamily(v6 bool) string {
	if v6 {
		return "ipv6"
	}
	return "ipv4"
}

func (p *pbrManager) status() PBRStatus {
	out := PBRStatus{Bindings: []PBRBindingStatus{}, Clauses: []PBRClauseStatus{}}
	if p == nil {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.prog == nil {
		return out
	}
	out.RulePriority = p.prog.Priority
	if p.err != nil {
		out.Error = p.err.Error()
	}
	out.Note = p.noFib
	for _, b := range p.prog.Bindings {
		out.Bindings = append(out.Bindings, PBRBindingStatus{Interface: b.Interface, VRF: b.VRF, Family: pbrFamily(b.V6), RouteMap: b.RouteMap})
	}
	counters, err := p.be.Counters()
	if err != nil && out.Error == "" {
		out.Error = "counters: " + err.Error()
	}
	for i, a := range p.prog.Actions {
		cs := PBRClauseStatus{RouteMap: a.RouteMap, Seq: a.Seq, Action: map[bool]string{true: "permit", false: "deny"}[a.Permit],
			Family: pbrFamily(a.V6), VRF: a.VRF, Set: a.Set, Mark: a.Mark}
		if i < len(p.resolved) {
			r := p.resolved[i]
			cs.State, cs.NextHop, cs.Iface = r.State, r.Via, r.Dev
			if len(r.Rules) > 0 {
				cs.Table = r.Rules[len(r.Rules)-1].Table
			}
		}
		c := counters[a.tag()]
		cs.Packets, cs.Bytes = c[0], c[1]
		out.Clauses = append(out.Clauses, cs)
	}
	return out
}

// pbrRuleArgs is an ip rule's arguments after "ip rule add|del".
func pbrRuleArgs(r pbrRule) []string {
	a := []string{"priority", strconv.Itoa(r.Prio), "fwmark", fmt.Sprintf("%#x/%#x", r.Mark<<pbrMarkShift, pbrMarkMask),
		"lookup", strconv.FormatUint(uint64(r.Table), 10)}
	if r.Suppress {
		a = append(a, "suppress_prefixlength", "0")
	}
	return a
}

// parsePBRRules picks the policy routing rules (those with its mark mask) out of
// "ip -j rule show".
func parsePBRRules(s string, v6 bool) ([]pbrRule, error) {
	var raw []map[string]any
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, fmt.Errorf("ip rule: %w", err)
	}
	num := func(v any) (uint64, bool) {
		switch x := v.(type) {
		case float64:
			return uint64(x), true
		case string:
			switch x {
			case "main":
				return uint64(pbrTableMain), true
			case "local":
				return 255, true
			case "default":
				return 253, true
			}
			n, err := strconv.ParseUint(x, 0, 32)
			return n, err == nil
		}
		return 0, false
	}
	var out []pbrRule
	for _, m := range raw {
		mask, ok := num(m["fwmask"])
		if !ok || uint32(mask) != pbrMarkMask {
			continue
		}
		mark, _ := num(m["fwmark"])
		prio, _ := num(m["priority"])
		table, _ := num(m["table"])
		r := pbrRule{V6: v6, Prio: int(prio), Mark: uint32(mark) >> pbrMarkShift, Table: uint32(table)}
		// "ip -j rule" prints the key as suppress_prefixlen (the command takes
		// suppress_prefixlength); accept both
		for _, k := range []string{"suppress_prefixlen", "suppress_prefixlength"} {
			if sp, ok := m[k]; ok {
				if n, ok := num(sp); ok && n == 0 {
					r.Suppress = true
				}
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// parsePBRCounters reads the counters of "nft list table inet bgprouter_pbr".
func parsePBRCounters(s string) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, line := range strings.Split(s, "\n") {
		i := strings.Index(line, "counter packets ")
		j := strings.Index(line, `comment "`)
		if i < 0 || j < 0 {
			continue
		}
		f := strings.Fields(line[i:])
		if len(f) < 5 || f[3] != "bytes" {
			continue
		}
		pk, err1 := strconv.ParseUint(f[2], 10, 64)
		by, err2 := strconv.ParseUint(f[4], 10, 64)
		tag := line[j+len(`comment "`):]
		k := strings.IndexByte(tag, '"')
		if err1 != nil || err2 != nil || k < 0 {
			continue
		}
		c := out[tag[:k]]
		c[0] += pk
		c[1] += by
		out[tag[:k]] = c
	}
	return out
}

// ---------------------------------------------------------------------------
// the Router's side

// pbrUnit applies "ip policy route-map" and "ip local policy route-map". Changes
// are made in place: the nft table is replaced, rules and routes are synchronised.
func (r *Router) pbrUnit() *unit {
	return &unit{name: "pbr", class: classResource,
		spec: func(c *Config) any {
			prog, err := compilePBR(c)
			if err != nil {
				return err.Error()
			}
			if prog == nil || len(prog.Bindings) == 0 {
				return nil
			}
			return prog
		},
		start: func(c *Config) error {
			prog, err := compilePBR(c)
			if err != nil {
				return err
			}
			m := newPBRManager(newPBRBackend(), r.pbrEnv())
			m.subscribe = func(id int, cb func(bool)) func() { return r.tracker().Subscribe(id, "pbr", cb) }
			r.rtg.mu.Lock()
			r.rtg.pbr = m
			r.rtg.mu.Unlock()
			r.onStop("pbr", func() {
				m.stop()
				r.rtg.mu.Lock()
				r.rtg.pbr = nil
				r.rtg.mu.Unlock()
			})
			return m.configure(r.ctx, prog)
		},
		update: func(_, c *Config) error {
			prog, err := compilePBR(c)
			if err != nil {
				return err
			}
			r.rtg.mu.Lock()
			m := r.rtg.pbr
			r.rtg.mu.Unlock()
			if m == nil {
				return fmt.Errorf("policy routing is not running")
			}
			return m.configure(r.ctx, prog)
		}}
}

func (r *Router) pbrEnv() pbrEnv {
	return pbrEnv{
		connected: func(vrf string, a netip.Addr) (string, bool) {
			m := r.ribOf(vrf)
			if m == nil {
				return "", false
			}
			rt, ok := m.covering(netip.PrefixFrom(a, a.BitLen()))
			if !ok || rt.Proto != "connected" || rt.Type != "" || rt.Ifindex == 0 {
				return "", false
			}
			ifi, err := net.InterfaceByIndex(rt.Ifindex)
			if err != nil || !pbrLinkUsable(ifi.Flags) {
				return "", false
			}
			return ifi.Name, true
		},
		trackUp: func(id int) bool {
			if t := r.trackerIfRunning(); t != nil {
				return t.Up(id)
			}
			return false
		},
		linkUp: func(name string) bool {
			exists, up := linkOperUp(name)
			return exists && up
		},
	}
}

// pbrLinkUsable says whether a next hop's interface counts as connected. Linux keeps
// a connected route while its link has no carrier (flagged linkdown), where IOS
// removes it: without this check, a policy next hop on a link that lost carrier
// kept its traffic and dropped it instead of routing it normally
// (lab/scenarios/mwan-pbr.sh). The 2 s re-evaluation picks the change up.
func pbrLinkUsable(f net.Flags) bool {
	return f&net.FlagUp != 0 && f&net.FlagRunning != 0
}

func (r *Router) pbrStatus() PBRStatus {
	r.rtg.mu.Lock()
	m := r.rtg.pbr
	r.rtg.mu.Unlock()
	return m.status()
}

// sortedPBRClauses orders clauses for display.
func sortedPBRClauses(cs []PBRClauseStatus) []PBRClauseStatus {
	cs = slices.Clone(cs)
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.RouteMap != b.RouteMap {
			return a.RouteMap < b.RouteMap
		}
		if a.Seq != b.Seq {
			return a.Seq < b.Seq
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		return a.VRF < b.VRF
	})
	return cs
}
