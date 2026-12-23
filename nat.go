package main

// ============================================================================
// NAT, configured as on Cisco IOS: interfaces are marked inside or outside, and
// nothing is translated until an "ip nat inside source" (or, for IPv6, a
// "nat66 prefix") statement says what to translate.
// ============================================================================

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// AccessList is a standard access list: sources, first match wins, implicit deny.
type AccessList struct {
	Name    string     `json:"name"` // "1".."99" or a name
	Entries []ACLEntry `json:"entries"`
}

type ACLEntry struct {
	Action string `json:"action"` // permit | deny
	Source string `json:"source"` // "any" or an IPv4 prefix
}

type NATPool struct {
	Name   string `json:"name"`
	Start  string `json:"start"`
	End    string `json:"end"`
	Length int    `json:"prefix_length"`
	// Allocation options (nat_pool.go): nftables persistent, random, fully-random
	Persistent bool   `json:"persistent,omitempty"`
	Random     string `json:"random,omitempty"` // "", "random" or "fully-random"
}

// SourceNAT is "ip nat inside source list ACL interface IF|pool NAME overload".
type SourceNAT struct {
	List      string `json:"list,omitempty"`
	RouteMap  string `json:"route_map,omitempty"` // instead of List: nat_routemap.go
	Interface string `json:"interface,omitempty"`
	Pool      string `json:"pool,omitempty"`
	VRF       string `json:"vrf,omitempty"` // inside VRF (nat_vrf.go)
	// NoOverload: a pool without "overload", one address per inside host (nat_pool11.go)
	NoOverload bool `json:"no_overload,omitempty"`
}

// StaticNAT is "ip nat inside source static". With a protocol it forwards one
// port; without, it maps the whole address both ways.
type StaticNAT struct {
	In    string `json:"in,omitempty"`     // outside interface whose address is used
	Glob  string `json:"global,omitempty"` // or a fixed inside global address
	Proto string `json:"proto,omitempty"`  // tcp | udp; empty for one-to-one
	DPort int    `json:"dport,omitempty"`  // outside port
	To    string `json:"to"`               // inside local ip:port, or ip for one-to-one
	// PortEnd makes DPort..PortEnd a range; the inside ports are the same.
	PortEnd int `json:"port_end,omitempty"`
	// VRF is the inside local address's VRF (nat_vrf.go).
	VRF string `json:"vrf,omitempty"`
}

// NAT66Prefix is "nat66 prefix inside P outside P".
type NAT66Prefix struct {
	Inside  string `json:"inside"`
	Outside string `json:"outside"`
	// ChecksumNeutral: stateless RFC 6296 NPTv6 in eBPF (npt.go) instead of
	// stateful prefix NAT in nftables
	ChecksumNeutral bool `json:"checksum_neutral,omitempty"`
}

const maxPoolSize = 256

// Past routing the input interface of a packet from a VRF is the VRF device, and
// the NAT hook cannot match the member. The forward chain can, so it marks the
// connection with one of these conntrack mark bits.
const (
	insideMark  = 0x20000000
	inside6Mark = 0x40000000
)

// poolAddrs lists the addresses of a pool.
func poolAddrs(p NATPool) ([]netip.Addr, error) {
	start, err1 := netip.ParseAddr(p.Start)
	end, err2 := netip.ParseAddr(p.End)
	if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() || end.Less(start) {
		return nil, fmt.Errorf("nat pool %s: bad range %s - %s", p.Name, p.Start, p.End)
	}
	net, err := start.Prefix(p.Length)
	if err != nil || p.Length == 0 || !net.Contains(end) {
		return nil, fmt.Errorf("nat pool %s: %s - %s is not within one /%d", p.Name, p.Start, p.End, p.Length)
	}
	var out []netip.Addr
	for a := start; !end.Less(a); a = a.Next() {
		if len(out) == maxPoolSize {
			return nil, fmt.Errorf("nat pool %s: at most %d addresses", p.Name, maxPoolSize)
		}
		out = append(out, a)
	}
	return out, nil
}

func ipv4Addr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Is4()
}

// natRules is what the NAT statements add to the ruleset.
type natRules struct {
	dnat4, snat4 []string
	lists        []string // one regular chain per dynamic statement
	marks        []string // forward chain rules for inside interfaces in a VRF
	dnat6, snat6 []string
	// zones (prerouting, priority raw) and routing (prerouting, priority
	// mangle) serve the statements with a VRF (nat_vrf.go)
	zones, routing []string
	cgn            cgnCompiled // statements that table ip bgprouter_cgn translates (cgnat.go)
}

// natRule is one translation rule: what it matches, a counter, the verdict, and a
// comment naming the statement ("static 2 in") that "show ip nat statistics"
// adds up. Rules in NAT chains see only the first packet of a connection, so a
// counter counts translations, not packets.
func natRule(match, verdict, id string) string {
	if match != "" {
		match += " "
	}
	return fmt.Sprintf("%scounter %s comment %q", match, verdict, id)
}

// natACLMatches is an access list entry as nftables matches, without a verdict:
// one per alternative of its service object group (one when it has none; none
// when the group has no IPv4 member). groups collects the network object groups
// it uses, whose sets the NAT table must declare.
func natACLMatches(r aclRule, groups *[]string) []string {
	var parts []string
	pfx := func(p netip.Prefix) string {
		if p.IsSingleIP() {
			return p.Addr().String()
		}
		return p.Masked().String()
	}
	if r.Src.Bits() > 0 {
		parts = append(parts, "ip saddr "+pfx(r.Src))
	}
	if r.Dst.Bits() > 0 {
		parts = append(parts, "ip daddr "+pfx(r.Dst))
	}
	if r.SrcName != "" {
		parts = append(parts, "ip saddr @"+ogSetName("4", r.SrcName))
		*groups = append(*groups, r.SrcName)
	}
	if r.DstName != "" {
		parts = append(parts, "ip daddr @"+ogSetName("4", r.DstName))
		*groups = append(*groups, r.DstName)
	}
	switch {
	case r.Proto == 6 || r.Proto == 17:
		name := map[int]string{6: "tcp", 17: "udp"}[r.Proto]
		ported := false
		if r.SPortSpec != "" {
			parts, ported = append(parts, name+" sport "+nftPorts(r.SPortSpec)), true
		}
		if r.DPortSpec != "" {
			parts, ported = append(parts, name+" dport "+nftPorts(r.DPortSpec)), true
		}
		if !ported {
			parts = append(parts, "meta l4proto "+name)
		}
		if r.Established {
			parts = append(parts, "tcp flags & (ack | rst) != 0")
		}
	case r.ICMPType >= 0:
		parts = append(parts, fmt.Sprintf("icmp type %d", r.ICMPType))
		if r.ICMPCode >= 0 {
			parts = append(parts, fmt.Sprintf("icmp code %d", r.ICMPCode))
		}
	case r.Proto >= 0:
		parts = append(parts, fmt.Sprintf("meta l4proto %d", r.Proto))
	}
	base := strings.Join(parts, " ")
	if r.Svc == nil {
		return []string{base}
	}
	var out []string
	for _, m := range r.Svc.Members {
		if m.V4 {
			out = append(out, strings.TrimSpace(base+" "+m.nft(false)))
		}
	}
	return slices.Compact(out)
}

// staticPorts checks a static translation and returns its inside local address
// and port (0 for one-to-one).
func staticPorts(s StaticNAT) (netip.Addr, int, error) {
	if (s.In == "") == (s.Glob == "") && s.Proto != "" {
		return netip.Addr{}, 0, fmt.Errorf("static nat %s: give an outside interface or an inside global address", s.To)
	}
	if s.In != "" {
		if err := validIfname(s.In); err != nil {
			return netip.Addr{}, 0, err
		}
	}
	if _, ok := ipv4Addr(s.Glob); s.Glob != "" && !ok {
		return netip.Addr{}, 0, fmt.Errorf("static nat: bad global address %q", s.Glob)
	}
	switch s.Proto {
	case "":
		local, ok := ipv4Addr(s.To)
		if s.Glob == "" || s.In != "" || s.DPort != 0 || s.PortEnd != 0 {
			return netip.Addr{}, 0, fmt.Errorf("static nat %s: a one-to-one translation needs a global address only", s.To)
		}
		if !ok {
			return netip.Addr{}, 0, fmt.Errorf("static nat: bad inside address %q", s.To)
		}
		return local, 0, nil
	case "tcp", "udp":
		ap, err := netip.ParseAddrPort(s.To)
		if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || s.DPort < 1 || s.DPort > 65535 {
			return netip.Addr{}, 0, fmt.Errorf("static nat: bad translation %s port %d", s.To, s.DPort)
		}
		if s.PortEnd != 0 {
			if s.PortEnd <= s.DPort || s.PortEnd > 65535 {
				return netip.Addr{}, 0, fmt.Errorf("static nat %s: the range must end above port %d, at most 65535", s.To, s.DPort)
			}
			if int(ap.Port()) != s.DPort {
				return netip.Addr{}, 0, fmt.Errorf("static nat %s: a port range keeps the ports; the inside port must be %d too", s.To, s.DPort)
			}
		}
		return ap.Addr(), int(ap.Port()), nil
	}
	return netip.Addr{}, 0, fmt.Errorf("static nat %s: protocol must be tcp or udp", s.To)
}

// ports is "80", or "60000-61000" for a range.
func (s StaticNAT) ports(first int) string {
	if s.PortEnd == 0 {
		return strconv.Itoa(first)
	}
	return fmt.Sprintf("%d-%d", first, s.PortEnd)
}

// lastPort is the last outside port a static translation uses.
func (s StaticNAT) lastPort() int {
	if s.PortEnd != 0 {
		return s.PortEnd
	}
	return s.DPort
}

// compileNAT translates the NAT statements. As on IOS, a statement does nothing
// until interfaces are marked inside and outside, or while the access list or
// pool it names does not exist.
func compileNAT(c *FirewallConfig, inVRF func(string) bool) (natRules, error) {
	var out natRules
	if err := c.validateCGN(); err != nil {
		return out, err
	}
	set := func(names []string) (string, []string, error) {
		if len(names) == 0 {
			return "", nil, nil
		}
		s, err := nftIfset(names)
		if err != nil {
			return "", nil, err
		}
		var vrf []string
		for _, n := range names {
			if inVRF(n) {
				vrf = append(vrf, n)
			}
		}
		return s, vrf, nil
	}
	// fromInside writes a postrouting rule once for plain and once for VRF interfaces
	marked := map[int]bool{}
	fromInside := func(list *[]string, names []string, mark int, rest string) error {
		s, vrf, err := set(names)
		if err != nil || s == "" {
			return err
		}
		*list = append(*list, "iifname "+s+" "+rest)
		if len(vrf) > 0 {
			v, err := nftIfset(vrf)
			if err != nil {
				return err
			}
			*list = append(*list, fmt.Sprintf("ct mark and %#x != 0 %s", mark, rest))
			if !marked[mark] {
				marked[mark] = true
				out.marks = append(out.marks, fmt.Sprintf("meta sdifname %s ct mark set ct mark or %#x", v, mark))
			}
		}
		return nil
	}
	wan, _, err := set(c.WAN)
	if err != nil {
		return out, fmt.Errorf("outside: %w", err)
	}
	lan, _, err := set(c.LAN)
	if err != nil {
		return out, fmt.Errorf("inside: %w", err)
	}

	for _, l := range c.AccessLists {
		for _, e := range l.Entries {
			if e.Action != "permit" && e.Action != "deny" {
				return out, fmt.Errorf("access-list %s: bad action %q", l.Name, e.Action)
			}
			if p, err := netip.ParsePrefix(e.Source); e.Source != "any" && (err != nil || !p.Addr().Is4()) {
				return out, fmt.Errorf("access-list %s: bad source %q", l.Name, e.Source)
			}
		}
	}
	pools := map[string][]netip.Addr{}
	for _, p := range c.NATPools {
		a, err := poolAddrs(p)
		if err != nil {
			return out, err
		}
		if err := validPoolFlags(p); err != nil {
			return out, err
		}
		pools[p.Name] = a
	}

	// static translations come first: they win over the dynamic ones
	type taken struct {
		out, proto string
		lo, hi     int
	}
	var seen []taken
	hairpin := false
	var vz natVRFRules // the statements with a VRF (nat_vrf.go)
	for i, s := range c.PortForwards {
		local, lport, err := staticPorts(s)
		if err != nil {
			return out, err
		}
		var vrf natVRF
		if s.VRF != "" {
			if vrf, err = c.natVRFOf(s.VRF); err != nil {
				return out, fmt.Errorf("static nat %s: %w", s.To, err)
			}
			// the zone rules find the way out in the global table (nat_vrf.go)
			outs := c.WAN
			if s.In != "" {
				outs = []string{s.In}
			}
			for _, o := range outs {
				if inVRF(o) {
					return out, fmt.Errorf("static nat %s vrf %s: the outside interface %s must be in the global table", s.To, s.VRF, o)
				}
			}
		}
		t := taken{s.In + "/" + s.Glob, s.Proto, s.DPort, s.lastPort()}
		for _, o := range seen {
			if o.out == t.out && o.proto == t.proto && t.lo <= o.hi && o.lo <= t.hi {
				return out, fmt.Errorf("static nat %s: the same outside address and port are already translated", s.To)
			}
		}
		seen = append(seen, t)
		if wan == "" || s.In != "" && !slices.Contains(c.WAN, s.In) || s.VRF != "" && len(vrf.inside) == 0 {
			continue
		}
		id := fmt.Sprintf("static %d", i+1)
		global, _ := ipv4Addr(s.Glob)
		var in, back, hp string
		// what the zone rules of a static translation in a VRF match: packets to
		// its global side arriving on zoneIf, and packets from its local side
		zoneIf, zoneOut, zoneLocal := wan, "ip daddr "+global.String(), "ip saddr "+local.String()
		if s.Proto != "" {
			zoneOut = fmt.Sprintf("%s %s dport %s", zoneOut, s.Proto, s.ports(s.DPort))
			zoneLocal = fmt.Sprintf("%s %s sport %s", zoneLocal, s.Proto, s.ports(lport))
		}
		switch {
		case s.Proto == "":
			in = fmt.Sprintf("ip daddr %s|dnat to %s", global, local)
			back = natRule(fmt.Sprintf("oifname %s ip saddr %s", wan, local), "snat to "+global.String(), id+" out")
		case s.Glob != "":
			to := fmt.Sprintf("%s:%d", local, lport)
			if s.PortEnd != 0 {
				to = local.String() // a range keeps the ports
			}
			in = fmt.Sprintf("ip daddr %s %s dport %s|dnat to %s", global, s.Proto, s.ports(s.DPort), to)
			snatTo := fmt.Sprintf("%s:%d", global, s.DPort)
			if s.PortEnd != 0 {
				snatTo = global.String()
			}
			back = natRule(fmt.Sprintf("oifname %s ip saddr %s %s sport %s", wan, local, s.Proto, s.ports(lport)), "snat to "+snatTo, id+" out")
		default:
			to := fmt.Sprintf("%s:%d", local, lport)
			masq := fmt.Sprintf("masquerade to :%d", s.DPort)
			if s.PortEnd != 0 {
				to, masq = local.String(), "masquerade"
			}
			match := fmt.Sprintf("%s dport %s", s.Proto, s.ports(s.DPort))
			zoneIf, zoneOut = strconv.Quote(s.In), match
			out.dnat4 = append(out.dnat4, natRule(fmt.Sprintf("iifname %q fib daddr . iif type local %s", s.In, match), "dnat to "+to, id+" in"))
			// from the inside: any of the router's addresses but the inside interface's own
			hp = natRule("fib daddr type local fib daddr . iif type != local "+match, "dnat to "+to, id+" hairpin")
			back = natRule(fmt.Sprintf("oifname %q ip saddr %s %s sport %s", s.In, local, s.Proto, s.ports(lport)), masq, id+" out")
		}
		if in != "" {
			match, verdict, _ := strings.Cut(in, "|")
			out.dnat4 = append(out.dnat4, natRule("iifname "+wan+" "+match, verdict, id+" in"))
			hp = natRule(match, verdict, id+" hairpin")
		}
		if s.VRF != "" {
			// no hairpin: the inside hosts of the VRF are not in the global table
			if err := vz.use(vrf, wan); err != nil {
				return out, err
			}
			if err := vz.staticZone(vrf, zoneIf, zoneOut, zoneLocal, c.natOutZoneLocals(s.VRF)); err != nil {
				return out, err
			}
			vz.snat = append(vz.snat, "ct original zone "+vrf.zone()+" "+back)
			continue
		}
		if c.NATHairpin && lan != "" {
			out.dnat4 = append(out.dnat4, "iifname "+lan+" "+hp)
			hairpin = true
		}
		if err := fromInside(&out.snat4, c.LAN, insideMark, back); err != nil {
			return out, err
		}
	}
	if hairpin {
		// the server must answer through the router, so the client's address is
		// replaced with the router's on the inside
		if err := fromInside(&out.snat4, c.LAN, insideMark, natRule("oifname "+lan+" ct status dnat", "masquerade", "hairpin")); err != nil {
			return out, err
		}
	}

	// VyOS-style rules (nat_rule.go): after the static translations, before the IOS
	// dynamic statements, and needing no inside or outside interfaces
	rules, err := natSourceRules(c.NATSourceRules)
	if err != nil {
		return out, err
	}
	out.snat4 = append(out.snat4, rules...)

	var groups []string  // network object groups the access lists use
	var poolChains []int // one-to-one pools whose chain is written
	if err := checkNATOneToOne(c); err != nil {
		return out, err
	}
	for i, r := range c.SourceNAT {
		if (r.Interface == "") == (r.Pool == "") {
			return out, fmt.Errorf("source nat list %s: give an interface or a pool", r.List)
		}
		if (r.List == "") == (r.RouteMap == "") {
			return out, fmt.Errorf("ip nat inside source: give an access list or a route-map")
		}
		if r.Interface != "" {
			if err := validIfname(r.Interface); err != nil {
				return out, err
			}
		}
		var prog *aclProg
		var err error
		if r.List != "" {
			prog, err = lookupACL(c, r.List, false)
			if err == nil {
				err = checkFirewallOnly(prog, "NAT")
			}
			if err != nil {
				return out, fmt.Errorf("ip nat inside source list %s: %w", r.List, err)
			}
		} else if _, ok := c.natRouteMaps[r.RouteMap]; !ok {
			return out, fmt.Errorf("ip nat inside source route-map %s: route-map %s is not configured", r.RouteMap, r.RouteMap)
		}
		var vrf natVRF
		if r.VRF != "" {
			if vrf, err = c.natVRFOf(r.VRF); err != nil {
				return out, fmt.Errorf("ip nat inside source list %s: %w", r.List, err)
			}
		}
		if prog == nil && r.List != "" || wan == "" || r.VRF != "" && len(vrf.inside) == 0 {
			continue
		}
		var match, action string
		cgn, listsTo, groupsTo := c.cgnStatement(r), &out.lists, &groups
		if cgn { // carrier-grade NAT has a table of its own (cgnat.go)
			listsTo, groupsTo = &out.cgn.lists, &out.cgn.groups
		}
		if r.Interface != "" {
			if !slices.Contains(c.WAN, r.Interface) {
				continue
			}
			match, action = fmt.Sprintf("oifname %q", r.Interface), "masquerade"
		} else {
			addrs, ok := pools[r.Pool]
			if !ok {
				continue
			}
			match, action = "oifname "+wan, fmt.Sprintf("snat to %s-%s", addrs[0], addrs[len(addrs)-1])+poolFlags(c.NATPools, r.Pool)
			if cgn {
				action = "goto " + out.cgn.view(cgnView{ID: cgnViewID(r.Pool, r.VRF, c.CGN.PAP.BPA), Pool: r.Pool, VRF: r.VRF, Zone: uint16(vrf.table)})
			}
			if r.NoOverload { // nat_pool11.go
				idx := slices.IndexFunc(c.NATPools, func(p NATPool) bool { return p.Name == r.Pool })
				action = "jump " + natPoolMap(idx)
				if !slices.Contains(poolChains, idx) {
					poolChains = append(poolChains, idx)
					out.lists = append(out.lists, natPoolChain(idx, r.Pool))
				}
			}
		}
		id := fmt.Sprintf("list %d", i+1)
		name := fmt.Sprintf("list_%d", i+1)
		if r.RouteMap != "" {
			chains, err := c.natRouteMapChains(i, r.RouteMap, action, groupsTo)
			if err != nil {
				return out, err
			}
			*listsTo = append(*listsTo, chains...)
		}
		chain := []string{"chain " + name + " {"}
		if r.RouteMap != "" {
			prog = &aclProg{} // the chains are written
		}
		for _, e := range prog.Rules {
			verdict, kind := action, " out"
			if !e.Permit {
				verdict, kind = "return", " exempt"
			}
			for _, m := range natACLMatches(e, groupsTo) {
				chain = append(chain, "  "+natRule(m, verdict, id+kind))
			}
		}
		if r.RouteMap == "" {
			*listsTo = append(*listsTo, strings.Join(append(chain, "}"), "\n    "))
		}
		if r.VRF != "" {
			if err := vz.use(vrf, wan); err != nil {
				return out, err
			}
			rule := fmt.Sprintf("ct original zone %s %s jump %s", vrf.zone(), match, name)
			if cgn {
				out.cgn.post = append(out.cgn.post, rule)
			} else {
				vz.snat = append(vz.snat, rule)
			}
			continue
		}
		if cgn {
			out.cgn.hair = append(out.cgn.hair, "jump "+name)
			if err := fromInside(&out.cgn.post, c.LAN, insideMark, match+" jump "+name); err != nil {
				return out, err
			}
			continue
		}
		if err := fromInside(&out.snat4, c.LAN, insideMark, match+" jump "+name); err != nil {
			return out, err
		}
	}

	if err := c.compileDet(&out.cgn, wan, // ip nat inside source deterministic (cgnat.go)
		func(rest string) error { return fromInside(&out.cgn.post, c.LAN, insideMark, rest) },
		func(name, rest string) (uint16, bool, error) {
			vrf, err := c.natVRFOf(name)
			if err != nil || len(vrf.inside) == 0 {
				return 0, false, err
			}
			out.cgn.post = append(out.cgn.post, "ct original zone "+vrf.zone()+" "+rest)
			return uint16(vrf.table), true, vz.use(vrf, wan)
		}); err != nil {
		return out, err
	}
	vz.finish(&out)
	if err := c.natOutRules(&out, &groups); err != nil { // outside NAT (nat_outside.go)
		return out, err
	}

	if len(groups) > 0 {
		// the sets go first in the table, with the list chains
		var decls []string
		c.objGroups().NftDecls(func(f string, a ...any) { decls = append(decls, fmt.Sprintf(f, a...)) }, groups, "ip")
		out.lists = append([]string{strings.Join(decls, "\n")}, out.lists...)
	}

	out6, _, err := set(c.NAT66Outside)
	if err != nil {
		return out, fmt.Errorf("nat66 outside: %w", err)
	}
	for i, p := range c.NAT66 {
		in, err1 := netip.ParsePrefix(p.Inside)
		glob, err2 := netip.ParsePrefix(p.Outside)
		if err1 != nil || err2 != nil || !in.Addr().Is6() || !glob.Addr().Is6() || in.Bits() != glob.Bits() {
			return out, fmt.Errorf("nat66 prefix %s %s: need two IPv6 prefixes of one length", p.Inside, p.Outside)
		}
		if out6 == "" || len(c.NAT66Inside) == 0 || p.ChecksumNeutral {
			continue
		}
		id := fmt.Sprintf("nat66 %d", i+1)
		out.dnat6 = append(out.dnat6, natRule(fmt.Sprintf("iifname %s ip6 daddr %s", out6, glob.Masked()), "dnat ip6 prefix to "+in.Masked().String(), id+" in"))
		if err := fromInside(&out.snat6, c.NAT66Inside, inside6Mark, natRule(fmt.Sprintf("oifname %s ip6 saddr %s", out6, in.Masked()), "snat ip6 prefix to "+glob.Masked().String(), id+" out")); err != nil {
			return out, err
		}
	}
	if _, err := nptRules(c); err != nil {
		return out, err
	}
	return out, nil
}

// natDevice holds the host routes of translated addresses. The kernel answers a
// proxy ARP request only when the route to the address leaves by another
// interface; a global address in the uplink's subnet would not. What reaches the
// device was not translated, and is discarded.
const natDevice = "bgprouter-nat"

// natGlobals are the inside global addresses the router must answer ARP for on
// its outside interfaces, as IOS does for static and pool translations. The key
// is "address interface", the value the interface's VRF.
func natGlobals(c *Config) map[string]string {
	out := map[string]string{}
	f := c.Firewall
	if f == nil {
		return out
	}
	var addrs []netip.Addr
	for _, s := range f.PortForwards {
		if a, ok := ipv4Addr(s.Glob); ok {
			addrs = append(addrs, a)
		}
	}
	for _, r := range f.SourceNAT {
		for _, p := range f.NATPools {
			if p.Name == r.Pool {
				a, _ := poolAddrs(p)
				addrs = append(addrs, a...)
			}
		}
	}
	if f.CGN != nil { // ip nat inside source deterministic (cgnat.go)
		for _, d := range f.CGN.Deterministic {
			addrs = append(addrs, f.natPoolAddrs(d.Pool)...)
		}
	}
	// HA: a VRRP virtual address answers ARP on the master only (vrrp_ha.go)
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool { return vrrpVirtual(c, a) })
	for _, i := range f.WAN {
		for _, a := range addrs {
			out[a.String()+" "+i] = c.vrfOf(i)
		}
	}
	add := func(a netip.Addr, iface, vrf string) { out[a.String()+" "+iface] = vrf }
	nat64Globals(c, add)
	natOutProxy(c, add) // outside local addresses, on the inside (nat_outside.go)
	return out
}

// Several outside interfaces can share one host route in the same VRF.
type natHostRoute struct{ addr, vrf string }

var (
	natRoutes  = map[natHostRoute]bool{}
	proxyARPMu sync.Mutex
	proxyARP   = map[string]string{} // "address interface" -> VRF, as added

	// runIP is replaced by tests.
	runIP = func(args ...string) error {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

func natRoute(verb, addr, vrf string) []string {
	args := []string{"route", verb, addr + "/32", "dev", natDevice}
	if vrf != "" {
		args = append(args, "vrf", vrf)
	}
	return args
}

// syncProxyARP makes the kernel answer ARP for exactly the configured global
// addresses.
func syncProxyARP(c *Config) {
	proxyARPMu.Lock()
	defer proxyARPMu.Unlock()
	try := func(args ...string) {
		if err := runIP(args...); err != nil {
			slog.Debug("nat: cleanup", "err", err)
		}
	}
	want := natGlobals(c)
	for k, vrf := range proxyARP {
		if v, ok := want[k]; !ok || v != vrf {
			addr, iface, _ := strings.Cut(k, " ")
			try("neigh", "del", "proxy", addr, "dev", iface)
			delete(proxyARP, k)
		}
	}
	if len(want) != 0 {
		try("link", "add", natDevice, "type", "dummy") // fails when it exists
		try("link", "set", natDevice, "up")
	}
	needed := map[natHostRoute]bool{}
	routed := nat64Routed(c)
	if c.Firewall != nil { // outside local addresses are routed to the outside
		natOutProxy(c, func(a netip.Addr, _, vrf string) { routed[natHostRoute{a.String(), vrf}] = true })
	}
	for k, vrf := range want {
		addr, iface, _ := strings.Cut(k, " ")
		route := natHostRoute{addr, vrf}
		var err error
		if !routed[route] {
			if err = runIP(natRoute("replace", addr, vrf)...); err == nil {
				natRoutes[route] = true
			}
		}
		if err == nil {
			err = runIP("neigh", "replace", "proxy", addr, "dev", iface)
		}
		if _, exists := proxyARP[k]; !routed[route] && (exists || err == nil) {
			needed[route] = true
		}
		if err != nil {
			slog.Warn("nat: cannot answer ARP for a translated address", "address", addr, "interface", iface, "err", err)
			continue
		}
		proxyARP[k] = vrf
	}
	// Roll back partial additions only after all outside interfaces have
	// been considered. Retain failed deletions for the next reconciliation.
	for route := range natRoutes {
		if needed[route] {
			continue
		}
		if err := runIP(natRoute("del", route.addr, route.vrf)...); err != nil {
			slog.Warn("nat: cannot remove host route", "address", route.addr, "vrf", route.vrf, "err", err)
			continue
		}
		delete(natRoutes, route)
	}
	if len(want) == 0 {
		if err := runIP("link", "del", natDevice); err == nil {
			clear(natRoutes)
		}
	}
}
