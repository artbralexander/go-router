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
}

// SourceNAT is "ip nat inside source list ACL interface IF|pool NAME overload".
type SourceNAT struct {
	List      string `json:"list"`
	Interface string `json:"interface,omitempty"`
	Pool      string `json:"pool,omitempty"`
}

// StaticNAT is "ip nat inside source static". With a protocol it forwards one
// port; without, it maps the whole address both ways.
type StaticNAT struct {
	In    string `json:"in,omitempty"`     // outside interface whose address is used
	Glob  string `json:"global,omitempty"` // or a fixed inside global address
	Proto string `json:"proto,omitempty"`  // tcp | udp; empty for one-to-one
	DPort int    `json:"dport,omitempty"`  // outside port
	To    string `json:"to"`               // inside local ip:port, or ip for one-to-one
}

// NAT66Prefix is "nat66 prefix inside P outside P".
type NAT66Prefix struct {
	Inside  string `json:"inside"`
	Outside string `json:"outside"`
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
}

// compileNAT translates the NAT statements. As on IOS, a statement does nothing
// until interfaces are marked inside and outside, or while the access list or
// pool it names does not exist.
func compileNAT(c *FirewallConfig, inVRF func(string) bool) (natRules, error) {
	var out natRules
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

	lists := map[string][]ACLEntry{}
	for _, l := range c.AccessLists {
		for _, e := range l.Entries {
			if e.Action != "permit" && e.Action != "deny" {
				return out, fmt.Errorf("access-list %s: bad action %q", l.Name, e.Action)
			}
			if p, err := netip.ParsePrefix(e.Source); e.Source != "any" && (err != nil || !p.Addr().Is4()) {
				return out, fmt.Errorf("access-list %s: bad source %q", l.Name, e.Source)
			}
		}
		lists[l.Name] = append(lists[l.Name], l.Entries...)
	}
	pools := map[string][]netip.Addr{}
	for _, p := range c.NATPools {
		a, err := poolAddrs(p)
		if err != nil {
			return out, err
		}
		pools[p.Name] = a
	}

	// static translations come first: they win over the dynamic ones
	seen := map[string]bool{}
	for _, s := range c.PortForwards {
		if (s.In == "") == (s.Glob == "") && s.Proto != "" {
			return out, fmt.Errorf("static nat %s: give an outside interface or an inside global address", s.To)
		}
		if s.In != "" {
			if err := validIfname(s.In); err != nil {
				return out, err
			}
		}
		global, ok := ipv4Addr(s.Glob)
		if s.Glob != "" && !ok {
			return out, fmt.Errorf("static nat: bad global address %q", s.Glob)
		}
		var local netip.Addr
		var lport int
		switch s.Proto {
		case "":
			if s.Glob == "" || s.In != "" || s.DPort != 0 {
				return out, fmt.Errorf("static nat %s: a one-to-one translation needs a global address only", s.To)
			}
			if local, ok = ipv4Addr(s.To); !ok {
				return out, fmt.Errorf("static nat: bad inside address %q", s.To)
			}
		case "tcp", "udp":
			ap, err := netip.ParseAddrPort(s.To)
			if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || s.DPort < 1 || s.DPort > 65535 {
				return out, fmt.Errorf("static nat: bad translation %s port %d", s.To, s.DPort)
			}
			local, lport = ap.Addr(), int(ap.Port())
		default:
			return out, fmt.Errorf("static nat %s: protocol must be tcp or udp", s.To)
		}
		key := fmt.Sprintf("%s/%s/%s/%d", s.In, s.Glob, s.Proto, s.DPort)
		if seen[key] {
			return out, fmt.Errorf("static nat %s: the same outside address and port are already translated", s.To)
		}
		seen[key] = true
		if wan == "" || s.In != "" && !slices.Contains(c.WAN, s.In) {
			continue
		}
		var back string
		switch {
		case s.Proto == "":
			out.dnat4 = append(out.dnat4, fmt.Sprintf("iifname %s ip daddr %s dnat to %s", wan, global, local))
			back = fmt.Sprintf("oifname %s ip saddr %s snat to %s", wan, local, global)
		case s.Glob != "":
			out.dnat4 = append(out.dnat4, fmt.Sprintf("iifname %s ip daddr %s %s dport %d dnat to %s:%d", wan, global, s.Proto, s.DPort, local, lport))
			back = fmt.Sprintf("oifname %s ip saddr %s %s sport %d snat to %s:%d", wan, local, s.Proto, lport, global, s.DPort)
		default:
			out.dnat4 = append(out.dnat4, fmt.Sprintf("iifname %q fib daddr . iif type local %s dport %d dnat to %s:%d", s.In, s.Proto, s.DPort, local, lport))
			back = fmt.Sprintf("oifname %q ip saddr %s %s sport %d masquerade to :%d", s.In, local, s.Proto, lport, s.DPort)
		}
		if err := fromInside(&out.snat4, c.LAN, insideMark, back); err != nil {
			return out, err
		}
	}

	for i, r := range c.SourceNAT {
		if (r.Interface == "") == (r.Pool == "") {
			return out, fmt.Errorf("source nat list %s: give an interface or a pool", r.List)
		}
		if r.Interface != "" {
			if err := validIfname(r.Interface); err != nil {
				return out, err
			}
		}
		entries, ok := lists[r.List]
		if !ok || wan == "" {
			continue
		}
		var match, action string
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
			match, action = "oifname "+wan, fmt.Sprintf("snat to %s-%s", addrs[0], addrs[len(addrs)-1])
		}
		name := fmt.Sprintf("list_%d", i+1)
		chain := []string{"chain " + name + " {"}
		for _, e := range entries {
			verdict := action
			if e.Action == "deny" {
				verdict = "return"
			}
			if e.Source != "any" {
				verdict = "ip saddr " + netip.MustParsePrefix(e.Source).Masked().String() + " " + verdict
			}
			chain = append(chain, "  "+verdict)
		}
		out.lists = append(out.lists, strings.Join(append(chain, "}"), "\n    "))
		if err := fromInside(&out.snat4, c.LAN, insideMark, match+" jump "+name); err != nil {
			return out, err
		}
	}

	out6, _, err := set(c.NAT66Outside)
	if err != nil {
		return out, fmt.Errorf("nat66 outside: %w", err)
	}
	for _, p := range c.NAT66 {
		in, err1 := netip.ParsePrefix(p.Inside)
		glob, err2 := netip.ParsePrefix(p.Outside)
		if err1 != nil || err2 != nil || !in.Addr().Is6() || !glob.Addr().Is6() || in.Bits() != glob.Bits() {
			return out, fmt.Errorf("nat66 prefix %s %s: need two IPv6 prefixes of one length", p.Inside, p.Outside)
		}
		if out6 == "" || len(c.NAT66Inside) == 0 {
			continue
		}
		out.dnat6 = append(out.dnat6, fmt.Sprintf("iifname %s ip6 daddr %s dnat ip6 prefix to %s", out6, glob.Masked(), in.Masked()))
		if err := fromInside(&out.snat6, c.NAT66Inside, inside6Mark, fmt.Sprintf("oifname %s ip6 saddr %s snat ip6 prefix to %s", out6, in.Masked(), glob.Masked())); err != nil {
			return out, err
		}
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
	for _, i := range f.WAN {
		for _, a := range addrs {
			out[a.String()+" "+i] = c.vrfOf(i)
		}
	}
	nat64Globals(c, func(a netip.Addr, iface, vrf string) { out[a.String()+" "+iface] = vrf })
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
