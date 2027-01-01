package main

// The nftables shield behind the crypto maps (docs/ipsec.md, "Crypto maps").
//
// The kernel's IPsec policies are enough while they are there. The shield is for when they
// are not: while the daemon restarts or changes them, and for an interface that was made
// anew. It drops, on the interfaces of a map, every packet the map protects that IPsec did
// not take: on the way out after NAT, as the policies see it, and on the way in when such
// a packet arrives without having been encrypted. It is in place before the interfaces
// come up, and stays when the daemon stops for a restart or crashes.
//
// It also mends one gap: the kernel does not look at policies bound to an interface for
// IPv6 packets of the router itself. Changing their mark in the output hook makes it route
// them again, and then it does.

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	cmapNftTable = "bgprouter_cmap"
	cmapNftClear = "table inet " + cmapNftTable + "\ndelete table inet " + cmapNftTable + "\n"
	cmapMark     = 0x80000000 // flipped to have a packet routed again
)

func (b cmapBox) nftMatch(in bool) string {
	fam := "ip"
	if b.v6() {
		fam = "ip6"
	}
	src, dst, sport, dport := b.Local, b.Remote, b.LPort, b.RPort
	if in {
		src, dst, sport, dport = dst, src, dport, sport
	}
	var s []string
	if src.Bits() > 0 {
		s = append(s, fam+" saddr "+src.String())
	}
	if dst.Bits() > 0 {
		s = append(s, fam+" daddr "+dst.String())
	}
	if b.Proto != 0 {
		s = append(s, "meta l4proto "+strconv.Itoa(int(b.Proto)))
	}
	if sport != 0 {
		s = append(s, "th sport "+strconv.Itoa(int(sport)))
	}
	if dport != 0 {
		s = append(s, "th dport "+strconv.Itoa(int(dport)))
	}
	if s == nil {
		return ""
	}
	return strings.Join(s, " ") + " "
}

func (b cmapBox) ports() bool { return b.LPort != 0 || b.RPort != 0 }

// cmapShieldScript is the whole table; own are the router's addresses that IKE and ESP
// come from and go to.
func cmapShieldScript(maps []cmapConf, own []netip.Addr) string {
	if len(maps) == 0 {
		return cmapNftClear
	}
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	b.WriteString(cmapNftClear)
	line("table inet %s {", cmapNftTable)
	for _, v6 := range []bool{false, true} {
		var list []string
		for _, a := range own {
			if a.Is6() == v6 {
				list = append(list, a.String())
			}
		}
		slices.Sort(list)
		elements := ""
		if list = slices.Compact(list); list != nil {
			elements = "elements = { " + strings.Join(list, ", ") + " }; "
		}
		line("  set %s { type %s; %s}", cmapOwnSet(v6), map[bool]string{false: "ipv4_addr", true: "ipv6_addr"}[v6], elements)
	}
	var post, pre, route []string
	ports := false
	for n, m := range maps {
		names := make([]string, len(m.Ifaces))
		for i, s := range m.Ifaces {
			names[i] = nftQuote(s)
		}
		on := "{ " + strings.Join(names, ", ") + " }"
		fam, proto := "ip", "ipv4"
		if m.V6 {
			fam, proto = "ip6", "ipv6"
		}
		post = append(post, fmt.Sprintf("oifname %s meta nfproto %s jump out%d", on, proto, n))
		pre = append(pre, fmt.Sprintf("iifname %s meta nfproto %s jump in%d", on, proto, n))
		chain := func(name, ipsec, addr, port string, in bool, verdict string) {
			line("  chain %s%d {", name, n)
			line("    %s ipsec exists return", ipsec)
			line("    %s %s @%s udp %s { %d, %d } return", fam, addr, cmapOwnSet(m.V6), port, ikePort, ikeNATTPort)
			line("    %s %s @%s meta l4proto %d return", fam, addr, cmapOwnSet(m.V6), protoESP)
			if m.V6 {
				line("    icmpv6 type 133-137 return")
			}
			for _, x := range m.Items {
				if x.Flow < 0 {
					line("    %sreturn", x.Box.nftMatch(in))
					continue
				}
				if x.Box.ports() && name != "re" { // a later fragment has no ports to look at
					a := x.Box
					a.LPort, a.RPort = 0, 0
					frag := "ip frag-off & 0x1fff != 0"
					if m.V6 {
						frag, a.Proto = "frag frag-off != 0", 0
					}
					line("    %s %s%s", frag, a.nftMatch(in), verdict)
				}
				line("    %s%s", x.Box.nftMatch(in), verdict)
			}
			line("  }")
		}
		for _, x := range m.Items {
			ports = ports || x.Box.ports()
		}
		chain("out", "rt", "saddr", "sport", false, "counter drop")
		chain("in", "meta", "daddr", "dport", true, "counter drop")
		if m.V6 {
			route = append(route, fmt.Sprintf("oifname %s meta nfproto ipv6 jump re%d", on, n))
			chain("re", "rt", "saddr", "sport", false, fmt.Sprintf("meta mark set meta mark xor 0x%08x return", cmapMark))
		}
	}
	base := func(name, hook string, rules []string) {
		if rules != nil {
			line("  chain %s {\n    type %s; policy accept;\n    %s\n  }", name, hook, strings.Join(rules, "\n    "))
		}
	}
	base("post", "filter hook postrouting priority 300", post)
	base("pre", "filter hook prerouting priority -310", pre)
	base("local", "route hook output priority mangle", route)
	if ports {
		// connection tracking puts fragments together, so that all have their ports
		base("defrag", "filter hook prerouting priority -300", []string{"ct state new continue"})
	}
	line("}")
	return b.String()
}

func cmapOwnSet(v6 bool) string {
	if v6 {
		return "own6"
	}
	return "own4"
}

// cmapShield keeps the table in the kernel.
type cmapShield struct {
	mu     sync.Mutex
	maps   []cmapConf
	own    []netip.Addr
	loaded string
	load   func(script string) error
}

// cmapOwnAddrs are the IPsec source addresses that the configuration has.
func cmapOwnAddrs(c *Config, conns []ikeConnConf) (out []netip.Addr) {
	for _, x := range conns {
		s, _ := tunnelSourceFamily(c.Interfaces, x.Source, x.Outer6 || x.Remote.Is6())
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func (s *cmapShield) set(maps []cmapConf, own []netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maps, s.own = maps, own
	return s.write()
}

func (s *cmapShield) write() error {
	script := cmapShieldScript(s.maps, s.own)
	if script == s.loaded {
		return nil
	}
	if err := s.load(script); err != nil {
		return fmt.Errorf("the nftables table that keeps the traffic of crypto maps from leaving in clear: %w", err)
	}
	s.loaded = script
	return nil
}

// addresses follows the source addresses that IKE uses now.
func (s *cmapShield) addresses(own []netip.Addr) {
	if s == nil || len(own) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.own
	s.own = own
	if err := s.write(); err != nil {
		s.own = was
		slog.Warn("ipsec", "err", err)
	}
}

func cmapShieldSpec(c *Config) any {
	maps, _, err := cryptoMaps(c)
	if err != nil || len(maps) == 0 {
		return nil
	}
	conns, _ := ipsecConns(c)
	return cmapShieldScript(maps, cmapOwnAddrs(c, conns))
}

// cmapShieldUnit is there before the interfaces are.
func (r *Router) cmapShieldUnit() *unit {
	set := func(s *cmapShield, c *Config) error {
		maps, _, err := cryptoMaps(c)
		if err != nil {
			return err
		}
		conns, err := ipsecConns(c)
		if err != nil {
			return err
		}
		own := cmapOwnAddrs(c, conns)
		return s.set(maps, append(own, ipsecLiveAddrs()...))
	}
	u := &unit{name: "crypto-map-shield", class: classResource, spec: cmapShieldSpec}
	u.start = func(c *Config) error {
		s := &cmapShield{load: runNft}
		if err := set(s, c); err != nil {
			return r.optional("crypto map", err)
		}
		r.st.cmapShield.Store(s)
		r.onStop(u.name, func() {
			r.st.cmapShield.Store(nil)
			if ipsecKept.Load() == nil { // else it stays until the router is back
				if err := s.load(cmapNftClear); err != nil {
					slog.Warn("crypto map: nftables table not removed", "err", err)
				}
			}
		})
		return nil
	}
	u.update = func(_, c *Config) error {
		s := r.st.cmapShield.Load()
		if s == nil {
			return u.start(c)
		}
		return set(s, c)
	}
	return u
}
