package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// ============================================================================
// Stateful firewall and NAT. The policy is compiled into an nftables ruleset
// (table inet bgprouter + table ip bgprouter_nat) and replaced atomically.
// The packet filtering itself is done by the kernel's nf_tables.
// ============================================================================

type FirewallConfig struct {
	InputPolicy   string         `json:"input_policy"`   // accept (default) | drop
	ForwardPolicy string         `json:"forward_policy"` // accept (default) | drop
	Rules         []FWRule       `json:"rules"`
	Masquerade    []FWMasquerade `json:"masquerade"`
	PortForwards  []FWPortFwd    `json:"port_forwards"`
	// Zones: LAN interfaces are trusted; traffic arriving on WAN interfaces is
	// dropped unless it is a reply, a port forward, DHCP or ICMP. LAN->WAN
	// traffic is masqueraded.
	LAN      []string `json:"lan"`
	WAN      []string `json:"wan"`
	MSSClamp bool     `json:"mss_clamp"` // clamp TCP MSS to the path MTU (PPPoE, tunnels)
}

func nftIfset(names []string) (string, error) {
	q := make([]string, len(names))
	for i, n := range names {
		if err := validIfname(n); err != nil {
			return "", err
		}
		q[i] = nftQuote(n)
	}
	return "{ " + strings.Join(q, ", ") + " }", nil
}

type FWRule struct {
	Chain   string `json:"chain"`  // input | forward | output
	Action  string `json:"action"` // accept | drop | reject
	In      string `json:"in"`
	Out     string `json:"out"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Proto   string `json:"proto"`         // tcp | udp | icmp | icmpv6 | gre
	DPort   string `json:"dport"`         // "22" or "8000-8080"
	Log     bool   `json:"log,omitempty"` // write matches to the kernel log
	Comment string `json:"comment"`
}

type FWMasquerade struct {
	Src    string `json:"src"`     // source prefix to translate
	Out    string `json:"out"`     // egress interface
	OutNot string `json:"out_not"` // translate when leaving through anything but this interface
}

type FWPortFwd struct {
	In    string `json:"in"`
	Proto string `json:"proto"`
	DPort int    `json:"dport"`
	To    string `json:"to"` // ip:port
}

func nftQuote(s string) string { return strconv.Quote(s) }

func validIfname(s string) error {
	if len(s) == 0 || len(s) > 15 || strings.ContainsAny(s, " \"'\\;{}") {
		return fmt.Errorf("bad interface name %q", s)
	}
	return nil
}

func nftPrefixMatch(dir, s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return "", fmt.Errorf("bad address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	fam := "ip"
	if p.Addr().Is6() {
		fam = "ip6"
	}
	return fmt.Sprintf("%s %s %s", fam, dir, p.Masked()), nil
}

// ruleFamily rejects a rule that mixes IPv4 and IPv6: nftables would load some of
// these and they could never match.
func ruleFamily(r FWRule) error {
	family := ""
	want := func(f, what string) error {
		if family != "" && family != f {
			return fmt.Errorf("%s is IPv%s but the rule already matches IPv%s", what, f, family)
		}
		family = f
		return nil
	}
	for _, a := range []struct{ name, value string }{{"src", r.Src}, {"dst", r.Dst}} {
		if m, err := nftPrefixMatch("saddr", a.value); a.value != "" && err == nil {
			f := "4"
			if strings.HasPrefix(m, "ip6 ") {
				f = "6"
			}
			if err := want(f, a.name+" "+a.value); err != nil {
				return err
			}
		}
	}
	switch r.Proto {
	case "icmp":
		return want("4", "proto icmp")
	case "icmpv6":
		return want("6", "proto icmpv6")
	}
	return nil
}

func compileRule(r FWRule) (string, error) {
	var parts []string
	if r.In != "" {
		if err := validIfname(r.In); err != nil {
			return "", err
		}
		parts = append(parts, "iifname "+nftQuote(r.In))
	}
	if r.Out != "" {
		if err := validIfname(r.Out); err != nil {
			return "", err
		}
		parts = append(parts, "oifname "+nftQuote(r.Out))
	}
	if r.Src != "" {
		m, err := nftPrefixMatch("saddr", r.Src)
		if err != nil {
			return "", err
		}
		parts = append(parts, m)
	}
	if r.Dst != "" {
		m, err := nftPrefixMatch("daddr", r.Dst)
		if err != nil {
			return "", err
		}
		parts = append(parts, m)
	}
	if err := ruleFamily(r); err != nil {
		return "", err
	}
	switch r.Proto {
	case "":
		if r.DPort != "" {
			return "", fmt.Errorf("dport requires proto tcp or udp")
		}
	case "tcp", "udp":
		if r.DPort != "" {
			lo, hi, ok := strings.Cut(r.DPort, "-")
			if _, err := strconv.ParseUint(lo, 10, 16); err != nil {
				return "", fmt.Errorf("bad dport %q", r.DPort)
			}
			if ok {
				if _, err := strconv.ParseUint(hi, 10, 16); err != nil {
					return "", fmt.Errorf("bad dport %q", r.DPort)
				}
			}
			parts = append(parts, fmt.Sprintf("%s dport %s", r.Proto, r.DPort))
		} else {
			parts = append(parts, "meta l4proto "+r.Proto)
		}
	case "gre":
		if r.DPort != "" {
			return "", fmt.Errorf("GRE has no destination port")
		}
		parts = append(parts, "meta l4proto 47")
	case "icmp":
		parts = append(parts, "meta l4proto icmp")
	case "icmpv6":
		parts = append(parts, "meta l4proto ipv6-icmp")
	default:
		return "", fmt.Errorf("bad proto %q", r.Proto)
	}
	switch r.Action {
	case "accept", "drop", "reject":
		if r.Log {
			parts = append(parts, fmt.Sprintf("log prefix %s", nftQuote("fw "+r.Action+": ")))
		}
		parts = append(parts, "counter", r.Action)
	default:
		return "", fmt.Errorf("bad action %q", r.Action)
	}
	if r.Comment != "" {
		parts = append(parts, "comment "+nftQuote(r.Comment))
	}
	return strings.Join(parts, " "), nil
}

func policy(s string) (string, error) {
	switch s {
	case "", "accept":
		return "accept", nil
	case "drop":
		return "drop", nil
	}
	return "", fmt.Errorf("bad policy %q", s)
}

// compileFirewall renders the nftables script (atomic replace of our tables).
func compileFirewall(c *FirewallConfig) (string, error) {
	return compileFirewallWithDHCP6(c, nil)
}
func compileFirewallWithDHCP6(c *FirewallConfig, d *DHCP6Config) (string, error) {
	return compileRuleset(c, d, nil, nil)
}

// compileRouterFirewall is compileFirewall plus what the rest of the router needs.
func compileRouterFirewall(c *Config) (string, error) {
	return compileRuleset(c.Firewall, c.DHCP6, controlPlaneRules(c), c.vrfOf)
}

// vrfOf tells which VRF each interface is in ("" for none); nil when unknown.
func compileRuleset(c *FirewallConfig, d *DHCP6Config, control []string, vrfOf func(string) string) (string, error) {
	inVRF := func(name string) bool { return vrfOf != nil && vrfOf(name) != "" }
	inPol, err := policy(c.InputPolicy)
	if err != nil {
		return "", err
	}
	fwdPol, err := policy(c.ForwardPolicy)
	if err != nil {
		return "", err
	}
	chains := map[string][]string{}
	for i, r := range c.Rules {
		ch := r.Chain
		if ch == "" {
			ch = "forward"
		}
		if ch != "input" && ch != "forward" && ch != "output" {
			return "", fmt.Errorf("rule %d: bad chain %q", i+1, ch)
		}
		line, err := compileRule(r)
		if err != nil {
			return "", fmt.Errorf("rule %d: %w", i+1, err)
		}
		chains[ch] = append(chains[ch], line)
		if ch != "output" && r.In != "" && inVRF(r.In) {
			chains[ch] = append(chains[ch], viaVRF(line))
		}
	}
	lan, wan := "", ""
	// the zone members that are in a VRF need a second match (see viaVRF)
	lanVRF, wanVRF := "", ""
	for _, z := range []struct {
		names []string
		set   *string
	}{{c.LAN, &lanVRF}, {c.WAN, &wanVRF}} {
		var members []string
		for _, n := range z.names {
			if inVRF(n) {
				members = append(members, n)
			}
		}
		if len(members) > 0 {
			if *z.set, err = nftIfset(members); err != nil {
				return "", err
			}
		}
	}
	if len(c.LAN) > 0 {
		if lan, err = nftIfset(c.LAN); err != nil {
			return "", fmt.Errorf("lan: %w", err)
		}
	}
	if len(c.WAN) > 0 {
		if wan, err = nftIfset(c.WAN); err != nil {
			return "", fmt.Errorf("wan: %w", err)
		}
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	// from writes a rule about the packets that arrived from a zone
	from := func(set, vrfSet, rest string) {
		w("    iifname %s %s", set, rest)
		if vrfSet != "" {
			w("    meta sdifname %s %s", vrfSet, rest)
		}
	}
	w("table inet bgprouter {}")
	w("delete table inet bgprouter")
	w("table ip bgprouter_nat {}")
	w("delete table ip bgprouter_nat")
	w("table ip6 bgprouter_nat {}")
	w("delete table ip6 bgprouter_nat")
	w("table inet bgprouter {")
	w("  chain input {")
	w("    type filter hook input priority filter; policy %s;", inPol)
	w("    ct state established,related accept")
	w("    ct state invalid drop")
	w("    iifname \"lo\" accept")
	if d != nil && inPol == "drop" {
		for _, pool := range d.Interfaces {
			if err := validIfname(pool.Name); err != nil {
				return "", err
			}
			w("    iifname %q ip6 saddr fe80::/10 udp sport 546 udp dport 547 counter accept comment \"dhcpv6 server\"", pool.Name)
		}
	}
	for _, l := range chains["input"] {
		w("    %s", l)
	}
	if inPol == "drop" || wan != "" {
		for _, l := range control {
			w("    %s", l)
		}
	}
	if lan != "" {
		from(lan, lanVRF, "counter accept comment \"lan\"")
	}
	if wan != "" {
		from(wan, wanVRF, "udp dport { 68, 546 } counter accept comment \"dhcp client\"")
		from(wan, wanVRF, "meta l4proto { icmp, ipv6-icmp } counter accept")
		from(wan, wanVRF, "counter drop comment \"wan\"")
	}
	w("  }")
	w("  chain forward {")
	w("    type filter hook forward priority filter; policy %s;", fwdPol)
	if c.MSSClamp {
		w("    tcp flags syn tcp option maxseg size set rt mtu")
	}
	w("    ct state established,related accept")
	for _, l := range chains["forward"] {
		w("    %s", l)
	}
	if lan != "" {
		from(lan, lanVRF, "counter accept comment \"lan out\"")
	}
	if wan != "" {
		from(wan, wanVRF, "ct status dnat counter accept comment \"port forwards\"")
		from(wan, wanVRF, "meta l4proto ipv6-icmp counter accept")
		from(wan, wanVRF, "counter drop comment \"wan\"")
	}
	w("  }")
	w("  chain output {")
	w("    type filter hook output priority filter; policy accept;")
	for _, l := range chains["output"] {
		w("    %s", l)
	}
	w("  }")
	w("}")
	// NAT: IPv4 and IPv6 need their own tables. The IPv6 one only gets chains when used.
	var dnat4, dnat6, snat4, snat6 []string
	for i, pf := range c.PortForwards {
		if pf.Proto != "tcp" && pf.Proto != "udp" {
			return "", fmt.Errorf("port forward %d: proto must be tcp or udp", i+1)
		}
		to, err := netip.ParseAddrPort(pf.To)
		if err != nil || to.Addr().Is4In6() || to.Addr().Zone() != "" || to.Addr().IsLinkLocalUnicast() {
			return "", fmt.Errorf("port forward %d: bad target %q", i+1, pf.To)
		}
		match := ""
		if pf.In != "" {
			if err := validIfname(pf.In); err != nil {
				return "", err
			}
			match = "iifname " + nftQuote(pf.In) + " "
		}
		line := fmt.Sprintf("%s%s dport %d dnat to %s", match, pf.Proto, pf.DPort, to)
		// "any" means any of the router's addresses, not traffic passing through it
		if pf.In == "" {
			line = "fib daddr type local " + line
		}
		if to.Addr().Is4() {
			dnat4 = append(dnat4, line)
		} else {
			dnat6 = append(dnat6, line)
		}
	}
	for i, m := range c.Masquerade {
		var parts []string
		v6 := false
		if m.Src != "" {
			p, err := netip.ParsePrefix(m.Src)
			if err != nil || p.Addr().Is4In6() {
				return "", fmt.Errorf("masquerade %d: bad src %q", i+1, m.Src)
			}
			if v6 = p.Addr().Is6(); v6 {
				parts = append(parts, "ip6 saddr "+p.Masked().String())
			} else {
				parts = append(parts, "ip saddr "+p.Masked().String())
			}
		}
		if m.Out != "" {
			if err := validIfname(m.Out); err != nil {
				return "", err
			}
			parts = append(parts, "oifname "+nftQuote(m.Out))
		}
		if m.OutNot != "" {
			if err := validIfname(m.OutNot); err != nil {
				return "", err
			}
			parts = append(parts, "oifname != "+nftQuote(m.OutNot))
		}
		line := strings.Join(parts, " ") + " masquerade"
		if v6 {
			snat6 = append(snat6, line)
		} else {
			snat4 = append(snat4, line)
		}
	}
	if wan != "" {
		// the zone translates IPv4 only: IPv6 keeps its global addresses
		snat4 = append(snat4, "oifname "+wan+" masquerade")
	}
	nat := func(family string, dnat, snat []string) {
		w("table %s bgprouter_nat {", family)
		w("  chain prerouting {")
		w("    type nat hook prerouting priority dstnat; policy accept;")
		for _, l := range dnat {
			w("    %s", l)
		}
		w("  }")
		w("  chain postrouting {")
		w("    type nat hook postrouting priority srcnat; policy accept;")
		for _, l := range snat {
			w("    %s", l)
		}
		w("  }")
		w("}")
	}
	nat("ip", dnat4, snat4)
	if len(dnat6)+len(snat6) > 0 {
		nat("ip6", dnat6, snat6)
	}
	return b.String(), nil
}

// clearFirewallScript removes our tables; declaring them first makes it succeed
// when they are not there.
const clearFirewallScript = "table inet bgprouter {}\ndelete table inet bgprouter\ntable ip bgprouter_nat {}\ndelete table ip bgprouter_nat\ntable ip6 bgprouter_nat {}\ndelete table ip6 bgprouter_nat\n"

// runNft is replaced by tests.
var runNft = applyFirewall

// syncFirewall makes the kernel match the configuration: loads its ruleset, or removes
// what an earlier configuration left when there is no firewall now.
func syncFirewall(c *Config) error {
	if c.Firewall == nil {
		if _, err := exec.LookPath("nft"); err != nil {
			return nil
		}
		if err := runNft(clearFirewallScript); err != nil {
			slog.Debug("no firewall ruleset to remove", "err", err)
		}
		return nil
	}
	script, err := compileRouterFirewall(c)
	if err != nil {
		return err
	}
	return runNft(script)
}

// canonicalConfig spells a configuration the way its IOS text reads back. A file may
// leave out a default that the rewritten text states (a neighbor's address families),
// and that must not look like a change that needs a restart.
func canonicalConfig(c *Config) *Config {
	if d, err := parseIOS(renderIOS(c)); err == nil {
		return d
	}
	return c
}

// viaVRF turns a match on the input interface into one on the VRF member it arrived on.
// Past routing, a packet from an interface in a VRF shows the VRF device as iifname.
func viaVRF(rule string) string {
	return strings.Replace(rule, "iifname ", "meta sdifname ", 1)
}

// liveChange reports how a new configuration can be applied without a restart:
// firewall means the ruleset must be reloaded, policy that the routing policy must be.
// Both false means a restart is needed.
func liveChange(old, new *Config, bgpRunning bool) (firewall, policy bool) {
	a, b := *old, *new
	a.Firewall, b.Firewall = nil, nil
	x, _ := json.Marshal(&a)
	y, _ := json.Marshal(&b)
	fx, _ := json.Marshal(old.Firewall)
	fy, _ := json.Marshal(new.Firewall)
	changed := !bytes.Equal(fx, fy)
	switch {
	case bytes.Equal(x, y):
		return changed, false
	case bgpRunning && policyOnlyChange(&a, &b):
		return changed, true
	}
	return false, false
}

// applyFirewall loads the ruleset with nft(8).
func applyFirewall(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func firewallStatus() (string, error) {
	out, err := exec.Command("nft", "list", "table", "inet", "bgprouter").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	for _, family := range []string{"ip", "ip6"} {
		// the IPv6 table only exists when IPv6 NAT is configured
		if nat, err := exec.Command("nft", "list", "table", family, "bgprouter_nat").Output(); err == nil {
			out = append(out, nat...)
		}
	}
	return string(out), nil
}
