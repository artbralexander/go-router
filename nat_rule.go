package main

// VyOS-style source NAT rules, beside the IOS statements ("ip nat inside source ..."):
//
//	nat source rule 10
//	 description "masquerade to the Internet"
//	 outbound-interface pppoe0
//	 source address 10.100.0.0/16          ! or an address, "!PREFIX" for all but it
//	 destination address 10.100.100.0/24
//	 protocol tcp_udp                      ! tcp, udp, tcp_udp, icmp, all or a number
//	 source port 1024-65535                ! with tcp, udp or tcp_udp
//	 destination port 80,443               ! numbers, ranges, a few service names
//	 translation address masquerade        ! or A.B.C.D, or A.B.C.D-A.B.C.D
//	 exclude                               ! translate nothing (no later rule either)
//	 disable
//
// There is no IOS command for this. The block copies the VyOS command set ("set nat source
// rule N ..."), so a VyOS configuration translates line by line. Unlike the IOS
// statements, a rule needs no "ip nat inside"/"ip nat outside" interfaces: it matches on
// what it names, and it makes no interface a WAN zone member, so it has no effect on the
// firewall. Rules are IPv4 only, like VyOS's "nat source" (IPv6 is "nat66").
//
// The rules go into the postrouting chain of table ip bgprouter_nat in rule-number order,
// after the static translations (a host with a static translation keeps its global
// address) and before the IOS dynamic statements. The first rule that matches decides;
// "exclude" accepts the packet untranslated. A rule with neither "translation address"
// nor "exclude" is inactive, so that a block can be typed line by line. Each rule's counter carries the comment
// "rule N out" or "rule N exempt", which "show ip nat statistics" adds up.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const modeNATRule = "config-nat-src-rule"

func init() { modePrompt[modeNATRule] = "config-nat-src-rule" }

// NATSourceRule is one "nat source rule N" block.
type NATSourceRule struct {
	Rule              int    `json:"rule"`
	Description       string `json:"description,omitempty"`
	Disable           bool   `json:"disable,omitempty"`
	OutboundInterface string `json:"outbound_interface,omitempty"` // "" matches every interface
	Source            string `json:"source,omitempty"`             // address or prefix, "!" in front negates
	SourcePort        string `json:"source_port,omitempty"`        // "80,443,1000-2000"
	Destination       string `json:"destination,omitempty"`
	DestinationPort   string `json:"destination_port,omitempty"`
	Protocol          string `json:"protocol,omitempty"`    // "" or all, tcp, udp, tcp_udp, icmp, 0-255
	Translation       string `json:"translation,omitempty"` // masquerade, an address or a range
	Exclude           bool   `json:"exclude,omitempty"`
}

// natServicePorts are the service names a port may be given as, as in /etc/services.
var natServicePorts = map[string]int{
	"ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53,
	"http": 80, "www": 80, "pop3": 110, "ntp": 123, "imap": 143, "snmp": 161, "ldap": 389,
	"https": 443, "submission": 587, "imaps": 993, "pop3s": 995, "openvpn": 1194, "sip": 5060,
}

// natPortSet parses "80,443,1000-2000,https" into an nftables set element list.
func natPortSet(s string) (string, error) {
	var out []string
	for _, item := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(item), "-")
		port := func(p string) (int, error) {
			if n, ok := natServicePorts[strings.ToLower(p)]; ok {
				return n, nil
			}
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return 0, fmt.Errorf("bad port %q", p)
			}
			return n, nil
		}
		a, err := port(lo)
		if err != nil {
			return "", err
		}
		if !isRange {
			out = append(out, strconv.Itoa(a))
			continue
		}
		b, err := port(hi)
		if err != nil {
			return "", err
		}
		if b < a {
			return "", fmt.Errorf("bad port range %q", item)
		}
		out = append(out, fmt.Sprintf("%d-%d", a, b))
	}
	if len(out) == 1 {
		return out[0], nil
	}
	return "{ " + strings.Join(out, ", ") + " }", nil
}

// natAddrMatch is the nftables match of a source or destination: an address or prefix,
// "!" in front for every other address.
func natAddrMatch(field, s string) (string, error) {
	neg, v := "", s
	if rest, ok := strings.CutPrefix(s, "!"); ok {
		neg, v = "!= ", rest
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Is4() {
		return fmt.Sprintf("ip %s %s%s", field, neg, a), nil
	}
	if p, err := netip.ParsePrefix(v); err == nil && p.Addr().Is4() {
		return fmt.Sprintf("ip %s %s%s", field, neg, p.Masked()), nil
	}
	return "", fmt.Errorf("bad %s address %q (an IPv4 address or prefix)", map[string]string{"saddr": "source", "daddr": "destination"}[field], s)
}

// natRuleVerdict is the nftables verdict of "translation address".
func natRuleVerdict(s string) (string, error) {
	if s == "masquerade" {
		return "masquerade", nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return "snat to " + a.String(), nil
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 == nil && err2 == nil && a.Is4() && b.Is4() && !b.Less(a) {
			return fmt.Sprintf("snat to %s-%s", a, b), nil
		}
	}
	return "", fmt.Errorf("bad translation address %q (masquerade, A.B.C.D or A.B.C.D-A.B.C.D)", s)
}

// nftRule is the rule's line in the postrouting chain, "" for a disabled rule.
func (r NATSourceRule) nftRule() (string, error) {
	fail := func(f string, a ...any) error {
		return fmt.Errorf("nat source rule %d: "+f, append([]any{r.Rule}, a...)...)
	}
	if r.Rule < 1 || r.Rule > 999999 {
		return "", fmt.Errorf("nat source rule %d: rule numbers are 1-999999", r.Rule)
	}
	if r.Exclude && r.Translation != "" {
		return "", fail(`give "translation address" or "exclude", not both`)
	}
	var match []string
	if r.OutboundInterface != "" {
		if err := validIfname(r.OutboundInterface); err != nil {
			return "", fail("%v", err)
		}
		match = append(match, fmt.Sprintf("oifname %q", r.OutboundInterface))
	}
	for _, a := range []struct{ field, v string }{{"saddr", r.Source}, {"daddr", r.Destination}} {
		if a.v == "" {
			continue
		}
		m, err := natAddrMatch(a.field, a.v)
		if err != nil {
			return "", fail("%v", err)
		}
		match = append(match, m)
	}
	ports := r.SourcePort != "" || r.DestinationPort != ""
	switch p := r.Protocol; p {
	case "", "all":
		if ports {
			return "", fail("ports need protocol tcp, udp or tcp_udp")
		}
	case "tcp", "udp", "icmp":
		if ports && p == "icmp" {
			return "", fail("ports need protocol tcp, udp or tcp_udp")
		}
		match = append(match, "meta l4proto "+p)
	case "tcp_udp":
		match = append(match, "meta l4proto { tcp, udp }")
	default:
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return "", fail("bad protocol %q (all, tcp, udp, tcp_udp, icmp or 0-255)", p)
		}
		if ports && n != 6 && n != 17 {
			return "", fail("ports need protocol tcp, udp or tcp_udp")
		}
		match = append(match, "meta l4proto "+p)
	}
	for _, pt := range []struct{ dir, v string }{{"sport", r.SourcePort}, {"dport", r.DestinationPort}} {
		if pt.v == "" {
			continue
		}
		set, err := natPortSet(pt.v)
		if err != nil {
			return "", fail("%v", err)
		}
		match = append(match, "th "+pt.dir+" "+set)
	}
	verdict, kind := "accept", " exempt"
	if !r.Exclude && r.Translation != "" {
		v, err := natRuleVerdict(r.Translation)
		if err != nil {
			return "", fail("%v", err)
		}
		verdict, kind = v, " out"
	}
	// a rule is typed line by line: until it says what to do, it does nothing
	if r.Disable || !r.Exclude && r.Translation == "" {
		return "", nil
	}
	return natRule(strings.Join(match, " "), verdict, fmt.Sprintf("rule %d", r.Rule)+kind), nil
}

// natSourceRules are the rules' lines in rule-number order.
func natSourceRules(rules []NATSourceRule) ([]string, error) {
	sorted := slices.Clone(rules)
	slices.SortFunc(sorted, func(a, b NATSourceRule) int { return a.Rule - b.Rule })
	var out []string
	for i, r := range sorted {
		if i > 0 && sorted[i-1].Rule == r.Rule {
			return nil, fmt.Errorf("nat source rule %d is configured twice", r.Rule)
		}
		line, err := r.nftRule()
		if err != nil {
			return nil, err
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- IOS grammar

// natSrcRule is the rule the "nat source rule N" block being parsed configures.
func (b *iosB) natSrcRule() *NATSourceRule {
	f := b.fw()
	i := slices.IndexFunc(f.NATSourceRules, func(r NATSourceRule) bool { return r.Rule == b.natRule })
	if i < 0 {
		f.NATSourceRules = append(f.NATSourceRules, NATSourceRule{Rule: b.natRule})
		i = len(f.NATSourceRules) - 1
	}
	return &f.NATSourceRules[i]
}

func natRuleSet(f func(r *NATSourceRule, t []string)) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error {
		f(b.natSrcRule(), t)
		return nil
	}
}

func addNATRuleGrammar(g map[string]*cliNode) {
	addr := func(set func(r *NATSourceRule, v string)) *cliNode {
		return kw("address", "IPv4 address or prefix; !PREFIX for every other address",
			param("WORD", "A.B.C.D, A.B.C.D/M or !A.B.C.D/M").set(natRuleSet(func(r *NATSourceRule, t []string) { set(r, t[2]) })))
	}
	port := func(set func(r *NATSourceRule, v string)) *cliNode {
		return kw("port", "Ports (with protocol tcp, udp or tcp_udp)",
			param("WORD", "80, 80,443, 1000-2000 or a service name such as https").set(natRuleSet(func(r *NATSourceRule, t []string) { set(r, t[2]) })))
	}
	proto := func(name, help string) *cliNode {
		return kw(name, help).set(natRuleSet(func(r *NATSourceRule, t []string) { r.Protocol = name }))
	}
	g[modeNATRule] = kw("", "",
		kw("description", "Rule description", param("LINE", "Text").set(natRuleSet(func(r *NATSourceRule, t []string) {
			r.Description = strings.Join(t[1:], " ")
		}))),
		kw("outbound-interface", "Translate what leaves through this interface (default: any)",
			kw("name", "Interface name (VyOS spelling)", interfaceParam("Interface name").set(natRuleSet(func(r *NATSourceRule, t []string) { r.OutboundInterface = t[2] }))),
			interfaceParam("Interface name").set(natRuleSet(func(r *NATSourceRule, t []string) { r.OutboundInterface = t[1] }))),
		kw("source", "Match the source",
			addr(func(r *NATSourceRule, v string) { r.Source = v }),
			port(func(r *NATSourceRule, v string) { r.SourcePort = v })),
		kw("destination", "Match the destination",
			addr(func(r *NATSourceRule, v string) { r.Destination = v }),
			port(func(r *NATSourceRule, v string) { r.DestinationPort = v })),
		kw("protocol", "Match the protocol",
			proto("all", "Every protocol (default)"), proto("tcp", "TCP"), proto("udp", "UDP"),
			proto("tcp_udp", "TCP and UDP"), proto("icmp", "ICMP"),
			param("<0-255>", "IP protocol number").set(natRuleSet(func(r *NATSourceRule, t []string) { r.Protocol = t[1] }))),
		kw("translation", "What the source becomes",
			kw("address", "The new source address",
				kw("masquerade", "The address of the interface the packet leaves through").set(natRuleSet(func(r *NATSourceRule, t []string) { r.Translation = "masquerade" })),
				param("WORD", "A.B.C.D or A.B.C.D-A.B.C.D").set(natRuleSet(func(r *NATSourceRule, t []string) { r.Translation = t[2] })))),
		kw("exclude", "Translate nothing that matches (later rules are not tried)").set(natRuleSet(func(r *NATSourceRule, t []string) { r.Exclude = true })),
		kw("disable", "Keep the rule but do not use it").set(natRuleSet(func(r *NATSourceRule, t []string) { r.Disable = true })),
	)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("nat", "VyOS-style NAT rules (IOS NAT is \"ip nat\")",
			kw("source", "Source NAT",
				kw("rule", "A numbered source NAT rule",
					param("<1-999999>", "Rule number: rules are tried in this order").enter(modeNATRule).set(func(b *iosB, t []string) error {
						b.natRule = atoi(t[3])
						b.natSrcRule()
						return nil
					})))))
}

// renderNATRules writes the "nat source rule" blocks in rule-number order.
func renderNATRules(f *FirewallConfig, w func(depth int, f string, a ...any), sep func()) {
	if f == nil || len(f.NATSourceRules) == 0 {
		return
	}
	sep()
	rules := slices.Clone(f.NATSourceRules)
	slices.SortFunc(rules, func(a, b NATSourceRule) int { return a.Rule - b.Rule })
	for _, r := range rules {
		w(0, "nat source rule %d", r.Rule)
		if r.Description != "" {
			w(1, "description %s", r.Description)
		}
		if r.OutboundInterface != "" {
			w(1, "outbound-interface %s", r.OutboundInterface)
		}
		if r.Protocol != "" {
			w(1, "protocol %s", r.Protocol)
		}
		if r.Source != "" {
			w(1, "source address %s", r.Source)
		}
		if r.SourcePort != "" {
			w(1, "source port %s", r.SourcePort)
		}
		if r.Destination != "" {
			w(1, "destination address %s", r.Destination)
		}
		if r.DestinationPort != "" {
			w(1, "destination port %s", r.DestinationPort)
		}
		if r.Translation != "" {
			w(1, "translation address %s", r.Translation)
		}
		if r.Exclude {
			w(1, "exclude")
		}
		if r.Disable {
			w(1, "disable")
		}
	}
}
