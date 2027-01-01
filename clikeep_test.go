package main

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Typing a line may replace another one: "mtu 1400" replaces "mtu 1500". Whether it does
// is decided by a rule about words in cfgSession.set, while a file has both lines and lets
// parseIOS decide. The two must agree: where a file with both lines keeps both settings,
// typing the second one may not silently drop the first.
//
// The pairs are taken from the grammar: a command and one it is the beginning of
// ("switchport port-security" and "... maximum 2"), and a command with two values
// ("ip forward-protocol udp 9" and "... 137").
func TestCLITypedLineKeepsTheOthers(t *testing.T) {
	type pair struct {
		c           sweepCmd
		first, then string
	}
	var pairs []pair
	cmds := sweepCommands()
	byMode := map[string][]sweepCmd{}
	for _, c := range cmds {
		byMode[c.mode] = append(byMode[c.mode], c)
	}
	full := os.Getenv("LAB_SWEEP") == "all"
	for _, c := range cmds {
		if c.node.mode != "" || !full && strings.Contains(c.mode, "nacl") { // entries of an access list: one command in 700 forms
			continue
		}
		if words := strings.Fields(c.line); len(words) > 1 {
			if other := otherValue(words[len(words)-1]); other != "" && !keywordAt(c, len(words)-1) {
				pairs = append(pairs, pair{c, c.line, strings.Join(append(slices.Clone(words[:len(words)-1]), other), " ")})
			}
		}
		n := 0
		for _, l := range byMode[c.mode] {
			if strings.HasPrefix(l.line, c.line+" ") && l.node.mode == "" && (n < 3 || full) {
				pairs = append(pairs, pair{c, l.line, c.line})
				n++
			}
		}
	}
	ran, refused := 0, 0
	rig := newModelRig(t, sweepBase)
	for _, p := range pairs {
		if !full && !sweepPick(p.c.name+p.then) {
			continue
		}
		block := append(slices.Clone(p.c.enter), p.first, p.then)
		file := renderFile(sweepBase, p.c.enter, p.first, p.then)
		one := renderFile(sweepBase, p.c.enter, p.first)
		if file == nil || one == nil {
			continue // not valid together, or not at all
		}
		ran++
		rig.out.Reset()
		s := &cfgSession{c: rig.c, tree: parseCfgTree(renderIOS(mustParse(t, sweepBase))), modes: []string{modeGlobal}}
		s.cur = renderCfgTree(s.tree)
		for _, l := range block {
			s.set(l)
		}
		typed, err := parseIOS(renderCfgTree(s.tree))
		if err != nil || strings.Contains(rig.out.String(), "% ") {
			refused++ // and the operator is told
			continue
		}
		have := strings.Split(renderIOS(typed), "\n")
		for _, l := range one {
			if slices.Contains(file, l) && !slices.Contains(have, l) {
				if why := keepKnown(p.c.mode, p.first, p.then); why != "" {
					continue
				}
				t.Errorf("%s: after %q, typing %q silently removes %q; a file with both lines has both", p.c.mode, p.first, p.then, strings.TrimSpace(l))
			}
		}
	}
	t.Logf("%d of %d pairs, %d refused", ran, len(pairs), refused)
	if refused > ran/4 {
		t.Errorf("%d of %d pairs were refused: the test does not test much", refused, ran)
	}
}

// keepKnown: pairs where the second line replaces the first on purpose, although a file may
// have both, because one line configures one thing.
func keepKnown(mode, first, then string) string {
	for _, k := range []struct{ mode, line, why string }{
		{"config", `^(ip|ipv6) route `, "one line per next hop: with other options it is the same route changed"},
		{"config", `^arp `, "one entry per address"},
		{"config", `^logging host .* vrf `, "one line per server; \"vrf\" is one of its options"},
		{"config", `^snmp-server group \S+ v3 \S+ context \S+ match prefix`, "one entry per group, level and context, as on IOS: the new line has all its options"},
		{"config", `^spanning-tree vlan \S+$`, "the default, of which a session keeps no line; in a file it turns spanning tree on"},
		{"config", `^ip ssh server`, "one SSH server: \"vrf\" is one of its options"},
		{"config-if", `^zone-member security`, "an interface is in one zone"},
		{"config-if", `^(ip address dhcp|ipv6 dhcp client pd) `, "the client with or without its option"},
		{"config-if", `^ipv6 ospf \d+ area `, "one area per interface, with or without its instance"},
		{"config-pmap-c", `^(pass|drop|reject) `, "one action per class, with or without its options"},
		{"config-router-ospf", `^area \S+ (stub|nssa) `, "one type per area, with or without its options"},
		{"config-rtr", `^area \S+ (stub|nssa) `, "one type per area, with or without its options"},
		{modeOSPFv3, `^area \S+ (stub|nssa) `, "one type per area, with or without its options"},
		{modeOSPFv3AF, `^area \S+ (stub|nssa) `, "one type per area, with or without its options"},
		{"BGP", `^(neighbor \S+ )?((fall-over )?bfd|local-as|maximum-prefix|default-originate|aigp) ?`, "one command per neighbor, with or without its options"},
		{"BGP", `^bgp rpki server tcp \S+ port `, "one line per cache: another port changes it"},
		{"config-vrf-wg", `^tcp adjust-mss `, "one value, or the automatic one"},
		{"config-fw", `^acceleration flowtable `, "with or without its option"},
	} {
		if k.mode == "BGP" && strings.HasPrefix(mode, "config-router-") && slices.Contains([]string{"bgp", "af", "af-vrf", "stmp", "ptmp"}, mode[len("config-router-"):]) {
			k.mode = mode
		}
		if k.mode == mode && regexp.MustCompile(k.line).MatchString(first) {
			return k.why
		}
	}
	return ""
}

// otherValue is a second value of the kind v is, "" when there is none to offer.
func otherValue(v string) string {
	for _, p := range [][2]string{{"X1", "X2"}, {"10.9.8.7", "10.9.8.77"}, {"10.9.8.0/24", "10.99.8.0/24"}, {"2001:db8:9::7", "2001:db8:9::77"},
		{"2001:db8:9::/64", "2001:db8:99::/64"}, {"65001:100", "65001:200"}, {"100", "101"}, {"00:11:22:33:44:55", "00:11:22:33:44:66"}} {
		if v == p[0] {
			return p[1]
		}
	}
	if n := atoi(v); n > 0 {
		return strconv.Itoa(n + 1)
	}
	return ""
}

// renderFile is what the router shows after starting on base and lines in a block; nil when
// that is no valid configuration.
func renderFile(base string, enter []string, lines ...string) []string {
	var b strings.Builder
	b.WriteString(base)
	for i, l := range append(slices.Clone(enter), lines...) {
		b.WriteString(strings.Repeat(" ", min(i, len(enter))) + l + "\n")
	}
	c, err := parseIOS(b.String())
	if err != nil {
		return nil
	}
	return strings.Split(renderIOS(c), "\n")
}
