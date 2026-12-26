package main

import (
	"fmt"
	"hash/fnv"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The grammar sweep: every configuration command the grammar has is typed through the
// CLI once, with sample values, on a router that has something for it to refer to
// (sweepBase). For each command:
//
//   - a refused command changes nothing;
//   - an accepted command shows: the running configuration or a unit changes
//     ("accepted and then not there" is the failure this is after);
//   - a router restarted on the resulting configuration equals the running one;
//   - "no COMMAND" is accepted and gives back the router from before.
//
// What deviates is a finding. Findings that are understood and intended are listed in
// sweepKnown with the reason; anything else fails the test, and so does a known finding
// that no longer occurs (delete it).
//
// The regular suite sweeps one command in sweepStride; `LAB_SWEEP=all go test -run
// TestSweepGrammar .` (bash lab/test.sh config) sweeps all of them.
const sweepStride = 10

const sweepBase = `router-id 1.1.1.1
ip routing
ipv6 unicast-routing
vrf definition X1
 rd 65001:999
!
interface eth1
 ip address 10.9.8.1 255.255.255.0
 ipv6 address 2001:db8:9::1/64
!
ip prefix-list X1 seq 5 permit 10.0.0.0/8
ipv6 prefix-list X1 seq 5 permit 2001:db8::/32
bgp community-list standard X1 seq 5 permit 65001:1
!
route-map X1 permit 10
!
router bgp 65001
 neighbor PG1 peer-group
 neighbor 10.9.8.7 remote-as 65002
 neighbor 2001:db8:9::7 remote-as 65002
!
bfd
 profile X1
!
`

// sampleParam is a value the placeholder accepts.
func sampleParam(n *cliNode) string {
	help := strings.ToLower(n.help)
	switch n.word {
	case "PERCENT":
		return "10.00"
	case "RATE[k|m|g]":
		return "10m"
	case "IFNAME":
		return "eth1"
	case "A.B.C.D":
		switch {
		case strings.Contains(help, "wildcard"):
			return "0.0.0.255"
		case strings.Contains(help, "mask"):
			return "255.255.255.0"
		case strings.Contains(help, "network") || strings.Contains(help, "prefix") || strings.Contains(help, "subnet"):
			return "10.9.8.0"
		}
		return "10.9.8.7"
	case "A.B.C.D/M":
		return "10.9.8.0/24"
	case "X:X::X":
		if strings.Contains(help, "link-local") {
			return "fe80::7"
		}
		return "2001:db8:9::7"
	case "X:X::X/M":
		return "2001:db8:9::/64"
	case "PEER-GROUP":
		return "PG1"
	case "H.H.H":
		return "00:11:22:33:44:55"
	case "ASN:NN", "RD":
		return "65001:100"
	case "LINE":
		return "sweep text"
	}
	if strings.Contains(help, "process id") {
		return "1" // one OSPF process, shown as 1 whatever number was typed
	}
	if lo, hi, ok := signedRange(n.word); ok {
		return strconv.FormatInt(lo+(hi-lo)/3, 10)
	}
	if strings.HasPrefix(n.word, "<") && strings.HasSuffix(n.word, ">") {
		lo, hi, ok := strings.Cut(n.word[1:len(n.word)-1], "-")
		l, e1 := strconv.ParseUint(lo, 10, 64)
		h, e2 := strconv.ParseUint(hi, 10, 64)
		if ok && e1 == nil && e2 == nil {
			return strconv.FormatUint(l+(h-l)/3, 10)
		}
	}
	for _, v := range []string{"X1", "10.9.8.7", "10.9.8.0/24", "2001:db8:9::7", "65001:100", "100", "eth1"} {
		if paramValid(n.word, v) {
			return v
		}
	}
	return "X1"
}

type sweepCmd struct {
	mode  string
	name  string   // "mode: words", placeholders as written in the grammar
	enter []string // lines that enter the mode
	line  string   // the command with sample values
	node  *cliNode
}

// sweepCommands lists every command of the grammar with the lines that lead to it.
func sweepCommands() []sweepCmd {
	g := iosGrammar()
	type found struct {
		line, name string
		node       *cliNode
	}
	// every command node of a mode, by the shortest sequence of words
	commands := func(mode string) []found {
		var out []found
		seen := map[*cliNode]bool{g[mode]: true}
		type item struct {
			n          *cliNode
			line, name string
		}
		queue := []item{{g[mode], "", ""}}
		for len(queue) > 0 {
			it := queue[0]
			queue = queue[1:]
			for _, c := range it.n.children {
				if seen[c] {
					continue
				}
				seen[c] = true
				word := c.word
				if c.param {
					word = sampleParam(c)
				}
				if mode == modeGlobal && it.line == "interface" {
					word = "eth1" // a name the router takes for an interface
				}
				next := item{c, strings.TrimSpace(it.line + " " + word), strings.TrimSpace(it.name + " " + c.word)}
				if c.apply != nil {
					out = append(out, found{next.line, next.name, c})
				}
				if !(c.param && c.word == "LINE") {
					queue = append(queue, next)
				}
			}
		}
		return out
	}
	enter := map[string][]string{modeGlobal: nil}
	order := []string{modeGlobal}
	var all []sweepCmd
	for i := 0; i < len(order); i++ {
		mode := order[i]
		for _, f := range commands(mode) {
			all = append(all, sweepCmd{mode: mode, name: mode + ": " + f.name, enter: enter[mode], line: f.line, node: f.node})
			if m := f.node.mode; m != "" && g[m] != nil {
				if _, known := enter[m]; !known {
					enter[m] = append(append([]string{}, enter[mode]...), f.line)
					order = append(order, m)
				}
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].name < all[j].name })
	return all
}

func sweepPick(name string) bool {
	if os.Getenv("LAB_SWEEP") == "all" {
		return true
	}
	h := fnv.New32a()
	h.Write([]byte(name))
	return h.Sum32()%sweepStride == 0
}

// sweepOne types one command and reports what deviates ("" when nothing does).
func sweepOne(t *testing.T, g *modelRig, before routerState, c sweepCmd) (finding string, dirty bool) {
	defer func() {
		if r := recover(); r != nil {
			finding, dirty = fmt.Sprintf("PANIC %v", r), true
		}
	}()
	out := g.session(t, append(append([]string{}, c.enter...), c.line, "end")...)
	after := g.state()
	if bad := refusals(out); len(bad) > 0 {
		if d := before.diff(after); d != "" {
			return "REFUSED-BUT-CHANGED " + firstLine(d), true
		}
		return "", false
	}
	if before.diff(after) == "" {
		if c.node.mode != "" {
			return "", false // an empty block that is not valid on its own is held until it is filled
		}
		return "ACCEPTED-INVISIBLE", false
	}
	fresh, err := tryFresh(renderIOS(g.r.config()), portsOf(sweepBase)...)
	if err != nil {
		return "DOES-NOT-LOAD " + err.Error(), true
	}
	if d := after.diff(fresh); d != "" {
		return "RESTART-DIFFERS " + firstLine(d), true
	}
	out = g.session(t, append(append([]string{}, c.enter...), negated(c.line), "end")...)
	if bad := refusals(out); len(bad) > 0 {
		if last := len(c.enter) - 1; last >= 0 && strings.HasPrefix(bad[0], "% Configuration rejected") {
			// the block needs the line (a pool its range): refused with the reason, and
			// the block as a whole can be removed
			block := c.enter[last]
			out = g.session(t, append(append([]string{}, c.enter[:last]...), "no "+block, "end")...)
			if len(refusals(out)) == 0 && !strings.Contains(g.state().running, block+"\n") {
				return "", true
			}
		}
		return "NO-REFUSED " + bad[0], true
	}
	if d := before.unordered().diff(g.state().unordered()); d != "" {
		return "NO-LEAVES " + firstLine(d), true
	}
	return "", false
}

func firstLine(d string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(d), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasSuffix(l, ":") {
			out = append(out, l)
		}
		if len(out) == 2 {
			break
		}
	}
	return strings.Join(out, " / ")
}

func TestSweepGrammar(t *testing.T) {
	cmds := sweepCommands()
	if len(cmds) < 1500 {
		t.Fatalf("only %d commands found in the grammar", len(cmds))
	}
	full := os.Getenv("LAB_SWEEP") == "all"
	// each mode starts from the router that has entered it and left again: the block
	// the entry created is not what the command under test did
	reset := func(c sweepCmd) (*modelRig, routerState) {
		g := newModelRig(t, sweepBase)
		if len(c.enter) > 0 {
			g.session(t, append(append([]string{}, c.enter...), "end")...)
		}
		return g, g.state()
	}
	var g *modelRig
	var base routerState
	mode := "none"
	found := map[string]string{}
	ran, accepted := 0, 0
	for _, c := range cmds {
		if !sweepPick(c.name) {
			continue
		}
		if c.mode != mode {
			mode = c.mode
			g, base = reset(c)
		}
		ran++
		f, dirty := sweepOne(t, g, base, c)
		if f != "" {
			found[c.name] = f
		}
		if dirty || base.diff(g.state()) != "" {
			g, base = reset(c)
		}
	}
	used := make([]int, len(sweepKnown))
	known := 0
next:
	for name, f := range found {
		kind, detail, _ := strings.Cut(f, " ")
		subject := strings.TrimSuffix(kind+" "+name+": "+detail, ": ")
		for i, k := range sweepKnown {
			if regexp.MustCompile(k.match).MatchString(subject) {
				used[i]++
				known++
				continue next
			}
		}
		t.Errorf("%s\n    typed: %s\n    %s", name, lineOf(cmds, name), f)
	}
	for i, k := range sweepKnown {
		if used[i] == 0 && full {
			t.Errorf("sweepKnown rule %q matches nothing any more: delete it", k.match)
		}
	}
	for _, f := range found {
		if !strings.HasPrefix(f, "ACCEPTED-INVISIBLE") {
			accepted++
		}
	}
	t.Logf("%d of %d commands swept, %d findings (%d known)", ran, len(cmds), len(found), known)
	if os.Getenv("LAB_SWEEP_DUMP") != "" { // to seed sweepKnown after a review
		var lines []string
		for name, f := range found {
			lines = append(lines, fmt.Sprintf("\t%q: %q, // typed: %s", name, f, lineOf(cmds, name)))
		}
		sort.Strings(lines)
		os.WriteFile(os.Getenv("LAB_SWEEP_DUMP"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	}
}

func lineOf(cmds []sweepCmd, name string) string {
	for _, c := range cmds {
		if c.name == name {
			return strings.Join(append(append([]string{}, c.enter...), c.line), " / ")
		}
	}
	return ""
}

// sweepKnown: findings that are understood. A rule matches "kind name: detail" of a
// finding; why says why the deviation is accepted. A rule that matches nothing in a
// full sweep is stale and fails the test.
//
// Two of the classes are behaviour an operator can trip over, and are listed in
// docs/operations.md as open questions rather than as defects: a parameter of a feature
// turns the feature on, and a setting of a service that is off is accepted and dropped.
var sweepKnown = []struct{ match, why string }{
	// the sample replaces a value the base configuration needs, so "no" cannot go back
	{`^NO-LEAVES config-if: (ip address|vrf forwarding)`, "replaces the address of the base configuration"},
	{`^NO-LEAVES config-vrf: rd RD`, "replaces the rd of the base configuration"},
	{`^NO-REFUSED config: router-id`, "a router needs a router-id"},
	{`^NO-REFUSED config-(router-ospf|rtr): router-id`, "one router-id for all protocols: sets the global one, removed there"},
	{`^NO-REFUSED config-if: ip ospf (authentication-key|message-digest-key)`, "the sample key is refused when its absence makes the rest invalid"},
	// a parameter turns its feature on (open question, docs/operations.md)
	{`^NO-LEAVES config-if: (ip|ipv6) ospf `, "an OSPF interface parameter puts the interface in area 0 and starts the process"},
	{`^NO-LEAVES config-if-(isis|ospf)-affinity: name`, "the same for the affinities of flexible algorithms"},
	{`^NO-LEAVES config-if: ospfv3 .* area `, "enabling OSPFv3 creates the process and the address family, which stay, as on IOS"},
	{`^NO-LEAVES config-(router-ospf|rtr|router-ospfv3|router-ospfv3-af): area \S+ (nssa|stub) `, "removing an option of a stub area or NSSA keeps the area type, as on IOS"},
	{`^NO-LEAVES config-(router-ospf|rtr|router-ospfv3-af): area \S+ virtual-link A.B.C.D (authentication null|\S+-(interval|delay))[ :]`, "removing an option of a virtual link keeps the link, as on IOS"},
	{`^ACCEPTED-INVISIBLE config-(router-ospf|rtr|router-ospfv3-af): discard-route external`, "the default"},
	{`^NO-LEAVES config-rtr: passive-interface`, "passive-interface creates the interface in area 0"},
	{`^NO-LEAVES config-if: (isis |ip router isis)`, "an IS-IS interface parameter enables IS-IS on the interface and the process"},
	{`^NO-LEAVES config-if: ip (pim|igmp) `, "a PIM or IGMP parameter enables PIM on the interface and multicast routing"},
	{`^NO-LEAVES config-if: ipv6 pim( |:|$)`, "ipv6 multicast-routing turns PIM on everywhere: \"no ipv6 pim\" is the setting that takes an interface out"},
	{`^NO-LEAVES config-if: ipv6 nd `, "an RA parameter turns router advertisements on"},
	{`^NO-LEAVES config: ip (pim|msdp|mroute|igmp) `, "a PIM, MSDP or IGMP parameter turns multicast routing on"},
	{`^NO-LEAVES config: lldp `, "an LLDP timer turns LLDP on"},
	{`^NO-LEAVES config: spanning-tree `, "a spanning-tree parameter turns RSTP on"},
	{`^NO-LEAVES config-wg-mesh: direct-peering `, "a direct-peering parameter turns direct peering on"},
	// accepted, and the router is as before
	{`^ACCEPTED-INVISIBLE config-if: (negotiation auto|speed auto|duplex auto|mpls ldp igp sync|switchport port-security violation shutdown)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-pw-class: (encapsulation mpls|protocol l2tpv3)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config: (ip igmp snooping|ipv6 pim (vrf \S+ )?rp embedded)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-if: authentication (port-control force-authorized|control-direction both|host-mode single-host|violation shutdown)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-ca-trustpoint|^ACCEPTED-INVISIBLE [a-z-]+: (enrollment terminal|rsakeypair)`, "the default; the sample key pair has the trustpoint's name"},
	{`^ACCEPTED-INVISIBLE config-if: switchport trunk allowed vlan (add|remove|except)`, "changes a list that the sample port does not have"},
	{`^ACCEPTED-INVISIBLE config: (ip|ipv6) access-list resequence`, "an action, not a setting"},
	{`^ACCEPTED-INVISIBLE config-if: ipv6 address autoconfig`, "says nothing on a port that is not the WAN; older configurations have it, so it is not refused"},
	{`^NO-REFUSED config-if: (ip ospf authentication null|(ip|ipv6) ospf network broadcast)`, "the default, not shown, so nothing to remove"},
	{`^NO-REFUSED config-if: vrrp \S+ ip`, "shown as the block of the group; \"no vrrp N\" removes it"},
	{`^NO-REFUSED config-line: `, "the sample line vty 5 is shown as line vty 0 4: the VTY lines share their settings"},
	{`^NO-LEAVES config-if: zone-member security`, "creates the zone it names"},
	{`^NO-LEAVES config-router-(babel|ospf(v3|v3-af)?|rip[a-z-]*|eigrp[a-z-]*): passive-interface|^NO-LEAVES config-rtr-eigrp: passive-interface`, "\"no passive-interface\" is a setting of its own"},
	{`^NO-LEAVES config-(router-ospf|rtr|router-ospfv3|router-ospfv3-af): log-adjacency-changes`, "\"no log-adjacency-changes\" is a setting of its own"},
	{`^NO-LEAVES config: ip ssh server vrf`, "bug: it replaces \"ip ssh server\" (area of branch svc-vrf)"},
	{`^ACCEPTED-INVISIBLE config-vrf-wg: `, "the default of an overlay that the entry created"},
	{`^ACCEPTED-INVISIBLE config(-router-isis)?: (fib-install|mpls ip propagate-ttl|service interface-naming linux|is-type level-2-only|metric-style wide)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: (bfd|ip routing|ipv6 unicast-routing|interface WORD)$`, "what the base configuration has"},
	{`^ACCEPTED-INVISIBLE config-ip-sla[a-zA-Z-]*: history (filter none|lives-kept <0-2>)`, "the default (the sample is 0)"},
	{`^ACCEPTED-INVISIBLE config-router-ospf: (ospf abr-type cisco|compatible rfc1583)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: ip dhcp relay information check`, "the default"},
	{`^ACCEPTED-INVISIBLE config: ip nat settings support mapping outside`, "the default"},
	{`^ACCEPTED-INVISIBLE config-if: lldp (transmit|receive)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(if|rtr-rip|router-rip(-af)?): (ip split-horizon$|split-horizon|validate-update-source)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(if: ip(v6)?|router-eigrp-af-if:) (split-horizon|next-hop-self)( eigrp|$)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: (api listen|dataplane vpp)`, "takes effect at the next restart, which the unit model does not run"},
	// a setting of a service that is off (open question, docs/operations.md)
	{`^ACCEPTED-INVISIBLE config: (snmp-server inform|ntp update-clock)`, "says nothing without a community, or a server"},
	{`^ACCEPTED-INVISIBLE config: ip ssh `, "documented: without \"ip ssh server\" the SSH lines do nothing"},
}
