package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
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
// TestSweepGrammar .` (bash lab/test.sh sweep) sweeps all of them, in parallel processes.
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
 address-family ipv4 vrf X1
  neighbor PG1 peer-group
  neighbor 10.9.8.7 remote-as 65002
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
	if n.word == "WORD" && (strings.HasPrefix(help, "vlan ids") || strings.HasPrefix(help, "bridge group numbers")) {
		return "10"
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
				if mode == modeGlobal && it.line == "router bgp" {
					word = "65001" // that of sweepBase: another one is refused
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

// sweepRun sweeps the commands that take picks, by their place in the list.
func sweepRun(t *testing.T, cmds []sweepCmd, take func(i int) bool) (found map[string]string, ran int) {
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
	found = map[string]string{}
	for i, c := range cmds {
		if !take(i) {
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
	return found, ran
}

// sweepResult is what one part of a parallel sweep found.
type sweepResult struct {
	Found map[string]string
	Ran   int
}

// sweepParts sweeps every command in jobs processes: the routers of one process share
// package state, so they cannot run side by side in it. Each process is this test binary
// with LAB_SWEEP_PART, and writes its result to a file.
func sweepParts(t *testing.T, jobs int) (map[string]string, int) {
	dir, found, ran := t.TempDir(), map[string]string{}, 0
	outs, errs := make([][]byte, jobs), make([]error, jobs)
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := exec.Command(os.Args[0], "-test.run=^TestSweepGrammar$", "-test.timeout=60m")
			c.Env = append(os.Environ(), fmt.Sprintf("LAB_SWEEP_PART=%d/%d", i, jobs), "LAB_SWEEP_OUT="+filepath.Join(dir, strconv.Itoa(i)))
			outs[i], errs[i] = c.CombinedOutput()
		}()
	}
	wg.Wait()
	for i := range jobs {
		var r sweepResult
		b, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		if err != nil || errs[i] != nil {
			t.Errorf("part %d of %d failed: %v %v\n%s", i, jobs, errs[i], err, outs[i][max(0, len(outs[i])-4000):])
		}
		maps.Copy(found, r.Found)
		ran += r.Ran
	}
	return found, ran
}

func TestSweepGrammar(t *testing.T) {
	cmds := sweepCommands()
	if len(cmds) < 1500 {
		t.Fatalf("only %d commands found in the grammar", len(cmds))
	}
	if p := os.Getenv("LAB_SWEEP_PART"); p != "" { // a process of sweepParts
		var i, n int
		if _, err := fmt.Sscanf(p, "%d/%d", &i, &n); err != nil {
			t.Fatal(err)
		}
		var r sweepResult
		r.Found, r.Ran = sweepRun(t, cmds, func(k int) bool { return k%n == i })
		b, _ := json.Marshal(r)
		if err := os.WriteFile(os.Getenv("LAB_SWEEP_OUT"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	full := os.Getenv("LAB_SWEEP") == "all"
	var found map[string]string
	var ran int
	if full {
		found, ran = sweepParts(t, max(1, envInt("LAB_SWEEP_JOBS", min(6, runtime.NumCPU()))))
		if ran != len(cmds) {
			t.Errorf("%d of %d commands swept", ran, len(cmds))
		}
	} else {
		found, ran = sweepRun(t, cmds, func(i int) bool { return sweepPick(cmds[i].name) })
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
	{`^ACCEPTED-INVISIBLE config-wg-mesh: nat-traversal$`, "the default"},
	{`^NO-LEAVES config-wg-mesh: direct-peering `, "a direct-peering parameter turns direct peering on"},
	// accepted, and the router is as before
	{`^ACCEPTED-INVISIBLE config-if: (negotiation auto|speed auto|duplex auto|mpls ldp igp sync|switchport port-security violation shutdown)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-pw-class: (encapsulation mpls|protocol l2tpv3)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-vpdn: l2tp tunnel authentication$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(isis|ospf|ospfv3)-flex-algo: metric-type (igp|igp-metric)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(router-(ospf|isis|ospfv3|ospfv3-af)|rtr): segment-routing prefix-sid-map receive$`, "the default"},
	{`^NO-LEAVES crypto-map-fail-close: activate`, "no activate is a setting of its own: traffic passes in clear without a key"},
	{`^NO-LEAVES config-macro: LINE`, "the lines of a macro are text, also one that begins with no; macro name NAME enters all of them again"},
	{`^ACCEPTED-INVISIBLE config: (ip igmp snooping|ipv6 pim (vrf \S+ )?rp embedded)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-if: authentication (port-control force-authorized|control-direction both|host-mode single-host|violation shutdown)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-ca-trustpoint|^ACCEPTED-INVISIBLE [a-z-]+: (enrollment terminal|rsakeypair)`, "the default; the sample key pair has the trustpoint's name"},
	{`^ACCEPTED-INVISIBLE config-if: ipv6 address autoconfig`, "says nothing on a port that is not the WAN; older configurations have it, so it is not refused"},
	{`^NO-REFUSED config-if: (ip ospf authentication null|(ip|ipv6) ospf network broadcast)`, "the default, not shown, so nothing to remove"},
	{`^NO-REFUSED config-if: vrrp \S+ ip`, "shown as the block of the group; \"no vrrp N\" removes it"},
	{`^NO-REFUSED config-line: `, "the sample line vty 5 is shown as line vty 0 4: the VTY lines share their settings"},
	{`^NO-LEAVES config-if: zone-member security`, "creates the zone it names"},
	{`^NO-LEAVES config-router-(babel|ospf(v3|v3-af)?|rip[a-z-]*|eigrp[a-z-]*): passive-interface|^NO-LEAVES config-rtr-eigrp: passive-interface`, "\"no passive-interface\" is a setting of its own"},
	{`^NO-LEAVES config-(router-ospf|rtr|router-ospfv3|router-ospfv3-af): log-adjacency-changes`, "\"no log-adjacency-changes\" is a setting of its own"},
	// BGP
	{`^NO-REFUSED config-router-bgp: bgp router-id`, "one router-id for all protocols: sets the global one, removed there"},
	{`^NO-LEAVES config-router-bgp: neighbor (A.B.C.D|PEER-GROUP) remote-as `, "a neighbor or group without its remote-as loses it all, as on IOS; it is one of the base configuration"},
	{`^NO-LEAVES config-router-bgp: neighbor PEER-GROUP interface `, "the sample turns the base configuration's group into an interface neighbor"},
	{`^NO-LEAVES config-router-bgp: bgp graceful-restart \S+-time`, "a timer turns graceful restart on"},
	{`^ACCEPTED-INVISIBLE config-router-(bgp|af|af-vrf|ptmp): (neighbor \S+ )?send-community`, "the default"},
	{`^ACCEPTED-INVISIBLE config-router-af: neighbor A.B.C.D activate$`, "the default in IPv4 unicast"},
	{`^ACCEPTED-INVISIBLE config-router-af-vrf: neighbor (A.B.C.D activate|PEER-GROUP peer-group)$`, "the default, or in the base configuration"},
	{`^REFUSED-BUT-CHANGED config-router-af-vrf: neighbor A.B.C.D peer-group WORD`, "a warning, no refusal: the sample group is not defined, and the neighbor runs with its own settings"},
	{`^ACCEPTED-INVISIBLE config-router-bgp: (bgp (default (ipv4-unicast|route-target filter)|fast-external-fallover)|neighbor PEER-GROUP peer-group)$`, "the default, or in the base configuration"},
	{`^ACCEPTED-INVISIBLE config-router-(bgp|af-vrf): bgp listen limit`, "says nothing without a listen range"},
	{`^NO-LEAVES config: ip ssh server vrf`, "bug: it replaces \"ip ssh server\" (area of branch svc-vrf)"},
	{`^ACCEPTED-INVISIBLE config-vrf-wg: `, "the default of an overlay that the entry created"},
	{`^ACCEPTED-INVISIBLE config(-router-isis)?: (fib-install|mpls ip propagate-ttl|service interface-naming linux|is-type level-2-only|metric-style wide)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: (bfd|ip routing|ipv6 unicast-routing|interface WORD)$`, "what the base configuration has"},
	{`^ACCEPTED-INVISIBLE config-ip-sla[a-zA-Z0-9-]*: history (filter none|lives-kept <0-2>)`, "the default (the sample is 0)"},
	{`^ACCEPTED-INVISIBLE config-router-ospf: (ospf abr-type cisco|compatible rfc1583)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: ip dhcp relay information check`, "the default"},
	{`^ACCEPTED-INVISIBLE config: ip nat settings support mapping outside`, "the default"},
	{`^ACCEPTED-INVISIBLE config-if: lldp (transmit|receive)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-if: ethernet oam (link-monitor (on|\S+ threshold high none)|mode active)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-vpc-domain: (auto-recovery|graceful consistency-check)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config: l2vpn xdp-mode auto$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(if|rtr-rip|router-rip(-af)?): (ip split-horizon$|split-horizon|validate-update-source)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(if: ip(v6)?|router-eigrp-af-if:) (split-horizon|next-hop-self)( eigrp|$)`, "the default"},
	{`^ACCEPTED-INVISIBLE config: (api listen|dataplane vpp)`, "takes effect at the next restart, which the unit model does not run"},
	{`^ACCEPTED-INVISIBLE config-mon-erspan-(src|dst): shutdown`, "the default: \"no shutdown\" starts the session"},
	{`^ACCEPTED-INVISIBLE config: (cdp advertise-v2|ip dhcp snooping verify mac-address|crypto ikev2 fragmentation|fhrp version vrrp v3)$`, "the default"},
	{`^ACCEPTED-INVISIBLE config: spanning-tree vlan WORD$`, "the default: takes \"no spanning-tree vlan\" back"},
	{`^ACCEPTED-INVISIBLE config-router-lisp: locator-table default`, "the default"},
	{`^ACCEPTED-INVISIBLE config-srte-sl: topology-check$`, "the default"},
	{`^ACCEPTED-INVISIBLE config-ptp-port: delay-mechanism e2e$`, "the default"},
	{`^NO-LEAVES config-if: babel split-horizon`, "\"no babel split-horizon\" is a setting of its own: without a line the kind of link decides"},
	{`^ACCEPTED-INVISIBLE config-if: (macsec access-control must-secure|standby version <1-2>)`, "the default (the sample is version 1)"},
	{`^ACCEPTED-INVISIBLE config-mka-policy: (confidentiality-offset <0-0>|macsec-cipher-suite gcm-aes-128)`, "the default"},
	{`^ACCEPTED-INVISIBLE config-(dhcp-guard: device-role client|nd-raguard: device-role host)`, "the default"},
	{`^ACCEPTED-INVISIBLE (config-server-tacacs: login-type ascii|config-red: config sync source vrrp-master|cfg-call-home-profile: active|cfg-crypto-trans: mode tunnel|config-pw-class: status|config-bdomain: mac withdrawal)`, "the default"},
	// the word and its "no" are two settings beside a default; "default COMMAND" goes back to it
	{`^NO-LEAVES config-(pw-class|vfi): control-word`, "\"no control-word\" (never use it) is a setting of its own"},
	{`^NO-LEAVES config-if: cdp enable`, "\"no cdp enable\" is a setting of its own"},
	{`^NO-LEAVES config-if: standby ip A.B.C.D secondary`, "a secondary address starts the group, whose first address is then learned: \"standby 0 ip\""},
	// a setting of a service that is off (open question, docs/operations.md)
	{`^ACCEPTED-INVISIBLE config: (snmp-server inform|ntp update-clock)`, "says nothing without a community, or a server"},
	{`^ACCEPTED-INVISIBLE config: ip ssh `, "documented: without \"ip ssh server\" the SSH lines do nothing"},
}

// TestSweepDefaultsTakeBack: a line that is accepted and not shown because it is the
// default (sweepKnown) must still do something: take back the other value.
func TestSweepDefaultsTakeBack(t *testing.T) {
	for _, c := range []struct{ enter, other, def string }{
		{"monitor session 22 type erspan-source", "no shutdown", "shutdown"},
		{"monitor session 22 type erspan-destination", "no shutdown", "shutdown"},
		{"", "no cdp advertise-v2", "cdp advertise-v2"},
		{"", "no ip dhcp snooping verify mac-address", "ip dhcp snooping verify mac-address"},
		{"", "crypto ikev2 fragmentation mtu 1300", "crypto ikev2 fragmentation"},
		{"", "no crypto ikev2 fragmentation", "crypto ikev2 fragmentation"},
		{"", "fhrp version vrrp v2", "fhrp version vrrp v3"},
		{"interface eth1", "macsec access-control should-secure", "macsec access-control must-secure"},
		{"interface eth1", "standby version 2", "standby version 1"},
		{"router lisp", "locator-table vrf X1", "locator-table default"},
		{"", "no spanning-tree vlan 10", "spanning-tree vlan 10"},
		{"mka policy X1", "macsec-cipher-suite gcm-aes-256", "macsec-cipher-suite gcm-aes-128"},
		{"ipv6 dhcp guard policy X1", "device-role server", "device-role client"},
		{"ipv6 nd raguard policy X1", "device-role router", "device-role host"},
		{"tacacs server X1", "login-type pap", "login-type ascii"},
		{"redundancy", "config sync source local", "config sync source vrrp-master"},
		{"call-home / profile X1", "no active", "active"},
		{"crypto ipsec transform-set X1 esp-gcm", "mode transport", "mode tunnel"},
		{"pseudowire-class X1", "no status", "status"},
		{"bridge-domain 5462", "no mac withdrawal", "mac withdrawal"},
	} {
		g := newModelRig(t, sweepBase)
		var enter []string
		if c.enter != "" {
			enter = strings.Split(c.enter, " / ")
		}
		enterLines := func(lines ...string) string {
			if bad := refusals(g.session(t, append(append([]string{}, enter...), append(lines, "end")...)...)); len(bad) > 0 {
				t.Errorf("%s / %v: %s", c.enter, lines, bad[0])
			}
			return g.state().running
		}
		other := enterLines(c.other)
		if !strings.Contains(other, c.other+"\n") {
			t.Errorf("%s: %q is not shown", c.enter, c.other)
		}
		if got := enterLines(c.def); strings.Contains(got, c.other+"\n") {
			t.Errorf("%s: %q does not take %q back", c.enter, c.def, c.other)
		}
		if got := enterLines(c.def, c.other, c.def); strings.Contains(got, c.other+"\n") {
			t.Errorf("%s: %q, %q, %q in one session is not the last one", c.enter, c.def, c.other, c.def)
		}
		if got := enterLines(c.other, c.def, c.other); got != other {
			t.Errorf("%s: %q, %q, %q in one session is not the last one", c.enter, c.other, c.def, c.other)
		}
	}
}

// TestSweepFixes: what the full sweep found that an operator would have lost.
func TestSweepFixes(t *testing.T) {
	for _, c := range []struct {
		name  string
		lines []string // typed in one session
		has   []string
		not   []string
	}{
		{"options stay beside the word", []string{"interface eth1", "macsec access-control should-secure", "macsec replay-protection window-size 64", "macsec",
			"ipv6 pim dr-priority 7", "ipv6 pim hello-interval 20", "ipv6 pim bsr border", "ipv6 pim"},
			[]string{"macsec access-control should-secure", "macsec replay-protection window-size 64", " macsec\n", "ipv6 pim dr-priority 7", "ipv6 pim hello-interval 20", "ipv6 pim bsr border"}, nil},
		{"no ipv6 pim is taken back", []string{"interface eth1", "ipv6 pim dr-priority 7", "no ipv6 pim", "ipv6 pim"}, nil, []string{"no ipv6 pim"}},
		{"multicast routing in a VRF", []string{"ip multicast-routing vrf X1 distributed", "ip multicast-routing", "no ip multicast-routing"},
			[]string{"ip multicast-routing vrf X1\n"}, []string{"ip multicast-routing\n"}},
		{"IPv6 multicast routing in a VRF", []string{"ipv6 multicast-routing vrf X1", "ipv6 multicast-routing", "no ipv6 multicast-routing"},
			[]string{"ipv6 multicast-routing vrf X1\n"}, []string{"ipv6 multicast-routing\n"}},
		{"route-target both", []string{"l2vpn evpn instance 5 vlan-based", "route-target import 65001:9", "route-target both 65001:100", "no route-target both 65001:100"},
			[]string{"route-target import 65001:9"}, []string{"65001:100"}},
		{"graceful restart after its timers", []string{"router bgp 65001", "bgp graceful-restart restart-time 90", "bgp graceful-restart stalepath-time 300", "bgp graceful-restart"},
			[]string{" bgp graceful-restart\n", "bgp graceful-restart restart-time 90", "bgp graceful-restart stalepath-time 300"}, nil},
		{"no graceful restart", []string{"router bgp 65001", "bgp graceful-restart restart-time 90", "bgp graceful-restart", "no bgp graceful-restart"},
			nil, []string{"bgp graceful-restart"}},
		{"every errdisable cause", []string{"errdisable recovery cause all", "errdisable recovery interval 60", "no errdisable recovery cause all"},
			[]string{"errdisable recovery interval 60"}, []string{"recovery cause"}},
		{"EVPN instance", []string{"l2vpn evpn instance 5 vlan-based", "exit", "no l2vpn evpn instance 5 vlan-based"}, nil, []string{"l2vpn evpn"}},
		{"EVPN settings stay", []string{"l2vpn evpn", "router-id 192.0.2.1", "exit", "l2vpn evpn instance 5 vlan-based", "exit", "no l2vpn evpn instance 5 vlan-based"},
			[]string{"l2vpn evpn\n router-id 192.0.2.1"}, []string{"instance"}},
		{"a tunnel's settings before the tunnel", []string{"interface Tunnel7", "ip address 192.0.2.1 255.255.255.252", "ip nat outside", "exit",
			"interface Tunnel7", "tunnel source 10.9.8.1", "tunnel destination 10.9.8.7"},
			[]string{" ip address 192.0.2.1 255.255.255.252\n", " ip nat outside\n", "tunnel destination 10.9.8.7"}, nil},
		{"MAP rule line by line", []string{"nat64 map-t domain 1", "forwarding-mapping-rule 1", "ipv6-prefix 2001:db8:200::/48", "ipv4-prefix 198.51.100.7/32",
			"port-parameters share-ratio 16 start-port 1024", "ea-bits 0", "psid 5"}, []string{"ea-bits 0\n  psid 5"}, nil},
		{"a bridge domain's gateway", []string{"interface BDI10", "ip address 192.0.2.1 255.255.255.0", "fabric forwarding mode anycast-gateway"},
			[]string{"fabric forwarding mode anycast-gateway"}, nil},
	} {
		g := newModelRig(t, sweepBase, "eth1", "l2bd10")
		out := g.session(t, append(append([]string{}, c.lines...), "end")...)
		if bad := refusals(out); len(bad) > 0 {
			t.Errorf("%s: %s", c.name, bad[0])
		}
		got := g.state().running
		for _, l := range c.has {
			if !strings.Contains(got, l) {
				t.Errorf("%s: %q is missing", c.name, l)
			}
		}
		for _, l := range c.not {
			if strings.Contains(got, l) {
				t.Errorf("%s: %q is still there", c.name, l)
			}
		}
	}
	// a refusal starts with "%", also when it is about a value and not about the grammar
	g := newModelRig(t, sweepBase)
	if out := g.session(t, "ip dhcp snooping vlan X1", "end"); len(refusals(out)) != 1 {
		t.Errorf("no refusal in %q", out)
	}
}

// TestBGPNoWhereTyped: a BGP line that is shown in another block than it was typed in can be
// removed where it was typed. A setting of another address family cannot.
func TestBGPNoWhereTyped(t *testing.T) {
	const v4, v6, vpn = "address-family ipv4 unicast", "address-family ipv6 unicast", "address-family vpnv4 unicast"
	for _, c := range []struct {
		in, typed string // where and what
		out, no   string
		gone      bool
	}{
		{"", "redistribute connected", "", "redistribute connected", true},
		{"", "redistribute static route-map X1", "", "redistribute static", true},
		{v6, "redistribute static", v6, "redistribute static", true},
		{"", "network 192.0.2.0/24", "", "network 192.0.2.0/24", true},
		{"", "network 192.0.2.0 mask 255.255.255.0 route-map X1", "", "network 192.0.2.0 mask 255.255.255.0", true},
		{"", "network 2001:db8:77::/48", "", "network 2001:db8:77::/48", true},
		{v4, "network 192.0.2.0/24", "", "network 192.0.2.0/24", true},
		{v4, "neighbor 10.9.8.7 next-hop-self", v4, "neighbor 10.9.8.7 next-hop-self", true},
		{vpn, "neighbor 10.9.8.7 next-hop-self", vpn, "neighbor 10.9.8.7 next-hop-self", true},
		{v4, "neighbor 10.9.8.7 next-hop-self force", v4, "neighbor 10.9.8.7 next-hop-self force", true},
		{v4, "neighbor 10.9.8.7 weight 5", v4, "neighbor 10.9.8.7 weight 5", true},
		{v4, "distance bgp 30 210 210", v4, "distance bgp 30 210 210", true},
		{v4, "neighbor 10.9.8.7 weight 5", v4, "neighbor 10.9.8.7 weight 6", false},
		{v4, "neighbor 10.9.8.7 weight 5", v4, "neighbor 2001:db8:9::7 weight 5", false},
		{v4, "neighbor 2001:db8:9::7 route-map X1 in", v6, "neighbor 2001:db8:9::7 route-map X1 in", false},
		{v4, "network 192.0.2.0/24", "address-family ipv4 multicast", "network 192.0.2.0/24", false},
	} {
		g := newModelRig(t, sweepBase+"router bgp 65001\n network 198.51.100.0 mask 255.255.255.0\n redistribute rip\n!\n")
		before := g.state().running
		enter := func(af, line string) string {
			lines := []string{"router bgp 65001"}
			if af != "" {
				lines = append(lines, af)
			}
			return g.session(t, append(lines, line, "end")...)
		}
		if bad := refusals(enter(c.in, c.typed)); len(bad) > 0 {
			t.Errorf("%s / %s: %s", c.in, c.typed, bad[0])
			continue
		}
		typed := g.state().running
		if typed == before {
			t.Errorf("%s / %s changes nothing", c.in, c.typed)
		}
		out := enter(c.out, "no "+c.no)
		want := before
		if !c.gone {
			want = typed
		}
		if got := g.state().running; cfgLineSet(got) != cfgLineSet(want) || c.gone == strings.Contains(out, "Nothing to remove") {
			t.Errorf("%s / %s, then %s / no %s: %s\n%s", c.in, c.typed, c.out, c.no, out, got)
		}
	}
}
