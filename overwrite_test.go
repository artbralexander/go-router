package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// No setting is silently overwritten by another one: not between address families, not
// between VRFs, not between neighbors or interfaces, and not by an unrelated line of the
// same block. The rule checked is the same for every pair: whatever line A by itself adds
// to the running configuration is still there after line B, unless the CLI refused
// something. The lines come from the grammar, so a new command is covered by itself.

const overwriteBase = `router-id 1.1.1.1
ip routing
ipv6 unicast-routing
vrf definition X1
 rd 65001:1
!
vrf definition X2
 rd 65001:2
!
interface eth0
 ip address 10.9.7.1 255.255.255.0
 ipv6 address 2001:db8:7::1/64
!
interface eth1
 ip address 10.9.8.1 255.255.255.0
 ipv6 address 2001:db8:9::1/64
!
interface eth2
 vrf forwarding X1
 ip address 10.9.8.1 255.255.255.0
!
interface eth3
 vrf forwarding X2
 ip address 10.9.8.1 255.255.255.0
!
ip prefix-list X1 seq 5 permit 10.0.0.0/8
ip prefix-list X2 seq 5 permit 10.0.0.0/8
ipv6 prefix-list X1 seq 5 permit 2001:db8::/32
!
route-map X1 permit 10
!
route-map X2 permit 10
!
router ospf 1
 network 10.9.0.0 0.0.255.255 area 0
!
router bgp 65001
 neighbor PG1 peer-group
 neighbor 10.9.8.7 remote-as 65002
 neighbor 10.9.7.7 remote-as 65002
 !
 address-family ipv4 vrf X1
  neighbor 10.9.8.7 remote-as 65002
 !
 address-family ipv4 vrf X2
  neighbor 10.9.8.7 remote-as 65002
 !
!
`

// flatConfig is a configuration as "block / block / line" strings.
func flatConfig(text string) map[string]bool {
	out := map[string]bool{}
	var walk func(ls []*cfgLine, path string)
	walk = func(ls []*cfgLine, path string) {
		for _, l := range ls {
			if l.text == "end" || strings.HasPrefix(l.text, "!") {
				continue
			}
			out[path+l.text] = true
			walk(l.children, path+l.text+" / ")
		}
	}
	walk(parseCfgTree(text), "")
	return out
}

// overwriteRig types lines into a candidate configuration, without applying anything.
type overwriteRig struct {
	rig  *modelRig
	base string
	flat map[string]bool
}

func newOverwriteRig(t *testing.T) *overwriteRig {
	base := renderIOS(mustParse(t, overwriteBase))
	return &overwriteRig{newModelRig(t, overwriteBase, "eth0", "eth1", "eth2", "eth3"), base, flatConfig(base)}
}

// typed is the configuration after the blocks of lines; nil when something was refused.
func (o *overwriteRig) typed(blocks ...[]string) map[string]bool {
	o.rig.out.Reset()
	s := &cfgSession{c: o.rig.c, tree: parseCfgTree(o.base), modes: []string{modeGlobal}}
	s.cur = renderCfgTree(s.tree)
	for _, b := range blocks {
		s.stack, s.modes = nil, []string{modeGlobal}
		for _, l := range b {
			if n, ok := strings.CutPrefix(l, "no "); ok {
				s.negate(n)
			} else {
				s.set(l)
			}
		}
	}
	c, err := parseIOS(renderCfgTree(s.tree))
	if err != nil || strings.Contains(o.rig.out.String(), "% ") {
		return nil
	}
	return flatConfig(renderIOS(c))
}

// lost lists what a adds that is gone, or never came, once b is typed after it.
func (o *overwriteRig) lost(a, b []string) (out []string, ok bool) {
	alone := o.typed(a)
	if alone == nil {
		return nil, false
	}
	both := o.typed(a, b)
	if both == nil {
		return nil, false
	}
	for l := range alone {
		if !o.flat[l] && !both[l] {
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out, true
}

// TestNoOverwriteBetweenContexts types every command of a kind of block in two such
// blocks: the same neighbor in two address families and two VRFs, two interfaces, and
// so on. The second one must leave the first alone.
func TestNoOverwriteBetweenContexts(t *testing.T) {
	o := newOverwriteRig(t)
	bgp := "router bgp 65001"
	groups := []struct {
		mode  string
		pairs [][2][]string
	}{
		{modeIf, [][2][]string{{{"interface eth0"}, {"interface eth1"}}, {{"interface eth2"}, {"interface eth3"}}}},
		{modeBGPAF, [][2][]string{
			{{bgp, "address-family ipv4 unicast"}, {bgp, "address-family ipv6 unicast"}},
			{{bgp, "address-family ipv6 unicast"}, {bgp, "address-family ipv4 unicast"}},
			{{bgp, "address-family vpnv4 unicast"}, {bgp, "address-family vpnv6 unicast"}},
			{{bgp, "address-family ipv4 unicast"}, {bgp, "address-family l2vpn evpn"}}}},
		{modeBGPVRF, [][2][]string{
			{{bgp, "address-family ipv4 vrf X1"}, {bgp, "address-family ipv4 vrf X2"}},
			{{bgp, "address-family ipv4 vrf X1"}, {bgp, "address-family ipv6 vrf X1"}}}},
		{modeVRF, [][2][]string{{{"vrf definition X1"}, {"vrf definition X2"}}}},
	}
	cmds := sweepCommands()
	ran, tried := 0, 0
	for _, g := range groups {
		for _, p := range g.pairs {
			for _, c := range cmds {
				if c.mode != g.mode || c.node.mode != "" {
					continue
				}
				tried++
				other := c.line // the same setting with another value, where there is one
				if w := strings.Fields(c.line); !keywordAt(c, len(w)-1) {
					if v := otherValue(w[len(w)-1]); v != "" {
						other = strings.Join(append(slices.Clone(w[:len(w)-1]), v), " ")
					}
				}
				a, b := append(slices.Clone(p[0]), c.line), append(slices.Clone(p[1]), other)
				gone, ok := o.lost(a, b)
				if !ok {
					continue
				}
				ran++
				if len(gone) > 0 && overwriteKnown(a, b) == "" {
					t.Errorf("%s\n  then %s\n  silently removes: %s", strings.Join(a, " / "), strings.Join(b, " / "), strings.Join(gone, "\n    "))
				}
			}
		}
	}
	t.Logf("%d pairs compared, %d more refused", ran, tried-ran)
	overwriteStale(t, true)
	if ran < 500 {
		t.Errorf("only %d pairs compared", ran)
	}
}

// overwritePairs is how many of a million pairs of commands are taken, of an interface and of
// the other blocks: with 877 commands on an interface about 1150 and 600. A new command adds pairs and leaves the others as they are.
const (
	overwritePairsIf    = 1500
	overwritePairsOther = 1500
)

// pairHash decides about a pair of commands by their text alone.
func pairHash(seed int, mode, a, b string) uint64 {
	h := sha256.Sum256(fmt.Appendf(nil, "%d\x00%s\x00%s\x00%s", seed, mode, a, b))
	return binary.BigEndian.Uint64(h[:])
}

// TestNoOverwriteInTheBlock types random pairs of different commands into one block.
// LAB_SEED picks the pairs, LAB_SWEEP=all takes twenty times as many.
func TestNoOverwriteInTheBlock(t *testing.T) {
	o := newOverwriteRig(t)
	blocks := map[string][]string{
		modeIf: {"interface eth1"}, modeVRF: {"vrf definition X1"}, modeBGP: {"router bgp 65001"}, modeOSPF: {"router ospf 1"},
		modeBGPAF: {"router bgp 65001", "address-family ipv4 unicast"}, modeBGPVRF: {"router bgp 65001", "address-family ipv4 vrf X1"},
	}
	byMode := map[string][]string{}
	for _, c := range sweepCommands() {
		if blocks[c.mode] != nil && c.node.mode == "" {
			byMode[c.mode] = append(byMode[c.mode], c.line)
		}
	}
	// addresses are what a pair most needs to hit, and the grammar names them once
	byMode[modeIf] = append(byMode[modeIf], "ip address 10.9.5.1 255.255.255.0 secondary", "ip address 10.9.8.3 255.255.255.0 secondary",
		"ip address 10.9.6.1 255.255.255.0", "ip address 10.9.8.2 255.255.255.0")
	times := uint64(1)
	if os.Getenv("LAB_SWEEP") == "all" {
		times = 20
	}
	seed := envInt("LAB_SEED", 1)
	type pair struct {
		mode, a, b string
		v6         bool // on the interface with IPv6
	}
	pairs := []pair{ // the pairs of bugs that reached a release
		{modeIf, "ip address 10.9.5.1 255.255.255.0 secondary", "ip address 10.9.6.1 255.255.255.0", false},
	}
	for _, m := range slices.Sorted(maps.Keys(byMode)) {
		rate := uint64(overwritePairsOther)
		if m == modeIf {
			rate = overwritePairsIf
		}
		slices.Sort(byMode[m]) // the order of the grammar decides nothing
		l := slices.Compact(byMode[m])
		for _, a := range l {
			for _, b := range l {
				if h := pairHash(seed, m, a, b); h/2%1_000_000 < rate*times {
					pairs = append(pairs, pair{m, a, b, h%2 == 1})
				}
			}
		}
		t.Logf("%s: %d commands", m, len(l))
	}
	ran := 0
	seen := map[string]bool{}
	for _, p := range pairs {
		blocks[modeIf] = []string{map[bool]string{false: "interface eth2", true: "interface eth1"}[p.v6]}
		if sameSubject(p.a, p.b) {
			continue
		}
		a, b := append(slices.Clone(blocks[p.mode]), p.a), append(slices.Clone(blocks[p.mode]), p.b)
		gone, ok := o.lost(a, b)
		if !ok {
			continue
		}
		ran++
		if len(gone) > 0 && !seen[p.a+p.b] && overwriteKnown(a, b) == "" {
			seen[p.a+p.b] = true
			t.Errorf("seed %d: %s\n  then %s\n  silently removes: %s", seed, strings.Join(a, " / "), strings.Join(b, " / "), strings.Join(gone, "\n    "))
		}
	}
	t.Logf("%d of %d pairs compared", ran, len(pairs))
	overwriteStale(t, false)
	if ran < 200 {
		t.Errorf("only %d pairs compared", ran)
	}
}

// sameSubject: two forms of one setting ("ip ospf network broadcast" and "... point-to-
// point"), which replace each other.
func sameSubject(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	i := 0
	for i < len(x) && i < len(y) && x[i] == y[i] {
		i++
	}
	return i >= min(len(x), len(y))-1 && !(strings.HasSuffix(a, " secondary") || strings.HasSuffix(b, " secondary"))
}

func overwriteKnown(a, b []string) string {
	s := strings.Join(a, " / ") + " // " + strings.Join(b, " / ")
	for i, k := range overwriteRules {
		if regexp.MustCompile(k.match).MatchString(s) {
			overwriteUsed[i] = true
			return k.why
		}
	}
	return ""
}

// overwriteUsed notes the rules that applied. A "known bug" that no longer happens fails
// the run, so that its rule goes and the bug stays fixed.
var overwriteUsed = map[int]bool{}

func overwriteStale(t *testing.T, contexts bool) {
	for i, k := range overwriteRules {
		if strings.HasPrefix(k.why, "known bug") && strings.Contains(k.match, "address-family") == contexts && !overwriteUsed[i] {
			t.Errorf("fixed: %s\n  delete the rule %q", k.why, k.match)
		}
	}
}

// overwriteRules: pairs "A // B" where B is meant to replace A, or a known bug.
var overwriteRules = []struct{ match, why string }{
	// known bugs: settings that IOS keeps per address family, stored once per neighbor, or
	// once per BGP instance or VRF. The second family's value silently replaces the first's.
	{`address-family (ipv4|vpnv4)\b.* / neighbor \S+ (allowas-in|weight) \d+ // .*address-family (ipv6|vpnv6|l2vpn)`, "known bug: allowas-in and weight are not kept per address family"},
	{`address-family (ipv4|vpnv4)\b.* / distance bgp .* // .*address-family (ipv6|vpnv6|l2vpn)`, "known bug: distance bgp is not kept per address family"},
	{`address-family ipv4 (unicast|vrf X1) / redistribute \S+ route-map \S+ // .*address-family ipv6`, "known bug: the route-map of redistribute is not kept per address family"},
	{`address-family ipv4 vrf X1 / neighbor \S+ (maximum-prefix|addpath-limit|advertise-map|default-originate) .* // .*address-family ipv6 vrf X1`, "known bug: in a VRF this is not kept per address family"},
	// one session per neighbor address and VRF, whatever families it carries
	{`address-family ipv4 vrf X1 / neighbor \S+ (remote-as|local-as|password|port|timers|ebgp-multihop|ttl-security|update-source|next-hop-ipv6|bfd|fall-over|slow-peer|peer-group|inherit) .* // .*address-family ipv6 vrf X1`, "a setting of the session, which both families share"},
	// one line with options: the second form replaces the first
	{` / storm-control (broadcast level .* // .* / storm-control broadcast|multicast level .* // .* / storm-control multicast|unicast level .* // .* / storm-control unicast) level `, "one level per kind of traffic"},
	{` / area \S+ nssa default-information-originate .* // .* / area \S+ nssa default-information-originate`, "one line"},
	{` / area \S+ range 10\.9\.8\..* // .* / area \S+ range 10\.9\.8\.`, "one line per range"},
	{` / max-metric router-lsa .* // .* / max-metric router-lsa `, "one line with all its options"},
	{` / max-lsa .* // .* / max-lsa `, "one line with all its options"},
	{` / isis password .* // .* / isis password `, "one password"},
	{` / neighbor \S+ local-role .* // .* / neighbor \S+ local-role `, "one role per neighbor"},
	{` / neighbor \S+ (fall-over )?bfd\b.* // .* / neighbor \S+ (fall-over )?bfd\b`, "one BFD line per neighbor"},
	{` / neighbor \S+ remote-as \S+ // .* / neighbor \S+ interface (v6only )?remote-as `, "one remote AS per neighbor, also in the interface form"},
	{` / neighbor \S+ interface v6only remote-as \S+ // .* / neighbor \S+ interface remote-as `, "one line, as in FRR: without v6only the session may use IPv4 again"},
	{` / authentication event (\S+) .* // .* / authentication event `, "one line per event, with all its options"},
	{` / authentication order .* // .* / authentication order `, "one order"},
	{` / authentication priority .* // .* / authentication priority `, "one line with all methods"},
	{` / area \S+ (virtual|sham)-link .* (authentication|message-digest)\S* .* // .* / area \S+ (virtual|sham)-link .* authentication`, "one type of authentication, as on an interface"},
	{` / neighbor \S+ advertise-map .* // .* / neighbor \S+ advertise-map `, "one advertise-map per neighbor"},
	{` / ipv6 nd (prefix|ra route) (\S+)\b.* // .* / ipv6 nd (prefix|ra route) `, "one line per prefix"},
	{` / redistribute (\w+) .* // .* / redistribute `, "one line per source (IOS adds the options of the second line to the first)"},
	{` / ospfv3 \d+ (ipv4 area \S+|area \S+ ipv4)( .*)? // .* / ospfv3 \d+ (ipv4 area|area \S+ ipv4)`, "one area per interface and address family"},
	{` / ospfv3 \d+ (ipv6 area \S+|area \S+ ipv6)( .*)? // .* / ospfv3 \d+ (ipv6 area|area \S+ ipv6)`, "one area per interface and address family"},
	{` / ipv6 ospf \S+ area \S+ instance .* // .* / ipv6 ospf \S+ area `, "one area per interface"},
	{` / (ipv6 ospf|ospfv3) (\d+ (ipv[46] )?)?neighbor \S+ .* // .* / (ipv6 ospf|ospfv3) (\d+ (ipv[46] )?)?neighbor `, "one line per neighbor"},
	{` / default-information originate .* // .* / default-information originate`, "one line"},
	{` / distance ospf .* // .* / distance ospf `, "one line"},
	{`router ospf 1 / area \S+ (stub\b.* // .* / area \S+ nssa|nssa\b.* // .* / area \S+ stub)`, "an area has one type"},
	{`router ospf 1 / nsf ietf // .* / graceful-restart (grace-period|restart-interval) `, "two spellings of one line, which now has the interval"},
	{` / standby (\d+ )?preempt delay .* // .* / standby (\d+ )?preempt delay `, "one line"},
	{` / standby (\d+ )?authentication .* // .* / standby (\d+ )?authentication `, "one kind of authentication per group"},
	{` / vrrp delay .* // .* / vrrp delay `, "one line: minimum and reload"},
	{` / network 10\.9\.8\.0.* // .* / network 10\.9\.8\.0`, "one line per prefix"},
	{` / area \S+ range (\S+)\b.* // .* / area \S+ range `, "one line per prefix"},
	{` / area \S+ nssa range (\S+)\b.* // .* / area \S+ nssa range `, "one line per prefix"},
	{` / area \S+ nssa .* // .* / area \S+ nssa (no-|default-)`, "the options of an NSSA add up in one line"},
	{` / summary-address (\S+)\b.* // .* / summary-address `, "one line per prefix"},
	{` / neighbor PG1 remote-as .* // .* / neighbor PG1 interface remote-as `, "one remote AS per neighbor"},
	{` / neighbor PG1 interface remote-as .* // .* / neighbor PG1 (interface v6only )?remote-as `, "one remote AS per neighbor"},
	{` / standby (\d+ )?preempt delay .* // .* / standby (\d+ )?preempt delay `, "one line"},
	{` / standby (\d+ )?authentication .* // .* / standby (\d+ )?authentication `, "one authentication per group"},
	{` / standby timers .* // .* / standby timers `, "one line of timers per group"},
	{` / ip ospf (authentication|message-digest)\S* .* // .* / ip ospf (authentication|message-digest)`, "one type of authentication"},
	{` / authentication priority .* // .* / authentication priority `, "one order of the methods"},
	{` / ip(v6)? verify unicast .* // .* / ip(v6)? verify unicast `, "one mode"},
	{`^interface \S+ / ip address \S+ \S+ // interface \S+ / ip address \S+ \S+$`, "one primary address"},
}
