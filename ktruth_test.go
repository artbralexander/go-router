package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Kernel truth: whatever sequence of changes a router went through, the kernel must be
// as a fresh boot on the same final configuration leaves it. This file has the parts
// that need no kernel: the operations and their text form, the random sequences, the
// reduction of a failing one, and the comparable form of a kernel's state.
// ktruth_linux_test.go plays them against routers in network namespaces
// (lab/kernel/run.sh). See docs/operations.md ("Kernel truth").

// ktOp is one step of a sequence.
type ktOp struct {
	// Kind is how the lines reach the router:
	//   cfg       typed in one "configure terminal" session
	//   revert    the same on trial, then "configure revert now"
	//   expire    the same on trial, and nobody confirms
	//   rollback  "rollback configuration last 1"
	//   back N    the configuration from N steps ago, as "configure replace"
	//   flap IF   the link goes down and comes back
	Kind  string
	Arg   string
	Lines []string
}

func (o ktOp) String() string {
	s := o.Kind
	if o.Arg != "" {
		s += " " + o.Arg
	}
	return s + ": " + strings.Join(o.Lines, " / ")
}

// parseKtOps reads operations, one a line, as String writes them; "#" starts a comment.
func parseKtOps(text string) ([]ktOp, error) {
	var ops []ktOp
	for i, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		head, rest, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: no \"kind:\" in %q", i+1, l)
		}
		var o ktOp
		o.Kind, o.Arg, _ = strings.Cut(head, " ")
		if !slices.Contains([]string{"cfg", "revert", "expire", "rollback", "back", "flap"}, o.Kind) {
			return nil, fmt.Errorf("line %d: unknown operation %q", i+1, o.Kind)
		}
		for _, w := range strings.Split(rest, " / ") {
			if w = strings.TrimSpace(w); w != "" {
				o.Lines = append(o.Lines, w)
			}
		}
		ops = append(ops, o)
	}
	return ops, nil
}

// ktPorts are the physical ports of the router under test.
var ktPorts = []string{"lan0", "lan1", "up0"}

// ktBase is where every sequence starts.
const ktBase = `hostname truth
router-id 10.255.255.1
ip routing
ipv6 unicast-routing
interface lan0
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface lan1
 ip address 10.2.0.1 255.255.255.0
interface up0
 ip address 192.0.2.1 255.255.255.0
`

// ktTemplates are the changes a sequence is drawn from: a few interfaces, VRFs and
// addresses, so that operations meet each other often. {i} is a physical port, {j} any
// interface, {v} a VRF, {a} an IPv4 address with its mask, {n} an IPv4 next hop, {6} an
// IPv6 prefix, {g} the area the sequence concentrates on.
var ktTemplates = map[string][][]string{
	"address": {
		{"interface {i}", "ip address {a}"},
		{"interface {i}", "ip address {a}"},
		{"interface {i}", "ip address {a} secondary"},
		{"interface {i}", "ip address {a} secondary"},
		{"interface {i}", "no ip address {a}"},
		{"interface {i}", "no ip address {a} secondary"},
		{"interface {i}", "no ip address"},
		{"interface {i}", "ipv6 address {6}"},
		{"interface {i}", "ipv6 address {6}"},
		{"interface {i}", "no ipv6 address {6}"},
		{"interface {i}", "no ipv6 address"},
		{"interface {i}", "shutdown"},
		{"interface {i}", "no shutdown"},
		{"interface {i}", "mtu 1400"},
		{"interface {i}", "no mtu"},
		{"interface {i}", "mac-address 0200.5e10.0001"},
		{"interface {i}", "no mac-address"},
		{"interface {i}", "ip proxy-arp"},
		{"interface {i}", "no ip proxy-arp"},
		{"interface Loopback7", "ip address {a}"},
		{"no interface Loopback7"},
		{"interface {i}.100", "encapsulation dot1q 100", "ip address {a}"},
		{"no interface {i}.100"},
		{"interface {i}", "no ip address", "ip unnumbered Loopback7"},
		{"interface {i}", "no ip unnumbered"},
	},
	"vrf": {
		{"vrf definition {v}"},
		{"vrf definition {v}"},
		{"no vrf definition {v}"},
		{"interface {j}", "vrf forwarding {v}"},
		{"interface {j}", "vrf forwarding {v}", "ip address {a}"},
		{"interface {j}", "vrf forwarding {v}", "ip address {a}", "ipv6 address {6}"},
		{"interface {j}", "no vrf forwarding"},
		{"interface {j}", "no vrf forwarding", "ip address {a}"},
		{"ip route vrf {v} 10.77.0.0 255.255.0.0 {n}"},
		{"no ip route vrf {v} 10.77.0.0 255.255.0.0 {n}"},
		{"ip route vrf {v} 0.0.0.0 0.0.0.0 up0 192.0.2.9 nexthop-vrf default"},
		{"no ip route vrf {v} 0.0.0.0 0.0.0.0 up0 192.0.2.9 nexthop-vrf default"},
		{"vrf definition red", "route-target export 65000:1", "exit", "vrf definition blue", "route-target import 65000:1"},
		{"vrf definition blue", "no route-target import 65000:1"},
	},
	"route": {
		{"ip route 10.77.0.0 255.255.0.0 {n}"},
		{"no ip route 10.77.0.0 255.255.0.0 {n}"},
		{"ip route 10.77.0.0 255.255.0.0 {n} 200"},
		{"ip route 10.78.0.0 255.255.0.0 Null0"},
		{"no ip route 10.78.0.0 255.255.0.0 Null0"},
		{"ipv6 route 2001:db8:77::/48 2001:db8:1::9"},
		{"no ipv6 route 2001:db8:77::/48 2001:db8:1::9"},
		{"ip route 0.0.0.0 0.0.0.0 192.0.2.9"},
		{"no ip route 0.0.0.0 0.0.0.0 192.0.2.9"},
		{"interface Tunnel9", "tunnel mode gre ip", "tunnel source 192.0.2.1", "tunnel destination 192.0.2.9", "ip address 10.9.0.1 255.255.255.252"},
		{"no interface Tunnel9"},
		{"interface {i}", "arp 10.1.0.77 0200.5e10.0077 arpa"},
		{"arp 10.1.0.77 0200.5e10.0077 arpa lan0"},
		{"no arp 10.1.0.77 0200.5e10.0077 arpa lan0"},
		{"route-map PBR permit 10", "set ip next-hop 192.0.2.9", "exit", "interface {i}", "ip policy route-map PBR"},
		{"interface {i}", "no ip policy route-map PBR"},
	},
	"service": {
		{"access-list 1 permit 10.0.0.0 0.255.255.255", "interface {i}", "ip nat inside", "exit", "interface up0", "ip nat outside", "exit", "ip nat inside source list 1 interface up0 overload"},
		{"no ip nat inside source list 1 interface up0 overload"},
		{"interface {i}", "no ip nat inside"},
		{"access-list 101 deny tcp any any eq 23", "access-list 101 permit ip any any", "interface {i}", "ip access-group 101 in"},
		{"interface {i}", "no ip access-group 101 in"},
		{"no access-list 101"},
		{"ip dhcp pool lan0", "address range 10.1.0.100 10.1.0.150", "default-router 10.1.0.1"},
		{"no ip dhcp pool lan0"},
		{"ip dns server"},
		{"no ip dns server"},
		{"interface {i}", "ip verify unicast source reachable-via rx"},
		{"interface {i}", "no ip verify unicast source reachable-via rx"},
		{"policy-map SHAPE", "class class-default", "shape average 20000000", "exit", "exit", "interface {i}", "service-policy output SHAPE"},
		{"interface {i}", "no service-policy output SHAPE"},
		{"interface {i}", "ip tcp adjust-mss 1360"},
		{"interface {i}", "no ip tcp adjust-mss"},
		{"interface {i}", "ipv6 nd ra"},
		{"interface {i}", "no ipv6 nd ra"},
		{"no ip routing"},
		{"ip routing"},
	},
	"protocol": {
		{"router ospf 1", "network 10.1.0.0 0.0.255.255 area 0"},
		{"interface {i}", "ip ospf 1 area 0"},
		{"interface {i}", "no ip ospf 1 area 0"},
		{"no router ospf 1"},
		{"interface {i}", "ipv6 ospf 1 area 0"},
		{"no ipv6 router ospf 1"},
		{"router bgp 65001", "neighbor 192.0.2.9 remote-as 65002"},
		{"router bgp 65001", "address-family ipv4 vrf {v}", "neighbor 10.1.0.9 remote-as 65003"},
		{"router bgp 65001", "no address-family ipv4 vrf {v}"},
		{"no router bgp 65001"},
		{"interface {i}", "vrrp 5 address-family ipv4", "address 10.1.0.254 primary"},
		{"interface {i}", "no vrrp 5 address-family ipv4"},
		{"lldp run"},
		{"no lldp run"},
	},
}

var (
	ktAddrs = []string{"10.1.0.1 255.255.255.0", "10.1.0.2 255.255.255.0", "10.2.0.1 255.255.255.0", "10.3.0.1 255.255.255.0", "192.0.2.1 255.255.255.0", "10.4.0.1 255.255.255.255"}
	ktHops  = []string{"10.1.0.9", "10.2.0.9", "192.0.2.9"}
	ktV6    = []string{"2001:db8:1::1/64", "2001:db8:1::2/64", "2001:db8:2::1/64"}
)

// ktSequence is the sequence a seed stands for. Most changes come from two areas, so
// that a sequence digs into how those interact rather than touching everything once.
func ktSequence(seed int64, steps int, areas ...string) []ktOp {
	rnd := rand.New(rand.NewSource(seed))
	if len(areas) == 0 {
		all := []string{"address", "route", "service", "protocol"}
		areas = []string{"vrf", all[rnd.Intn(len(all))]}
	}
	pick := func(l []string) string { return l[rnd.Intn(len(l))] }
	var ops []ktOp
	change := func() []string {
		t := ktTemplates[pick(areas)]
		out := slices.Clone(t[rnd.Intn(len(t))])
		sub := strings.NewReplacer("{i}", pick(ktPorts), "{j}", pick(append(slices.Clone(ktPorts), "Loopback7", "lan0.100")),
			"{v}", pick([]string{"red", "blue"}), "{a}", pick(ktAddrs), "{n}", pick(ktHops), "{6}", pick(ktV6))
		for i := range out {
			out[i] = sub.Replace(out[i])
		}
		return out
	}
	for len(ops) < steps {
		switch k := rnd.Intn(20); {
		case k < 15 || len(ops) == 0:
			ops = append(ops, ktOp{Kind: "cfg", Lines: change()})
		case k < 16:
			ops = append(ops, ktOp{Kind: "revert", Lines: change()})
		case k < 17:
			ops = append(ops, ktOp{Kind: "expire", Lines: change()})
		case k < 18:
			ops = append(ops, ktOp{Kind: "rollback"})
		case k < 19:
			ops = append(ops, ktOp{Kind: "back", Arg: strconv.Itoa(1 + rnd.Intn(len(ops)))})
		default:
			ops = append(ops, ktOp{Kind: "flap", Arg: pick(ktPorts)})
		}
	}
	return ops
}

// ktReduce drops what the failure does not need: halves first, then single operations,
// then single lines of a session. fails runs a sequence and reports whether its last
// step still fails the same way; it is called at most budget times.
func ktReduce(ops []ktOp, budget int, fails func([]ktOp) bool) []ktOp {
	try := func(cand []ktOp) bool {
		if budget <= 0 || len(cand) == 0 {
			return false
		}
		budget--
		return fails(cand)
	}
	for size := len(ops) / 2; size > 0; size /= 2 {
		for i := 0; i+size < len(ops); { // the last operation is the one that fails
			cand := append(slices.Clone(ops[:i]), ops[i+size:]...)
			if try(cand) {
				ops = cand
			} else {
				i += size
			}
		}
	}
	for i := range ops {
		for j := len(ops[i].Lines) - 1; j >= 0 && len(ops[i].Lines) > 1; j-- {
			cand := slices.Clone(ops)
			cand[i].Lines = slices.Delete(slices.Clone(ops[i].Lines), j, j+1)
			if try(cand) {
				ops = cand
			}
		}
	}
	return ops
}

// ktState is a kernel's state as lines to compare, by section.
type ktState map[string][]string

// diff lists what differs: "-" lines only the fresh boot has, "+" lines only the router
// that went through the changes.
func (fresh ktState) diff(live ktState) string {
	var out strings.Builder
	names := map[string]bool{}
	for n := range fresh {
		names[n] = true
	}
	for n := range live {
		names[n] = true
	}
	order := make([]string, 0, len(names))
	for n := range names {
		order = append(order, n)
	}
	sort.Strings(order)
	for _, n := range order {
		if d := textDiff(strings.Join(fresh[n], "\n"), strings.Join(live[n], "\n")); d != "" {
			out.WriteString("  " + n + ":\n" + d)
		}
	}
	return out.String()
}

// kinds names the sections that differ, for telling one failure from another.
func (fresh ktState) kinds(live ktState) string {
	var out []string
	for _, l := range strings.Split(fresh.diff(live), "\n") {
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			out = append(out, strings.Trim(l, " :"))
		}
	}
	return strings.Join(out, ",")
}

// ktRaw is what the snapshot helper read, before normalisation.
type ktRaw struct {
	Links, Addrs, Rules4, Rules6, Routes4, Routes6, Neigh, Proxy, Qdiscs json.RawMessage
	Filters                                                              map[string]string // interface -> tc filters
	NFT                                                                  map[string]string // table -> its listing
	Sockets                                                              string
	Sysctls                                                              map[string]string
}

var (
	ktCounter = regexp.MustCompile(`packets \d+ bytes \d+`)
	ktExpires = regexp.MustCompile(` expires [0-9a-z.]+`)
	ktFilter  = regexp.MustCompile(` (id \d+|tag [0-9a-f]+|jited|not_in_hw|run_ctx \S+)`)
)

// normalise turns the kernel's own view into lines that two routers with the same
// configuration share: VRF tables by name (they are numbered in order of creation), no
// indexes, counters or lifetimes, and no random MAC addresses.
func (raw ktRaw) normalise() ktState {
	st := ktState{}
	dec := func(b json.RawMessage) (out []map[string]any) {
		_ = json.Unmarshal(b, &out)
		return
	}
	str := func(v any) string {
		b, _ := json.Marshal(v)
		return strings.Trim(string(b), `"`)
	}
	table := map[string]string{}
	physical := map[string]bool{}
	links := dec(raw.Links)
	for _, l := range links {
		info, _ := l["linkinfo"].(map[string]any)
		if info["info_kind"] == "vrf" {
			data, _ := info["info_data"].(map[string]any)
			table[str(data["table"])] = "vrf:" + str(l["ifname"])
		}
		physical[str(l["ifname"])] = info == nil || info["info_kind"] == "veth"
	}
	tableName := func(v any) string {
		if n, ok := table[str(v)]; ok {
			return n
		}
		return str(v)
	}
	add := func(section, f string, a ...any) { st[section] = append(st[section], fmt.Sprintf(f, a...)) }
	for _, l := range links {
		info, _ := l["linkinfo"].(map[string]any)
		name := str(l["ifname"])
		flags, _ := l["flags"].([]any)
		var fl []string
		for _, f := range flags {
			fl = append(fl, str(f))
		}
		sort.Strings(fl)
		line := fmt.Sprintf("%s kind=%s master=%s mtu=%s flags=%s alias=%s", name, str(info["info_kind"]), str(l["master"]), str(l["mtu"]), strings.Join(fl, ","), str(l["ifalias"]))
		if physical[name] {
			line += " mac=" + str(l["address"])
		}
		if data, ok := info["info_data"].(map[string]any); ok && info["info_kind"] != "veth" {
			delete(data, "table")
			line += " data=" + str(data)
		}
		add("links", "%s", line)
	}
	for _, l := range dec(raw.Addrs) {
		name := str(l["ifname"])
		infos, _ := l["addr_info"].([]any)
		for i, a := range infos {
			m, _ := a.(map[string]any)
			local := str(m["local"])
			if strings.HasPrefix(local, "fe80:") && !physical[name] {
				local = "fe80::(its own)"
			}
			sec := ""
			if m["secondary"] == true {
				sec = " secondary"
			}
			order := ""
			if m["family"] == "inet" && sec == "" { // which address is the primary one is visible in source addresses
				order = fmt.Sprintf(" #%d", i)
			}
			add("addresses", "%s %s/%s scope %s%s%s", name, local, str(m["prefixlen"]), str(m["scope"]), sec, order)
		}
	}
	for fam, b := range map[string]json.RawMessage{"IPv4": raw.Routes4, "IPv6": raw.Routes6} {
		for _, r := range dec(b) {
			for _, k := range []string{"expires", "cache", "pref", "used", "users", "age"} {
				delete(r, k)
			}
			dev := str(r["dev"])
			if s := str(r["dst"]); strings.HasPrefix(s, "fe80:") && !physical[dev] && !strings.HasSuffix(s, "/64") {
				r["dst"] = "fe80::(its own)"
			}
			tab := "main"
			if v, ok := r["table"]; ok {
				tab = tableName(v)
				delete(r, "table")
			}
			keys := make([]string, 0, len(r))
			for k := range r {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			line := ""
			for _, k := range keys {
				if s := str(r[k]); s != "[]" && k != "dst" {
					line += " " + k + "=" + s
				}
			}
			add("routes", "%s table %s: %s%s", fam, tab, str(r["dst"]), line)
		}
	}
	for fam, b := range map[string]json.RawMessage{"IPv4": raw.Rules4, "IPv6": raw.Rules6} {
		for _, r := range dec(b) {
			if _, ok := r["l3mdev"]; ok {
				continue // the kernel adds it with the first VRF device and never removes it
			}
			if v, ok := r["table"]; ok {
				r["table"] = tableName(v)
			}
			add("rules", "%s %s", fam, str(r))
		}
	}
	for _, b := range []json.RawMessage{raw.Neigh, raw.Proxy} {
		for _, n := range dec(b) {
			state, _ := n["state"].([]any)
			if n["proxy"] != nil || slices.Contains(state, any("PERMANENT")) || len(state) == 0 {
				add("neighbors", "%s dev %s lladdr %s proxy %v", str(n["dst"]), str(n["dev"]), str(n["lladdr"]), n["proxy"] != nil)
			}
		}
	}
	for _, q := range dec(raw.Qdiscs) {
		if q["kind"] == "noqueue" {
			continue
		}
		add("tc", "qdisc %s dev %s handle %s parent %s root %v options %s", str(q["kind"]), str(q["dev"]), str(q["handle"]), str(q["parent"]), q["root"], str(q["options"]))
	}
	for dev, text := range raw.Filters {
		for _, l := range strings.Split(text, "\n") {
			if l = strings.TrimSpace(ktFilter.ReplaceAllString(l, "")); l != "" {
				add("tc", "filter dev %s %s", dev, l)
			}
		}
	}
	for tab, text := range raw.NFT {
		// a table lists its chains and sets in the order they were made: compare them by name
		block := ""
		for _, l := range strings.Split(text, "\n") {
			l = ktExpires.ReplaceAllString(ktCounter.ReplaceAllString(l, "packets N bytes N"), "")
			if strings.HasPrefix(l, "\t") && !strings.HasPrefix(l, "\t\t") && l != "\t}" {
				block = strings.TrimSpace(l)
			}
			if strings.TrimSpace(l) != "" {
				add("nftables", "%s | %s | %s", tab, block, strings.TrimSpace(l))
			}
		}
	}
	for _, l := range strings.Split(raw.Sockets, "\n") {
		if f := strings.Fields(l); len(f) >= 5 {
			add("sockets", "%s %s", f[0], f[4])
		}
	}
	for k, v := range raw.Sysctls {
		add("sysctls", "%s = %s", k, v)
	}
	for n := range st {
		if n != "nftables" { // the order of rules is their meaning
			sort.Strings(st[n])
		} else {
			slices.SortStableFunc(st[n], func(a, b string) int {
				pa, pb := strings.SplitN(a, " | ", 3), strings.SplitN(b, " | ", 3)
				return strings.Compare(pa[0]+pa[1], pb[0]+pb[1])
			})
		}
	}
	return st
}

func TestKernelTruthOpsRoundTrip(t *testing.T) {
	ops := ktSequence(3, 200)
	var text strings.Builder
	for _, o := range ops {
		text.WriteString(o.String() + "\n")
	}
	back, err := parseKtOps(text.String())
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(back) != fmt.Sprint(ops) {
		t.Fatal("a printed sequence does not read back as the same sequence")
	}
	if fmt.Sprint(ktSequence(3, 200)) != fmt.Sprint(ops) {
		t.Fatal("the same seed gives another sequence")
	}
	if _, err := parseKtOps("explode: now"); err == nil {
		t.Error("an unknown operation was accepted")
	}
}

// Every template must be something the router's grammar takes: a typo in one would
// silently test nothing.
func TestKernelTruthTemplatesAreCommands(t *testing.T) {
	sub := strings.NewReplacer("{i}", "lan0", "{j}", "lan1", "{v}", "red", "{a}", ktAddrs[0], "{n}", ktHops[0], "{6}", ktV6[0])
	for area, list := range ktTemplates {
		g := newModelRig(t, ktBase, ktPorts...)
		for _, tpl := range list {
			lines := slices.Clone(tpl)
			for i := range lines {
				lines[i] = sub.Replace(lines[i])
			}
			out := g.session(t, append(lines, "end")...)
			if strings.Contains(out, "Invalid input") || strings.Contains(out, "Incomplete command") || strings.Contains(out, "Ambiguous") {
				t.Errorf("%s: %q is not a command:\n%s", area, lines, out)
			}
		}
	}
}

func TestKernelTruthReduce(t *testing.T) {
	ops := ktSequence(11, 40)
	need := []ktOp{{Kind: "cfg", Lines: []string{"vrf definition red"}}, {Kind: "cfg", Lines: []string{"interface lan0", "shutdown"}}}
	ops = append(append(slices.Clone(ops[:20]), need[0]), ops[20:]...)
	ops = append(ops, ktOp{Kind: "cfg", Lines: []string{"interface lan0", "description x", "shutdown", "mtu 1400"}})
	runs := 0
	min := ktReduce(ops, 500, func(c []ktOp) bool {
		runs++
		last := c[len(c)-1].Lines
		if !slices.Contains(last, "shutdown") || !slices.Contains(last, "interface lan0") {
			return false
		}
		return slices.ContainsFunc(c[:len(c)-1], func(o ktOp) bool { return slices.Contains(o.Lines, "vrf definition red") })
	})
	if len(min) != 2 || len(min[0].Lines) > 1 || fmt.Sprint(min[1].Lines) != fmt.Sprint(need[1].Lines) {
		t.Errorf("reduced to %v after %d runs, want 2 operations", min, runs)
	}
}

// Two kernels that differ only in what may differ are equal, and what must not differ
// is reported: a VRF port that is still enslaved, a missing secondary address.
func TestKernelTruthNormalise(t *testing.T) {
	raw := func(vrfTable, master, addrs, dummyMAC string) ktRaw {
		return ktRaw{
			Links: json.RawMessage(`[{"ifindex":` + vrfTable + `,"ifname":"red","mtu":65575,"flags":["UP"],"address":"` + dummyMAC + `","linkinfo":{"info_kind":"vrf","info_data":{"table":` + vrfTable + `}}},
				{"ifname":"lan0","mtu":1500,"flags":["UP","BROADCAST"],"address":"02:00:00:00:00:01",` + master + `"linkinfo":{"info_kind":"veth"}}]`),
			Addrs:   json.RawMessage(`[{"ifname":"lan0","addr_info":[` + addrs + `]}]`),
			Routes4: json.RawMessage(`[{"dst":"10.0.0.0/8","dev":"lan0","table":` + vrfTable + `,"flags":[]}]`),
			Rules4:  json.RawMessage(`[{"priority":1000,"src":"all","l3mdev":null},{"priority":32766,"src":"all","table":"main"}]`),
			NFT:     map[string]string{"inet t": "table inet t {\n\tchain b {\n\t\tcounter packets 5 bytes 6 drop\n\t}\n}"},
		}
	}
	one := `{"family":"inet","local":"10.0.0.1","prefixlen":8,"scope":"global"}`
	two := one + `,{"family":"inet","local":"10.0.0.2","prefixlen":8,"scope":"global","secondary":true}`
	a := raw("1001", "", two, "aa:aa:aa:aa:aa:aa").normalise()
	b := raw("1007", "", two, "bb:bb:bb:bb:bb:bb").normalise()
	if d := a.diff(b); d != "" {
		t.Errorf("equal routers differ:\n%s", d)
	}
	if k := a.kinds(raw("1001", `"master":"red",`, two, "aa:aa:aa:aa:aa:aa").normalise()); k != "links" {
		t.Errorf("an interface left in a VRF: %q differs, want links", k)
	}
	if k := a.kinds(raw("1001", "", one, "aa:aa:aa:aa:aa:aa").normalise()); k != "addresses" {
		t.Errorf("a lost secondary address: %q differs, want addresses", k)
	}
}
