package main

// Application recognition ("match protocol", "ip nbar"): model, validation, grammar and
// the nftables table. nbar.go is the engine, nbar_msg.go reads the packets, nbar_apps.go
// is the table of applications. See docs/nbar.md.
//
// How a connection carries its application: connection tracking gives every connection
// 128 label bits. Flow export uses them from bit 0 upwards (flow.go); recognition has the
// top 16:
//
//	bits 120-127  the application: 0 not looked at yet, 255 looked at and unknown
//	bits 112-119  the application that was expected when the first packet arrived, for
//	              policy routing. It never changes afterwards, so that a connection
//	              is not moved to another path half way, which would break it behind NAT.
//
// table inet bgprouter_nbar copies the first packets of a connection, and no others, to
// the daemon, which writes the first field. QoS, policy routing and the counters only
// compare labels in the kernel.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// NBARConfig is the "nbar" section.
type NBARConfig struct {
	Custom []NBARCustom `json:"custom,omitempty"`
	// Discovery are the interfaces with "ip nbar protocol-discovery"
	Discovery []string `json:"discovery,omitempty"`
}

// NBARCustom is an application of the operator's own ("ip nbar custom NAME ...").
type NBARCustom struct {
	Name string `json:"name"`
	// ServerNames: "host.example.com", "*.example.com" (the domain and all below it) or
	// "*example.com" (every name that ends so)
	ServerNames []string         `json:"server_names,omitempty"`
	Ports       []NBARCustomPort `json:"ports,omitempty"`
}

// NBARCustomPort is a server port or a range of them.
type NBARCustomPort struct {
	Proto string `json:"proto"` // tcp or udp
	First int    `json:"first"`
	Last  int    `json:"last,omitempty"`
}

const (
	nbarTableName   = "bgprouter_nbar"
	nbarMaxCustom   = 64
	nbarMaxPatterns = 64 // server names of one application
	nbarMaxRange    = 1024
	nbarMaxPorts    = 16  // port lines of one application
	nbarLogGroup    = 187 // nfnetlink_log group of the copied packets
	// nbarLook is how many packets of a connection are looked at, both directions
	nbarLook    = 12
	nbarSnaplen = 4096
	// what may be copied to the daemon: per host, and in total
	nbarHostRate  = 200
	nbarTotalRate = 3000
	nbarFlowSlots = 56 // of flow export: more would use recognition's label bits
	nbarHostsMax  = 16384
	nbarLearnMax  = 16384
)

// ---------------------------------------------------------------- labels

// nbarLabel is a label with the application (and the expected one) as the kernel stores
// it: 16 bytes, bit 0 first. nftables and the kernel agree on that on little-endian
// machines, the only ones the router is built for with nftables.
func nbarLabel(app, expected int) []byte {
	b := make([]byte, 16)
	b[15], b[14] = byte(app), byte(expected)
	return b
}

func nbarLabelApp(labels []byte) int {
	if len(labels) < 16 {
		return 0
	}
	return int(labels[15])
}

// nbarNft writes a label in nftables' language, where a number is not a value but the
// position of one bit.
func nbarNft(app, expected int) string {
	var bits []string
	for i, v := 0, expected|app<<8; i < 16; i++ {
		if v>>i&1 != 0 {
			bits = append(bits, strconv.Itoa(112+i))
		}
	}
	if len(bits) == 0 {
		return nbarNone
	}
	return strings.Join(bits, " | ")
}

// nbarNone is a label without bits: what bits 0 and 1 have in common.
const nbarNone = "0 & 1"

// nbarExpr is an nftables match for connections of applications. expected selects the
// field that policy routing uses.
func nbarExpr(ids []int, not, expected bool) string {
	mask, val := nbarNft(255, 0), func(id int) string { return nbarNft(id, 0) }
	if expected {
		mask, val = nbarNft(0, 255), func(id int) string { return nbarNft(0, id) }
	}
	var vals []string
	for _, id := range ids {
		vals = append(vals, val(id))
		if id == nbarUnknown {
			vals = append(vals, val(0)) // not looked at is unknown too
		}
	}
	op := "=="
	if not {
		op = "!="
	}
	set := "(" + vals[0] + ")"
	if len(vals) > 1 {
		set = "{ " + strings.Join(vals, ", ") + " }"
	}
	return "ct label & (" + mask + ") " + op + " " + set
}

// ---------------------------------------------------------------- who uses it

// nbarIsApp tells an application from the two values "match protocol" has always had in
// class-maps, the IP version.
func nbarIsApp(proto string) bool { return proto != "" && proto != "ip" && proto != "ipv6" }

var qosHasApp = qosMatches(func(m QoSMatch) bool { return m.app() != "" })

// nbarQoSIfaces are the interfaces with a policy that matches applications.
func nbarQoSIfaces(c *Config) []string {
	var out []string
	if c.QoS == nil {
		return nil
	}
	for _, qi := range c.QoS.Interfaces {
		if c.QoS.uses(c.QoS.policyMap(qi.Input), qosHasApp) || c.QoS.uses(c.QoS.policyMap(qi.Output), qosHasApp) {
			out = append(out, qi.Name)
		}
	}
	return out
}

// nbarPBRApps are the applications that policy routing matches on received packets.
func nbarPBRApps(c *Config) []string {
	if c.PBR == nil || c.Policy == nil {
		return nil
	}
	var out []string
	for _, i := range c.PBR.Interfaces {
		for _, rm := range []string{i.RouteMap, i.RouteMap6} {
			for _, e := range c.Policy.RouteMaps[rm] {
				out = append(out, e.Match.Protocol...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (n *NBARConfig) discovery() []string {
	if n == nil {
		return nil
	}
	return n.Discovery
}

// nbarActive: something uses applications. Without it nothing is copied and there is no
// table.
func nbarActive(c *Config) bool {
	return len(c.NBAR.discovery()) > 0 || len(nbarQoSIfaces(c)) > 0 || len(nbarPBRApps(c)) > 0
}

// nbarNoOffload are the interfaces whose packets must all pass the kernel's hooks: a
// flowtable would carry them past the counters and the classification.
func nbarNoOffload(c *Config) map[string]string {
	out := map[string]string{}
	for _, i := range nbarQoSIfaces(c) {
		out[i] = "service-policy with match protocol: offloaded packets would not be classified"
	}
	for _, i := range c.NBAR.discovery() {
		out[i] = "ip nbar protocol-discovery: offloaded packets would not be counted"
	}
	return out
}

// nbarNoQueue says that a policy's queues cannot follow its matches on applications, ""
// when they can.
func nbarNoQueue(q *QoSConfig, pm *QoSPolicyMap, dir string) string {
	if dir != qosDirIn || !q.uses(pm, qosHasApp) || !q.uses(pm, qosAnyQueue) {
		return ""
	}
	return "the queues of an input policy cannot tell applications: they come before connection tracking (policing and marking can)"
}

// nbarProblems are uses of applications that can never match.
func nbarProblems(c *Config) []string {
	var out []string
	if q := c.QoS; q != nil {
		if q.uses(q.policyMap(q.ControlPlane), qosHasApp) {
			out = append(out, "control-plane: match protocol with an application matches nothing: only forwarded connections are recognised")
		}
		for _, qi := range q.Interfaces {
			if why := nbarNoQueue(q, q.policyMap(qi.Input), qosDirIn); why != "" {
				out = append(out, "interface "+qi.Name+": "+why)
			}
		}
	}
	if p := c.PBR; p != nil && c.Policy != nil {
		for _, rm := range []string{p.Local, p.Local6} {
			for _, e := range c.Policy.RouteMaps[rm] {
				if len(e.Match.Protocol) > 0 {
					out = append(out, fmt.Sprintf("route-map %s sequence %d: match protocol matches nothing in ip local policy: only forwarded connections are recognised", rm, e.Seq))
				}
			}
		}
	}
	return out
}

func nbarVPPModes(c *Config, set func(name, why string)) {
	for _, i := range c.NBAR.discovery() {
		if m := subIfaceRE.FindStringSubmatch(i); m != nil {
			i = m[1]
		}
		set(i, "application recognition (ip nbar protocol-discovery)")
	}
}

// ---------------------------------------------------------------- validation

func validNBARName(s string) error {
	if err := validObjName(s); err != nil {
		return fmt.Errorf("ip nbar custom: bad name %q", s)
	}
	if nbarBuiltin(s) != nil || s == nbarUnknownName || !nbarIsApp(s) || s == "any" {
		return fmt.Errorf("ip nbar custom: %s is a built-in protocol", s)
	}
	return nil
}

func validNBARPattern(s string) error {
	host := strings.TrimPrefix(strings.TrimPrefix(s, "*"), ".")
	bad := strings.Contains(host, "*") || strings.HasPrefix(host, ".") || s != strings.ToLower(s) || len(s) > nbarMaxName
	if !bad && s[0] != '*' {
		bad = nbarHostName([]byte(s)) != s
	} else if !bad {
		bad = len(host) < 3 || nbarHostName([]byte("a."+host)) != "a."+host
	}
	if bad {
		return fmt.Errorf("ip nbar custom: server-name %q: host.example.com, *.example.com or *example.com, in lower case", s)
	}
	return nil
}

func validateNBAR(c *Config) error {
	n := c.NBAR
	if n != nil {
		if len(n.Custom) > nbarMaxCustom {
			return fmt.Errorf("ip nbar custom: at most %d applications", nbarMaxCustom)
		}
		seen := map[string]bool{}
		for _, a := range n.Custom {
			if err := validNBARName(a.Name); err != nil {
				return err
			}
			if seen[a.Name] {
				return fmt.Errorf("ip nbar custom %s is configured twice", a.Name)
			}
			seen[a.Name] = true
			if len(a.ServerNames) > nbarMaxPatterns || len(a.Ports) > nbarMaxPorts {
				return fmt.Errorf("ip nbar custom %s: at most %d server names and %d port lines", a.Name, nbarMaxPatterns, nbarMaxPorts)
			}
			for _, s := range a.ServerNames {
				if s == "" {
					return errors.New("ip nbar custom: empty server-name")
				}
				if err := validNBARPattern(s); err != nil {
					return err
				}
			}
			for _, p := range a.Ports {
				if p.Proto != "tcp" && p.Proto != "udp" || p.First < 1 || p.First > 65535 || p.Last != 0 && (p.Last <= p.First || p.Last > 65535) {
					return fmt.Errorf("ip nbar custom %s: tcp or udp and ports 1-65535, a range from low to high", a.Name)
				}
				if p.Last-p.First >= nbarMaxRange {
					return fmt.Errorf("ip nbar custom %s: a range has at most %d ports", a.Name, nbarMaxRange)
				}
			}
		}
		for _, i := range n.Discovery {
			if err := validIfname(i); err != nil {
				return fmt.Errorf("ip nbar protocol-discovery: %w", err)
			}
		}
	}
	if err := validateNBARSites(c); err != nil { // qos_tune.go
		return err
	}
	if c.Flow != nil && nbarActive(c) && len(flowSlots(c.Flow)) > nbarFlowSlots {
		return fmt.Errorf("application recognition (ip nbar protocol-discovery, match protocol) and flow monitors on more than %d interfaces exclude each other: they share the labels of connections", nbarFlowSlots)
	}
	return nil
}

// nbarKnown checks the name of an application that a class-map or route-map uses.
func nbarKnown(c *Config, name string) error {
	if name == nbarUnknownName || nbarBuiltin(name) != nil ||
		c.NBAR != nil && slices.ContainsFunc(c.NBAR.Custom, func(a NBARCustom) bool { return a.Name == name }) {
		return nil
	}
	return fmt.Errorf("match protocol %s: no such application (show ip nbar protocol-id lists them, ip nbar custom adds one)", name)
}

// nbarIDsOf are the numbers of names that validation has accepted.
func nbarIDsOf(c *Config, names []string) []int {
	t := newNBARTable(c.nbarConfig())
	var out []int
	for _, n := range names {
		if id := t.ids[n]; id != 0 {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nbarQoSConds is "match [not] protocol APPLICATION" in a class-map.
func (w *qosNftWriter) nbarConds(m QoSMatch, at *qosWhere) []qosCond {
	ids := nbarIDsOf(w.c, []string{m.app()})
	// neither the queues of received packets, nor the control plane, nor the tables of
	// sessions see a recognised connection (nbarProblems)
	if len(ids) == 0 || at.dir != qosDirIn && at.dir != qosDirOut || at.iface == sessDev {
		return nil
	}
	return []qosCond{{"", nbarExpr(ids, m.Not, false)}}
}

// ---------------------------------------------------------------- the nftables table

const nbarNftClear = "table inet " + nbarTableName + " {}\ndelete table inet " + nbarTableName + "\n"

// nbarCounter names the counter of an application on an interface.
func nbarCounter(dir string, iface, app int) string { return fmt.Sprintf("%s%d_%d", dir, iface, app) }

// nbarScript is the table for a configuration; "" when nothing uses applications.
func nbarScript(c *Config) string {
	if !nbarActive(c) {
		return ""
	}
	t := newNBARTable(c.nbarConfig())
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	b.WriteString(nbarNftClear)
	w("table inet %s {", nbarTableName)
	for _, s := range [][2]string{{"hosts4", "ipv4_addr"}, {"hosts6", "ipv6_addr"}} {
		w("  set %s {\n    type %s\n    size %d\n    flags dynamic,timeout\n    timeout 30s\n  }", s[0], s[1], nbarHostsMax)
	}
	if want := nbarIDsOf(c, nbarPBRApps(c)); len(want) > 0 {
		nbarFirstChain(w, t, want)
	}
	nbarCountChains(w, t, c.NBAR.discovery())
	mask := nbarNft(255, 0)
	// never used: the kernel gives connections room for labels only while a rule sets some
	w("  chain labels {\n    ct label set %s\n  }", nbarNft(255, 255))
	w("  chain copy {")
	// an IPv6 host has as many addresses as it likes in its /64, which counts as one host
	for _, f := range [][2]string{{"4", "ip saddr"}, {"6", "ip6 saddr and ffff:ffff:ffff:ffff::"}} {
		w("    add @hosts%s { ct original %s limit rate over %d/second burst %d packets } counter name over_host return", f[0], f[1], nbarHostRate, nbarHostRate)
	}
	w("    limit rate over %d/second burst %d packets counter name over_total return", nbarTotalRate, nbarTotalRate/2)
	w("    counter name copied log group %d snaplen %d queue-threshold 1", nbarLogGroup, nbarSnaplen)
	w("  }")
	for _, n := range []string{"over_host", "over_total", "copied"} {
		w("  counter %s {\n  }", n)
	}
	// after the firewall (filter), so that only what it lets through is looked at, and
	// before connections go to the flowtable (filter + 10, fwaccel.go), which waits for
	// the answer. "ct packets" is 0 for connections that began before counting: they
	// are not looked at.
	w("  chain look {")
	w("    type filter hook forward priority filter + 6; policy accept;")
	w("    ct packets 1-%d ct label & (%s) == (%s) jump pick", nbarLook, mask, nbarNft(0, 0))
	w("  }")
	w("  chain pick {")
	w("    meta l4proto tcp tcp flags & (syn | fin | rst) == 0 meta length > 60 goto copy")
	w("    meta l4proto udp goto copy")
	w("  }")
	w("}")
	return b.String()
}

// nbarFirstChain expects an application from the first packet on, for policy routing: what
// the same host reached at that address and port before, what the router's DNS server
// answered it, or the port.
func nbarFirstChain(w func(string, ...any), t *nbarTable, want []int) {
	for _, f := range [][2]string{{"4", "ipv4_addr"}, {"6", "ipv6_addr"}} {
		w("  map seen%s {\n    type %s . %s . inet_proto . inet_service : ct_label\n    size %d\n  }", f[0], f[1], f[1], nbarLearnMax)
		w("  map asked%s {\n    type %s . %s : ct_label\n    size %d\n  }", f[0], f[1], f[1], nbarLearnMax)
	}
	var ports []string
	for p, id := range t.ports {
		if slices.Contains(want, id) {
			ports = append(ports, fmt.Sprintf("%s . %d : %s", map[uint8]string{6: "tcp", 17: "udp"}[p.Proto], p.Port, nbarNft(0, id)))
		}
	}
	slices.Sort(ports)
	none := "ct label & (" + nbarNft(0, 255) + ") == (" + nbarNft(0, 0) + ")"
	w("  chain expect {")
	// a repeated first packet must not add a second number to the first
	w("    ct label & (%s) != (%s) return", nbarNft(0, 255), nbarNft(0, 0))
	w("    ct label set ip saddr . ip daddr . meta l4proto . th dport map @seen4")
	w("    ct label set ip6 saddr . ip6 daddr . meta l4proto . th dport map @seen6")
	w("    %s ct label set ip saddr . ip daddr map @asked4", none)
	w("    %s ct label set ip6 saddr . ip6 daddr map @asked6", none)
	if len(ports) > 0 {
		w("    %s ct label set meta l4proto . th dport map { %s }", none, strings.Join(ports, ", "))
	}
	w("  }")
	w("  chain first {")
	// after connection tracking (-200), before policy routing (mangle, -150)
	w("    type filter hook prerouting priority -160; policy accept;")
	w("    ct state new meta l4proto { tcp, udp } jump expect")
	w("  }")
}

// nbarCountChains count the packets of every application on the interfaces with
// protocol discovery.
func nbarCountChains(w func(string, ...any), t *nbarTable, ifs []string) {
	if len(ifs) == 0 {
		return
	}
	ids := sortedInts(t.names)
	for _, d := range []struct{ dir, hook, word, prio string }{{"in", "prerouting", "iifname", "-140"}, {"out", "postrouting", "oifname", "mangle + 6"}} {
		for i := range ifs {
			var m []string
			for _, id := range ids {
				w("  counter %s {\n  }", nbarCounter(d.dir, i, id))
				m = append(m, nbarNft(id, 0)+" : \""+nbarCounter(d.dir, i, id)+"\"")
			}
			m = append(m, nbarNft(0, 0)+" : \""+nbarCounter(d.dir, i, nbarUnknown)+"\"")
			w("  chain %s%d {\n    counter name ct label & (%s) map { %s }\n  }", d.dir, i, nbarNft(255, 0), strings.Join(m, ", "))
		}
		w("  chain count_%s {", d.dir)
		w("    type filter hook %s priority %s; policy accept;", d.hook, d.prio)
		for i, n := range ifs {
			w("    %s %s jump %s%d", d.word, nftQuote(n), d.dir, i)
		}
		w("  }")
	}
}

func sortedInts[V any](m map[int]V) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- IOS

func (b *iosB) nbar() *NBARConfig {
	if b.c.NBAR == nil {
		b.c.NBAR = &NBARConfig{}
	}
	return b.c.NBAR
}

func (n *NBARConfig) customApp(name string) *NBARCustom {
	for i := range n.Custom {
		if n.Custom[i].Name == name {
			return &n.Custom[i]
		}
	}
	n.Custom = append(n.Custom, NBARCustom{Name: name})
	return &n.Custom[len(n.Custom)-1]
}

func addNBARGrammar(g map[string]*cliNode) {
	name := func(b *iosB, t []string) error { // ip nbar custom NAME composite server-name PATTERN
		if err := validNBARName(t[3]); err != nil {
			return err
		}
		p := strings.ToLower(t[6])
		if err := validNBARPattern(p); err != nil {
			return err
		}
		if a := b.nbar().customApp(t[3]); !slices.Contains(a.ServerNames, p) {
			a.ServerNames = append(a.ServerNames, p)
		}
		return nil
	}
	port := func(b *iosB, t []string) error { // ip nbar custom NAME tcp|udp PORT | range A B
		if err := validNBARName(t[3]); err != nil {
			return err
		}
		p := NBARCustomPort{Proto: t[4]}
		if t[5] == "range" {
			p.First, p.Last = atoi(t[6]), atoi(t[7])
			if p.First >= p.Last {
				return errors.New("ip nbar custom: a range goes from the lower port to the higher one")
			}
		} else {
			p.First = atoi(t[5])
		}
		if a := b.nbar().customApp(t[3]); !slices.Contains(a.Ports, p) {
			a.Ports = append(a.Ports, p)
		}
		return nil
	}
	proto := func(word, help string) *cliNode {
		return kw(word, help,
			param("<1-65535>", "Port of the server").set(port).many(),
			kw("range", "Range of ports", param("<1-65535>", "First port", param("<1-65535>", "Last port").set(port).many())))
	}
	ip := childNamed(g[modeGlobal], "ip")
	ip.children = append(ip.children, kw("nbar", "Application recognition",
		kw("custom", "An application of your own",
			param("WORD", "Name of the application",
				kw("composite", "Recognise it by what its servers are called",
					kw("server-name", "Name in TLS, QUIC and HTTP: host.example.com, *.example.com or *example.com",
						param("WORD", "Server name").set(name).many())),
				proto("tcp", "Recognise it by a TCP port"), proto("udp", "Recognise it by a UDP port")))))
	ifIP := childNamed(g[modeIf], "ip")
	ifIP.children = append(ifIP.children, kw("nbar", "Application recognition",
		kw("protocol-discovery", "Count the traffic of each application").set(func(b *iosB, _ []string) error {
			if n := b.nbar(); !slices.Contains(n.Discovery, b.iface) {
				n.Discovery = append(n.Discovery, b.iface)
			}
			return nil
		})))
	match := childNamed(g[modeRouteMap], "match")
	match.children = append(match.children, kw("protocol", "Application of the connection (policy routing)",
		param("LINE", "Applications (show ip nbar protocol-id)").set(func(b *iosB, t []string) error {
			b.rmEntry().Match.Protocol = strings.Fields(t[2])
			return nil
		})))
}

func renderNBAR(w func(depth int, f string, a ...any), sep func(), c *Config) {
	if c.NBAR == nil || len(c.NBAR.Custom) == 0 {
		return
	}
	for _, a := range c.NBAR.Custom {
		for _, s := range a.ServerNames {
			w(0, "ip nbar custom %s composite server-name %s", a.Name, s)
		}
		for _, p := range a.Ports {
			if p.Last != 0 {
				w(0, "ip nbar custom %s %s range %s %s", a.Name, p.Proto, strconv.Itoa(p.First), strconv.Itoa(p.Last))
			} else {
				w(0, "ip nbar custom %s %s %d", a.Name, p.Proto, p.First)
			}
		}
	}
	sep()
}

func renderNBARInterfaces(c *Config, add func(iface, line string)) {
	for _, i := range c.NBAR.discovery() {
		add(i, "ip nbar protocol-discovery")
	}
}
