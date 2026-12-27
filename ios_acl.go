package main

// IOS grammar and rendering for extended and IPv6 access list entries, their
// binding to interfaces (ip access-group, ipv6 traffic-filter) and firewall
// acceleration. One entry grammar serves "ip access-list extended", numbered
// "access-list 100-199" and "ipv6 access-list".

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const modeExtACL = "config-ext-nacl"

var icmp4Names = map[string]int{"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5, "echo": 8,
	"router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12,
	"timestamp-request": 13, "timestamp-reply": 14}
var icmp6Names = map[string]int{"unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
	"echo-request": 128, "echo-reply": 129, "router-solicitation": 133, "router-advertisement": 134,
	"nd-ns": 135, "nd-na": 136}

func icmpNames(v6 bool) map[string]int {
	if v6 {
		return icmp6Names
	}
	return icmp4Names
}

var portOps = []string{"eq", "neq", "lt", "gt", "range"}

// aceOptions are the options that may follow an entry's addresses, in any order;
// each leads back to the list. tcp adds the TCP flag matches.
func aceOptions(tcp, v6 bool, set func(*iosB, []string) error) []*cliNode {
	var leaves []*cliNode // terminals: they continue with the options
	leaf := func(n *cliNode) *cliNode { n.set(set).many(); leaves = append(leaves, n); return n }
	ops := func(lo, hi string, help string) []*cliNode {
		val := func(h string) *cliNode { return leaf(param("<"+lo+"-"+hi+">", h)) }
		return []*cliNode{
			kw("eq", "Match only packets with a given "+help, val("Value")),
			kw("neq", "Match only packets not with a given "+help, val("Value")),
			kw("lt", "Match only packets with a lower "+help, val("Value")),
			kw("gt", "Match only packets with a greater "+help, val("Value")),
			kw("range", "Match only packets in a range of "+help,
				param("<"+lo+"-"+hi+">", "Low value", val("High value"))),
		}
	}
	logN := leaf(kw("log", "Log matches against this entry",
		leaf(param("WORD", "Cookie: the prefix of the log message"))))
	dscp := []*cliNode{leaf(param("<0-63>", "Differentiated services codepoint value"))}
	for _, n := range sortedKeys(dscpNames) {
		dscp = append(dscp, leaf(kw(n, fmt.Sprintf("DSCP %d", dscpNames[n]))))
	}
	opts := []*cliNode{logN,
		leaf(kw("log-input", "Log matches against this entry, with the input interface")),
		leaf(kw("inactive", "Keep the entry but do not use it")),
		kw("dscp", "Match packets with a given DSCP value", dscp...),
		kw("ttl", "Match packets with a given TTL (hop limit in IPv6)", ops("0", "255", "TTL")...),
		kw("packet-length", "Match packets with a given IP packet length", ops("0", "65535", "length")...),
		kw("time-range", "Match only while a time range is active", leaf(param("WORD", "Time range name"))),
		kw("mac-source", "Match the source MAC address (inbound lists)",
			leaf(param("H.H.H", "MAC address")),
			kw("object-group", "MAC object group", leaf(param("WORD", "Object group name")))),
	}
	// limits (fw_aclx.go)
	perSrc := func() *cliNode { return leaf(kw("per-source", "One budget per source address")) }
	burst := kw("burst", "Packets allowed above the rate at once", leaf(param("<1-1000000>", "Packets", perSrc())))
	var units []*cliNode
	for _, u := range []string{"second", "minute"} {
		units = append(units, leaf(kw(u, "Packets per "+u, burst, perSrc())))
	}
	opts = append(opts,
		kw("rate-limit", "Permit only up to a packet rate; the rest falls through", param("<1-1000000>", "Packets", units...)),
		kw("connection-limit", "Permit only up to a number of connections; the rest falls through",
			leaf(param("<1-1000000>", "Connections", perSrc()))),
		synproxyGrammar(leaf),
		kw("add-to-group", "Add the source address to a dynamic object group",
			leaf(param("WORD", "Dynamic object group name",
				kw("timeout", "Remove the address after a time", leaf(param("<1-2147483>", "Seconds")))))))
	if v6 {
		opts = append(opts,
			leaf(kw("hbh", "Match packets with a hop-by-hop options header")),
			leaf(kw("routing", "Match packets with a routing header")),
			kw("routing-type", "Match packets with a routing header of a type", leaf(param("<0-255>", "Routing header type"))),
			leaf(kw("dest-option", "Match packets with a destination options header")))
	}
	if tcp {
		flags := func(word, help string) *cliNode {
			f := leaf(param("+|-FLAG", "+ack +fin +psh +rst +syn +urg, or - for cleared (match-any: + only)"))
			f.children = append(f.children, f)
			return kw(word, help, f)
		}
		opts = append(opts, leaf(kw("established", "Match established connections (ACK or RST set)")),
			flags("match-all", "Match when all the given flags are as given"),
			flags("match-any", "Match when any of the given flags is set"))
		for _, f := range []string{"ack", "fin", "psh", "rst", "syn", "urg"} {
			opts = append(opts, leaf(kw(f, "Match on the "+strings.ToUpper(f)+" bit")))
		}
	}
	for _, l := range leaves {
		l.children = append(l.children, opts...)
	}
	return opts
}

// aceGrammar returns the nodes that follow "permit" or "deny".
func aceGrammar(v6 bool, set func(*iosB, []string) error) []*cliNode {
	plainOpts := aceOptions(false, v6, set)
	tcpOpts := aceOptions(true, v6, set)
	leaf := func(n *cliNode, opts []*cliNode) *cliNode {
		n.set(set).many()
		n.children = append(n.children, opts...)
		return n
	}
	// ops returns eq/neq/lt/gt/range whose last value continues with next and,
	// when terminal is set, ends the entry
	ops := func(next []*cliNode, terminal []*cliNode) []*cliNode {
		val := func(help string) *cliNode {
			n := param("<0-65535>", help, next...)
			if terminal != nil {
				leaf(n, terminal)
			}
			return n
		}
		return []*cliNode{
			kw("eq", "Match only packets on a given port number", val("Port number")),
			kw("neq", "Match only packets not on a given port number", val("Port number")),
			kw("lt", "Match only packets with a lower port number", val("Port number")),
			kw("gt", "Match only packets with a greater port number", val("Port number")),
			kw("range", "Match only packets in the range of port numbers",
				param("<0-65535>", "Low port number", val("High port number"))),
		}
	}
	// addrs returns the address forms; with terminal set, each ends the entry and
	// continues with those options
	addrs := func(next []*cliNode, terminal []*cliNode, what string) []*cliNode {
		end := func(n *cliNode) *cliNode {
			n.children = append(n.children, next...)
			if terminal != nil {
				leaf(n, terminal)
			}
			return n
		}
		og := kw("object-group", what+" network object group", end(param("WORD", "Object group name")))
		if v6 {
			return []*cliNode{
				og,
				end(kw("any", "Any "+what+" host")),
				kw("host", "A single "+what+" host", end(param("X:X::X", what+" address"))),
				end(param("X:X::X/M", what+" prefix")),
			}
		}
		return []*cliNode{
			og,
			end(kw("any", "Any "+what+" host")),
			kw("host", "A single "+what+" host", end(param("A.B.C.D", what+" address"))),
			param("A.B.C.D", what+" address", end(param("A.B.C.D", what+" wildcard bits"))),
		}
	}
	code := leaf(param("<0-255>", "ICMP message code"), plainOpts)
	icmpTail := []*cliNode{leaf(param("<0-255>", "ICMP message type", code), plainOpts)}
	names := icmpNames(v6)
	for _, n := range sortedKeys(names) {
		icmpTail = append(icmpTail, leaf(kw(n, fmt.Sprintf("ICMP type %d", names[n])), plainOpts))
	}
	ported := func(opts []*cliNode) []*cliNode {
		dst := addrs(ops(nil, opts), opts, "Destination")
		return addrs(append(ops(dst, nil), dst...), nil, "Source")
	}
	plain := func(tail []*cliNode, opts []*cliNode) []*cliNode {
		return addrs(addrs(tail, opts, "Destination"), nil, "Source")
	}
	any := "ip"
	if v6 {
		any = "ipv6"
	}
	out := []*cliNode{
		kw(any, "Any Internet Protocol", plain(nil, plainOpts)...),
		kw("tcp", "Transmission Control Protocol", ported(tcpOpts)...),
		kw("udp", "User Datagram Protocol", ported(plainOpts)...),
		kw("icmp", "Internet Control Message Protocol", plain(icmpTail, plainOpts)...),
	}
	for _, p := range []string{"gre", "esp", "ahp", "ospf", "eigrp", "pim", "igmp"} {
		if v6 && p == "igmp" {
			continue
		}
		out = append(out, kw(p, strings.ToUpper(p)+" protocol", plain(nil, plainOpts)...))
	}
	out = append(out, kw("object-group", "Service object group", param("WORD", "Object group name", plain(nil, plainOpts)...)))
	return append(out, param("<0-255>", "An IP protocol number", plain(nil, plainOpts)...))
}

// parseACE reads an entry from its tokens, t[at] being the action.
func parseACE(t []string, at int, v6 bool) (ACE, error) {
	e := ACE{Action: t[at]}
	if e.Action == "remark" {
		e.Remark = t[at+1]
		if len(e.Remark) > 100 {
			return e, fmt.Errorf("a remark has at most 100 characters")
		}
		return e, nil
	}
	i := at + 1
	if t[i] == "object-group" {
		e.ServiceGroup = t[i+1]
		i++
	} else if p := t[i]; p != "ip" && p != "ipv6" {
		e.Protocol = p
	}
	i++
	addr := func() (string, error) {
		switch {
		case t[i] == "object-group":
			i += 2
			return "og:" + t[i-1], nil
		case t[i] == "any":
			i++
			return "any", nil
		case t[i] == "host":
			a := netip.MustParseAddr(t[i+1])
			i += 2
			return netip.PrefixFrom(a, a.BitLen()).String(), nil
		case v6:
			i++
			return netip.MustParsePrefix(t[i-1]).Masked().String(), nil
		}
		s, err := aclSource(t[i : i+2])
		i += 2
		return s, err
	}
	port := func() string {
		if i >= len(t) || !slices.Contains(portOps, t[i]) {
			return ""
		}
		if t[i] == "range" {
			i += 3
			return strings.Join(t[i-3:i], " ")
		}
		i += 2
		return strings.Join(t[i-2:i], " ")
	}
	var err error
	if e.Source, err = addr(); err != nil {
		return e, err
	}
	if g, ok := strings.CutPrefix(e.Source, "og:"); ok {
		e.Source, e.SourceGroup = "", g
	}
	l4 := e.Protocol == "tcp" || e.Protocol == "udp"
	if l4 {
		e.SourcePort = port()
	}
	if e.Destination, err = addr(); err != nil {
		return e, err
	}
	if g, ok := strings.CutPrefix(e.Destination, "og:"); ok {
		e.Destination, e.DestGroup = "", g
	}
	if l4 {
		e.DestPort = port()
	}
	var flagWords []string
	flagMode := ""
	cmp := func() string { // eq N | range A B ..., leaving i on its last token
		s := port()
		i--
		return s
	}
	for ; i < len(t); i++ {
		switch tok := t[i]; {
		case tok == "log" || tok == "log-input":
			e.Log = true
			if tok == "log" && i+1 < len(t) && !aceOptionWord(t[i+1]) {
				i++
				e.LogCookie = t[i]
			}
		case tok == "established":
			e.Established = true
		case aceExtWord(tok):
			if _, err := parseACEExt(&e, t, &i); err != nil {
				return e, err
			}
		case tok == "inactive":
			e.Inactive = true
		case tok == "dscp":
			i++
			v, ok := dscpNames[t[i]]
			if !ok {
				v, _ = strconv.Atoi(t[i])
			}
			e.DSCP = &v
		case tok == "ttl":
			i++
			e.TTL = cmp()
		case tok == "packet-length":
			i++
			e.Length = cmp()
		case tok == "time-range":
			i++
			e.TimeRange = t[i]
		case tok == "mac-source":
			i++
			if t[i] == "object-group" {
				i++
				e.MACSource = "object-group " + t[i]
			} else {
				m, err := net.ParseMAC(t[i])
				if err != nil {
					return e, fmt.Errorf("bad MAC address %q", t[i])
				}
				e.MACSource = m.String()
			}
		case tok == "match-all" || tok == "match-any":
			if flagMode != "" && flagMode != tok {
				return e, fmt.Errorf("give match-all or match-any, not both")
			}
			flagMode = tok
		case tcpFlagBits[tok] != 0:
			if flagMode == "match-any" {
				return e, fmt.Errorf("give match-any or single flags, not both")
			}
			flagMode = "match-all"
			flagWords = append(flagWords, "+"+tok)
		case len(tok) > 1 && (tok[0] == '+' || tok[0] == '-') && flagMode != "":
			flagWords = append(flagWords, tok)
		case e.Protocol == "icmp" && e.ICMPType == nil:
			v, ok := icmpNames(v6)[tok]
			if !ok {
				v, _ = strconv.Atoi(tok)
			}
			e.ICMPType = &v
		case e.Protocol == "icmp" && e.ICMPCode == nil:
			v, _ := strconv.Atoi(tok)
			e.ICMPCode = &v
		default:
			return e, fmt.Errorf("unexpected %q", tok)
		}
	}
	if flagMode != "" {
		if len(flagWords) == 0 {
			return e, fmt.Errorf("%s needs at least one +FLAG or -FLAG", flagMode)
		}
		e.TCPFlags = flagMode + " " + strings.Join(flagWords, " ")
	}
	_, err = aceRule(e, v6)
	return e, err
}

// aceOptionWord tells whether a token starts another option (so it is not a log cookie).
func aceOptionWord(s string) bool {
	switch s {
	case "log", "log-input", "inactive", "dscp", "ttl", "packet-length", "time-range", "mac-source", "established", "match-all", "match-any":
		return true
	}
	return tcpFlagBits[s] != 0 || aceExtWord(s)
}

func (b *iosB) extACL(name string) *ExtAccessList {
	f := b.fw()
	for i := range f.ExtAccessLists {
		if f.ExtAccessLists[i].Name == name {
			return &f.ExtAccessLists[i]
		}
	}
	f.ExtAccessLists = append(f.ExtAccessLists, ExtAccessList{Name: name})
	return &f.ExtAccessLists[len(f.ExtAccessLists)-1]
}

// seqActions are "permit|deny ..." and "remark TEXT"; set reads the entry from
// position at.
func seqActions(v6 bool, set func(b *iosB, t []string, at int) error, at int) []*cliNode {
	f := func(b *iosB, t []string) error { return set(b, t, at) }
	var out []*cliNode
	for _, a := range []string{"permit", "deny"} {
		out = append(out, kw(a, "Specify packets to "+a, aceGrammar(v6, f)...))
	}
	return append(out, kw("remark", "Access list entry comment", param("LINE", "Comment, up to 100 characters").set(f).many()))
}

// extACLGrammar is "ip access-list extended NAME" and its sub-mode.
func extACLGrammar() (global, sub *cliNode) {
	global = kw("extended", "Extended access list",
		param("WORD", "Access list name").enter(modeExtACL).set(func(b *iosB, t []string) error {
			b.ext = t[3]
			b.extACL(b.ext)
			return nil
		}))
	set := func(b *iosB, t []string, at int) error {
		e, err := parseACE(t, at, false)
		if err != nil {
			return err
		}
		if at == 1 {
			e.Sequence = atoi(t[0])
		}
		l := b.extACL(b.ext)
		l.Entries = append(l.Entries, e)
		return nil
	}
	nodes := append(seqActions(false, set, 0), param("<1-2147483647>", "Sequence number", seqActions(false, set, 1)...))
	return global, kw("", "", nodes...)
}

// numberedExtGrammar is "access-list <100-199> permit|deny|remark ...".
func numberedExtGrammar() []*cliNode {
	set := func(b *iosB, t []string, at int) error {
		e, err := parseACE(t, at, false)
		if err != nil {
			return err
		}
		l := b.extACL(t[1])
		l.Entries = append(l.Entries, e)
		return nil
	}
	var out []*cliNode
	for _, r := range []string{"<100-199>", "<2000-2699>"} {
		out = append(out, param(r, "Extended access list number", seqActions(false, set, 2)...))
	}
	return out
}

// ipv6ACEGrammar is what "ipv6 access-list" mode takes: [sequence N] permit|deny|remark.
func ipv6ACEGrammar() []*cliNode {
	set := func(b *iosB, t []string, at int) error {
		e, err := parseACE(t, at, true)
		if err != nil {
			return err
		}
		if at == 2 {
			e.Sequence = atoi(t[1])
		}
		l := b.ipv6ACL(b.acl6)
		l.Entries = append(l.Entries, e)
		return nil
	}
	return append(seqActions(true, set, 0), kw("sequence", "Sequence number of the entry",
		param("<1-4294967295>", "Sequence number", seqActions(true, set, 2)...)))
}

// renderACEs writes the entries of a named extended list, numbered as IOS XE shows them.
func renderACEs(es []ACE, w func(int, string, ...any)) {
	for _, e := range es {
		w(1, "%d %s", e.Sequence, aceText(e, false))
	}
}

// renderIPv6ACEs writes the entries of an IPv6 list: "sequence N" only where the
// number is not the one the entry would get anyway.
func renderIPv6ACEs(es []ACE, w func(int, string, ...any)) {
	top := 0
	for _, e := range es {
		if e.Sequence != 0 && e.Sequence != top+10 {
			w(1, "sequence %d %s", e.Sequence, aceText(e, true))
		} else {
			w(1, "%s", aceText(e, true))
		}
		top = max(top, e.Sequence)
	}
}

// accessGroupGrammar is "ip access-group" / "ipv6 traffic-filter" under an interface.
func accessGroupGrammar(v6 bool) *cliNode {
	set := func(b *iosB, t []string) error {
		g := AccessGroup{Interface: b.iface, List: t[2], Direction: t[3], IPv6: v6}
		f := b.fw()
		f.AccessGroups = append(slices.DeleteFunc(f.AccessGroups, func(x AccessGroup) bool {
			return x.Interface == g.Interface && x.Direction == g.Direction && x.IPv6 == v6
		}), g)
		return nil
	}
	word, help := "access-group", "Apply an access list to the interface"
	if v6 {
		word, help = "traffic-filter", "Apply an IPv6 access list to the interface"
	}
	return kw(word, help,
		param("WORD", "Access list name or number",
			kw("in", "Filter incoming packets").set(set).many(),
			kw("out", "Filter outgoing packets").set(set).many()))
}

func (b *iosB) accelIf() *FWAccelInterface {
	f := b.fw()
	if a := f.accelIf(b.iface); a != nil {
		return a
	}
	f.AccelInterfaces = append(f.AccelInterfaces, FWAccelInterface{Name: b.iface})
	return &f.AccelInterfaces[len(f.AccelInterfaces)-1]
}

// fwInterfaceGrammar is "firewall acceleration ..." under an interface.
func fwInterfaceGrammar() *cliNode {
	xdp := func(mode string) func(b *iosB, _ []string) error {
		return func(b *iosB, _ []string) error { b.accelIf().XDP = mode; return nil }
	}
	return kw("firewall", "Firewall settings of the interface",
		kw("acceleration", "Accelerate the firewall on this interface",
			kw("flowtable", "Forward established connections through the flowtable").set(func(b *iosB, _ []string) error {
				b.accelIf().Flowtable = true
				return nil
			}),
			kw("xdp", "Drop what the inbound access lists deny in XDP",
				kw("native", "Only in the driver").set(xdp("native")).key(3),
				kw("generic", "In the kernel's generic XDP hook").set(xdp("generic")).key(3),
			).set(xdp("auto")).key(3)))
}

func (b *iosB) accel() *FWAcceleration {
	f := b.fw()
	if f.Acceleration == nil {
		f.Acceleration = &FWAcceleration{}
	}
	return f.Acceleration
}

// fwAccelGrammar is "acceleration ..." in firewall mode.
func fwAccelGrammar() *cliNode {
	return kw("acceleration", "Accelerate the firewall",
		kw("flowtable", "Offload established connections to the nftables flowtable",
			kw("hardware-offload", "Ask the NICs to forward offloaded connections").set(func(b *iosB, _ []string) error {
				b.accel().Flowtable, b.accel().HardwareOffload = true, true
				return nil
			}).key(2),
		).set(func(b *iosB, _ []string) error { b.accel().Flowtable = true; return nil }).key(2),
		kw("xdp", "Compile inbound access lists into XDP programs").set(func(b *iosB, _ []string) error {
			b.accel().XDP = true
			return nil
		}))
}

// renderExtACLs writes extended access lists.
func renderExtACLs(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	for _, l := range f.ExtAccessLists {
		if numberedExtACL(l.Name) {
			for _, e := range l.Entries {
				w(0, "access-list %s %s", l.Name, aceText(e, false))
			}
			continue
		}
		w(0, "ip access-list extended %s", l.Name)
		renderACEs(l.Entries, w)
	}
	if f.ACLLogInterval > 0 {
		w(0, "ip access-list logging interval %d", f.ACLLogInterval)
	}
	if len(f.ExtAccessLists) > 0 || f.ACLLogInterval > 0 {
		sep()
	}
}

// aclLoggingGrammar is "ip access-list logging interval MS".
func aclLoggingGrammar() *cliNode {
	return kw("logging", "Control access list logging",
		kw("interval", "Minimum interval between log lines of an entry",
			param("<1-3600000>", "Milliseconds").set(func(b *iosB, t []string) error {
				b.fw().ACLLogInterval = atoi(t[4])
				return nil
			})))
}

// renderFWInterface adds the interface lines of access groups and acceleration.
func renderFWInterface(f *FirewallConfig, add func(iface, line string)) {
	renderZoneMembers(f, add)
	for _, v := range f.VerifyUnicast {
		line := map[bool]string{false: "ip", true: "ipv6"}[v.IPv6] + " verify unicast source reachable-via " + v.Mode
		if v.AllowDefault {
			line += " allow-default"
		}
		add(v.Interface, line)
	}
	for _, i := range f.DropBogons {
		add(i, "firewall drop-bogons")
	}
	macAccessGroupLines(f, add) // bridge firewall (ios_fwbridge.go)
	for _, g := range f.AccessGroups {
		word := "ip access-group"
		if g.IPv6 {
			word = "ipv6 traffic-filter"
		}
		add(g.Interface, fmt.Sprintf("%s %s %s", word, g.List, g.Direction))
	}
	for _, a := range f.AccelInterfaces {
		if a.Flowtable {
			add(a.Name, "firewall acceleration flowtable")
		}
		switch a.XDP {
		case "auto":
			add(a.Name, "firewall acceleration xdp")
		case "native", "generic":
			add(a.Name, "firewall acceleration xdp "+a.XDP)
		}
	}
}

// renderFWAccel writes the "acceleration" lines of firewall mode.
func renderFWAccel(f *FirewallConfig, w func(int, string, ...any)) {
	a := f.Acceleration
	if a == nil {
		return
	}
	switch {
	case a.Flowtable && a.HardwareOffload:
		w(1, "acceleration flowtable hardware-offload")
	case a.Flowtable:
		w(1, "acceleration flowtable")
	}
	if a.XDP {
		w(1, "acceleration xdp")
	}
}
