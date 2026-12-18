package main

// IOS grammar and rendering for extended and IPv6 access list entries, their
// binding to interfaces (ip access-group, ipv6 traffic-filter) and firewall
// acceleration. One entry grammar serves "ip access-list extended", numbered
// "access-list 100-199" and "ipv6 access-list".

import (
	"fmt"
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

// aceGrammar returns the nodes that follow "permit" or "deny".
func aceGrammar(v6 bool, set func(*iosB, []string) error) []*cliNode {
	leaf := func(n *cliNode) *cliNode { return n.set(set).many() }
	logN := leaf(kw("log", "Log matches against this entry"))
	estab := leaf(kw("established", "Match established connections (ACK or RST set)", logN))
	// ops returns eq/neq/lt/gt/range whose last value continues with next
	ops := func(next []*cliNode, terminal bool) []*cliNode {
		val := func(help string) *cliNode {
			n := param("<0-65535>", help, next...)
			if terminal {
				leaf(n)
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
	addrs := func(next []*cliNode, terminal bool, what string) []*cliNode {
		end := func(n *cliNode) *cliNode {
			n.children = next
			if terminal {
				leaf(n)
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
	tcpTail := append(ops([]*cliNode{estab, logN}, true), estab, logN)
	udpTail := append(ops([]*cliNode{logN}, true), logN)
	code := leaf(param("<0-255>", "ICMP message code", logN))
	icmpTail := []*cliNode{leaf(param("<0-255>", "ICMP message type", code, logN)), logN}
	names := icmpNames(v6)
	for _, n := range slices.Sorted(func(y func(string) bool) {
		for k := range names {
			if !y(k) {
				return
			}
		}
	}) {
		icmpTail = append(icmpTail, leaf(kw(n, fmt.Sprintf("ICMP type %d", names[n]), logN)))
	}
	ported := func(tail []*cliNode) []*cliNode {
		dst := addrs(tail, true, "Destination")
		return addrs(append(ops(dst, false), dst...), false, "Source")
	}
	plain := func(tail []*cliNode) []*cliNode { return addrs(addrs(tail, true, "Destination"), false, "Source") }
	any := "ip"
	if v6 {
		any = "ipv6"
	}
	out := []*cliNode{
		kw(any, "Any Internet Protocol", plain([]*cliNode{logN})...),
		kw("tcp", "Transmission Control Protocol", ported(tcpTail)...),
		kw("udp", "User Datagram Protocol", ported(udpTail)...),
		kw("icmp", "Internet Control Message Protocol", plain(icmpTail)...),
	}
	for _, p := range []string{"gre", "esp", "ahp", "ospf", "pim", "igmp"} {
		if v6 && p == "igmp" {
			continue
		}
		out = append(out, kw(p, strings.ToUpper(p)+" protocol", plain([]*cliNode{logN})...))
	}
	out = append(out, kw("object-group", "Service object group", param("WORD", "Object group name", plain([]*cliNode{logN})...)))
	return append(out, param("<0-255>", "An IP protocol number", plain([]*cliNode{logN})...))
}

// parseACE reads an entry from its tokens, t[at] being the action.
func parseACE(t []string, at int, v6 bool) (ACE, error) {
	e := ACE{Action: t[at]}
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
	for ; i < len(t); i++ {
		switch tok := t[i]; {
		case tok == "log":
			e.Log = true
		case tok == "established":
			e.Established = true
		case e.Protocol == "icmp" && e.ICMPType == nil:
			v, ok := icmpNames(v6)[tok]
			if !ok {
				v, _ = strconv.Atoi(tok)
			}
			e.ICMPType = &v
		case e.Protocol == "icmp" && e.ICMPCode == nil:
			v, _ := strconv.Atoi(tok)
			e.ICMPCode = &v
		}
	}
	_, err = aceRule(e, v6)
	return e, err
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

// extACLGrammar is "ip access-list extended NAME" and its sub-mode.
func extACLGrammar() (global, sub *cliNode) {
	global = kw("extended", "Extended access list",
		param("WORD", "Access list name").enter(modeExtACL).set(func(b *iosB, t []string) error {
			b.ext = t[3]
			b.extACL(b.ext)
			return nil
		}))
	set := func(b *iosB, t []string) error {
		e, err := parseACE(t, 0, false)
		if err != nil {
			return err
		}
		l := b.extACL(b.ext)
		l.Entries = append(l.Entries, e)
		return nil
	}
	var actions []*cliNode
	for _, a := range []string{"permit", "deny"} {
		actions = append(actions, kw(a, "Specify packets to "+a, aceGrammar(false, set)...))
	}
	return global, kw("", "", actions...)
}

// numberedExtGrammar is "access-list <100-199> permit|deny ...".
func numberedExtGrammar() []*cliNode {
	set := func(b *iosB, t []string) error {
		e, err := parseACE(t, 2, false)
		if err != nil {
			return err
		}
		l := b.extACL(t[1])
		l.Entries = append(l.Entries, e)
		return nil
	}
	var out []*cliNode
	for _, r := range []string{"<100-199>", "<2000-2699>"} {
		var actions []*cliNode
		for _, a := range []string{"permit", "deny"} {
			actions = append(actions, kw(a, "Specify packets to "+a, aceGrammar(false, set)...))
		}
		out = append(out, param(r, "Extended access list number", actions...))
	}
	return out
}

// ipv6ACEGrammar is what follows permit|deny in "ipv6 access-list".
func ipv6ACEGrammar() []*cliNode {
	set := func(b *iosB, t []string) error {
		e, err := parseACE(t, 0, true)
		if err != nil {
			return err
		}
		l := b.ipv6ACL(b.acl6)
		l.Entries = append(l.Entries, e)
		return nil
	}
	var actions []*cliNode
	for _, a := range []string{"permit", "deny"} {
		actions = append(actions, kw(a, "Specify packets to "+a, aceGrammar(true, set)...))
	}
	return actions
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
		for _, e := range l.Entries {
			w(1, "%s", aceText(e, false))
		}
	}
	if len(f.ExtAccessLists) > 0 {
		sep()
	}
}

// renderFWInterface adds the interface lines of access groups and acceleration.
func renderFWInterface(f *FirewallConfig, add func(iface, line string)) {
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
