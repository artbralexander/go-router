package main

// ============================================================================
// Interface access lists, as on IOS: "ip access-group NAME in|out" and
// "ipv6 traffic-filter NAME in|out" bind a standard, extended or IPv6 access list
// to an interface. Entries are evaluated in order, the first match decides, and
// a list ends in an implicit deny (IPv6 lists first permit neighbor discovery, as
// IOS does). Like IOS ACLs they are stateless: every packet is checked, replies
// included.
//
// The configuration is compiled once into a shared representation (fwPolicy):
// aclProg holds a list's rules in a normalised form. Every backend is generated
// from it:
//   - nftables (always, and always authoritative): one chain per list, jumped
//     to from a prerouting chain before connection tracking (in) and from a
//     postrouting chain after source NAT (out), see aclNftChains;
//   - the flowtable (fwaccel.go) only for interfaces that the eligibility
//     analysis accepts;
//   - the XDP classifier (xdp_acl.go), which drops early what the list denies
//     and passes everything else, unchanged, to the stack and to nftables.
// aclProg.eval is the reference semantics the tests hold every backend to.
// ============================================================================

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ACE is one entry of an extended IPv4 or an IPv6 access list.
type ACE struct {
	Action      string `json:"action"`             // permit | deny
	Protocol    string `json:"protocol,omitempty"` // "" (any), tcp, udp, icmp, gre, esp, ahp, ospf, pim, igmp or 0-255
	Source      string `json:"source"`             // "any" or a prefix
	SourcePort  string `json:"source_port,omitempty"`
	Destination string `json:"destination"`
	DestPort    string `json:"destination_port,omitempty"` // "eq 80", "neq 80", "lt 80", "gt 80", "range 80 90"
	ICMPType    *int   `json:"icmp_type,omitempty"`
	ICMPCode    *int   `json:"icmp_code,omitempty"`
	Established bool   `json:"established,omitempty"` // TCP with ACK or RST set
	Log         bool   `json:"log,omitempty"`
	// object groups (objgroup.go): "object-group NAME" in place of the protocol,
	// the source or the destination
	ServiceGroup string `json:"service_group,omitempty"`
	SourceGroup  string `json:"source_group,omitempty"`
	DestGroup    string `json:"destination_group,omitempty"`
}

// IPv6ACE was an address-only entry; it is now the general one (NAT64 still
// accepts address-only entries, see planNAT64).
type IPv6ACE = ACE

// ExtAccessList is "ip access-list extended NAME" or "access-list 100-199".
type ExtAccessList struct {
	Name    string `json:"name"`
	Entries []ACE  `json:"entries"`
}

// AccessGroup binds an access list to an interface.
type AccessGroup struct {
	Interface string `json:"interface"`
	List      string `json:"list"`
	Direction string `json:"direction"`      // in | out
	IPv6      bool   `json:"ipv6,omitempty"` // ipv6 traffic-filter
}

func numberedExtACL(name string) bool {
	n, err := strconv.Atoi(name)
	return err == nil && strconv.Itoa(n) == name && (n >= 100 && n <= 199 || n >= 2000 && n <= 2699)
}

// ---------------------------------------------------------------------------
// the shared representation

type portRange struct{ Lo, Hi int }

// aclRule is one entry in normalised form. Proto, ICMPType and ICMPCode are -1
// for "any"; SPort and DPort nil for "any" (an empty, non-nil slice never matches).
type aclRule struct {
	Permit      bool
	Proto       int
	Src, Dst    netip.Prefix
	SPort       []portRange
	DPort       []portRange
	SPortSpec   string // as configured ("eq 80"), for nftables
	DPortSpec   string
	ICMPType    int
	ICMPCode    int
	Established bool
	Log         bool
	Implicit    bool   // added by the compiler (IPv6 neighbor discovery)
	Text        string // the entry as configured
	// object groups, nil when not used
	SrcGroup, DstGroup *ogNetwork
	SrcName, DstName   string
	Svc                *ogService
	SvcName            string
	// XDPDefer says why XDP cannot decide a packet this rule matches; such a
	// packet is passed on, and nftables decides. Empty: XDP can enforce it.
	XDPDefer string
}

// aclProg is a compiled access list of one family.
type aclProg struct {
	Name  string
	V6    bool
	Rules []aclRule
}

func (p *aclProg) family() string {
	if p.V6 {
		return "ipv6"
	}
	return "ip"
}

// aclPkt is what an access list looks at in a packet. SPort/DPort are -1 when
// the packet is not TCP or UDP, ICMPType/ICMPCode -1 when it is not ICMP.
type aclPkt struct {
	V6        bool
	Src, Dst  netip.Addr
	Proto     int
	SPort     int
	DPort     int
	ICMPType  int
	ICMPCode  int
	TCPAckRst bool
}

func inRanges(v int, rs []portRange) bool {
	if rs == nil {
		return true
	}
	for _, r := range rs {
		if v >= r.Lo && v <= r.Hi {
			return true
		}
	}
	return false
}

// match is the reference semantics of a rule, which nftables implements.
func (r *aclRule) match(k aclPkt) bool {
	if !r.Src.Contains(k.Src) || !r.Dst.Contains(k.Dst) {
		return false
	}
	if r.SrcGroup != nil && !r.SrcGroup.Contains(k.Src) || r.DstGroup != nil && !r.DstGroup.Contains(k.Dst) {
		return false
	}
	if r.Svc != nil && !r.Svc.Match(k.V6, k.Proto, k.SPort, k.DPort, k.ICMPType) {
		return false
	}
	if r.Proto >= 0 && r.Proto != k.Proto {
		return false
	}
	if r.SPort != nil && (k.SPort < 0 || !inRanges(k.SPort, r.SPort)) {
		return false
	}
	if r.DPort != nil && (k.DPort < 0 || !inRanges(k.DPort, r.DPort)) {
		return false
	}
	if r.ICMPType >= 0 && (k.ICMPType < 0 || r.ICMPType != k.ICMPType) {
		return false
	}
	if r.ICMPCode >= 0 && (k.ICMPCode < 0 || r.ICMPCode != k.ICMPCode) {
		return false
	}
	if r.Established && !k.TCPAckRst {
		return false
	}
	return true
}

// eval returns the index of the first matching rule (len(Rules) for the implicit
// deny) and whether the packet is permitted.
func (p *aclProg) eval(k aclPkt) (int, bool) {
	for i := range p.Rules {
		if p.Rules[i].match(k) {
			return i, p.Rules[i].Permit
		}
	}
	return len(p.Rules), false
}

// ---------------------------------------------------------------------------
// parsing entries

var aclProtoNames = map[string]int{"tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ahp": 51, "ospf": 89, "pim": 103, "igmp": 2}

// aclProtoNum resolves a protocol word: -1 for any.
func aclProtoNum(s string, v6 bool) (int, error) {
	switch s {
	case "", "ip", "ipv6":
		return -1, nil
	case "icmp":
		if v6 {
			return 58, nil
		}
		return 1, nil
	}
	if n, ok := aclProtoNames[s]; ok {
		return n, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("bad protocol %q", s)
	}
	return n, nil
}

// parsePortSpec reads "eq N", "neq N", "lt N", "gt N" or "range A B".
func parsePortSpec(s string) ([]portRange, error) {
	if s == "" {
		return nil, nil
	}
	f := strings.Fields(s)
	num := func(t string) (int, error) {
		n, err := strconv.Atoi(t)
		if err != nil || n < 0 || n > 65535 {
			return 0, fmt.Errorf("bad port %q", t)
		}
		return n, nil
	}
	if len(f) == 3 && f[0] == "range" {
		lo, err1 := num(f[1])
		hi, err2 := num(f[2])
		if err1 != nil || err2 != nil || lo > hi {
			return nil, fmt.Errorf("bad port range %q", s)
		}
		return []portRange{{lo, hi}}, nil
	}
	if len(f) != 2 {
		return nil, fmt.Errorf("bad port match %q", s)
	}
	n, err := num(f[1])
	if err != nil {
		return nil, err
	}
	out := []portRange{}
	switch f[0] {
	case "eq":
		out = append(out, portRange{n, n})
	case "neq":
		if n > 0 {
			out = append(out, portRange{0, n - 1})
		}
		if n < 65535 {
			out = append(out, portRange{n + 1, 65535})
		}
	case "lt":
		if n > 0 {
			out = append(out, portRange{0, n - 1})
		}
	case "gt":
		if n < 65535 {
			out = append(out, portRange{n + 1, 65535})
		}
	default:
		return nil, fmt.Errorf("bad port operator %q", f[0])
	}
	return out, nil
}

// aclAddr reads "any" or a prefix of the family.
func aclAddr(s string, v6 bool) (netip.Prefix, error) {
	if s == "any" || s == "" {
		if v6 {
			return netip.MustParsePrefix("::/0"), nil
		}
		return netip.MustParsePrefix("0.0.0.0/0"), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return p, fmt.Errorf("bad address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is6() != v6 || p.Addr().Is4In6() {
		return p, fmt.Errorf("%s is not an %s prefix", s, map[bool]string{false: "IPv4", true: "IPv6"}[v6])
	}
	return p.Masked(), nil
}

// aceRule normalises an entry without resolving its object groups (a syntax check).
func aceRule(e ACE, v6 bool) (aclRule, error) { return aceRuleG(e, v6, nil) }

// aceRuleG normalises an entry and resolves its object groups in ogs; with a nil
// ogs the group names are only checked for syntax.
func aceRuleG(e ACE, v6 bool, ogs *ogSet) (aclRule, error) {
	r := aclRule{Permit: e.Action == "permit", ICMPType: -1, ICMPCode: -1, Established: e.Established, Log: e.Log, Text: aceText(e, v6)}
	if e.Action != "permit" && e.Action != "deny" {
		return r, fmt.Errorf("bad action %q", e.Action)
	}
	var err error
	if err := aceGroups(&r, e, v6, ogs); err != nil {
		return r, err
	}
	if r.Proto, err = aclProtoNum(e.Protocol, v6); err != nil {
		return r, err
	}
	if r.Src, err = aclAddr(e.Source, v6); err != nil {
		return r, err
	}
	if r.Dst, err = aclAddr(e.Destination, v6); err != nil {
		return r, err
	}
	l4 := e.Protocol == "tcp" || e.Protocol == "udp"
	if (e.SourcePort != "" || e.DestPort != "") && !l4 {
		return r, fmt.Errorf("ports need protocol tcp or udp")
	}
	if r.SPort, err = parsePortSpec(e.SourcePort); err != nil {
		return r, err
	}
	if r.DPort, err = parsePortSpec(e.DestPort); err != nil {
		return r, err
	}
	r.SPortSpec, r.DPortSpec = e.SourcePort, e.DestPort
	if e.ICMPType != nil || e.ICMPCode != nil {
		if e.Protocol != "icmp" {
			return r, fmt.Errorf("an ICMP type needs protocol icmp")
		}
		if e.ICMPType == nil || *e.ICMPType < 0 || *e.ICMPType > 255 {
			return r, fmt.Errorf("bad ICMP type")
		}
		r.ICMPType = *e.ICMPType
		if e.ICMPCode != nil {
			if *e.ICMPCode < 0 || *e.ICMPCode > 255 {
				return r, fmt.Errorf("bad ICMP code")
			}
			r.ICMPCode = *e.ICMPCode
		}
	}
	if e.Established && e.Protocol != "tcp" {
		return r, fmt.Errorf("established needs protocol tcp")
	}
	switch {
	case r.SrcName != "" || r.DstName != "" || r.SvcName != "":
		r.XDPDefer = "uses an object group"
	case r.Established:
		r.XDPDefer = "matches TCP flags (established)"
	case r.Log && !r.Permit:
		r.XDPDefer = "logs every packet it denies"
	}
	return r, nil
}

// aceGroups checks and resolves the object groups of an entry.
func aceGroups(r *aclRule, e ACE, v6 bool, ogs *ogSet) error {
	for _, n := range []string{e.ServiceGroup, e.SourceGroup, e.DestGroup} {
		if n != "" {
			if err := validObjName(n); err != nil {
				return err
			}
		}
	}
	if e.SourceGroup != "" && e.Source != "" && e.Source != "any" {
		return fmt.Errorf("give a source address or an object group, not both")
	}
	if e.DestGroup != "" && e.Destination != "" && e.Destination != "any" {
		return fmt.Errorf("give a destination address or an object group, not both")
	}
	if e.ServiceGroup != "" && (e.Protocol != "" || e.SourcePort != "" || e.DestPort != "" || e.ICMPType != nil || e.Established) {
		return fmt.Errorf("a service object group replaces the protocol, ports and ICMP type")
	}
	r.SrcName, r.DstName, r.SvcName = e.SourceGroup, e.DestGroup, e.ServiceGroup
	if ogs == nil {
		return nil
	}
	var err error
	if e.SourceGroup != "" {
		if r.SrcGroup, err = ogs.Network(e.SourceGroup); err != nil {
			return err
		}
	}
	if e.DestGroup != "" {
		if r.DstGroup, err = ogs.Network(e.DestGroup); err != nil {
			return err
		}
	}
	if e.ServiceGroup != "" {
		if r.Svc, err = ogs.Service(e.ServiceGroup); err != nil {
			return err
		}
	}
	return nil
}

// aceText is the IOS spelling of an entry, without the action.
func aceText(e ACE, v6 bool) string {
	proto := e.Protocol
	if proto == "" {
		proto = map[bool]string{false: "ip", true: "ipv6"}[v6]
	}
	if e.ServiceGroup != "" {
		proto = "object-group " + e.ServiceGroup
	}
	src, dst := e.Source, e.Destination
	if e.SourceGroup != "" {
		src = "og:" + e.SourceGroup
	}
	if e.DestGroup != "" {
		dst = "og:" + e.DestGroup
	}
	addr := func(s string) string {
		if g, ok := strings.CutPrefix(s, "og:"); ok {
			return "object-group " + g
		}
		if s == "any" || s == "" {
			return "any"
		}
		if v6 {
			return ace6Text(s)
		}
		if p, err := netip.ParsePrefix(s); err == nil && p.Bits() == 32 {
			return "host " + p.Addr().String()
		}
		return aclSourceText(s)
	}
	parts := []string{e.Action, proto, addr(src)}
	if e.SourcePort != "" {
		parts = append(parts, e.SourcePort)
	}
	parts = append(parts, addr(dst))
	if e.DestPort != "" {
		parts = append(parts, e.DestPort)
	}
	if e.ICMPType != nil {
		// a named type is written by its name, as IOS shows it; with a code, by number
		name := strconv.Itoa(*e.ICMPType)
		if e.ICMPCode == nil {
			for n, v := range icmpNames(v6) {
				if v == *e.ICMPType {
					name = n
				}
			}
		}
		parts = append(parts, name)
		if e.ICMPCode != nil {
			parts = append(parts, strconv.Itoa(*e.ICMPCode))
		}
	}
	if e.Established {
		parts = append(parts, "established")
	}
	if e.Log {
		parts = append(parts, "log")
	}
	return strings.Join(parts, " ")
}

// ndRules are the entries IOS puts in front of the implicit deny of an IPv6 list.
func ndRules() []aclRule {
	var out []aclRule
	for _, t := range []int{135, 136} {
		out = append(out, aclRule{Permit: true, Proto: 58, Src: netip.MustParsePrefix("::/0"), Dst: netip.MustParsePrefix("::/0"),
			ICMPType: t, ICMPCode: -1, Implicit: true, Text: fmt.Sprintf("permit icmp any any %d (implicit)", t)})
	}
	return out
}

// lookupACL compiles the list a binding names. nil, nil: no such list, which
// IOS treats as permitting everything.
func lookupACL(f *FirewallConfig, name string, v6 bool) (*aclProg, error) {
	p := &aclProg{Name: name, V6: v6}
	found := false
	add := func(e ACE) error {
		r, err := aceRuleG(e, v6, f.objGroups())
		if err != nil {
			return fmt.Errorf("access list %s: %s: %w", name, aceText(e, v6), err)
		}
		p.Rules = append(p.Rules, r)
		return nil
	}
	if v6 {
		for _, l := range f.IPv6AccessLists {
			if l.Name == name {
				found = true
				for _, e := range l.Entries {
					if err := add(e); err != nil {
						return nil, err
					}
				}
			}
		}
	} else {
		for _, l := range f.AccessLists {
			if l.Name == name {
				found = true
				for _, e := range l.Entries {
					if err := add(ACE{Action: e.Action, Source: e.Source, Destination: "any"}); err != nil {
						return nil, err
					}
				}
			}
		}
		for _, l := range f.ExtAccessLists {
			if l.Name == name {
				found = true
				for _, e := range l.Entries {
					if err := add(e); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if !found {
		return nil, nil
	}
	if len(p.Rules) == 0 {
		return nil, nil // an empty list permits everything on IOS too
	}
	if v6 {
		p.Rules = append(p.Rules, ndRules()...)
	}
	return p, nil
}

// aclBinding is one access-group after compilation.
type aclBinding struct {
	Iface string
	Out   bool
	V6    bool
	List  string
	Prog  *aclProg // nil: the list does not exist or is empty, and everything passes
}

// fwPolicy is the shared representation every backend is generated from.
type fwPolicy struct {
	Bindings []aclBinding
	Accel    accelPlan
	Groups   *ogSet // the configuration's object groups
}

// binding returns the list bound to an interface in a direction, or nil.
func (p *fwPolicy) binding(iface string, out, v6 bool) *aclBinding {
	for i := range p.Bindings {
		b := &p.Bindings[i]
		if b.Iface == iface && b.Out == out && b.V6 == v6 {
			return b
		}
	}
	return nil
}

// buildFWPolicy compiles access lists, their bindings and the acceleration plan.
func buildFWPolicy(f *FirewallConfig, vrfOf func(string) string) (*fwPolicy, error) {
	p := &fwPolicy{Groups: f.objGroups()}
	if err := checkACLNames(f); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, g := range f.AccessGroups {
		if err := validIfname(g.Interface); err != nil {
			return nil, err
		}
		if g.Direction != "in" && g.Direction != "out" {
			return nil, fmt.Errorf("access-group on %s: bad direction %q", g.Interface, g.Direction)
		}
		key := fmt.Sprint(g.Interface, g.Direction, g.IPv6)
		if seen[key] {
			return nil, fmt.Errorf("interface %s has two %s access groups for the same family", g.Interface, g.Direction)
		}
		seen[key] = true
		prog, err := lookupACL(f, g.List, g.IPv6)
		if err != nil {
			return nil, err
		}
		p.Bindings = append(p.Bindings, aclBinding{Iface: g.Interface, Out: g.Direction == "out", V6: g.IPv6, List: g.List, Prog: prog})
	}
	slices.SortStableFunc(p.Bindings, func(a, b aclBinding) int {
		return strings.Compare(fmt.Sprint(a.Iface, a.Out, a.V6), fmt.Sprint(b.Iface, b.Out, b.V6))
	})
	var err error
	p.Accel, err = planAccel(f, p, vrfOf)
	return p, err
}

// checkACLNames rejects a name used by two kinds of IPv4 list, and entries that
// do not compile even when no interface uses them.
func checkACLNames(f *FirewallConfig) error {
	std := map[string]bool{}
	for _, l := range f.AccessLists {
		std[l.Name] = true
	}
	for _, l := range f.ExtAccessLists {
		if std[l.Name] {
			return fmt.Errorf("access list %s is both standard and extended", l.Name)
		}
		if numberedACL(l.Name) {
			return fmt.Errorf("access list %s: 1-99 are standard lists", l.Name)
		}
		for _, e := range l.Entries {
			if _, err := aceRuleG(e, false, f.objGroups()); err != nil {
				return fmt.Errorf("access list %s: %s: %w", l.Name, aceText(e, false), err)
			}
		}
	}
	for _, l := range f.IPv6AccessLists {
		for _, e := range l.Entries {
			if _, err := aceRuleG(e, true, f.objGroups()); err != nil {
				return fmt.Errorf("ipv6 access-list %s: %s: %w", l.Name, aceText(e, true), err)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// nftables

func nftPorts(spec string) string {
	f := strings.Fields(spec)
	switch f[0] {
	case "eq":
		return f[1]
	case "neq":
		return "!= " + f[1]
	case "lt":
		return "< " + f[1]
	case "gt":
		return "> " + f[1]
	}
	return f[1] + "-" + f[2]
}

// nftACLRule renders one rule: one nftables rule, or one per alternative of its
// service object group (none when the group has no member of the family).
func nftACLRule(p *aclProg, i int) []string {
	r := p.Rules[i]
	ip := "ip"
	if p.V6 {
		ip = "ip6"
	}
	var parts []string
	pfx := func(p netip.Prefix) string {
		if p.IsSingleIP() {
			return p.Addr().String()
		}
		return p.String()
	}
	if r.Src.Bits() > 0 {
		parts = append(parts, ip+" saddr "+pfx(r.Src))
	}
	if r.Dst.Bits() > 0 {
		parts = append(parts, ip+" daddr "+pfx(r.Dst))
	}
	if r.SrcName != "" {
		parts = append(parts, ip+" saddr @"+ogSetName(map[bool]string{false: "4", true: "6"}[p.V6], r.SrcName))
	}
	if r.DstName != "" {
		parts = append(parts, ip+" daddr @"+ogSetName(map[bool]string{false: "4", true: "6"}[p.V6], r.DstName))
	}
	icmp := "icmp"
	if p.V6 {
		icmp = "icmpv6"
	}
	switch {
	case r.Proto == 6 || r.Proto == 17:
		name := map[int]string{6: "tcp", 17: "udp"}[r.Proto]
		ported := false
		if r.SPortSpec != "" {
			parts = append(parts, name+" sport "+nftPorts(r.SPortSpec))
			ported = true
		}
		if r.DPortSpec != "" {
			parts = append(parts, name+" dport "+nftPorts(r.DPortSpec))
			ported = true
		}
		if !ported {
			parts = append(parts, "meta l4proto "+strconv.Itoa(r.Proto))
		}
		if r.Established {
			parts = append(parts, "tcp flags & (ack | rst) != 0")
		}
	case r.ICMPType >= 0:
		parts = append(parts, fmt.Sprintf("%s type %d", icmp, r.ICMPType))
		if r.ICMPCode >= 0 {
			parts = append(parts, fmt.Sprintf("%s code %d", icmp, r.ICMPCode))
		}
	case r.Proto >= 0:
		parts = append(parts, "meta l4proto "+strconv.Itoa(r.Proto))
	}
	var tail []string
	if r.Log {
		tail = append(tail, "log prefix "+nftQuote("acl "+p.Name+" "+map[bool]string{true: "permit", false: "deny"}[r.Permit]+": "))
	}
	tail = append(tail, "counter", map[bool]string{true: "accept", false: "drop"}[r.Permit])
	tail = append(tail, "comment "+nftQuote(fmt.Sprintf("%s %s #%d", p.family(), p.Name, i+1)))
	alts := []string{""}
	if r.Svc != nil {
		alts = nil
		for _, m := range r.Svc.Members {
			if (p.V6 && m.V6) || (!p.V6 && m.V4) {
				alts = append(alts, m.nft(p.V6))
			}
		}
		alts = slices.Compact(alts)
	}
	var out []string
	for _, a := range alts {
		line := slices.Clone(parts)
		if a != "" {
			line = append(line, a)
		}
		out = append(out, strings.Join(append(line, tail...), " "))
	}
	return out
}

// groupNames lists the object groups a program uses.
func (p *aclProg) groupNames() []string {
	var out []string
	for _, r := range p.Rules {
		for _, n := range []string{r.SrcName, r.DstName} {
			if n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

// aclNftChains writes the access-list chains into table inet bgprouter.
//
// Inbound lists run in prerouting at priority raw (-300): after defragmentation
// (-400), before connection tracking (-200), so a denied packet creates no state,
// and before destination NAT, as on IOS. Outbound lists run in postrouting at
// srcnat + 10, after source NAT, as IOS checks an outbound list after
// translation. Packets the router sends itself have no input interface there
// (meta iif 0) and pass, as IOS does not filter its own traffic with an
// outbound list.
func aclNftChains(p *fwPolicy, w func(string, ...any)) {
	if len(p.Bindings) == 0 {
		return
	}
	type chain struct {
		name string
		prog *aclProg
	}
	var chains []chain
	ids := map[*aclProg]string{}
	id := func(prog *aclProg) string {
		if n, ok := ids[prog]; ok {
			return n
		}
		n := fmt.Sprintf("acl%d", len(ids))
		ids[prog] = n
		chains = append(chains, chain{n, prog})
		return n
	}
	var in, out []string
	for _, b := range p.Bindings {
		if b.Prog == nil {
			continue
		}
		fam := "ipv4"
		if b.V6 {
			fam = "ipv6"
		}
		if b.Out {
			out = append(out, fmt.Sprintf("oifname %s meta nfproto %s jump %s", nftQuote(b.Iface), fam, id(b.Prog)))
		} else {
			in = append(in, fmt.Sprintf("iifname %s meta nfproto %s jump %s", nftQuote(b.Iface), fam, id(b.Prog)))
		}
	}
	if len(chains) == 0 {
		return
	}
	var groups []string
	for _, c := range chains {
		groups = append(groups, c.prog.groupNames()...)
	}
	p.Groups.NftDecls(w, groups, "inet")
	for _, c := range chains {
		w("  chain %s {", c.name)
		for i := range c.prog.Rules {
			for _, l := range nftACLRule(c.prog, i) {
				w("    %s", l)
			}
		}
		w("    counter drop comment %s", nftQuote(fmt.Sprintf("%s %s implicit deny", c.prog.family(), c.prog.Name)))
		w("  }")
	}
	if len(in) > 0 {
		w("  chain acl_in {")
		w("    type filter hook prerouting priority raw; policy accept;")
		for _, l := range in {
			w("    %s", l)
		}
		w("  }")
	}
	if len(out) > 0 {
		w("  chain acl_out {")
		w("    type filter hook postrouting priority srcnat + 10; policy accept;")
		w("    meta iif 0 accept comment \"the router's own packets\"")
		for _, l := range out {
			w("    %s", l)
		}
		w("  }")
	}
}
