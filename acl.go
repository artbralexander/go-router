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
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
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

	// Sequence orders the entries of a named list; entries without one get the
	// highest so far plus 10 (normalizeACLs).
	Sequence int `json:"sequence,omitempty"`
	// Remark makes the entry a comment (action "remark"); it matches nothing.
	Remark string `json:"remark,omitempty"`
	// Inactive keeps the entry in the configuration but out of the ruleset
	// (extension: "inactive" at the end of the entry).
	Inactive  bool   `json:"inactive,omitempty"`
	DSCP      *int   `json:"dscp,omitempty"`          // 0-63
	TTL       string `json:"ttl,omitempty"`           // "eq 1", "lt 5", "range 1 3"; hop limit in IPv6
	Length    string `json:"packet_length,omitempty"` // IP packet length, same forms (NX-OS packet-length)
	TCPFlags  string `json:"tcp_flags,omitempty"`     // "match-all +syn -ack" or "match-any +syn +fin"
	TimeRange string `json:"time_range,omitempty"`    // time-range NAME
	LogCookie string `json:"log_cookie,omitempty"`    // "log WORD": the prefix of the log line
	MACSource string `json:"mac_source,omitempty"`    // source MAC address, or "object-group NAME" (extension)
	// IPv6 extension headers, as IOS (fw_aclx.go): hbh, routing, routing-type N, dest-option
	HopByHop    bool `json:"hop_by_hop,omitempty"`
	Routing     bool `json:"routing,omitempty"`
	RoutingType *int `json:"routing_type,omitempty"`
	DestOption  bool `json:"dest_option,omitempty"`
	// limits on permit entries (fw_aclx.go): over the limit, packets fall through
	RateLimit *ACLRateLimit `json:"rate_limit,omitempty"`
	ConnLimit *ACLConnLimit `json:"connection_limit,omitempty"`
	// add-to-group NAME [timeout N] (fw_dyngroup.go): the source address joins a
	// dynamic object group; 0 seconds: it stays until cleared
	AddToGroup string `json:"add_to_group,omitempty"`
	AddTimeout int    `json:"add_to_group_timeout,omitempty"`
	// synproxy [mss N] [wscale N] (fw_synproxy.go)
	SynProxy *ACLSynProxy `json:"synproxy,omitempty"`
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
	// further matches; -1 or nil for "any"
	Seq                int
	DSCP               int
	TTL, Len           []portRange
	TTLSpec, LenSpec   string
	FlagMask, FlagWant uint8 // match-all: flags & mask == want
	FlagAny            uint8 // match-any: flags & any != 0
	Time               *TimeRange
	MAC                net.HardwareAddr
	MACGroup           string
	MACs               []net.HardwareAddr
	Cookie             string
	// IPv6 extension headers the packet must carry (extHdr* bits), and the
	// routing header type (-1: any)
	ExtHdr uint8
	RTType int
	// limits (fw_aclx.go); nil when not limited
	Rate *ACLRateLimit
	Conn *ACLConnLimit
	// AddGroup is the dynamic group the source joins, for AddTimeout seconds
	AddGroup   string
	AddTimeout int
	// SynProxy: the router answers the SYN (fw_synproxy.go)
	SynProxy *ACLSynProxy
	// XDPDefer says why XDP cannot decide a packet this rule matches; such a
	// packet is passed on, and nftables decides. Empty: XDP can enforce it.
	XDPDefer string
}

// aclProg is a compiled access list of one family.
type aclProg struct {
	Name     string
	V6       bool
	Rules    []aclRule
	LogLevel string // of its log statements
	LogLimit string // "N/second" or "N/minute": the rate of its log lines ("" unlimited)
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
	// for the further matches (zero values: not known, see aclPkt.full)
	TCPFlags uint8
	DSCP     int
	TTL      int
	Length   int
	MAC      net.HardwareAddr
	Time     time.Time
	// IPv6 extension headers present (extHdr* bits) and the routing header type
	ExtHdr uint8
	RTType int
	// OverLimit: the packet exceeds the rate or connection limit of any limited
	// entry it reaches (the limits' state is the kernel's; tests set this)
	OverLimit bool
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
	if r.FlagMask != 0 && (k.Proto != 6 || k.TCPFlags&r.FlagMask != r.FlagWant) {
		return false
	}
	if r.FlagAny != 0 && (k.Proto != 6 || k.TCPFlags&r.FlagAny == 0) {
		return false
	}
	if r.DSCP >= 0 && k.DSCP != r.DSCP {
		return false
	}
	if r.TTL != nil && !inRanges(k.TTL, r.TTL) {
		return false
	}
	if r.Len != nil && !inRanges(k.Length, r.Len) {
		return false
	}
	if r.MAC != nil && k.MAC.String() != r.MAC.String() {
		return false
	}
	if r.MACGroup != "" && !slices.ContainsFunc(r.MACs, func(m net.HardwareAddr) bool { return m.String() == k.MAC.String() }) {
		return false
	}
	if r.ExtHdr != 0 && (!k.V6 || k.ExtHdr&r.ExtHdr != r.ExtHdr || r.RTType >= 0 && k.RTType != r.RTType) {
		return false
	}
	if (r.Rate != nil || r.Conn != nil) && k.OverLimit {
		return false
	}
	if r.Time != nil {
		t := k.Time
		if t.IsZero() {
			t = time.Now()
		}
		if !r.Time.active(t) {
			return false
		}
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

var aclProtoNames = map[string]int{"tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ahp": 51, "ospf": 89, "eigrp": 88, "pim": 103, "igmp": 2}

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

// aclEnv is what an entry may refer to: object groups and time ranges.
type aclEnv struct {
	groups *ogSet
	ranges []TimeRange
}

// env is the firewall's environment for its entries.
func (f *FirewallConfig) env() *aclEnv { return &aclEnv{groups: f.objGroups(), ranges: f.TimeRanges} }

// aceRule normalises an entry without resolving what it refers to (a syntax check).
func aceRule(e ACE, v6 bool) (aclRule, error) { return aceRuleG(e, v6, nil) }

// aceRuleG normalises an entry and resolves its object groups and time range in
// env; with a nil env the names are only checked for syntax.
func aceRuleG(e ACE, v6 bool, env *aclEnv) (aclRule, error) {
	r := aclRule{Permit: e.Action == "permit", ICMPType: -1, ICMPCode: -1, DSCP: -1, RTType: -1, Established: e.Established, Log: e.Log,
		Text: aceText(e, v6), Seq: e.Sequence, Cookie: e.LogCookie}
	if e.Action == "remark" {
		if e.Remark == "" {
			return r, fmt.Errorf("a remark needs text")
		}
		return r, nil
	}
	if e.Remark != "" {
		return r, fmt.Errorf("a %s entry cannot carry a remark", e.Action)
	}
	if e.Action != "permit" && e.Action != "deny" {
		return r, fmt.Errorf("bad action %q", e.Action)
	}
	if e.Sequence < 0 {
		return r, fmt.Errorf("bad sequence number %d", e.Sequence)
	}
	var ogs *ogSet
	if env != nil {
		ogs = env.groups
	}
	var err error
	if err := aceGroups(&r, e, v6, ogs); err != nil {
		return r, err
	}
	if err := aceExtra(&r, e, v6, env); err != nil {
		return r, err
	}
	if err := aceExt(&r, e, v6); err != nil {
		return r, err
	}
	if err := aceSynProxy(&r, e); err != nil {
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
	case r.perPacket() != "":
		r.XDPDefer = r.perPacket()
	case r.SrcName != "" || r.DstName != "" || r.SvcName != "":
		r.XDPDefer = "uses an object group"
	case r.Established:
		r.XDPDefer = "matches TCP flags (established)"
	case r.Log && !r.Permit:
		r.XDPDefer = "logs every packet it denies"
	}
	return r, nil
}

// rangeSpec reads a port-style comparison of a value up to max.
func rangeSpec(s string, max int, what string) ([]portRange, error) {
	rs, err := parsePortSpec(s)
	if err != nil {
		return nil, fmt.Errorf("bad %s %q", what, s)
	}
	for i := range rs {
		if rs[i].Lo > max {
			return nil, fmt.Errorf("bad %s %q", what, s)
		}
		rs[i].Hi = min(rs[i].Hi, max)
	}
	return rs, nil
}

var tcpFlagBits = map[string]uint8{"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}

// parseTCPFlags reads "match-all +syn -ack" or "match-any +syn +fin".
func parseTCPFlags(s string) (mask, want, anyOf uint8, err error) {
	f := strings.Fields(s)
	if len(f) < 2 || f[0] != "match-all" && f[0] != "match-any" {
		return 0, 0, 0, fmt.Errorf("bad TCP flags %q", s)
	}
	for _, t := range f[1:] {
		if len(t) < 2 || t[0] != '+' && t[0] != '-' {
			return 0, 0, 0, fmt.Errorf("bad TCP flag %q: +FLAG or -FLAG", t)
		}
		bit, ok := tcpFlagBits[t[1:]]
		if !ok {
			return 0, 0, 0, fmt.Errorf("bad TCP flag %q", t)
		}
		if f[0] == "match-any" {
			if t[0] == '-' {
				return 0, 0, 0, fmt.Errorf("match-any takes +FLAG only")
			}
			anyOf |= bit
			continue
		}
		if mask&bit != 0 {
			return 0, 0, 0, fmt.Errorf("TCP flag %s given twice", t[1:])
		}
		mask |= bit
		if t[0] == '+' {
			want |= bit
		}
	}
	return mask, want, anyOf, nil
}

// aceExtra checks and resolves the further matches of an entry.
func aceExtra(r *aclRule, e ACE, v6 bool, env *aclEnv) error {
	var err error
	if e.DSCP != nil {
		if *e.DSCP < 0 || *e.DSCP > 63 {
			return fmt.Errorf("bad DSCP %d", *e.DSCP)
		}
		r.DSCP = *e.DSCP
	}
	if e.TTL != "" {
		if r.TTL, err = rangeSpec(e.TTL, 255, "ttl"); err != nil {
			return err
		}
		r.TTLSpec = e.TTL
	}
	if e.Length != "" {
		if r.Len, err = rangeSpec(e.Length, 65535, "packet-length"); err != nil {
			return err
		}
		r.LenSpec = e.Length
	}
	if e.TCPFlags != "" {
		if e.Protocol != "tcp" {
			return fmt.Errorf("TCP flags need protocol tcp")
		}
		if r.FlagMask, r.FlagWant, r.FlagAny, err = parseTCPFlags(e.TCPFlags); err != nil {
			return err
		}
	}
	if e.LogCookie != "" {
		if !e.Log {
			return fmt.Errorf("a log cookie needs log")
		}
		if len(e.LogCookie) > 20 || strings.ContainsAny(e.LogCookie, "\"\\\n ") {
			return fmt.Errorf("bad log cookie %q: up to 20 characters, no quotes or spaces", e.LogCookie)
		}
	}
	if e.MACSource != "" {
		if g, ok := strings.CutPrefix(e.MACSource, "object-group "); ok {
			if err := validObjName(g); err != nil {
				return err
			}
			r.MACGroup = g
			if env != nil {
				if r.MACs, err = env.groups.MACs(g); err != nil {
					return err
				}
			}
		} else if r.MAC, err = net.ParseMAC(e.MACSource); err != nil || len(r.MAC) != 6 {
			return fmt.Errorf("bad MAC address %q", e.MACSource)
		}
	}
	if e.TimeRange != "" {
		if err := validObjName(e.TimeRange); err != nil {
			return err
		}
		if env != nil {
			i := slices.IndexFunc(env.ranges, func(t TimeRange) bool { return t.Name == e.TimeRange })
			if i < 0 {
				return fmt.Errorf("time-range %s is not configured", e.TimeRange)
			}
			r.Time = &env.ranges[i]
		}
	}
	return nil
}

// perPacket says why the entry's verdict can change within a connection ("" if it
// cannot): such an entry needs every packet checked, so it keeps the interface out
// of the flowtable and is left to nftables by XDP.
func (r *aclRule) perPacket() string {
	switch {
	case r.FlagMask != 0 || r.FlagAny != 0:
		return "matches TCP flags"
	case r.TTL != nil:
		return "matches the TTL"
	case r.Len != nil:
		return "matches the packet length"
	case r.DSCP >= 0:
		return "matches DSCP"
	case r.Time != nil || r.Text != "" && strings.Contains(r.Text, " time-range "):
		return "has a time range"
	case r.MAC != nil || r.MACGroup != "":
		return "matches the source MAC address"
	case r.Rate != nil:
		return "has a rate limit"
	case r.Conn != nil:
		return "has a connection limit"
	case r.ExtHdr != 0:
		return "matches IPv6 extension headers"
	case r.AddGroup != "":
		return "adds its source to a dynamic object group"
	case r.SynProxy != nil:
		return "uses the SYN proxy"
	case r.SrcGroup != nil && r.SrcGroup.Learned || r.DstGroup != nil && r.DstGroup.Learned:
		return "uses a dynamic object group"
	}
	return ""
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
	return aceAddToGroup(r, e, ogs)
}

// aceText is the IOS spelling of an entry, without its sequence number.
func aceText(e ACE, v6 bool) string {
	if e.Action == "remark" {
		return "remark " + e.Remark
	}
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
	if e.TCPFlags != "" {
		parts = append(parts, e.TCPFlags)
	}
	if e.DSCP != nil {
		parts = append(parts, "dscp "+dscpName(*e.DSCP))
	}
	if e.TTL != "" {
		parts = append(parts, "ttl "+e.TTL)
	}
	if e.Length != "" {
		parts = append(parts, "packet-length "+e.Length)
	}
	if e.MACSource != "" {
		m := e.MACSource
		if !strings.HasPrefix(m, "object-group ") {
			m = ciscoMAC(m)
		}
		parts = append(parts, "mac-source "+m)
	}
	parts = append(parts, aceExtText(e)...)
	if e.TimeRange != "" {
		parts = append(parts, "time-range "+e.TimeRange)
	}
	if e.Log {
		parts = append(parts, "log")
		if e.LogCookie != "" {
			parts = append(parts, e.LogCookie)
		}
	}
	if e.Inactive {
		parts = append(parts, "inactive")
	}
	return strings.Join(parts, " ")
}

// dscpNames are the IOS names of DSCP values.
var dscpNames = map[string]int{"default": 0, "cs1": 8, "af11": 10, "af12": 12, "af13": 14, "cs2": 16, "af21": 18, "af22": 20,
	"af23": 22, "cs3": 24, "af31": 26, "af32": 28, "af33": 30, "cs4": 32, "af41": 34, "af42": 36, "af43": 38, "cs5": 40,
	"ef": 46, "cs6": 48, "cs7": 56}

func dscpName(v int) string {
	for n, x := range dscpNames {
		if x == v {
			return n
		}
	}
	return strconv.Itoa(v)
}

// ndRules are the entries IOS puts in front of the implicit deny of an IPv6 list.
func ndRules() []aclRule {
	var out []aclRule
	for _, t := range []int{135, 136} {
		out = append(out, aclRule{Permit: true, Proto: 58, Src: netip.MustParsePrefix("::/0"), Dst: netip.MustParsePrefix("::/0"),
			ICMPType: t, ICMPCode: -1, DSCP: -1, Implicit: true, Text: fmt.Sprintf("permit icmp any any %d (implicit)", t)})
	}
	return out
}

// lookupACL compiles the list a binding names. nil, nil: no such list, which
// IOS treats as permitting everything.
func lookupACL(f *FirewallConfig, name string, v6 bool) (*aclProg, error) {
	p := &aclProg{Name: name, V6: v6, LogLevel: f.LogLevel, LogLimit: aclLogLimit(f.ACLLogInterval)}
	found := false
	add := func(e ACE) error {
		if e.Action == "remark" || e.Inactive {
			return nil
		}
		r, err := aceRuleG(e, v6, f.env())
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
				for i, e := range l.Entries {
					if err := add(ACE{Action: e.Action, Source: e.Source, Destination: "any", Sequence: (i + 1) * 10}); err != nil {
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
	Bridge   *bridgePlan // port access lists (fw_bridge.go)
	Accel    accelPlan
	Groups   *ogSet // the configuration's object groups
	// ExtraGroups are groups other chains of the table use (ct_notrack.go)
	ExtraGroups []string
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
		if err := synproxyCheckBinding(prog, g, vrfOf); err != nil {
			return nil, err
		}
		if prog != nil && g.Direction == "out" {
			for _, r := range prog.Rules {
				if r.MAC != nil || r.MACGroup != "" {
					return nil, fmt.Errorf("access list %s on %s out: mac-source matches inbound packets only", g.List, g.Interface)
				}
			}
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
			if _, err := aceRuleG(e, false, f.env()); err != nil {
				return fmt.Errorf("access list %s: %s: %w", l.Name, aceText(e, false), err)
			}
		}
	}
	for _, l := range f.IPv6AccessLists {
		for _, e := range l.Entries {
			if _, err := aceRuleG(e, true, f.env()); err != nil {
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
	return nftACLRuleAs(p, i, "accept", "drop", "")
}

// nftACLRuleAs is nftACLRule with other verdicts for permit and deny, and a
// prefix for the counter key (ct_notrack.go).
func nftACLRuleAs(p *aclProg, i int, permit, deny, keyPfx string) []string {
	r := p.Rules[i]
	parts := nftACLParts(p, i)
	key := keyPfx + p.ruleKey(i)
	verdict := map[bool]string{true: permit, false: deny}[r.Permit]
	logPfx := "acl " + p.Name + " " + map[bool]string{true: "permit", false: "deny"}[r.Permit] + ": "
	if r.Cookie != "" {
		logPfx = r.Cookie + ": "
	}
	logStmt := fwLogStmt(logPfx, p.LogLevel)
	if r.Log && p.LogLimit != "" {
		logStmt = "limit rate " + p.LogLimit + " " + logStmt
	}
	out := synproxyNotrack(p, i, keyPfx)
	return append(out, nftAlternatives(parts, ruleAlts(&r, p.V6), p.nftLimits(i), r.Log, logStmt, verdict, key)...)
}

// nftACLParts are the nftables matches of entry i, without its alternatives
// (service group members, time periods), limits, log or verdict.
func nftACLParts(p *aclProg, i int) []string {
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
		if r.FlagMask != 0 {
			parts = append(parts, fmt.Sprintf("tcp flags & (%s) == %s", nftFlags(r.FlagMask), nftFlagsOr0(r.FlagWant)))
		}
		if r.FlagAny != 0 {
			parts = append(parts, fmt.Sprintf("tcp flags & (%s) != 0", nftFlags(r.FlagAny)))
		}
	case r.ICMPType >= 0:
		parts = append(parts, fmt.Sprintf("%s type %d", icmp, r.ICMPType))
		if r.ICMPCode >= 0 {
			parts = append(parts, fmt.Sprintf("%s code %d", icmp, r.ICMPCode))
		}
	case r.Proto >= 0:
		parts = append(parts, "meta l4proto "+strconv.Itoa(r.Proto))
	}
	if r.DSCP >= 0 {
		parts = append(parts, fmt.Sprintf("%s dscp %d", ip, r.DSCP))
	}
	if r.TTL != nil {
		parts = append(parts, map[bool]string{false: "ip ttl ", true: "ip6 hoplimit "}[p.V6]+nftPorts(r.TTLSpec))
	}
	if r.Len != nil {
		parts = append(parts, "meta length "+nftPorts(r.LenSpec))
	}
	if r.MAC != nil {
		parts = append(parts, "ether saddr "+r.MAC.String())
	}
	if r.MACGroup != "" {
		parts = append(parts, "ether saddr @"+ogSetName("mac", r.MACGroup))
	}
	return append(parts, nftExtHdr(&r)...)
}

// ruleAlts are the alternatives of a rule: its service group members times the
// periods of its time range ([""] when it has neither).
func ruleAlts(r *aclRule, v6 bool) []string {
	alts := []string{""}
	if r.Svc != nil {
		alts = nil
		for _, m := range r.Svc.Members {
			if (v6 && m.V6) || (!v6 && m.V4) {
				alts = append(alts, m.nft(v6))
			}
		}
		alts = slices.Compact(alts)
	}
	if r.Time != nil {
		var out []string
		for _, a := range alts {
			for _, t := range r.Time.nftAlternatives() {
				out = append(out, strings.TrimSpace(a+" "+t))
			}
		}
		alts = out
	}
	return alts
}

// nftAlternatives writes a rule once per alternative. Each copy has its own
// comment, KEY or KEY/2, KEY/3..., so that counters can be kept and summed.
// limits (rate and connection limits) follow the matches and come before the log.
func nftAlternatives(parts, alts, limits []string, log bool, logStmt, verdict, key string) []string {
	var out []string
	for n, a := range alts {
		line := slices.Clone(parts)
		if a != "" {
			line = append(line, a)
		}
		if log && strings.HasPrefix(logStmt, "limit ") {
			// a rate-limited log line is a rule of its own: the limit would
			// otherwise stop the verdict as well
			out = append(out, strings.Join(append(slices.Clone(line), logStmt), " "))
			line = append(line, limits...)
		} else {
			line = append(line, limits...)
			if log {
				line = append(line, logStmt)
			}
		}
		k := key
		if n > 0 {
			k = fmt.Sprintf("%s/%d", key, n+1)
		}
		line = append(line, "counter", verdict, "comment "+nftQuote(k))
		out = append(out, strings.Join(line, " "))
	}
	return out
}

// ruleKey names a rule in comments and counters: "ip NAME seq 10".
func (p *aclProg) ruleKey(i int) string {
	r := p.Rules[i]
	if r.Implicit {
		return fmt.Sprintf("%s %s nd %d", p.family(), p.Name, r.ICMPType)
	}
	return fmt.Sprintf("%s %s seq %d", p.family(), p.Name, r.Seq)
}

func nftFlags(b uint8) string {
	var out []string
	for _, n := range []string{"fin", "syn", "rst", "psh", "ack", "urg"} {
		if b&tcpFlagBits[n] != 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, " | ")
}

func nftFlagsOr0(b uint8) string {
	if b == 0 {
		return "0"
	}
	return nftFlags(b)
}

// groupNames lists the object groups a program uses.
func (p *aclProg) groupNames() []string {
	var out []string
	for _, r := range p.Rules {
		for _, n := range []string{r.SrcName, r.DstName, r.MACGroup, r.AddGroup} {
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
	for _, c := range chains { // the sets they use are declared by fwGroupDecls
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

// fwGroupDecls declares, at the top of the table, the object-group sets that the
// bound access lists and the zone firewall's classes use: nftables resolves a set
// when it reads the rule that names it.
func fwGroupDecls(p *fwPolicy, z *zbfPlan, w func(string, ...any)) {
	groups := slices.Clone(p.ExtraGroups)
	for _, b := range p.Bindings {
		if b.Prog != nil {
			groups = append(groups, b.Prog.groupNames()...)
		}
	}
	if z != nil {
		for _, pol := range z.Pairs {
			for _, cl := range pol.Classes {
				for _, a := range cl.Alts {
					for _, prog := range []*aclProg{a.ACL4, a.ACL6} {
						if prog != nil {
							groups = append(groups, prog.groupNames()...)
						}
					}
				}
			}
		}
	}
	p.Groups.NftDecls(w, groups, "inet")
	var progs []*aclProg
	for _, b := range p.Bindings {
		progs = append(progs, b.Prog)
	}
	if z != nil {
		for _, pol := range z.Pairs {
			for _, cl := range pol.Classes {
				for _, a := range cl.Alts {
					progs = append(progs, a.ACL4, a.ACL6)
				}
			}
		}
	}
	aclLimitDecls(progs, w)
}
