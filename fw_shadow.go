package main

// ============================================================================
// Shadowed and redundant rules: an access-list entry that an earlier entry of
// the same list fully covers can never decide a packet; likewise a zone policy's
// class that an earlier class of the same policy-map fully covers. The analysis
// is conservative: it reports an entry only when one single earlier entry
// matches every packet it does (not when several together do), and treats what
// it cannot compare (time ranges, limits, FQDN groups) as not covering.
//
// "show firewall shadowed" prints the findings, and a firewall load logs each new
// one as a warning. Nothing is refused: IOS accepts such lists too.
// ============================================================================

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// FWShadow is one finding.
type FWShadow struct {
	Kind   string `json:"kind"`   // shadowed (the earlier rule acts differently) | redundant (same action)
	Where  string `json:"where"`  // "access-list NAME", "ipv6 access-list NAME", "policy-map NAME"
	Rule   string `json:"rule"`   // the entry or class that never decides
	By     string `json:"by"`     // the earlier entry or class that covers it
	Detail string `json:"detail"` // what that means
}

// fwShadows analyses the configuration's lists and zone policies.
func fwShadows(c *Config) []FWShadow {
	if c == nil || c.Firewall == nil {
		return nil
	}
	if err := bindObjectGroups(c); err != nil {
		return nil
	}
	f := c.Firewall
	var out []FWShadow
	seen := map[string]bool{}
	list := func(name string, v6 bool) {
		key := fmt.Sprint(name, v6)
		if seen[key] {
			return
		}
		seen[key] = true
		p, err := lookupACL(f, name, v6)
		if err != nil || p == nil {
			return
		}
		where := "access-list " + name
		if v6 {
			where = "ipv6 access-list " + name
		}
		out = append(out, aclShadows(p, where)...)
	}
	for _, l := range f.AccessLists {
		list(l.Name, false)
	}
	for _, l := range f.ExtAccessLists {
		list(l.Name, false)
	}
	for _, l := range f.IPv6AccessLists {
		list(l.Name, true)
	}
	if z, err := planZones(f); err == nil && z != nil {
		names := map[string]bool{}
		for _, pair := range sortedPairs(z.Pairs) {
			pol := z.Pairs[pair]
			if names[pol.Name] {
				continue
			}
			names[pol.Name] = true
			out = append(out, zoneShadows(pol)...)
		}
	}
	return out
}

func shadowKind(same bool) (string, string) {
	if same {
		return "redundant", "the earlier entry already matches every packet this one does, with the same action: this one never matches"
	}
	return "shadowed", "the earlier entry matches every packet this one does, with the other action: this one never takes effect"
}

// aclShadows lists the entries of a list that an earlier entry covers.
func aclShadows(p *aclProg, where string) []FWShadow {
	var out []FWShadow
	for j := range p.Rules {
		b := &p.Rules[j]
		if b.Implicit {
			continue
		}
		for i := range j {
			a := &p.Rules[i]
			if a.Implicit || !ruleCovers(a, b, p.V6) {
				continue
			}
			kind, detail := shadowKind(a.Permit == b.Permit)
			out = append(out, FWShadow{Kind: kind, Where: where, Rule: fmt.Sprintf("%d %s", b.Seq, b.Text),
				By: fmt.Sprintf("%d %s", a.Seq, a.Text), Detail: detail})
			break
		}
	}
	return out
}

// rangesCover: every value b admits, a admits (nil is any).
func rangesCover(a, b []portRange) bool {
	if a == nil {
		return true
	}
	if b == nil {
		return false
	}
	for _, r := range b {
		ok := false
		for _, x := range a {
			if x.Lo <= r.Lo && r.Hi <= x.Hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func prefixCovers(a, b netip.Prefix) bool { return a.Bits() <= b.Bits() && a.Contains(b.Addr()) }

// addrSide is one address match of a rule: a prefix and, optionally, a group.
type addrSide struct {
	pfx   netip.Prefix
	group *ogNetwork
	name  string
}

// prefixes are what the side admits, or nil when it cannot be listed (a group
// whose members are resolved at run time).
func (s addrSide) prefixes(v6 bool) []netip.Prefix {
	if s.group == nil {
		return []netip.Prefix{s.pfx}
	}
	if s.group.dynamic() {
		return nil
	}
	var out []netip.Prefix
	for _, p := range s.group.Prefixes(v6) {
		if s.pfx.Overlaps(p) {
			out = append(out, p)
		}
	}
	if out == nil {
		out = []netip.Prefix{} // matches nothing, which anything covers
	}
	return out
}

// addrCovers: every address b admits, a admits.
func addrCovers(a, b addrSide, v6 bool) bool {
	if a.group != nil && b.group != nil && a.name == b.name && prefixCovers(a.pfx, b.pfx) {
		return true
	}
	bs := b.prefixes(v6)
	if bs == nil {
		return a.group == nil && a.pfx.Bits() == 0
	}
	for _, p := range bs {
		if !prefixCovers(a.pfx, p) {
			return false
		}
		if a.group == nil {
			continue
		}
		if a.group.dynamic() {
			return false
		}
		ok := false
		for _, q := range a.group.Prefixes(v6) {
			if prefixCovers(q, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// svcWithin tells whether a protocol with ports and ICMP type (as a rule or a
// service member has them) lies within a's.
func svcWithin(aProto int, aS, aD []portRange, aICMP int, bProto int, bS, bD []portRange, bICMP int) bool {
	if aProto >= 0 && aProto != bProto {
		return false
	}
	return rangesCover(aS, bS) && rangesCover(aD, bD) && (aICMP < 0 || aICMP == bICMP)
}

// ruleCovers: every packet b matches, a matches.
func ruleCovers(a, b *aclRule, v6 bool) bool {
	if a.Time != nil && (b.Time == nil || b.Time.Name != a.Time.Name) || a.Rate != nil || a.Conn != nil {
		return false
	}
	if !addrCovers(addrSide{a.Src, a.SrcGroup, a.SrcName}, addrSide{b.Src, b.SrcGroup, b.SrcName}, v6) ||
		!addrCovers(addrSide{a.Dst, a.DstGroup, a.DstName}, addrSide{b.Dst, b.DstGroup, b.DstName}, v6) {
		return false
	}
	// protocol, ports, ICMP
	switch {
	case a.Svc != nil:
		if b.SvcName != a.SvcName {
			if b.Svc == nil {
				if !slices.ContainsFunc(a.Svc.Members, func(x ogSvc) bool {
					return (v6 && x.V6 || !v6 && x.V4) && svcWithin(x.Proto, x.SPort, x.DPort, x.ICMPType, b.Proto, b.SPort, b.DPort, b.ICMPType)
				}) {
					return false
				}
				break
			}
			for _, m := range b.Svc.Members {
				if v6 && !m.V6 || !v6 && !m.V4 {
					continue
				}
				if !slices.ContainsFunc(a.Svc.Members, func(x ogSvc) bool {
					return (v6 && x.V6 || !v6 && x.V4) && svcWithin(x.Proto, x.SPort, x.DPort, x.ICMPType, m.Proto, m.SPort, m.DPort, m.ICMPType)
				}) {
					return false
				}
			}
		}
	case b.Svc != nil:
		for _, m := range b.Svc.Members {
			if (v6 && m.V6 || !v6 && m.V4) && !svcWithin(a.Proto, a.SPort, a.DPort, a.ICMPType, m.Proto, m.SPort, m.DPort, m.ICMPType) {
				return false
			}
		}
		if a.ICMPCode >= 0 {
			return false
		}
	default:
		if !svcWithin(a.Proto, a.SPort, a.DPort, a.ICMPType, b.Proto, b.SPort, b.DPort, b.ICMPType) ||
			a.ICMPCode >= 0 && a.ICMPCode != b.ICMPCode {
			return false
		}
	}
	if a.Established && !b.Established && b.FlagMask&0x14 == 0 {
		return false
	}
	if a.FlagMask != 0 && (b.FlagMask&a.FlagMask != a.FlagMask || b.FlagWant&a.FlagMask != a.FlagWant) {
		return false
	}
	if a.FlagAny != 0 && !(b.FlagAny != 0 && b.FlagAny&^a.FlagAny == 0 || b.FlagWant&a.FlagAny != 0) {
		return false
	}
	if a.DSCP >= 0 && a.DSCP != b.DSCP || !rangesCover(a.TTL, b.TTL) || !rangesCover(a.Len, b.Len) {
		return false
	}
	if a.MAC != nil && (b.MAC == nil || a.MAC.String() != b.MAC.String()) {
		return false
	}
	if a.MACGroup != "" && a.MACGroup != b.MACGroup &&
		(b.MAC == nil || !slices.ContainsFunc(a.MACs, func(m net.HardwareAddr) bool { return m.String() == b.MAC.String() })) {
		return false
	}
	if a.ExtHdr&^b.ExtHdr != 0 || a.RTType >= 0 && a.RTType != b.RTType {
		return false
	}
	return true
}

// zoneShadows lists the classes of a policy-map that an earlier class covers.
func zoneShadows(pol *zbfPolicy) []FWShadow {
	var out []FWShadow
	for j, b := range pol.Classes {
		if len(b.Alts) == 0 {
			continue // class-default
		}
		for i := range j {
			a := pol.Classes[i]
			if len(a.Alts) == 0 || !classCovers(a, b) {
				continue
			}
			kind, detail := shadowKind(a.Action.Action == b.Action.Action)
			detail = strings.ReplaceAll(detail, "entry", "class")
			out = append(out, FWShadow{Kind: kind, Where: "policy-map " + pol.Name, Rule: "class " + b.Name, By: "class " + a.Name, Detail: detail})
			break
		}
	}
	return out
}

// classCovers: every alternative of b is covered by one of a.
func classCovers(a, b zbfClass) bool {
	for _, y := range b.Alts {
		if !slices.ContainsFunc(a.Alts, func(x zbfAlt) bool { return altCovers(x, y) }) {
			return false
		}
	}
	return true
}

func altCovers(a, b zbfAlt) bool {
	if a.ACL4 != nil || a.ACL6 != nil {
		same := func(x, y *aclProg) bool { return x == nil && y == nil || x != nil && y != nil && x.Name == y.Name }
		if !same(a.ACL4, b.ACL4) || !same(a.ACL6, b.ACL6) {
			return false
		}
	}
	if a.Svcs == nil {
		return true
	}
	if b.Svcs != nil {
		for _, m := range b.Svcs {
			if !slices.ContainsFunc(a.Svcs, func(x ogSvc) bool {
				return (x.V4 || !m.V4) && (x.V6 || !m.V6) && svcWithin(x.Proto, x.SPort, x.DPort, x.ICMPType, m.Proto, m.SPort, m.DPort, m.ICMPType)
			}) {
				return false
			}
		}
		return true
	}
	// b is an access list: each entry it permits must lie within a's services
	if b.ACL4 == nil && b.ACL6 == nil {
		return false
	}
	for _, p := range []*aclProg{b.ACL4, b.ACL6} {
		if p == nil {
			continue
		}
		for _, r := range p.Rules {
			if !r.Permit || r.Implicit {
				continue
			}
			if r.Svc != nil || !slices.ContainsFunc(a.Svcs, func(x ogSvc) bool {
				return (p.V6 && x.V6 || !p.V6 && x.V4) && svcWithin(x.Proto, x.SPort, x.DPort, x.ICMPType, r.Proto, r.SPort, r.DPort, r.ICMPType)
			}) {
				return false
			}
		}
	}
	return true
}

func (g *ogNetwork) dynamic() bool { return false }

// shadowWarned is what the last load warned about, so that a reload of the same
// configuration does not repeat it.
var shadowWarned struct {
	sync.Mutex
	seen map[FWShadow]bool
}

// warnShadows logs the findings that are new since the last load.
func warnShadows(c *Config) {
	now := map[FWShadow]bool{}
	for _, s := range fwShadows(c) {
		now[s] = true
	}
	shadowWarned.Lock()
	defer shadowWarned.Unlock()
	for s := range now {
		if !shadowWarned.seen[s] {
			slog.Warn("firewall rule never decides", "kind", s.Kind, "in", s.Where, "rule", s.Rule, "covered_by", s.By)
		}
	}
	shadowWarned.seen = now
}

func fwShadowsOrEmpty(c *Config) []FWShadow {
	if s := fwShadows(c); s != nil {
		return s
	}
	return []FWShadow{}
}
