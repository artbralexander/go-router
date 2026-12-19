package main

// ============================================================================
// Further access-list entry options (an extension of acl.go):
//
//   - IPv6 extension headers, as IOS spells them in "ipv6 access-list": hbh,
//     routing, routing-type N, dest-option. nftables follows the header chain
//     (exthdr), so "deny ipv6 any any routing-type 0" drops RH0 whatever the
//     upper-layer protocol is.
//   - Limits on permit entries (no IOS equivalent; VyOS "limit rate" and
//     "connection-limit"): "rate-limit N second|minute [burst B] [per-source]" and
//     "connection-limit N [per-source]". While under the limit the entry matches and
//     permits; a packet over it does not match the entry and falls through to the
//     next one (usually the implicit deny). Per source, each source address has its
//     own budget, kept in a dynamic nftables set; otherwise one budget is shared by
//     every packet the entry matches.
//   - "ip access-list logging interval MS" (IOS): at most one log line per entry
//     per interval.
//
// Limits keep state in the kernel, so the reference evaluator (aclRule.match)
// takes "over the limit" as an input (aclPkt.OverLimit). Entries with limits or
// extension headers are per-packet decisions (perPacket): the flowtable and the
// XDP classifier leave them to nftables. Only the firewall's own lists (interface
// access groups and zone class maps) carry limits: NAT, policy routing, QoS and
// management access classes reject an entry with one (firewallOnly).
// ============================================================================

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// extension header bits of aclRule.ExtHdr and aclPkt.ExtHdr
const (
	extHdrHBH uint8 = 1 << iota
	extHdrRT
	extHdrDst
)

// ACLRateLimit is "rate-limit N second|minute [burst B] [per-source]".
type ACLRateLimit struct {
	Rate      int    `json:"rate"`
	Unit      string `json:"unit"`            // second | minute
	Burst     int    `json:"burst,omitempty"` // packets; 0: the kernel's default (5)
	PerSource bool   `json:"per_source,omitempty"`
}

// ACLConnLimit is "connection-limit N [per-source]".
type ACLConnLimit struct {
	Max       int  `json:"max"`
	PerSource bool `json:"per_source,omitempty"`
}

const maxACLLimit = 1000000

// aceExt checks and resolves the extension-header matches and the limits.
func aceExt(r *aclRule, e ACE, v6 bool) error {
	if e.HopByHop || e.Routing || e.RoutingType != nil || e.DestOption {
		if !v6 {
			return fmt.Errorf("extension header matches (hbh, routing, routing-type, dest-option) are for IPv6 lists")
		}
		if e.Routing && e.RoutingType != nil {
			return fmt.Errorf("give routing or routing-type, not both")
		}
		if e.HopByHop {
			r.ExtHdr |= extHdrHBH
		}
		if e.Routing {
			r.ExtHdr |= extHdrRT
		}
		if e.RoutingType != nil {
			if *e.RoutingType < 0 || *e.RoutingType > 255 {
				return fmt.Errorf("bad routing type %d", *e.RoutingType)
			}
			r.ExtHdr |= extHdrRT
			r.RTType = *e.RoutingType
		}
		if e.DestOption {
			r.ExtHdr |= extHdrDst
		}
	}
	if e.RateLimit != nil || e.ConnLimit != nil {
		if e.Action != "permit" {
			return fmt.Errorf("rate-limit and connection-limit are for permit entries: what is over the limit falls through to the next entry")
		}
	}
	if l := e.RateLimit; l != nil {
		if l.Rate < 1 || l.Rate > maxACLLimit {
			return fmt.Errorf("bad rate %d: 1-%d", l.Rate, maxACLLimit)
		}
		if l.Unit != "second" && l.Unit != "minute" {
			return fmt.Errorf("bad rate unit %q: second or minute", l.Unit)
		}
		if l.Burst < 0 || l.Burst > maxACLLimit {
			return fmt.Errorf("bad burst %d: 1-%d", l.Burst, maxACLLimit)
		}
		r.Rate = l
	}
	if l := e.ConnLimit; l != nil {
		if l.Max < 1 || l.Max > maxACLLimit {
			return fmt.Errorf("bad connection limit %d: 1-%d", l.Max, maxACLLimit)
		}
		r.Conn = l
		// one count shared by every copy of the entry needs a set; without per-source
		// the count is the rule's own, so the entry must stay one rule
		if !l.PerSource && len(ruleAlts(r, v6)) > 1 {
			return fmt.Errorf("connection-limit without per-source cannot be used with a service object group or a time range of several periods")
		}
	}
	return nil
}

// aceExtText is the IOS spelling of the options, in the order the parser takes them.
func aceExtText(e ACE) []string {
	var out []string
	if e.HopByHop {
		out = append(out, "hbh")
	}
	if e.Routing {
		out = append(out, "routing")
	}
	if e.RoutingType != nil {
		out = append(out, "routing-type "+strconv.Itoa(*e.RoutingType))
	}
	if e.DestOption {
		out = append(out, "dest-option")
	}
	if l := e.RateLimit; l != nil {
		s := fmt.Sprintf("rate-limit %d %s", l.Rate, l.Unit)
		if l.Burst > 0 {
			s += fmt.Sprintf(" burst %d", l.Burst)
		}
		if l.PerSource {
			s += " per-source"
		}
		out = append(out, s)
	}
	if l := e.ConnLimit; l != nil {
		s := fmt.Sprintf("connection-limit %d", l.Max)
		if l.PerSource {
			s += " per-source"
		}
		out = append(out, s)
	}
	if e.AddToGroup != "" {
		s := "add-to-group " + e.AddToGroup
		if e.AddTimeout > 0 {
			s += fmt.Sprintf(" timeout %d", e.AddTimeout)
		}
		out = append(out, s)
	}
	if e.SynProxy != nil {
		out = append(out, e.SynProxy.text())
	}
	return out
}

// nftExtHdr is the nftables match of a rule's extension headers.
func nftExtHdr(r *aclRule) []string {
	var out []string
	if r.ExtHdr&extHdrHBH != 0 {
		out = append(out, "exthdr hbh exists")
	}
	if r.ExtHdr&extHdrRT != 0 {
		if r.RTType >= 0 {
			out = append(out, fmt.Sprintf("rt type %d", r.RTType))
		} else {
			out = append(out, "exthdr rt exists")
		}
	}
	if r.ExtHdr&extHdrDst != 0 {
		out = append(out, "exthdr dst exists")
	}
	return out
}

// limitID names the kernel objects of an entry's limits: KIND4_LIST_SEQ.
func (p *aclProg) limitID(kind string, i int) string {
	return fmt.Sprintf("%s%s_%s_%d", kind, map[bool]string{false: "4", true: "6"}[p.V6], ogIdent(p.Name), p.Rules[i].Seq)
}

func (l *ACLRateLimit) nft() string {
	s := fmt.Sprintf("rate %d/%s", l.Rate, l.Unit)
	if l.Burst > 0 {
		s += fmt.Sprintf(" burst %d packets", l.Burst)
	}
	return s
}

// nftLimits are the statements of a rule's limits: each matches while the packet
// is within the limit.
func (p *aclProg) nftLimits(i int) []string {
	r := &p.Rules[i]
	saddr := map[bool]string{false: "ip saddr", true: "ip6 saddr"}[p.V6]
	var out []string
	if l := r.Rate; l != nil {
		if l.PerSource {
			out = append(out, fmt.Sprintf("update @%s { %s limit %s }", p.limitID("rls", i), saddr, l.nft()))
		} else {
			out = append(out, fmt.Sprintf("limit name %s", nftQuote(p.limitID("rl", i))))
		}
	}
	if l := r.Conn; l != nil {
		if l.PerSource {
			out = append(out, fmt.Sprintf("add @%s { %s ct count %d }", p.limitID("cls", i), saddr, l.Max))
		} else {
			out = append(out, fmt.Sprintf("ct count %d", l.Max))
		}
	}
	if r.AddGroup != "" {
		out = append(out, nftAddToGroup(r, p.V6))
	}
	return out
}

// aclLimitDecls declares the limit objects and dynamic sets the programs' rules use.
func aclLimitDecls(progs []*aclProg, w func(string, ...any)) {
	seen := map[string]bool{}
	decl := func(id, body string) {
		if !seen[id] {
			seen[id] = true
			w("  %s", body)
		}
	}
	for _, p := range progs {
		if p == nil {
			continue
		}
		typ := map[bool]string{false: "ipv4_addr", true: "ipv6_addr"}[p.V6]
		for i := range p.Rules {
			r := &p.Rules[i]
			if l := r.Rate; l != nil {
				if l.PerSource {
					id := p.limitID("rls", i)
					timeout := "1m"
					if l.Unit == "minute" {
						timeout = "2m"
					}
					decl(id, fmt.Sprintf("set %s { type %s; flags dynamic,timeout; timeout %s; size 65535; }", id, typ, timeout))
				} else {
					id := p.limitID("rl", i)
					decl(id, fmt.Sprintf("limit %s { %s; }", id, l.nft()))
				}
			}
			if l := r.Conn; l != nil && l.PerSource {
				id := p.limitID("cls", i)
				decl(id, fmt.Sprintf("set %s { type %s; flags dynamic; size 65535; }", id, typ))
			}
		}
	}
}

// aclLogLimit turns "ip access-list logging interval MS" into an nftables rate.
func aclLogLimit(ms int) string {
	switch {
	case ms <= 0:
		return ""
	case 1000%ms == 0:
		return fmt.Sprintf("%d/second", 1000/ms)
	case 60000%ms == 0:
		return fmt.Sprintf("%d/minute", 60000/ms)
	case ms <= 3600000:
		return fmt.Sprintf("%d/hour", max(1, 3600000/ms))
	}
	return "1/hour"
}

// firewallOnly says why an entry can only be used by the firewall's own lists
// ("" if any user may take it).
func (r *aclRule) firewallOnly() string {
	switch {
	case r.Rate != nil:
		return "a rate-limit"
	case r.Conn != nil:
		return "a connection-limit"
	case r.AddGroup != "":
		return "an add-to-group action"
	case r.SynProxy != nil:
		return "a synproxy option"
	case r.SrcGroup != nil && r.SrcGroup.Learned || r.DstGroup != nil && r.DstGroup.Learned:
		return "a dynamic object group"
	}
	return ""
}

// checkFirewallOnly rejects a list, used by something other than the firewall,
// that has an entry only the firewall can honour. It also drops the log rate
// limit: the other users do not log, and its separate log rule would read to
// them as one more match.
func checkFirewallOnly(p *aclProg, user string) error {
	if p == nil {
		return nil
	}
	p.LogLimit = ""
	for _, r := range p.Rules {
		if why := r.firewallOnly(); why != "" {
			return fmt.Errorf("access list %s: %s: %s has %s, which only interface access groups and zone class maps honour", p.Name, r.Text, user, why)
		}
	}
	return nil
}

// aceLimitWord tells whether a token starts one of these options.
func aceExtWord(s string) bool {
	switch s {
	case "hbh", "routing", "routing-type", "dest-option", "rate-limit", "connection-limit", "add-to-group", "synproxy":
		return true
	}
	return false
}

// parseACEExt reads an option of this file at t[*i], leaving *i on its last token.
// ok is false when t[*i] is not one of them.
func parseACEExt(e *ACE, t []string, i *int) (ok bool, err error) {
	next := func() (string, error) {
		if *i+1 >= len(t) {
			return "", fmt.Errorf("%s needs a value", t[*i])
		}
		*i++
		return t[*i], nil
	}
	num := func() (int, error) {
		s, err := next()
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, fmt.Errorf("bad number %q", s)
		}
		return n, nil
	}
	switch t[*i] {
	case "hbh":
		e.HopByHop = true
	case "routing":
		e.Routing = true
	case "dest-option":
		e.DestOption = true
	case "routing-type":
		n, err := num()
		if err != nil {
			return true, err
		}
		e.RoutingType = &n
	case "rate-limit":
		l := &ACLRateLimit{}
		if l.Rate, err = num(); err != nil {
			return true, err
		}
		if l.Unit, err = next(); err != nil {
			return true, err
		}
		if *i+1 < len(t) && t[*i+1] == "burst" {
			*i++
			if l.Burst, err = num(); err != nil {
				return true, err
			}
		}
		if *i+1 < len(t) && t[*i+1] == "per-source" {
			*i++
			l.PerSource = true
		}
		e.RateLimit = l
	case "add-to-group":
		if e.AddToGroup, err = next(); err != nil {
			return true, err
		}
		if *i+1 < len(t) && t[*i+1] == "timeout" {
			*i++
			if e.AddTimeout, err = num(); err != nil {
				return true, err
			}
		}
	case "synproxy":
		if err := parseACESynProxy(e, t, i); err != nil {
			return true, err
		}
	case "connection-limit":
		l := &ACLConnLimit{}
		if l.Max, err = num(); err != nil {
			return true, err
		}
		if *i+1 < len(t) && t[*i+1] == "per-source" {
			*i++
			l.PerSource = true
		}
		e.ConnLimit = l
	default:
		return false, nil
	}
	return true, nil
}

var extHdrBits = map[string]uint8{"hbh": extHdrHBH, "routing": extHdrRT, "dest-option": extHdrDst}

// explainExtRequest reads the explain query's extension headers and over-limit.
func explainExtRequest(q url.Values, k *FWPacket) error {
	if s := q.Get("ext-header"); s != "" {
		if !k.v6() {
			return fmt.Errorf("extension headers are IPv6")
		}
		for _, h := range strings.Split(s, ",") {
			if extHdrBits[h] == 0 {
				return fmt.Errorf("bad extension header %q: hbh, routing or dest-option", h)
			}
			k.ExtHeaders = append(k.ExtHeaders, h)
		}
	}
	if s := q.Get("routing-type"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 255 {
			return fmt.Errorf("bad routing type %q", s)
		}
		if !slices.Contains(k.ExtHeaders, "routing") {
			k.ExtHeaders = append(k.ExtHeaders, "routing")
		}
		k.RoutingType = &n
	}
	k.OverLimit = q.Get("over-limit") != ""
	return nil
}
