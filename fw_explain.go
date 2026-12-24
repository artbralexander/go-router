package main

// "show firewall explain": the firewall's decision for one packet, computed from
// the configuration by the same rules the nftables ruleset implements, stage by
// stage, naming the rule that decides. The tests hold the evaluator and the
// compiled ruleset to the same semantics; the lab checks both against real
// traffic.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// FWPacket describes the packet to explain.
type FWPacket struct {
	In       string     `json:"in,omitempty"`  // input interface; "" for the router's own packets
	Out      string     `json:"out,omitempty"` // output interface; "" for packets to the router
	Proto    int        `json:"proto"`
	Src      netip.Addr `json:"src"`
	Dst      netip.Addr `json:"dst"`
	SPort    int        `json:"sport"`
	DPort    int        `json:"dport"`
	ICMPType int        `json:"icmp_type"`
	ICMPCode int        `json:"icmp_code"`
	TCPFlags uint8      `json:"tcp_flags,omitempty"`
	State    string     `json:"state,omitempty"` // new (default), established, reply, related, invalid
	Time     time.Time  `json:"time,omitempty"`
	// IPv6 extension headers (hbh, routing, dest-option), the routing header type,
	// and whether the packet is over the limits of limited entries (fw_aclx.go)
	ExtHeaders  []string `json:"ext_headers,omitempty"`
	RoutingType *int     `json:"routing_type,omitempty"`
	OverLimit   bool     `json:"over_limit,omitempty"`
}

// FWStep is one stage the packet goes through.
type FWStep struct {
	Stage   string `json:"stage"`
	Rule    string `json:"rule"`
	Verdict string `json:"verdict"` // accept, drop, reject, continue
}

// FWExplain is the answer.
type FWExplain struct {
	Packet  string   `json:"packet"`
	Steps   []FWStep `json:"steps"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes,omitempty"`
}

func (k FWPacket) v6() bool { return k.Src.Is6() && !k.Src.Is4In6() }

func (k FWPacket) acl() aclPkt {
	p := aclPkt{V6: k.v6(), Src: k.Src.Unmap(), Dst: k.Dst.Unmap(), Proto: k.Proto, SPort: -1, DPort: -1, ICMPType: -1, ICMPCode: -1,
		TCPFlags: k.TCPFlags, TCPAckRst: k.TCPFlags&0x14 != 0, TTL: 64, Length: 100, Time: k.Time}
	if k.Proto == 6 || k.Proto == 17 {
		p.SPort, p.DPort = k.SPort, k.DPort
	}
	if k.Proto == 1 || k.Proto == 58 {
		p.ICMPType, p.ICMPCode = k.ICMPType, k.ICMPCode
	}
	p.OverLimit, p.RTType = k.OverLimit, -1
	if k.RoutingType != nil {
		p.RTType = *k.RoutingType
	}
	for _, h := range k.ExtHeaders {
		p.ExtHdr |= extHdrBits[h]
	}
	return p
}

func (k FWPacket) String() string {
	proto := ctProtoName(k.Proto)
	s := fmt.Sprintf("%s %s", proto, k.Src)
	if k.Proto == 6 || k.Proto == 17 {
		s += ":" + strconv.Itoa(k.SPort)
	}
	s += " -> " + k.Dst.String()
	if k.Proto == 6 || k.Proto == 17 {
		s += ":" + strconv.Itoa(k.DPort)
	}
	in, out := k.In, k.Out
	if in == "" {
		in = "the router"
	}
	if out == "" {
		out = "the router"
	}
	return fmt.Sprintf("%s, from %s to %s, %s", s, in, out, k.state())
}

func (k FWPacket) state() string {
	if k.State == "" {
		return "new"
	}
	return k.State
}

// explainFirewall evaluates the configured firewall for a packet.
func explainFirewall(c *Config, k FWPacket) (*FWExplain, error) {
	x := &FWExplain{Packet: k.String()}
	f := c.Firewall
	if f == nil {
		x.Verdict = "accept"
		x.Notes = append(x.Notes, "no firewall is configured")
		return x, nil
	}
	if !k.Src.IsValid() || !k.Dst.IsValid() || k.v6() != (k.Dst.Is6() && !k.Dst.Is4In6()) {
		return nil, fmt.Errorf("give a source and a destination address of one family")
	}
	if k.In == "" && k.Out == "" {
		return nil, fmt.Errorf("give an input or an output interface")
	}
	switch k.state() {
	case "new", "established", "reply", "related", "invalid":
	default:
		return nil, fmt.Errorf("bad state %q", k.State)
	}
	if err := bindObjectGroups(c); err != nil {
		return nil, err
	}
	pol, err := buildFWPolicy(f, c.vrfOf)
	if err != nil {
		return nil, err
	}
	zbf, err := planZones(f)
	if err != nil {
		return nil, err
	}
	step := func(stage, rule, verdict string) { x.Steps = append(x.Steps, FWStep{stage, rule, verdict}) }
	done := func(v string) (*FWExplain, error) { x.Verdict = v; return x, nil }
	a := k.acl()

	// reverse path and bogons, then the inbound access list (prerouting)
	if k.In != "" {
		if v, rule := rpfExplain(c, k); v != "" {
			step("reverse path ("+k.In+")", rule, v)
			if v != "continue" {
				return done(v)
			}
		}
		if b := pol.binding(k.In, false, k.v6()); b != nil {
			stage := fmt.Sprintf("inbound access list %s on %s", b.List, k.In)
			if b.Prog == nil {
				step(stage, "the list is empty or not configured: everything passes", "continue")
			} else {
				i, ok := b.Prog.eval(a)
				if !ok {
					step(stage, aclStepText(b.Prog, i), "drop")
					return done("drop")
				}
				step(stage, aclStepText(b.Prog, i), "continue")
			}
		}
	}
	hook := "forward"
	switch {
	case k.Out == "":
		hook = "input"
	case k.In == "":
		hook = "output"
	}
	// connection tracking
	switch k.state() {
	case "reply":
		if hook != "output" || zbf.on() && zbf.Self {
			step(hook+": connection tracking", "reply of an established connection", "accept")
			return x.afterFilter(pol, k, a, done)
		}
	case "related":
		if hook != "output" || zbf.on() && zbf.Self {
			step(hook+": connection tracking", "related to an established connection", "accept")
			return x.afterFilter(pol, k, a, done)
		}
	case "invalid":
		if hook == "input" {
			step("input: connection tracking", "ct state invalid drop", "drop")
			return done("drop")
		}
	}
	if hook == "input" && k.In == "lo" {
		step("input", "loopback", "accept")
		return done("accept")
	}
	if hook == "input" && k.Proto == 58 && k.ICMPType >= 133 && k.ICMPType <= 136 {
		step("input", "neighbor and router discovery are accepted before the rules (hop limit 255)", "accept")
		return done("accept")
	}
	if hook == "input" && k.Proto == 58 && (k.ICMPType >= 130 && k.ICMPType <= 132 || k.ICMPType == 143) && k.Src.Is6() && (k.Src.IsLinkLocalUnicast() || k.Src.IsUnspecified()) {
		step("input", "MLD from a link-local source is accepted before the rules", "accept")
		return done("accept")
	}
	// legacy rules come first in each chain, then the zone firewall (input: after
	// the router's own services), then the LAN and WAN zones
	rules := func() (string, bool) {
		for i, r := range f.Rules {
			ch := r.Chain
			if ch == "" {
				ch = "forward"
			}
			if ch == hook && fwRuleMatch(r, k) {
				step(hook+": rule", fmt.Sprintf("rule %d: %s", i+1, fwRuleText(r)), r.Action)
				return r.Action, true
			}
		}
		return "", false
	}
	if hook == "output" {
		if v, ok := rules(); ok {
			return x.afterOK(v, pol, k, a, done)
		}
		if zbf.on() && zbf.Self {
			if v, ok := x.zbfStep(zbf, f, k, a); ok {
				return x.afterOK(v, pol, k, a, done)
			}
		}
		step("output", "policy accept", "accept")
		return x.afterFilter(pol, k, a, done)
	}
	if v, ok := rules(); ok {
		return x.afterOK(v, pol, k, a, done)
	}
	if hook == "input" {
		x.Notes = append(x.Notes, "the router's own services (BGP, OSPF, BFD, DHCP, DNS, SSH, the web UI...) are accepted from their configured peers and interfaces before the zones and the input policy; this explanation does not evaluate those rules")
	}
	if pm := pmForwardOf(c); hook == "forward" && pm != nil && slices.Contains(pm.Out, k.In) {
		if m := portMaps.opened(k); m != "" { // portmap_engine.go
			step("forward: port mapping", m, "accept")
			return x.afterOK("accept", pol, k, a, done)
		}
	}
	if zbf.on() && (hook == "forward" || zbf.Self) {
		if v, ok := x.zbfStep(zbf, f, k, a); ok {
			return x.afterOK(v, pol, k, a, done)
		}
	}
	if hook == "forward" && len(f.NATPools)+len(f.SourceNAT)+len(f.PortForwards) > 0 {
		x.Notes = append(x.Notes, "NAT is not evaluated: give the addresses as the filter sees them (after destination NAT)")
	}
	if len(f.OutsideNAT) > 0 {
		x.Notes = append(x.Notes, "outside NAT is not evaluated: every list sees an outside host by its outside local address, also on the outside interface")
	}
	in := func(list []string) bool { return k.In != "" && slices.Contains(list, k.In) }
	if in(f.trustedLAN()) {
		step(hook+": LAN zone", "packets from a LAN interface are accepted", "accept")
		return x.afterOK("accept", pol, k, a, done)
	}
	if in(f.WAN) {
		if hook == "input" && (k.Proto == 17 && (k.DPort == 68 || k.DPort == 546) || k.Proto == 1 || k.Proto == 58) {
			step("input: WAN zone", "DHCP client and ICMP are accepted from the WAN", "accept")
			return x.afterOK("accept", pol, k, a, done)
		}
		if hook == "forward" && k.Proto == 58 {
			step("forward: WAN zone", "ICMPv6 is accepted from the WAN", "accept")
			return x.afterOK("accept", pol, k, a, done)
		}
		if hook == "forward" && !k.v6() {
			x.Notes = append(x.Notes, "a port forward (ip nat inside source static) would be accepted from the WAN")
		}
		step(hook+": WAN zone", "everything else from a WAN interface is dropped", "drop")
		return done("drop")
	}
	p := f.InputPolicy
	if hook == "forward" {
		p = f.ForwardPolicy
	}
	if p == "" {
		p = "accept"
	}
	step(hook, hook+"-policy "+p, p)
	return x.afterOK(p, pol, k, a, done)
}

func (x *FWExplain) afterOK(v string, pol *fwPolicy, k FWPacket, a aclPkt, done func(string) (*FWExplain, error)) (*FWExplain, error) {
	if v != "accept" {
		return done(v)
	}
	return x.afterFilter(pol, k, a, done)
}

// afterFilter is the outbound access list (postrouting), which the router's own
// packets skip.
func (x *FWExplain) afterFilter(pol *fwPolicy, k FWPacket, a aclPkt, done func(string) (*FWExplain, error)) (*FWExplain, error) {
	if k.Out != "" && k.In != "" {
		if b := pol.binding(k.Out, true, k.v6()); b != nil && b.Prog != nil {
			stage := fmt.Sprintf("outbound access list %s on %s", b.List, k.Out)
			i, ok := b.Prog.eval(a)
			if !ok {
				x.Steps = append(x.Steps, FWStep{stage, aclStepText(b.Prog, i), "drop"})
				return done("drop")
			}
			x.Steps = append(x.Steps, FWStep{stage, aclStepText(b.Prog, i), "continue"})
		}
	}
	return done("accept")
}

// zbfStep evaluates the zone firewall; ok is false when it does not decide.
func (x *FWExplain) zbfStep(p *zbfPlan, f *FirewallConfig, k FWPacket, a aclPkt) (string, bool) {
	zoneOf := func(iface string) string {
		if iface == "" {
			return selfZone
		}
		return f.Zones.zoneOf(iface)
	}
	src, dst := zoneOf(k.In), zoneOf(k.Out)
	stage := "zone firewall"
	switch {
	case src == "" && dst == "":
		return "", false
	case src == selfZone || dst == selfZone:
		if src == "" || dst == "" {
			return "", false
		}
		if p.Pairs[[2]string{src, dst}] == nil {
			x.Steps = append(x.Steps, FWStep{stage, fmt.Sprintf("no zone-pair from %s to %s: the router's traffic is not filtered by zones", src, dst), "continue"})
			return "", false
		}
	case src == "" || dst == "":
		x.Steps = append(x.Steps, FWStep{stage, fmt.Sprintf("between zone %s and an interface in no zone", strings.TrimSpace(src+dst)), "drop"})
		return "drop", true
	}
	if k.In != "" && k.Out != "" && !k.v6() && slices.Contains(p.NATOut, k.In) && slices.Contains(p.NATIn, k.Out) {
		// natGuard: only what destination NAT translated goes on to the policy
		if fwd, ok := natForwardTo(f, k); ok {
			x.Steps = append(x.Steps, FWStep{stage, fmt.Sprintf("ip nat outside to ip nat inside: taken as translated by %s; sent to the inside address itself, it would be dropped", fwd), "continue"})
		} else {
			x.Steps = append(x.Steps, FWStep{stage, "ip nat outside to ip nat inside without destination NAT (" + natGuardComment + ")", "drop"})
			return "drop", true
		}
	}
	key := [2]string{src, dst}
	pol := p.Pairs[key]
	if pol == nil {
		if src == dst {
			x.Steps = append(x.Steps, FWStep{stage, "within zone " + src + " (no zone-pair from the zone to itself)", "accept"})
			return "accept", true
		}
		x.Steps = append(x.Steps, FWStep{stage, fmt.Sprintf("no zone-pair from %s to %s", src, dst), "drop"})
		return "drop", true
	}
	pair := p.PairName[key]
	for _, cl := range pol.Classes {
		if why, ok := zbfClassMatch(cl, a); ok {
			v := cl.Action.Action
			if v == "inspect" || v == "pass" {
				v = "accept"
			}
			rule := fmt.Sprintf("zone-pair %s (%s -> %s), policy-map %s, class %s%s: %s", pair, src, dst, pol.Name, cl.Name, why, cl.Action.Action)
			if cl.Limit > 0 {
				rule += fmt.Sprintf(" (at most %d sessions)", cl.Limit)
			}
			if cl.Action.Police != nil {
				rule += " (policed)"
			}
			x.Steps = append(x.Steps, FWStep{stage, rule, v})
			return v, true
		}
	}
	return "drop", true // class-default always matches
}

// zbfClassMatch tells whether a class matches, and through which match.
func zbfClassMatch(cl zbfClass, a aclPkt) (string, bool) {
	if cl.Name == "class-default" && len(cl.Alts) == 0 {
		return "", true
	}
	for _, alt := range cl.Alts {
		if alt.Svcs != nil && !slices.ContainsFunc(alt.Svcs, func(s ogSvc) bool { return s.matches(a.V6, a.Proto, a.SPort, a.DPort, a.ICMPType) }) {
			continue
		}
		prog := alt.ACL4
		if a.V6 {
			prog = alt.ACL6
		}
		if alt.ACL4 != nil || alt.ACL6 != nil {
			if prog == nil {
				continue
			}
			i, ok := prog.eval(a)
			if !ok {
				continue
			}
			return " (" + alt.Desc + ": " + aclStepText(prog, i) + ")", true
		}
		return " (" + alt.Desc + ")", true
	}
	return "", false
}

func aclStepText(p *aclProg, i int) string {
	if i >= len(p.Rules) {
		return "implicit deny"
	}
	r := p.Rules[i]
	if r.Implicit {
		return r.Text
	}
	if r.Rate != nil || r.Conn != nil {
		return fmt.Sprintf("%d %s (within its limit; over-limit: the packet falls through)", r.Seq, r.Text)
	}
	return fmt.Sprintf("%d %s", r.Seq, r.Text)
}

// fwRuleMatch is the reference semantics of a "rule" line (compileRule).
func fwRuleMatch(r FWRule, k FWPacket) bool {
	if r.In != "" && r.In != k.In || r.Out != "" && r.Out != k.Out {
		return false
	}
	for _, x := range []struct {
		pfx  string
		addr netip.Addr
	}{{r.Src, k.Src}, {r.Dst, k.Dst}} {
		if x.pfx == "" {
			continue
		}
		p, err := ogPrefix(x.pfx)
		if err != nil || !p.Contains(x.addr.Unmap()) {
			return false
		}
	}
	switch r.Proto {
	case "":
	case "tcp", "udp":
		if k.Proto != map[string]int{"tcp": 6, "udp": 17}[r.Proto] {
			return false
		}
		if r.DPort != "" {
			lo, hi, ok := strings.Cut(r.DPort, "-")
			l, _ := strconv.Atoi(lo)
			h := l
			if ok {
				h, _ = strconv.Atoi(hi)
			}
			if k.DPort < l || k.DPort > h {
				return false
			}
		}
	case "icmp":
		return k.Proto == 1
	case "icmpv6":
		return k.Proto == 58
	case "gre":
		return k.Proto == 47
	}
	return true
}

func fwRuleText(r FWRule) string {
	ch := r.Chain
	if ch == "" {
		ch = "forward"
	}
	line := ch + " " + r.Action
	for _, kv := range [][2]string{{"in", r.In}, {"out", r.Out}, {"src", r.Src}, {"dst", r.Dst}, {"proto", r.Proto}, {"dport", r.DPort}} {
		if kv[1] != "" {
			line += " " + kv[0] + " " + kv[1]
		}
	}
	return line
}

// natForwardTo names the static translation whose inside local address (and
// port) is the packet's destination.
func natForwardTo(f *FirewallConfig, k FWPacket) (string, bool) {
	for _, pf := range f.PortForwards {
		local, port, err := staticPorts(pf)
		if err != nil || local != k.Dst {
			continue
		}
		if pf.Proto == "" {
			return "ip nat inside source static " + pf.To + " " + pf.Glob, true
		}
		last := port
		if pf.PortEnd != 0 {
			last = pf.PortEnd
		}
		if k.Proto == map[string]int{"tcp": 6, "udp": 17}[pf.Proto] && k.DPort >= port && k.DPort <= last {
			return fmt.Sprintf("ip nat inside source static %s %s", pf.Proto, pf.To), true
		}
	}
	return "", false
}
