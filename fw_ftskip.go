package main

// Connections that stay out of the flowtable although their interfaces are members
// (fwaccel.go). Offloaded packets skip the prerouting and forward hooks, so what is
// decided there again for every packet would be decided once, by the first packets:
//
//   - policy routing looks at the packets an interface receives. Those of the original
//     direction keep the way that the policy gave to the packet that offloaded them, which
//     is right unless an entry matches something that differs between packets. The replies
//     of a connection that leaves through the interface arrive there too, and would never
//     meet the policy.
//   - a zone-pair's policy sees every packet from the source zone. "police", "log" and an
//     access list with a match that differs between packets need them all.
//   - carrier-grade NAT: an endpoint-independent mapping lives as long as packets from the
//     inside keep renewing it, in postrouting (cgnat.go).
//
// Whole interfaces would be more than needed: only the directions concerned are left out.
// lab/fwaccel/hooks.sh measures each case.

import (
	"fmt"
	"slices"
	"strings"
)

// AccelSkip is traffic between flowtable members that is not offloaded, and why.
type AccelSkip struct {
	In     []string `json:"in,omitempty"`     // connections that come in here; none: anywhere
	Out    []string `json:"out,omitempty"`    // and leave here
	Family string   `json:"family,omitempty"` // ipv4 or ipv6; "" both
	// Translated: only those whose source address is translated
	Translated bool   `json:"translated,omitempty"`
	Reason     string `json:"reason"`
}

func (s AccelSkip) String() string {
	t := "connections"
	if s.Family != "" {
		t = map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[s.Family] + " connections"
	}
	if len(s.In) > 0 {
		t += " from " + strings.Join(s.In, ", ")
	}
	if len(s.Out) > 0 {
		t += " to " + strings.Join(s.Out, ", ")
	}
	if s.Translated {
		t = "translated " + t
	}
	return t + ": " + s.Reason
}

// setSkips keeps what concerns members of the flowtable.
func (p *accelPlan) setSkips(lists ...[]AccelSkip) {
	member := func(ifs []string) bool {
		return len(ifs) == 0 || slices.ContainsFunc(ifs, func(n string) bool { return slices.Contains(p.FTMembers, n) })
	}
	for _, l := range lists {
		for _, s := range l {
			if member(s.In) && member(s.Out) {
				p.Skips = append(p.Skips, s)
			}
		}
	}
}

// nft is the rule of the chain that offloads (nftOffloadChain).
func (s AccelSkip) nft() (string, error) {
	var out []string
	if s.Family != "" {
		out = append(out, "meta nfproto "+s.Family)
	}
	for _, x := range []struct {
		key string
		ifs []string
	}{{"iifname", s.In}, {"oifname", s.Out}} {
		if len(x.ifs) == 0 {
			continue
		}
		set, err := nftIfset(x.ifs)
		if err != nil {
			return "", err
		}
		out = append(out, x.key+" "+set)
	}
	if s.Translated {
		out = append(out, "ct status snat")
	}
	return strings.Join(append(out, "return"), " "), nil
}

// varies says why an entry's match can differ between the packets of a connection.
func (p *aclProg) varies() string {
	if p == nil {
		return ""
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if why := r.perPacket(); why != "" {
			return fmt.Sprintf("access list %s %s", p.Name, why)
		}
		if r.Established {
			return fmt.Sprintf("access list %s matches TCP flags", p.Name)
		}
	}
	return ""
}

// pbrSkips is what policy routing keeps from the flowtable.
func pbrSkips(c *Config) []AccelSkip {
	if c.PBR == nil || c.Policy == nil {
		return nil
	}
	var out []AccelSkip
	add := func(iface, rm string, v6 bool) {
		es := c.Policy.RouteMaps[rm]
		if rm == "" || len(es) == 0 {
			return
		}
		fam, line := "ipv4", "ip policy route-map "+rm
		if v6 {
			fam, line = "ipv6", "ipv6 policy route-map "+rm
		}
		out = append(out, AccelSkip{Out: []string{iface}, Family: fam, Reason: line + " applies to their replies"})
		for _, e := range es {
			why := ""
			if e.Match.LengthMax > 0 {
				why = "matches the packet length"
			}
			acls := e.Match.IPAddress
			if v6 {
				acls = []string{e.Match.IPv6Address}
			}
			for _, n := range acls {
				if n != "" && why == "" && c.Firewall != nil {
					if p, err := lookupACL(c.Firewall, n, v6); err == nil {
						why = p.varies()
					}
				}
			}
			if why != "" {
				out = append(out, AccelSkip{In: []string{iface}, Family: fam, Reason: line + ": " + why + ", which each packet decides"})
				return
			}
		}
	}
	for _, i := range c.PBR.Interfaces {
		add(i.Name, i.RouteMap, false)
		add(i.Name, i.RouteMap6, true)
	}
	return out
}

// cgnSkips is what endpoint-independent mapping keeps from the flowtable.
func (f *FirewallConfig) cgnSkips() []AccelSkip {
	if f.CGN == nil || !f.CGN.EndpointIndependent || len(f.LAN) == 0 || len(f.WAN) == 0 ||
		len(f.CGN.Deterministic) == 0 && !slices.ContainsFunc(f.SourceNAT, f.cgnStatement) {
		return nil
	}
	out := slices.Clone(f.WAN)
	if f.NATHairpin {
		out = append(out, f.LAN...)
	}
	return []AccelSkip{{In: f.LAN, Out: out, Family: "ipv4", Translated: true, Reason: "endpoint-independent mapping: their packets keep the mapping alive"}}
}

// skips is what the zone-pairs keep from the flowtable.
func (p *zbfPlan) skips() []AccelSkip {
	if !p.on() {
		return nil
	}
	var out []AccelSkip
	for _, key := range sortedPairs(p.Pairs) {
		in, to := p.Zones[key[0]], p.Zones[key[1]]
		if len(in) == 0 || len(to) == 0 { // self, or a zone without members
			continue
		}
		if why := p.Pairs[key].perPacket(); why != "" {
			out = append(out, AccelSkip{In: in, Out: to, Reason: fmt.Sprintf("zone-pair %s: %s", p.PairName[key], why)})
		}
	}
	return out
}

func (pol *zbfPolicy) perPacket() string {
	if pol == nil {
		return ""
	}
	for _, cl := range pol.Classes {
		passes := cl.Action.Action == "inspect" || cl.Action.Action == "pass"
		switch {
		case passes && cl.Action.Police != nil:
			return "class " + cl.Name + " polices"
		case passes && cl.Action.Log:
			return "class " + cl.Name + " logs packets"
		}
		for _, a := range cl.Alts {
			for _, l := range []*aclProg{a.ACL4, a.ACL6} {
				if why := l.varies(); why != "" {
					return "class " + cl.Name + ": " + why
				}
			}
		}
	}
	return ""
}
