package main

// IOS grammar of policy routing (pbr.go): "ip policy route-map" and "ipv6 policy
// route-map" under an interface, "ip local policy route-map", "ip policy
// rule-priority", and the route-map clauses only policy routing uses.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func (b *iosB) pbr() *PBRConfig {
	if b.c.PBR == nil {
		b.c.PBR = &PBRConfig{}
	}
	return b.c.PBR
}

func (b *iosB) pbrIf(name string) *PBRInterface {
	p := b.pbr()
	for i := range p.Interfaces {
		if p.Interfaces[i].Name == name {
			return &p.Interfaces[i]
		}
	}
	p.Interfaces = append(p.Interfaces, PBRInterface{Name: name})
	return &p.Interfaces[len(p.Interfaces)-1]
}

// pbrGrammar adds the commands to the interface, global and route-map modes.
func pbrGrammar(g map[string]*cliNode) {
	policy := func(v6 bool) *cliNode {
		return kw("policy", "Enable policy routing",
			kw("route-map", "Policy route map",
				param("WORD", "Route map name").set(func(b *iosB, t []string) error {
					if v6 {
						b.pbrIf(b.iface).RouteMap6 = t[3]
					} else {
						b.pbrIf(b.iface).RouteMap = t[3]
					}
					return nil
				})))
	}
	childNamed(g[modeIf], "ip").children = append(childNamed(g[modeIf], "ip").children, policy(false))
	childNamed(g[modeIf], "ipv6").children = append(childNamed(g[modeIf], "ipv6").children, policy(true))

	local := func(v6 bool) *cliNode {
		return kw("local", "Specify local options",
			kw("policy", "Enable policy routing",
				kw("route-map", "Policy route map",
					param("WORD", "Route map name").set(func(b *iosB, t []string) error {
						if v6 {
							b.pbr().Local6 = t[4]
						} else {
							b.pbr().Local = t[4]
						}
						return nil
					}))))
	}
	glob := g[modeGlobal]
	childNamed(glob, "ip").children = append(childNamed(glob, "ip").children, local(false),
		kw("policy", "Policy routing",
			kw("rule-priority", "Priority of the first ip rule of policy routing (default 500)",
				param("<1-31000>", "Rule priority").set(func(b *iosB, t []string) error {
					b.pbr().RulePriority = atoi(t[3])
					return nil
				}))))
	childNamed(glob, "ipv6").children = append(childNamed(glob, "ipv6").children, local(true))

	rm := func(f func(e *RouteMapEntry, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.rmEntry(), t) }
	}
	root := g[modeRouteMap]
	match, set := childNamed(root, "match"), childNamed(root, "set")
	// match ip address ACL... next to "match ip address prefix-list"
	addr := childNamed(childNamed(match, "ip"), "address")
	addr.children = append(addr.children, param("LINE", "Access list names or numbers (policy routing)").set(rm(func(e *RouteMapEntry, t []string) error {
		names := strings.Fields(t[3])
		if len(names) == 0 {
			return fmt.Errorf("no access list given")
		}
		e.Match.IPAddress = names
		return nil
	})))
	addr6 := childNamed(childNamed(match, "ipv6"), "address")
	addr6.children = append(addr6.children, param("WORD", "IPv6 access list name (policy routing)").set(rm(func(e *RouteMapEntry, t []string) error {
		e.Match.IPv6Address = t[3]
		return nil
	})))
	ifNames := param("LINE", "Interface names")
	ifNames.interfaceArg = true // Tab completes interface names
	match.children = append(match.children, kw("interface", "Output interface of the packet (NAT route-maps)",
		ifNames.set(rm(func(e *RouteMapEntry, t []string) error {
			names := strings.Fields(t[2])
			for _, n := range names {
				if len(n) > 15 || strings.ContainsAny(n, "\"\\") {
					return fmt.Errorf("bad interface name %q", n)
				}
			}
			e.Match.Interface = names
			return nil
		}))))
	match.children = append(match.children, kw("length", "Packet length (policy routing)",
		param("<0-65535>", "Minimum packet length",
			param("<0-65535>", "Maximum packet length").set(rm(func(e *RouteMapEntry, t []string) error {
				lo, hi := atoi(t[2]), atoi(t[3])
				if lo > hi || hi == 0 {
					return fmt.Errorf("match length: the minimum must not exceed the maximum, and the maximum must not be 0")
				}
				e.Match.LengthMin, e.Match.LengthMax = lo, hi
				return nil
			})))))

	nh := childNamed(childNamed(set, "ip"), "next-hop")
	nh.children = append(nh.children, kw("verify-availability", "Use the next hop while a track object is up (policy routing)",
		param("A.B.C.D", "Next hop address",
			param("<1-65535>", "Sequence number",
				kw("track", "Track object",
					param("<1-1000>", "Track object number").set(rm(func(e *RouteMapEntry, t []string) error {
						h := PBRVerifyHop{Addr: t[4], Seq: atoi(t[5]), Track: atoi(t[7])}
						e.Set.NextHopVerify = append(slices.DeleteFunc(e.Set.NextHopVerify, func(x PBRVerifyHop) bool { return x.Seq == h.Seq }), h)
						return nil
					})).many())))))
	defaultNH := func(v6 bool) *cliNode {
		p := "A.B.C.D"
		if v6 {
			p = "X:X::X"
		}
		return kw("default", "Set default information (policy routing)",
			kw("next-hop", "Next hop used when the routing table has no route but the default route",
				param(p, "Next hop address").set(rm(func(e *RouteMapEntry, t []string) error {
					if v6 {
						e.Set.DefaultNextHop6 = t[4]
					} else {
						e.Set.DefaultNextHop = t[4]
					}
					return nil
				}))))
	}
	setIP := childNamed(set, "ip")
	setIP.children = append(setIP.children, defaultNH(false))
	setIP6 := childNamed(set, "ipv6")
	setIP6.children = append(setIP6.children, defaultNH(true))
	nh6 := childNamed(setIP6, "next-hop")
	nh6.children = append(nh6.children, param("X:X::X", "IPv6 next hop address").set(rm(func(e *RouteMapEntry, t []string) error {
		e.Set.NextHop6 = t[3]
		return nil
	})))
	set.children = append(set.children,
		kw("interface", "Output interface (policy routing)",
			interfaceParam("Interface name").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Set.Interface = t[2]
				return nil
			}))),
		kw("vrf", "Route the packet in a VRF (policy routing)",
			param("WORD", "VRF name").set(rm(func(e *RouteMapEntry, t []string) error {
				e.Set.VRF = t[2]
				return nil
			}))),
		kw("table", "Route the packet with a kernel routing table (policy routing)",
			param("<1-4294967295>", "Table number").set(rm(func(e *RouteMapEntry, t []string) error {
				v, err := strconv.ParseUint(t[2], 10, 32)
				if err != nil || v == 0 {
					return fmt.Errorf("bad table %q", t[2])
				}
				e.Set.Table = uint32(v)
				return nil
			}))))
}

// renderPBRInterface writes "ip policy route-map" into the interface blocks.
func renderPBRInterface(c *Config, add func(iface, line string)) {
	if c.PBR == nil {
		return
	}
	for _, i := range c.PBR.Interfaces {
		if i.RouteMap != "" {
			add(i.Name, "ip policy route-map "+i.RouteMap)
		}
		if i.RouteMap6 != "" {
			add(i.Name, "ipv6 policy route-map "+i.RouteMap6)
		}
	}
}

// renderPBRGlobal writes the global policy routing lines.
func renderPBRGlobal(c *Config, w func(depth int, f string, a ...any), sep func()) {
	p := c.PBR
	if p == nil || p.Local == "" && p.Local6 == "" && p.RulePriority == 0 {
		return
	}
	if p.RulePriority != 0 {
		w(0, "ip policy rule-priority %d", p.RulePriority)
	}
	if p.Local != "" {
		w(0, "ip local policy route-map %s", p.Local)
	}
	if p.Local6 != "" {
		w(0, "ipv6 local policy route-map %s", p.Local6)
	}
	sep()
}
