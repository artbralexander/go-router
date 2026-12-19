package main

// IOS grammar and rendering of the zone-based policy firewall (fw_zone.go).
//
// class-map and policy-map are shared roots: the firewall owns their "type
// inspect" forms; another feature (QoS) adds its forms as further children of
// zbfClassMapNode / zbfPolicyMapNode rather than a second "class-map" keyword.

import (
	"fmt"
	"slices"
	"strconv"
)

const (
	modeZone      = "config-sec-zone"
	modeZonePair  = "config-sec-zone-pair"
	modeCMapInsp  = "config-cmap"
	modePMapInsp  = "config-pmap"
	modePMapClass = "config-pmap-c"
	modeParamInsp = "config-profile"
)

func init() {
	modePrompt[modeZone] = "config-sec-zone"
	modePrompt[modeZonePair] = "config-sec-zone-pair"
	modePrompt[modeCMapInsp] = "config-cmap"
	modePrompt[modePMapInsp] = "config-pmap"
	modePrompt[modePMapClass] = "config-pmap-c"
	modePrompt[modeParamInsp] = "config-profile"
}

func (b *iosB) zbf() *ZoneFirewall {
	f := b.fw()
	if f.Zones == nil {
		f.Zones = &ZoneFirewall{}
	}
	return f.Zones
}

// orderZones puts the zones in the order of their "zone security" blocks. A
// "zone-member security" line can name a zone before its block (renderIOS writes
// interfaces first), and must not decide the order, or parseIOS(renderIOS(c))
// would not give c back. Zones that have no block keep their order, after the rest.
func (b *iosB) orderZones() {
	f := b.c.Firewall
	if f == nil || f.Zones == nil || len(b.fwst.zoneDecl) == 0 {
		return
	}
	rank := func(n string) int {
		if i := slices.Index(b.fwst.zoneDecl, n); i >= 0 {
			return i
		}
		return len(b.fwst.zoneDecl)
	}
	slices.SortStableFunc(f.Zones.Zones, func(x, y SecurityZone) int { return rank(x.Name) - rank(y.Name) })
}

func (b *iosB) secZone(name string) *SecurityZone {
	z := b.zbf()
	if s := z.zone(name); s != nil {
		return s
	}
	z.Zones = append(z.Zones, SecurityZone{Name: name})
	return &z.Zones[len(z.Zones)-1]
}

// pclass returns the class being configured in the current policy-map.
func (b *iosB) pclass() *PolicyClass {
	pm := b.zbf().policyMap(b.fwst.pmap)
	if b.fwst.pclass == "class-default" {
		return &pm.Default
	}
	for i := range pm.Classes {
		if pm.Classes[i].Class == b.fwst.pclass {
			return &pm.Classes[i]
		}
	}
	return nil
}

// setAction sets the action of the current class; a class has one.
func (b *iosB) setAction(action string, f func(*PolicyClass)) error {
	pc := b.pclass()
	if pc.Action != "" && pc.Action != action {
		return fmt.Errorf("class %s already has the action %s: remove it first (no %s)", b.fwst.pclass, pc.Action, pc.Action)
	}
	pc.Action = action
	if f != nil {
		f(pc)
	}
	return nil
}

func addZoneGrammar(g map[string]*cliNode) {
	name := func(s string) error { return validObjName(s) }
	zone := kw("zone", "Security zone",
		kw("security", "Security zone",
			param("WORD", "Zone name").enter(modeZone).set(func(b *iosB, t []string) error {
				if t[2] == selfZone {
					return fmt.Errorf("the self zone is built in")
				}
				if err := name(t[2]); err != nil {
					return err
				}
				b.fwst.zone = t[2]
				if !slices.Contains(b.fwst.zoneDecl, t[2]) {
					b.fwst.zoneDecl = append(b.fwst.zoneDecl, t[2])
				}
				b.secZone(t[2])
				return nil
			})))
	g[modeZone] = kw("", "",
		kw("description", "Zone description", param("LINE", "Text").set(func(b *iosB, t []string) error {
			b.secZone(b.fwst.zone).Description = t[1]
			return nil
		})))

	zoneArg := func(next ...*cliNode) []*cliNode {
		return []*cliNode{kw("self", "The router itself", next...), param("WORD", "Zone name", next...)}
	}
	pair := kw("zone-pair", "Zone pair",
		kw("security", "Zone pair",
			param("WORD", "Zone pair name",
				kw("source", "Source zone", zoneArg(
					kw("destination", "Destination zone", zoneArg()...))...))))
	setPair := func(b *iosB, t []string) error {
		if err := name(t[2]); err != nil {
			return err
		}
		z := b.zbf()
		b.fwst.zonePair = t[2]
		for i := range z.ZonePairs {
			if z.ZonePairs[i].Name == t[2] {
				z.ZonePairs[i].Source, z.ZonePairs[i].Destination = t[4], t[6]
				return nil
			}
		}
		z.ZonePairs = append(z.ZonePairs, ZonePair{Name: t[2], Source: t[4], Destination: t[6]})
		return nil
	}
	for _, src := range pair.children[0].children[0].children[0].children {
		for _, dst := range src.children[0].children {
			dst.enter(modeZonePair).set(setPair)
		}
	}
	g[modeZonePair] = kw("", "",
		kw("service-policy", "Configure the zone pair's policy",
			kw("type", "Policy type",
				kw("inspect", "Inspect policy",
					param("WORD", "Policy-map name").set(func(b *iosB, t []string) error {
						z := b.zbf()
						for i := range z.ZonePairs {
							if z.ZonePairs[i].Name == b.fwst.zonePair {
								z.ZonePairs[i].Policy = t[3]
							}
						}
						return nil
					})))))

	// class-map type inspect [match-any|match-all] NAME
	cmap := func(any bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			n := t[len(t)-1]
			if err := name(n); err != nil {
				return err
			}
			z := b.zbf()
			b.fwst.cmap = n
			if cm := z.classMap(n); cm != nil {
				cm.MatchAny = any
				return nil
			}
			z.ClassMaps = append(z.ClassMaps, InspectClassMap{Name: n, MatchAny: any})
			return nil
		}
	}
	classMap := zbfClassMapNode()
	classMap.children = append(classMap.children,
		kw("type", "Class-map type",
			kw("inspect", "Inspect class-map (zone-based firewall)",
				kw("match-any", "Match any of the lines", param("WORD", "Class-map name").enter(modeCMapInsp).set(cmap(true))),
				kw("match-all", "Match all of the lines (default)", param("WORD", "Class-map name").enter(modeCMapInsp).set(cmap(false))),
				param("WORD", "Class-map name").enter(modeCMapInsp).set(cmap(false)))))
	addMatch := func(m ClassMatch) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error {
			cm := b.zbf().classMap(b.fwst.cmap)
			cm.Matches = append(cm.Matches, m)
			return nil
		}
	}
	var protos []*cliNode
	for _, p := range sortedKeys(zbfApps) {
		p := p
		protos = append(protos, kw(p, "Protocol "+p).set(func(b *iosB, t []string) error {
			return addMatch(ClassMatch{Protocol: p})(b, t)
		}).many())
	}
	g[modeCMapInsp] = kw("", "",
		kw("match", "Classification criteria",
			kw("access-group", "Match an access list",
				kw("name", "Named access list", param("WORD", "Access list name").set(func(b *iosB, t []string) error {
					return addMatch(ClassMatch{AccessGroup: t[3]})(b, t)
				}).many()),
				param("<100-2699>", "Access list number").set(func(b *iosB, t []string) error {
					return addMatch(ClassMatch{AccessGroup: t[2]})(b, t)
				}).many()),
			kw("protocol", "Match a protocol", protos...),
			kw("class-map", "Match another inspect class-map", param("WORD", "Class-map name").set(func(b *iosB, t []string) error {
				return addMatch(ClassMatch{ClassMap: t[2]})(b, t)
			}).many())))

	// policy-map type inspect NAME
	policyMap := zbfPolicyMapNode()
	policyMap.children = append(policyMap.children,
		kw("type", "Policy-map type",
			kw("inspect", "Inspect policy-map (zone-based firewall)",
				param("WORD", "Policy-map name").enter(modePMapInsp).set(func(b *iosB, t []string) error {
					if err := name(t[3]); err != nil {
						return err
					}
					z := b.zbf()
					b.fwst.pmap = t[3]
					if z.policyMap(t[3]) == nil {
						z.PolicyMaps = append(z.PolicyMaps, InspectPolicyMap{Name: t[3]})
					}
					return nil
				}))))
	g[modePMapInsp] = kw("", "",
		kw("class", "Policy criteria",
			kw("type", "Class type", kw("inspect", "Inspect class", param("WORD", "Class-map name").enter(modePMapClass).set(func(b *iosB, t []string) error {
				pm := b.zbf().policyMap(b.fwst.pmap)
				b.fwst.pclass = t[3]
				for _, c := range pm.Classes {
					if c.Class == t[3] {
						return nil
					}
				}
				pm.Classes = append(pm.Classes, PolicyClass{Class: t[3]})
				return nil
			}))),
			kw("class-default", "The class of what no other class matches").enter(modePMapClass).set(func(b *iosB, _ []string) error {
				b.fwst.pclass = "class-default"
				return nil
			})))
	logOpt := func(action string, extra func(*PolicyClass, []string)) *cliNode {
		set := func(b *iosB, t []string) error {
			return b.setAction(action, func(pc *PolicyClass) {
				pc.Log = t[len(t)-1] == "log"
				if extra != nil {
					extra(pc, t)
				}
			})
		}
		return kw("log", "Log the packets").set(set)
	}
	actionSet := func(action string, extra func(*PolicyClass, []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			return b.setAction(action, func(pc *PolicyClass) {
				if extra != nil {
					extra(pc, t)
				}
			})
		}
	}
	var rejects []*cliNode
	for _, r := range []string{"tcp-reset", "port-unreachable", "host-unreachable", "no-route", "admin-prohibited"} {
		r := r
		ex := func(pc *PolicyClass, _ []string) { pc.Reject = r }
		rejects = append(rejects, kw(r, "Reject with "+r, logOpt("reject", ex)).set(actionSet("reject", ex)))
	}
	rejects = append(rejects, logOpt("reject", nil))
	police := func(b *iosB, t []string) error {
		p := &Police{Rate: uint64(atoi64(t[2]))}
		for i := 3; i < len(t); i++ {
			switch t[i] {
			case "pps":
				p.PPS = true
			case "burst":
				p.Burst = uint64(atoi64(t[i+1]))
				i++
			}
		}
		if pc := b.pclass(); pc != nil {
			pc.Police = p
		}
		return nil
	}
	burst := kw("burst", "Burst size (bytes, or packets with pps)", param("<1-4294967295>", "Burst").set(police))
	g[modePMapClass] = kw("", "",
		kw("inspect", "Inspect: allow, and allow the replies",
			param("WORD", "Parameter-map name").set(actionSet("inspect", func(pc *PolicyClass, t []string) { pc.ParamMap = t[1] })),
		).set(actionSet("inspect", nil)),
		kw("pass", "Allow the packets", logOpt("pass", nil)).set(actionSet("pass", nil)),
		kw("drop", "Drop the packets", logOpt("drop", nil)).set(actionSet("drop", nil)),
		kw("reject", "Drop the packets and tell the sender (extension)", rejects...).set(actionSet("reject", nil)),
		kw("police", "Limit the class's rate",
			kw("rate", "Rate",
				param("<1-1000000000000>", "Bits per second (packets with pps)",
					kw("pps", "The rate is in packets per second", burst).set(police),
					burst).set(police))),
	)

	// parameter-map type inspect NAME
	paramMap := kw("parameter-map", "Parameter maps",
		kw("type", "Parameter-map type",
			kw("inspect", "Inspect parameters",
				param("WORD", "Parameter-map name").enter(modeParamInsp).set(func(b *iosB, t []string) error {
					if err := name(t[3]); err != nil {
						return err
					}
					z := b.zbf()
					b.fwst.pmapPar = t[3]
					if z.paramMap(t[3]) == nil {
						z.ParamMaps = append(z.ParamMaps, InspectParamMap{Name: t[3]})
					}
					return nil
				}))))
	g[modeParamInsp] = kw("", "",
		kw("sessions", "Session limits",
			kw("maximum", "Most connections the class may have open",
				param("<1-2147483647>", "Connections").set(func(b *iosB, t []string) error {
					b.zbf().paramMap(b.fwst.pmapPar).SessionsMax = atoi(t[2])
					return nil
				}))))

	g[modeGlobal].children = append(g[modeGlobal].children, zone, pair, classMap, policyMap, paramMap)
	g[modeIf].children = append(g[modeIf].children,
		kw("zone-member", "Apply a zone to the interface",
			kw("security", "Security zone",
				param("WORD", "Zone name").set(func(b *iosB, t []string) error {
					if err := name(t[2]); err != nil {
						return err
					}
					z := b.zbf()
					for i := range z.Zones {
						for j, m := range z.Zones[i].Members {
							if m == b.iface {
								z.Zones[i].Members = append(z.Zones[i].Members[:j], z.Zones[i].Members[j+1:]...)
								break
							}
						}
					}
					s := b.secZone(t[2])
					s.Members = append(s.Members, b.iface)
					return nil
				}))))
}

// zbfClassMapNode is the global "class-map" keyword. Other class-map types (QoS)
// add their children to this node (find it among the global mode's children)
// rather than a second "class-map" keyword.
func zbfClassMapNode() *cliNode { return kw("class-map", "Configure a class map") }

// zbfPolicyMapNode is the global "policy-map" keyword, shared the same way.
func zbfPolicyMapNode() *cliNode { return kw("policy-map", "Configure a policy map") }

func atoi64(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

// renderZones writes the zone firewall's global blocks.
func renderZones(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	z := f.Zones
	if z == nil {
		return
	}
	for _, zn := range z.Zones {
		w(0, "zone security %s", zn.Name)
		if zn.Description != "" {
			w(1, "description %s", zn.Description)
		}
	}
	for _, pm := range z.ParamMaps {
		w(0, "parameter-map type inspect %s", pm.Name)
		if pm.SessionsMax > 0 {
			w(1, "sessions maximum %d", pm.SessionsMax)
		}
	}
	for _, cm := range z.ClassMaps {
		kind := "match-all"
		if cm.MatchAny {
			kind = "match-any"
		}
		w(0, "class-map type inspect %s %s", kind, cm.Name)
		for _, m := range cm.Matches {
			switch {
			case m.AccessGroup != "" && numberedExtACL(m.AccessGroup):
				w(1, "match access-group %s", m.AccessGroup)
			case m.AccessGroup != "":
				w(1, "match access-group name %s", m.AccessGroup)
			case m.Protocol != "":
				w(1, "match protocol %s", m.Protocol)
			case m.ClassMap != "":
				w(1, "match class-map %s", m.ClassMap)
			}
		}
	}
	for _, pm := range z.PolicyMaps {
		w(0, "policy-map type inspect %s", pm.Name)
		for _, pc := range pm.Classes {
			w(1, "class type inspect %s", pc.Class)
			renderPolicyClass(pc, w)
		}
		if pm.Default.Action != "" || pm.Default.Log || pm.Default.Police != nil {
			w(1, "class class-default")
			renderPolicyClass(pm.Default, w)
		}
	}
	for _, zp := range z.ZonePairs {
		w(0, "zone-pair security %s source %s destination %s", zp.Name, zp.Source, zp.Destination)
		if zp.Policy != "" {
			w(1, "service-policy type inspect %s", zp.Policy)
		}
	}
	if len(z.Zones)+len(z.ParamMaps)+len(z.ClassMaps)+len(z.PolicyMaps)+len(z.ZonePairs) > 0 {
		sep()
	}
}

func renderPolicyClass(pc PolicyClass, w func(int, string, ...any)) {
	if p := pc.Police; p != nil {
		line := fmt.Sprintf("police rate %d", p.Rate)
		if p.PPS {
			line += " pps"
		}
		if p.Burst > 0 {
			line += fmt.Sprintf(" burst %d", p.Burst)
		}
		w(2, "%s", line)
	}
	line := pc.Action
	switch pc.Action {
	case "":
		return
	case "inspect":
		if pc.ParamMap != "" {
			line += " " + pc.ParamMap
		}
	case "reject":
		if pc.Reject != "" {
			line += " " + pc.Reject
		}
	}
	if pc.Log {
		line += " log"
	}
	w(2, "%s", line)
}

// renderZoneMembers adds "zone-member security" to the interfaces.
func renderZoneMembers(f *FirewallConfig, add func(iface, line string)) {
	if f.Zones == nil {
		return
	}
	for _, zn := range f.Zones.Zones {
		for _, m := range zn.Members {
			add(m, "zone-member security "+zn.Name)
		}
	}
}
