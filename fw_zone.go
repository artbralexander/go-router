package main

// ============================================================================
// Zone-based policy firewall, as on IOS (ZBFW): interfaces are members of
// security zones; traffic between two zones is allowed only by a zone-pair's
// inspect policy; "self" is the router itself.
//
//   zone security INSIDE                      interface eth1
//   zone security OUTSIDE                      zone-member security INSIDE
//   class-map type inspect match-any WEB
//    match protocol https
//    match access-group name WEB-SERVERS
//   policy-map type inspect IN-OUT
//    class type inspect WEB
//     inspect
//    class class-default
//     drop log
//   zone-pair security IN-OUT source INSIDE destination OUTSIDE
//    service-policy type inspect IN-OUT
//
// Rules, as on IOS:
//   - between two interfaces of one zone: allowed, unless a zone-pair from the
//     zone to itself has a policy;
//   - between two zones: only what a zone-pair's policy passes or inspects;
//     no zone-pair, nothing;
//   - between a zone member and an interface in no zone: dropped;
//   - between two interfaces in no zone: not the zone firewall's business (the
//     rest of the firewall decides);
//   - to and from the router (zone self): allowed unless a zone-pair names self.
// Replies of an allowed connection are allowed by connection tracking.
//
// Compiled into nftables chains jumped to from the input, forward and output
// chains; fwZoneEval is the same decision in Go, for "show firewall explain"
// and the tests.
// ============================================================================

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SecurityZone is "zone security NAME"; members come from "zone-member security"
// under the interfaces.
type SecurityZone struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members,omitempty"`
}

// InspectClassMap is "class-map type inspect [match-any|match-all] NAME".
type InspectClassMap struct {
	Name     string       `json:"name"`
	MatchAny bool         `json:"match_any,omitempty"` // default match-all, as on IOS
	Matches  []ClassMatch `json:"matches,omitempty"`
}

// ClassMatch is one "match" line: exactly one field is set.
type ClassMatch struct {
	AccessGroup string `json:"access_group,omitempty"` // an extended or IPv6 access list
	Protocol    string `json:"protocol,omitempty"`     // tcp, udp, icmp or an application (http, ...)
	ClassMap    string `json:"class_map,omitempty"`    // another inspect class-map
}

// InspectPolicyMap is "policy-map type inspect NAME".
type InspectPolicyMap struct {
	Name    string        `json:"name"`
	Classes []PolicyClass `json:"classes,omitempty"`
	// Default is the action of class class-default: drop (default) or pass
	Default PolicyClass `json:"class_default,omitempty"`
}

// PolicyClass is "class type inspect NAME" and its action.
type PolicyClass struct {
	Class    string  `json:"class,omitempty"`
	Action   string  `json:"action,omitempty"`    // inspect | pass | drop | reject ("" drop)
	Log      bool    `json:"log,omitempty"`       // drop log, pass log, reject log
	Reject   string  `json:"reject,omitempty"`    // reject type (extension), "" port-unreachable
	ParamMap string  `json:"param_map,omitempty"` // inspect PARAM-MAP
	Police   *Police `json:"police,omitempty"`
}

// Police is "police rate N [pps] burst M [packets]": traffic of the class above
// the rate is dropped.
type Police struct {
	Rate  uint64 `json:"rate"`            // bits per second, or packets per second with PPS
	Burst uint64 `json:"burst,omitempty"` // bytes, or packets with PPS
	PPS   bool   `json:"pps,omitempty"`
}

// InspectParamMap is "parameter-map type inspect NAME".
type InspectParamMap struct {
	Name        string `json:"name"`
	SessionsMax int    `json:"sessions_maximum,omitempty"` // new connections are dropped above it
}

// ZonePair is "zone-pair security NAME source Z destination Z".
type ZonePair struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Policy      string `json:"service_policy,omitempty"`
}

// ZoneFirewall holds the zone-based firewall's configuration.
type ZoneFirewall struct {
	Zones      []SecurityZone     `json:"zones,omitempty"`
	ClassMaps  []InspectClassMap  `json:"class_maps,omitempty"`
	PolicyMaps []InspectPolicyMap `json:"policy_maps,omitempty"`
	ParamMaps  []InspectParamMap  `json:"parameter_maps,omitempty"`
	ZonePairs  []ZonePair         `json:"zone_pairs,omitempty"`
}

const selfZone = "self"

// zbfApps are the application names "match protocol" takes, as ports.
var zbfApps = map[string][]ogSvc{}

func init() {
	add := func(name string, proto int, ports ...int) {
		for _, p := range ports {
			zbfApps[name] = append(zbfApps[name], ogSvc{Proto: proto, DPort: []portRange{{p, p}}, DPortSpec: "eq " + strconv.Itoa(p), ICMPType: -1, V4: true, V6: true})
		}
	}
	add("http", 6, 80)
	add("https", 6, 443)
	add("ssh", 6, 22)
	add("telnet", 6, 23)
	add("ftp", 6, 21)
	add("smtp", 6, 25)
	add("pop3", 6, 110)
	add("imap", 6, 143)
	add("bgp", 6, 179)
	add("ntp", 17, 123)
	add("snmp", 17, 161)
	add("syslog", 17, 514)
	add("tftp", 17, 69)
	add("dns", 6, 53)
	add("dns", 17, 53)
	add("isakmp", 17, 500)
	add("ipsec-nat-t", 17, 4500)
	for name, proto := range map[string]int{"tcp": 6, "udp": 17, "gre": 47, "esp": 50} {
		zbfApps[name] = []ogSvc{{Proto: proto, ICMPType: -1, V4: true, V6: true}}
	}
	zbfApps["icmp"] = []ogSvc{{Proto: 1, ICMPType: -1, V4: true}, {Proto: 58, ICMPType: -1, V6: true}}
}

var rejectTypes = map[string]string{
	"":                 "reject with icmpx type port-unreachable",
	"port-unreachable": "reject with icmpx type port-unreachable",
	"host-unreachable": "reject with icmpx type host-unreachable",
	"no-route":         "reject with icmpx type no-route",
	"admin-prohibited": "reject with icmpx type admin-prohibited",
	"tcp-reset":        "reject with tcp reset",
}

func (z *ZoneFirewall) zone(name string) *SecurityZone {
	for i := range z.Zones {
		if z.Zones[i].Name == name {
			return &z.Zones[i]
		}
	}
	return nil
}

func (z *ZoneFirewall) classMap(name string) *InspectClassMap {
	for i := range z.ClassMaps {
		if z.ClassMaps[i].Name == name {
			return &z.ClassMaps[i]
		}
	}
	return nil
}

func (z *ZoneFirewall) policyMap(name string) *InspectPolicyMap {
	for i := range z.PolicyMaps {
		if z.PolicyMaps[i].Name == name {
			return &z.PolicyMaps[i]
		}
	}
	return nil
}

func (z *ZoneFirewall) paramMap(name string) *InspectParamMap {
	for i := range z.ParamMaps {
		if z.ParamMaps[i].Name == name {
			return &z.ParamMaps[i]
		}
	}
	return nil
}

func (z *ZoneFirewall) pair(src, dst string) *ZonePair {
	for i := range z.ZonePairs {
		if z.ZonePairs[i].Source == src && z.ZonePairs[i].Destination == dst {
			return &z.ZonePairs[i]
		}
	}
	return nil
}

// zoneOf returns the zone of an interface ("" for none).
func (z *ZoneFirewall) zoneOf(iface string) string {
	if z == nil {
		return ""
	}
	for _, zn := range z.Zones {
		if slices.Contains(zn.Members, iface) {
			return zn.Name
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// compiled form, shared by nftables and the evaluator

// zbfAlt is one way to match a class: an access list (nil for none) and
// services (nil for any).
type zbfAlt struct {
	ACL4, ACL6 *aclProg
	Svcs       []ogSvc
	Desc       string
}

type zbfClass struct {
	Name   string
	Alts   []zbfAlt // empty for class-default
	Action PolicyClass
	Limit  int // sessions maximum, 0 none
}

type zbfPolicy struct {
	Name    string
	Classes []zbfClass // class-default last
}

type zbfPlan struct {
	Zones    map[string][]string // zone -> members
	Pairs    map[[2]string]*zbfPolicy
	PairName map[[2]string]string
	Self     bool // some zone-pair names self
	LogLevel string
	// NATOut and NATIn are the zone members that are "ip nat outside" and "ip
	// nat inside". IPv4 from the first to the second is forwarded only when
	// destination NAT translated it (natGuard).
	NATOut, NATIn []string
}

func (p *zbfPlan) on() bool { return p != nil && len(p.Zones) > 0 }

// planZones validates the zone firewall and compiles it.
func planZones(f *FirewallConfig) (*zbfPlan, error) {
	z := f.Zones
	if z == nil {
		return nil, nil
	}
	plan := &zbfPlan{Zones: map[string][]string{}, Pairs: map[[2]string]*zbfPolicy{}, PairName: map[[2]string]string{}, LogLevel: f.LogLevel}
	member := map[string]string{}
	for _, zn := range z.Zones {
		if err := validObjName(zn.Name); err != nil {
			return nil, fmt.Errorf("zone security: %w", err)
		}
		if zn.Name == selfZone {
			return nil, fmt.Errorf("zone security self: the self zone is built in")
		}
		if _, dup := plan.Zones[zn.Name]; dup {
			return nil, fmt.Errorf("zone security %s is configured twice", zn.Name)
		}
		plan.Zones[zn.Name] = []string{}
		for _, m := range zn.Members {
			if err := validIfname(m); err != nil {
				return nil, fmt.Errorf("zone %s: %w", zn.Name, err)
			}
			if o, ok := member[m]; ok {
				return nil, fmt.Errorf("interface %s is a member of zones %s and %s", m, o, zn.Name)
			}
			member[m] = zn.Name
			plan.Zones[zn.Name] = append(plan.Zones[zn.Name], m)
		}
	}
	for _, m := range f.WAN {
		if member[m] != "" {
			plan.NATOut = append(plan.NATOut, m)
		}
	}
	for _, m := range f.LAN {
		if member[m] != "" {
			plan.NATIn = append(plan.NATIn, m)
		}
	}
	sort.Strings(plan.NATOut)
	sort.Strings(plan.NATIn)
	seen := map[string]bool{}
	for _, cm := range z.ClassMaps {
		if err := validObjName(cm.Name); err != nil {
			return nil, fmt.Errorf("class-map: %w", err)
		}
		if seen[cm.Name] {
			return nil, fmt.Errorf("class-map %s is configured twice", cm.Name)
		}
		seen[cm.Name] = true
	}
	params := map[string]bool{}
	for _, pm := range z.ParamMaps {
		if err := validObjName(pm.Name); err != nil {
			return nil, fmt.Errorf("parameter-map: %w", err)
		}
		if params[pm.Name] {
			return nil, fmt.Errorf("parameter-map %s is configured twice", pm.Name)
		}
		params[pm.Name] = true
		if pm.SessionsMax < 0 {
			return nil, fmt.Errorf("parameter-map %s: bad sessions maximum", pm.Name)
		}
	}
	policies := map[string]*zbfPolicy{}
	for _, pm := range z.PolicyMaps {
		if err := validObjName(pm.Name); err != nil {
			return nil, fmt.Errorf("policy-map: %w", err)
		}
		if policies[pm.Name] != nil {
			return nil, fmt.Errorf("policy-map %s is configured twice", pm.Name)
		}
		pol := &zbfPolicy{Name: pm.Name}
		for _, pc := range pm.Classes {
			cl, err := compileZBFClass(f, pc)
			if err != nil {
				return nil, fmt.Errorf("policy-map %s class %s: %w", pm.Name, pc.Class, err)
			}
			pol.Classes = append(pol.Classes, cl)
		}
		def := pm.Default
		def.Class = "class-default"
		switch def.Action {
		case "", "drop", "pass", "reject":
		default:
			return nil, fmt.Errorf("policy-map %s class class-default: action %s (drop, pass or reject)", pm.Name, def.Action)
		}
		cl, err := compileZBFClass(f, def)
		if err != nil {
			return nil, fmt.Errorf("policy-map %s class class-default: %w", pm.Name, err)
		}
		pol.Classes = append(pol.Classes, cl)
		policies[pm.Name] = pol
	}
	names := map[string]bool{}
	for _, zp := range z.ZonePairs {
		if err := validObjName(zp.Name); err != nil {
			return nil, fmt.Errorf("zone-pair: %w", err)
		}
		if names[zp.Name] {
			return nil, fmt.Errorf("zone-pair %s is configured twice", zp.Name)
		}
		names[zp.Name] = true
		for _, e := range []string{zp.Source, zp.Destination} {
			if _, ok := plan.Zones[e]; !ok && e != selfZone {
				return nil, fmt.Errorf("zone-pair %s: zone %s is not configured", zp.Name, e)
			}
		}
		if zp.Source == selfZone && zp.Destination == selfZone {
			return nil, fmt.Errorf("zone-pair %s: self to self", zp.Name)
		}
		key := [2]string{zp.Source, zp.Destination}
		if _, dup := plan.PairName[key]; dup {
			return nil, fmt.Errorf("zone-pair %s: zones %s to %s already have zone-pair %s", zp.Name, zp.Source, zp.Destination, plan.PairName[key])
		}
		plan.PairName[key] = zp.Name
		if zp.Source == selfZone || zp.Destination == selfZone {
			plan.Self = true
		}
		if zp.Policy != "" {
			pol := policies[zp.Policy]
			if pol == nil {
				return nil, fmt.Errorf("zone-pair %s: policy-map type inspect %s is not configured", zp.Name, zp.Policy)
			}
			plan.Pairs[key] = pol
		} else {
			// IOS: a zone-pair with no policy drops everything
			plan.Pairs[key] = &zbfPolicy{Name: "", Classes: []zbfClass{{Name: "class-default", Action: PolicyClass{Action: "drop"}}}}
		}
	}
	return plan, nil
}

// compileZBFClass resolves one class of a policy.
func compileZBFClass(f *FirewallConfig, pc PolicyClass) (zbfClass, error) {
	z := f.Zones
	cl := zbfClass{Name: pc.Class, Action: pc}
	switch pc.Action {
	case "":
		cl.Action.Action = "drop"
	case "inspect", "pass", "drop":
	case "reject":
		if _, ok := rejectTypes[pc.Reject]; !ok {
			return cl, fmt.Errorf("bad reject type %q", pc.Reject)
		}
	default:
		return cl, fmt.Errorf("bad action %q", pc.Action)
	}
	if pc.Reject != "" && pc.Action != "reject" {
		return cl, fmt.Errorf("a reject type needs action reject")
	}
	if pc.ParamMap != "" {
		if pc.Action != "inspect" {
			return cl, fmt.Errorf("a parameter-map needs inspect")
		}
		pm := z.paramMap(pc.ParamMap)
		if pm == nil {
			return cl, fmt.Errorf("parameter-map type inspect %s is not configured", pc.ParamMap)
		}
		cl.Limit = pm.SessionsMax
	}
	if pc.Log && pc.Action == "inspect" {
		return cl, fmt.Errorf("log goes with pass, drop or reject (inspect logs nothing)")
	}
	if p := pc.Police; p != nil {
		if p.Rate == 0 {
			return cl, fmt.Errorf("police rate must be above 0")
		}
		if pc.Action != "inspect" && pc.Action != "pass" {
			return cl, fmt.Errorf("police goes with inspect or pass")
		}
		if !p.PPS && p.Rate < 8 {
			return cl, fmt.Errorf("police rate %d bps is below one byte per second", p.Rate)
		}
	}
	if pc.Class == "class-default" {
		return cl, nil
	}
	cm := z.classMap(pc.Class)
	if cm == nil {
		return cl, fmt.Errorf("class-map type inspect %s is not configured", pc.Class)
	}
	alts, err := classAlts(f, cm, nil)
	if err != nil {
		return cl, err
	}
	cl.Alts = alts
	return cl, nil
}

// classAlts turns a class-map into alternatives.
func classAlts(f *FirewallConfig, cm *InspectClassMap, path []string) ([]zbfAlt, error) {
	if slices.Contains(path, cm.Name) {
		return nil, fmt.Errorf("class-map %s: loop %s", cm.Name, strings.Join(append(path, cm.Name), " -> "))
	}
	path = append(path, cm.Name)
	if len(cm.Matches) == 0 {
		return nil, fmt.Errorf("class-map %s has no match", cm.Name)
	}
	var each [][]zbfAlt
	for _, m := range cm.Matches {
		var alts []zbfAlt
		switch {
		case m.AccessGroup != "":
			a4, err := lookupACL(f, m.AccessGroup, false)
			if err != nil {
				return nil, err
			}
			a6, err := lookupACL(f, m.AccessGroup, true)
			if err != nil {
				return nil, err
			}
			if a4.hasSynProxy() || a6.hasSynProxy() {
				return nil, fmt.Errorf("class-map %s: access list %s has a synproxy entry, which only an inbound interface access group honours", cm.Name, m.AccessGroup)
			}
			if a4 == nil && a6 == nil && !aclExists(f, m.AccessGroup) {
				return nil, fmt.Errorf("class-map %s: access list %s is not configured", cm.Name, m.AccessGroup)
			}
			if a4 == nil && a6 == nil {
				// an empty list permits everything
				alts = append(alts, zbfAlt{Desc: "access-group " + m.AccessGroup})
				break
			}
			alts = append(alts, zbfAlt{ACL4: a4, ACL6: a6, Desc: "access-group " + m.AccessGroup})
		case m.Protocol != "":
			svcs, ok := zbfApps[m.Protocol]
			if !ok {
				return nil, fmt.Errorf("class-map %s: unknown protocol %q", cm.Name, m.Protocol)
			}
			alts = append(alts, zbfAlt{Svcs: svcs, Desc: "protocol " + m.Protocol})
		case m.ClassMap != "":
			sub := f.Zones.classMap(m.ClassMap)
			if sub == nil {
				return nil, fmt.Errorf("class-map %s: class-map %s is not configured", cm.Name, m.ClassMap)
			}
			a, err := classAlts(f, sub, path)
			if err != nil {
				return nil, err
			}
			alts = a
		default:
			return nil, fmt.Errorf("class-map %s: empty match", cm.Name)
		}
		each = append(each, alts)
	}
	if cm.MatchAny {
		var out []zbfAlt
		for _, a := range each {
			out = append(out, a...)
		}
		return out, nil
	}
	// match-all: every match must hold. Services intersect; at most one access list.
	out := []zbfAlt{{}}
	for _, alts := range each {
		var next []zbfAlt
		for _, x := range out {
			for _, y := range alts {
				c, err := andAlt(x, y)
				if err != nil {
					return nil, fmt.Errorf("class-map %s: %w", cm.Name, err)
				}
				if c != nil {
					next = append(next, *c)
				}
			}
		}
		out = next
	}
	return out, nil
}

// andAlt combines two alternatives of a match-all class; nil when they cannot
// both hold.
func andAlt(a, b zbfAlt) (*zbfAlt, error) {
	c := zbfAlt{Desc: strings.TrimSpace(a.Desc + " and " + b.Desc)}
	if a.Desc == "" {
		c.Desc = b.Desc
	}
	switch {
	case (a.ACL4 != nil || a.ACL6 != nil) && (b.ACL4 != nil || b.ACL6 != nil):
		return nil, fmt.Errorf("match-all with more than one access-group: use match-any, or one list")
	case a.ACL4 != nil || a.ACL6 != nil:
		c.ACL4, c.ACL6 = a.ACL4, a.ACL6
	default:
		c.ACL4, c.ACL6 = b.ACL4, b.ACL6
	}
	switch {
	case a.Svcs == nil:
		c.Svcs = b.Svcs
	case b.Svcs == nil:
		c.Svcs = a.Svcs
	default:
		for _, x := range a.Svcs {
			for _, y := range b.Svcs {
				if s, ok := andSvc(x, y); ok {
					c.Svcs = append(c.Svcs, s)
				}
			}
		}
		if len(c.Svcs) == 0 {
			return nil, nil
		}
	}
	return &c, nil
}

// andSvc intersects two services where one is a bare protocol.
func andSvc(x, y ogSvc) (ogSvc, bool) {
	if x.Proto != y.Proto {
		return ogSvc{}, false
	}
	if x.DPort == nil && x.SPort == nil && x.ICMPType < 0 {
		x, y = y, x
	}
	if y.DPort != nil || y.SPort != nil || y.ICMPType >= 0 {
		if x.DPortSpec != y.DPortSpec || x.SPortSpec != y.SPortSpec || x.ICMPType != y.ICMPType {
			return ogSvc{}, false // two different port matches: not expressible, and rarely meant
		}
	}
	x.V4, x.V6 = x.V4 && y.V4, x.V6 && y.V6
	return x, x.V4 || x.V6
}

func aclExists(f *FirewallConfig, name string) bool {
	return slices.ContainsFunc(f.ExtAccessLists, func(l ExtAccessList) bool { return l.Name == name }) ||
		slices.ContainsFunc(f.IPv6AccessLists, func(l IPv6AccessList) bool { return l.Name == name }) ||
		slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name })
}

// ---------------------------------------------------------------------------
// nftables

// zbfChains writes the zone firewall's chains and returns the rules the input,
// forward and output chains jump with.
func (p *zbfPlan) chains(w func(string, ...any), vrfOf func(string) string) (in, fwd, out []string) {
	if !p.on() {
		return
	}
	zones := sortedKeys(p.Zones)
	ident := func(s string) string { return ogIdent(s) }
	var members []string
	for _, zn := range zones {
		for _, m := range p.Zones[zn] {
			members = append(members, nftQuote(m))
		}
	}
	sort.Strings(members)
	memberSet := "{ " + strings.Join(members, ", ") + " }"
	if len(members) == 0 {
		memberSet = ""
	}
	// policies, one chain per zone-pair
	pairChain := func(key [2]string) string {
		return "zp_" + ident(p.PairName[key])
	}
	for _, key := range sortedPairs(p.Pairs) {
		p.writePolicy(w, pairChain(key), p.PairName[key], p.Pairs[key])
	}
	// the source-zone chains of forwarded traffic
	vmap := func(key string, by func(m string) (string, bool)) string {
		var e []string
		for _, zn := range zones {
			for _, m := range p.Zones[zn] {
				if name, ok := by(m); ok {
					e = append(e, fmt.Sprintf("%s : goto %s", nftQuote(name), "zf_"+ident(zn)))
				}
			}
		}
		if len(e) == 0 {
			return ""
		}
		sort.Strings(e)
		return key + " vmap { " + strings.Join(e, ", ") + " }"
	}
	for _, zn := range zones {
		w("  chain zf_%s {", ident(zn))
		var oe []string
		for _, dz := range zones {
			key := [2]string{zn, dz}
			target := ""
			switch {
			case p.Pairs[key] != nil:
				target = "goto " + pairChain(key)
			case dz == zn:
				target = "accept"
			default:
				target = "drop"
			}
			for _, m := range p.Zones[dz] {
				oe = append(oe, fmt.Sprintf("%s : %s", nftQuote(m), target))
			}
		}
		if len(oe) > 0 {
			sort.Strings(oe)
			w("    oifname vmap { %s }", strings.Join(oe, ", "))
		}
		w("    counter drop comment %s", nftQuote("zone "+zn+" to no zone"))
		w("  }")
	}
	w("  chain zbf_fwd {")
	for _, l := range p.natGuard(vrfOf) {
		w("    %s", l)
	}
	if l := vmap("meta sdifname", func(m string) (string, bool) { return m, vrfOf != nil && vrfOf(m) != "" }); l != "" {
		w("    %s", l)
	}
	if l := vmap("iifname", func(m string) (string, bool) { return m, true }); l != "" {
		w("    %s", l)
	}
	if memberSet != "" {
		w("    oifname %s counter drop comment \"no zone to a zone\"", memberSet)
	}
	w("  }")
	fwd = append(fwd, "jump zbf_fwd")
	if !p.Self {
		return
	}
	// to the router: zone -> self
	w("  chain zbf_in {")
	var ie []string
	for _, zn := range zones {
		key := [2]string{zn, selfZone}
		if p.Pairs[key] == nil {
			continue
		}
		for _, m := range p.Zones[zn] {
			ie = append(ie, fmt.Sprintf("%s : goto %s", nftQuote(m), pairChain(key)))
		}
	}
	if len(ie) > 0 {
		sort.Strings(ie)
		// in a VRF, a packet for the router shows the VRF device as iifname
		var vrfE []string
		for _, e := range ie {
			name, _ := strconv.Unquote(strings.SplitN(e, " :", 2)[0])
			if vrfOf != nil && vrfOf(name) != "" {
				vrfE = append(vrfE, e)
			}
		}
		if len(vrfE) > 0 {
			w("    meta sdifname vmap { %s }", strings.Join(vrfE, ", "))
		}
		w("    iifname vmap { %s }", strings.Join(ie, ", "))
	}
	w("  }")
	in = append(in, "jump zbf_in")
	// from the router: self -> zone
	w("  chain zbf_out {")
	var oe []string
	for _, zn := range zones {
		key := [2]string{selfZone, zn}
		if p.Pairs[key] == nil {
			continue
		}
		for _, m := range p.Zones[zn] {
			oe = append(oe, fmt.Sprintf("%s : goto %s", nftQuote(m), pairChain(key)))
		}
	}
	if len(oe) > 0 {
		sort.Strings(oe)
		w("    ct state established,related ct direction reply accept")
		w("    ct state related accept")
		w("    oifname vmap { %s }", strings.Join(oe, ", "))
	}
	w("  }")
	out = append(out, "jump zbf_out")
	return
}

// natGuard: IPv4 from an "ip nat outside" zone member to an "ip nat inside" one
// passes the zone-pair's policy only if destination NAT (a port forward or a
// one-to-one static translation) translated it. Without this, a host on the
// outside that routes the inside's private addresses to the router reaches the
// port-forward target by its private address, since the class's access list
// names that address. Replies are accepted before the zones by connection
// tracking, so connections opened from the inside are not affected. In a VRF,
// a forwarded packet shows the VRF device as iifname and the port as sdifname.
func (p *zbfPlan) natGuard(vrfOf func(string) string) []string {
	if len(p.NATOut) == 0 || len(p.NATIn) == 0 {
		return nil
	}
	quote := func(names []string) string {
		q := make([]string, len(names))
		for i, n := range names {
			q[i] = nftQuote(n)
		}
		return "{ " + strings.Join(q, ", ") + " }"
	}
	rest := fmt.Sprintf("oifname %s ct status ! dnat counter drop comment %s", quote(p.NATIn), nftQuote(natGuardComment))
	out := []string{"meta nfproto ipv4 iifname " + quote(p.NATOut) + " " + rest}
	var inVRF []string
	for _, m := range p.NATOut {
		if vrfOf != nil && vrfOf(m) != "" {
			inVRF = append(inVRF, m)
		}
	}
	if len(inVRF) > 0 {
		out = append(out, "meta nfproto ipv4 meta sdifname "+quote(inVRF)+" "+rest)
	}
	return out
}

const natGuardComment = "nat outside to inside without destination NAT"

func sortedPairs(m map[[2]string]*zbfPolicy) [][2]string {
	var out [][2]string
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+"\x00"+out[i][1] < out[j][0]+"\x00"+out[j][1] })
	return out
}

// zbfKey names a class's counter: "zone-pair PAIR class CLASS".
func zbfKey(pair, class string) string { return "zone-pair " + pair + " class " + class }

// writePolicy writes a zone-pair's policy: one chain that sends each class's
// packets to the class's action chain, class-default last.
func (p *zbfPlan) writePolicy(w func(string, ...any), chain, pair string, pol *zbfPolicy) {
	var aclChains []func()
	n := 0
	w("  chain %s {", chain)
	for ci, cl := range pol.Classes {
		act := fmt.Sprintf("%s_c%d", chain, ci)
		if len(cl.Alts) == 0 && cl.Name == "class-default" {
			w("    goto %s", act)
			continue
		}
		for _, a := range cl.Alts {
			svcs := []string{""}
			var svc4, svc6 []string
			if a.Svcs != nil {
				for _, s := range a.Svcs {
					if s.V4 {
						svc4 = append(svc4, "meta nfproto ipv4 "+s.nft(false))
					}
					if s.V6 {
						svc6 = append(svc6, "meta nfproto ipv6 "+s.nft(true))
					}
				}
				svcs = slices.Compact(append(svc4, svc6...))
			}
			if a.ACL4 == nil && a.ACL6 == nil {
				for _, s := range svcs {
					w("    %s", strings.TrimSpace(s+" goto "+act))
				}
				continue
			}
			// the access list decides in its own chain: permit goes to the action,
			// deny and the end return here
			for _, prog := range []*aclProg{a.ACL4, a.ACL6} {
				if prog == nil {
					continue
				}
				name := fmt.Sprintf("%s_a%d", chain, n)
				n++
				fam := map[bool]string{false: "ipv4", true: "ipv6"}[prog.V6]
				w("    meta nfproto %s jump %s", fam, name)
				prog, act, svcs := prog, act, a.Svcs
				aclChains = append(aclChains, func() {
					w("  chain %s {", name)
					for i := range prog.Rules {
						r := &prog.Rules[i]
						for _, line := range zbfACLRule(prog, i, r, svcs, act) {
							w("    %s", line)
						}
					}
					w("  }")
				})
			}
		}
	}
	w("  }")
	for _, f := range aclChains {
		f()
	}
	for ci, cl := range pol.Classes {
		act := fmt.Sprintf("%s_c%d", chain, ci)
		w("  chain %s {", act)
		for _, l := range p.actionRules(pair, pol.Name, cl) {
			w("    %s", l)
		}
		w("  }")
	}
}

// zbfACLRule is an access-list entry inside a class: permit continues to the
// class's action (restricted to the class's services, if any), deny returns.
func zbfACLRule(prog *aclProg, i int, r *aclRule, svcs []ogSvc, act string) []string {
	if r.Implicit {
		return nil // neighbor discovery is not forwarded; the router's own is not filtered by zones
	}
	if svcs != nil && r.Permit {
		// keep the services this entry can match; a bare protocol the entry already names adds nothing
		var keep []ogSvc
		for _, s := range svcs {
			switch {
			case r.Proto >= 0 && r.Proto != s.Proto:
			case r.Proto == s.Proto && s.SPort == nil && s.DPort == nil && s.ICMPType < 0:
				keep = []ogSvc{}
				svcs = nil
			default:
				keep = append(keep, s)
			}
			if svcs == nil {
				break
			}
		}
		if svcs != nil {
			if len(keep) == 0 {
				return nil
			}
			svcs = keep
		}
	}
	lines := nftACLRule(prog, i)
	var out []string
	for _, l := range lines {
		// drop the counter, verdict and comment the plain list writes
		cut := strings.Index(l, " counter ")
		if cut < 0 {
			cut = strings.Index(l, "counter ")
		}
		if cut < 0 {
			out = append(out, l) // a rate-limited log line (fw_aclx.go): no verdict
			continue
		}
		base := strings.TrimSpace(l[:max(cut, 0)])
		verdict := "return"
		if r.Permit {
			verdict = "goto " + act
		}
		if svcs == nil || !r.Permit {
			out = append(out, strings.TrimSpace(base+" "+verdict))
			continue
		}
		for _, s := range svcs {
			if (prog.V6 && s.V6) || (!prog.V6 && s.V4) {
				out = append(out, strings.TrimSpace(base+" "+s.nft(prog.V6)+" "+verdict))
			}
		}
	}
	return out
}

// actionRules are the rules of a class's action chain.
func (p *zbfPlan) actionRules(pair, policy string, cl zbfClass) []string {
	key := zbfKey(pair, cl.Name)
	var out []string
	a := cl.Action
	if po := a.Police; po != nil {
		if po.PPS {
			burst := ""
			if po.Burst > 0 {
				burst = fmt.Sprintf(" burst %d packets", po.Burst)
			}
			out = append(out, fmt.Sprintf("limit rate over %d/second%s counter drop comment %s", po.Rate, burst, nftQuote(key+" police")))
		} else {
			burst := ""
			if po.Burst > 0 {
				burst = fmt.Sprintf(" burst %d bytes", po.Burst)
			}
			out = append(out, fmt.Sprintf("limit rate over %d bytes/second%s counter drop comment %s", po.Rate/8, burst, nftQuote(key+" police")))
		}
	}
	if cl.Limit > 0 {
		out = append(out, fmt.Sprintf("ct state new ct count over %d counter drop comment %s", cl.Limit, nftQuote(key+" sessions")))
	}
	logStmt := ""
	if a.Log {
		logStmt = fwLogStmt("zbf "+pair+" "+cl.Name+" "+a.Action+": ", p.LogLevel) + " "
	}
	switch a.Action {
	case "inspect", "pass":
		out = append(out, fmt.Sprintf("%scounter accept comment %s", logStmt, nftQuote(key)))
	case "drop":
		out = append(out, fmt.Sprintf("%scounter drop comment %s", logStmt, nftQuote(key)))
	case "reject":
		if a.Reject == "tcp-reset" {
			out = append(out, fmt.Sprintf("meta l4proto tcp %scounter reject with tcp reset comment %s", logStmt, nftQuote(key)))
			out = append(out, fmt.Sprintf("%scounter reject with icmpx type port-unreachable comment %s", logStmt, nftQuote(key+"/2")))
		} else {
			out = append(out, fmt.Sprintf("%scounter %s comment %s", logStmt, rejectTypes[a.Reject], nftQuote(key)))
		}
	}
	return out
}

// fwStateRules accept what connection tracking already allowed, in the input and
// forward chains: replies of established connections, related packets (ICMP errors,
// and connections a helper expects). Packets in the original direction of an
// established connection are not accepted here: they go through the policy
// again, so a policy that now drops a connection drops its next packet, and only
// a packet that passed the current policy can offload the connection to the
// flowtable (nftOffloadChain).
func fwStateRules(w func(string, ...any)) {
	w("    ct state established ct direction reply accept")
	w("    ct state related accept")
	w("    ct status expected accept")
}
