package main

// Configuration synchronisation between the two routers of an HA pair (docs/ha.md,
// "Configuration synchronisation"). This file has the model, the sections and the two
// pure operations on configuration text: taking a router's shared sections out of its
// configuration, and putting the peer's in their place.
//
// Everything works on the canonical IOS text (renderIOS with Linux interface names).
// Each top-level line belongs to one section; a line no rule names is local, so a
// command added later is never copied by accident (TestCfgSyncClassifiesEveryCommand
// asks for a decision). The unit of comparison is an item: a section, or for
// "interface-policy" one interface, because the routers may not have the same ones.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// CfgSyncConfig is "config sync ..." under "redundancy".
type CfgSyncConfig struct {
	// Interface is the link the routers synchronise over (its VRF is used), Peer the
	// other router's address on it.
	Interface string `json:"interface"`
	Peer      string `json:"peer"`
	Key       string `json:"key"`
	Port      int    `json:"port,omitempty"` // TCP, default 3781
	// Source says whose changes are copied: "" the VRRP master, "local" this router's,
	// "peer" the other's.
	Source string `json:"source,omitempty"`
	// Group is the VRRP sync group whose master is the source; "": any group.
	Group string `json:"group,omitempty"`
	// Include adds sections that are not synchronised by default, Exclude takes
	// default ones out.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// Manual: nothing is sent until "redundancy config-sync push" or "pull".
	Manual bool `json:"manual,omitempty"`
}

const (
	csDefaultPort = 3781
	csMinKey      = 16
	csSourceLocal = "local"
	csSourcePeer  = "peer"
	csIfPolicy    = "interface-policy"
)

func (c *CfgSyncConfig) port() int {
	if c.Port == 0 {
		return csDefaultPort
	}
	return c.Port
}

func cfgSyncOf(c *Config) *CfgSyncConfig {
	if c == nil || c.Redundancy == nil {
		return nil
	}
	return c.Redundancy.ConfigSync
}

// csSection is a part of the configuration that is synchronised as a whole.
type csSection struct {
	name string
	on   bool // synchronised unless excluded
	help string
}

var csSections = []csSection{
	{"access-lists", true, "Access lists and time ranges"},
	{"object-groups", true, "Object groups and address lists"},
	{"firewall", true, "Firewall settings, zones, inspect class and policy maps, conntrack exclusions, intrusion detection"},
	{"nat", true, "NAT, NAT66, NPTv6 and NAT64 statements, pools and timeouts"},
	{"qos", true, "QoS class maps and policy maps"},
	{"policy", true, "Route maps, prefix, community and AS path lists, local policy routing"},
	{"dhcp", false, "DHCP and DHCPv6 pools and options, UDP forwarding (leases are not shared)"},
	{"dns", true, "DNS forwarder, hosts, domain (not the listen addresses)"},
	{"users", true, "User names, passwords and SSH keys"},
	{csIfPolicy, true, "What applies the above to interfaces both routers have: access groups, NAT sides, zones, service policies, policy routing, uRPF, helper addresses, MSS"},
	{"aaa", false, "AAA, RADIUS and TACACS+"},
	{"automation", false, "Event manager applets and kron jobs"},
	{"bgp", false, "router bgp (not the router ID and cluster ID)"},
	{"logging", false, "Logging and time stamps"},
	{"management", false, "Lines, banners, login protection, SSH options (not the listen addresses)"},
	{"mdns", false, "mDNS service lists"},
	{"monitoring", false, "SNMP, flow export, sFlow and alerts"},
	{"static-routes", false, "Static routes"},
	{"time", false, "NTP and the time zone"},
	{"tracking", false, "IP SLA operations and track objects"},
	{"vrf", false, "VRF definitions (not the route distinguisher)"},
}

// csLocal names what always belongs to one router, for "show".
var csLocal = []csSection{
	{"identity", false, "Host name, router ID, API socket, CLI settings"},
	{"interfaces", false, "Interfaces: addresses, VRF, VRRP, tunnels, routing protocols, VLANs"},
	{"routing", false, "OSPF, IS-IS, BFD, multicast, MPLS, EVPN, L2VPN"},
	{"redundancy", false, "This feature, conntrack synchronisation"},
	{"keys", false, "Certificates, key pairs, WireGuard, key chains"},
	{"system", false, "Dataplane, web and SSH listeners, sysctls, archive, uplinks, everything else"},
}

func csFindSection(name string) *csSection {
	for i := range csSections {
		if csSections[i].name == name {
			return &csSections[i]
		}
	}
	return nil
}

// csRules assigns top-level lines to sections by their first words; the longest match
// wins. Sections of csLocal are never sent or accepted.
var csRules = map[string]string{
	"access-list": "access-lists", "ip access-list": "access-lists", "ipv6 access-list": "access-lists",
	"mac access-list": "access-lists", "time-range": "access-lists",
	"object-group": "object-groups", "address-list": "object-groups",
	"firewall": "firewall", "zone": "firewall", "zone-pair": "firewall", "parameter-map": "firewall",
	"class-map type": "firewall", "policy-map type": "firewall", "policy-map type control": "aaa", "ip conntrack": "firewall", "ipv6 conntrack": "firewall",
	"ip nat": "nat", "ip nbar": "qos", "utd": "firewall", "nat": "nat", "nat64": "nat", "nat66": "nat",
	"class-map": "qos", "policy-map": "qos", "control-plane": "qos",
	"route-map": "policy", "ip prefix-list": "policy", "ipv6 prefix-list": "policy", "bgp": "policy",
	"ip local policy": "policy", "ipv6 local policy": "policy", "ip policy": "policy",
	"ip dhcp": "dhcp", "ipv6 dhcp": "dhcp", "ipv6 dhcp-relay": "dhcp", "ip forward-protocol": "dhcp",
	"ip dns": "dns", "ip host": "dns", "ip domain": "dns", "ip name-server": "dns", "ip dns listen": "system",
	"username": "users",
	"aaa":      "aaa", "radius": "aaa", "tacacs": "aaa", "ip radius": "aaa", "ip tacacs": "aaa",
	"event": "automation", "kron": "automation", "macro": "automation", "macro global": "system",
	"router bgp": "bgp",
	"logging":    "logging", "service timestamps": "logging",
	"line": "management", "banner": "management", "login": "management", "security": "management", "ip ssh": "management",
	"ip ssh listen-address": "system", "ip ssh vrf": "system", "ip ssh server vrf": "system",
	"mdns":        "mdns",
	"snmp-server": "monitoring", "snmp": "monitoring", "flow": "monitoring", "sflow": "monitoring", "call-home": "monitoring", "history": "monitoring", "telemetry": "monitoring",
	"restconf": "system", "netconf-yang": "system", "gnxi": "system",
	"ip route": "static-routes", "ipv6 route": "static-routes",
	"ntp": "time", "clock": "time", "ptp": "interfaces",
	"enable": "users", "parser": "users", "privilege": "users",
	"ip sla": "tracking", "track": "tracking",
	"vrf": "vrf",

	"hostname": "identity", "router-id": "identity", "api": "identity", "service": "identity", "configuration": "identity",
	"interface": "interfaces", "vlan": "interfaces", "bridge": "interfaces", "spanning-tree": "interfaces",
	"port-channel": "interfaces", "lacp": "interfaces", "lldp": "interfaces", "monitor": "interfaces", "errdisable": "interfaces", "cdp": "interfaces", "udld": "interfaces", "ethernet": "interfaces", "mac": "interfaces", "arp": "interfaces",
	// the LAN guard goes with the trust of each router's own ports
	"ip dhcp snooping": "interfaces", "ip arp": "interfaces", "ip source": "interfaces", "ipv6 nd": "interfaces",
	"ipv6 source-guard": "interfaces", "ipv6 dhcp guard": "interfaces", "ipv6 snooping": "interfaces", "first-hop-security": "interfaces", "dot1x": "interfaces", "eap": "interfaces", "authentication": "interfaces", "mka": "keys",
	"ipv6 neighbor": "interfaces", "pppoe": "interfaces", "ip local": "interfaces", "ipv6 local": "dhcp", "ipv6 general-prefix": "interfaces",
	"router": "routing", "ipv6 router": "routing", "bfd": "routing", "mpls": "routing", "segment-routing": "routing", "ip rsvp": "routing", "ip explicit-path": "routing", "performance-measurement": "interfaces", "l2vpn": "routing",
	"pseudowire-class": "routing", "l2tp-class": "routing", "vpdn": "interfaces", "vpdn-group": "interfaces", "bridge-domain": "routing", "ip pim": "routing", "ip igmp": "routing", "ip mroute": "routing", "ip msdp": "routing",
	"ipv6 multicast-routing": "routing", "ipv6 pim": "routing", "ipv6 mld": "routing",
	"ip multicast-routing": "routing", "ip routing": "routing", "ipv6 unicast-routing": "routing", "fib-install": "routing",
	"fabric":     "routing", // EVPN anycast gateway
	"evpn":       "routing", // EVPN multi-site
	"redundancy": "redundancy", "fhrp": "redundancy", "vpc": "redundancy",
	"crypto": "keys", "key": "keys", "wireguard": "keys",
	"system": "system", "dataplane": "system", "sysctl": "system", "archive": "system", "wan": "system", "watchdog": "system",
	"ip http": "system", "ip ddns": "system", "tftp-server": "system",
}

// csIfPolicyLines are the interface lines of the section "interface-policy".
var csIfPolicyLines = []string{"ip access-group", "ipv6 traffic-filter", "mac access-group", "ip nat", "nat66", "nat64",
	"zone-member", "firewall", "service-policy", "ip policy", "ipv6 policy", "ip verify", "ipv6 verify", "ip helper-address",
	"ip tcp adjust-mss", "ipv6 tcp adjust-mss", "ip dns", "ip nbar", "utd"}

// csKept are lines inside a synchronised block that stay each router's own.
var csKept = map[string][]string{
	"vrf": {"rd"},
	"bgp": {"bgp router-id", "bgp cluster-id"},
}

func hasWords(line, prefix string) bool {
	return line == prefix || strings.HasPrefix(line, prefix+" ")
}

// csClassify returns the section of a top-level line; known is false when no rule
// names it (it is then local).
func csClassify(line string) (section string, known bool) {
	line = strings.TrimPrefix(line, "no ")
	w := strings.Fields(line)
	for n := min(len(w), 4); n > 0; n-- {
		if s, ok := csRules[strings.Join(w[:n], " ")]; ok {
			return s, true
		}
	}
	return "system", false
}

func anyWords(line string, prefixes []string) bool {
	line = strings.TrimPrefix(line, "no ")
	return slices.ContainsFunc(prefixes, func(p string) bool { return hasWords(line, p) })
}

// sections are the synchronised sections of a configuration, in the order of csSections.
func (c *CfgSyncConfig) sections() []string {
	var out []string
	for _, s := range csSections {
		if (s.on || slices.Contains(c.Include, s.name)) && !slices.Contains(c.Exclude, s.name) {
			out = append(out, s.name)
		}
	}
	return out
}

// csItemSection is the section of an item ("interface-policy eth0" -> "interface-policy").
func csItemSection(item string) string {
	s, _, _ := strings.Cut(item, " ")
	return s
}

func csItemIface(item string) string {
	_, i, _ := strings.Cut(item, " ")
	return i
}

// csText is the text the synchronisation works on: the canonical configuration with
// Linux interface names, whatever each router shows.
func csText(c *Config) string {
	cp := *c
	cp.InterfaceNaming = ""
	return renderIOS(&cp)
}

// csParts is a configuration taken apart.
type csParts struct {
	items map[string]string // every section that can be synchronised, and every interface's policy
	kept  map[string][]*cfgLine
	rest  []*cfgLine // what belongs to this router, in order
}

func csSplit(c *Config) csParts { return csSplitText(csText(c)) }

func csSplitText(text string) csParts {
	p := csParts{items: map[string]string{}, kept: map[string][]*cfgLine{}}
	lines := map[string][]*cfgLine{}
	for _, s := range csSections {
		if s.name != csIfPolicy {
			lines[s.name] = nil
		}
	}
	for _, l := range parseCfgTree(text) {
		if name, ok := strings.CutPrefix(l.text, "interface "); ok {
			own, pol := csPick(l, csIfPolicyLines)
			item := csIfPolicy + " " + name
			lines[item] = nil
			if len(pol.children) > 0 {
				lines[item] = []*cfgLine{pol}
			}
			p.rest = append(p.rest, own)
			continue
		}
		s, _ := csClassify(l.text)
		if csFindSection(s) == nil {
			p.rest = append(p.rest, l)
			continue
		}
		if keep := csKept[s]; keep != nil {
			shared, kept := csPick(l, keep)
			if len(kept.children) > 0 {
				p.kept[l.text] = kept.children
			}
			l = shared
		}
		lines[s] = append(lines[s], l)
	}
	for item, ls := range lines {
		p.items[item] = renderCfgTree(ls)
	}
	return p
}

// csPick splits a block's lines by prefix: the block without them, and with only them.
func csPick(l *cfgLine, prefixes []string) (without, with *cfgLine) {
	without, with = &cfgLine{text: l.text}, &cfgLine{text: l.text}
	for _, ch := range l.children {
		if anyWords(ch.text, prefixes) {
			with.children = append(with.children, ch)
		} else {
			without.children = append(without.children, ch)
		}
	}
	return without, with
}

// csUnreadable reports sections this router's software cannot read.
type csUnreadable struct{ items map[string]string } // item -> why

func (e *csUnreadable) Error() string {
	var out []string
	for i, why := range e.items {
		out = append(out, fmt.Sprintf("section %s: %s", i, why))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

// csMerge puts texts in the place of c's own items. The result has passed the same
// validation as any configuration, and differs from c in these items only: anything
// else it would change is an error, so the peer cannot reach what is not synchronised.
func csMerge(c *Config, texts map[string]string) (*Config, error) {
	have := csSplit(c)
	items := make([]string, 0, len(texts))
	for item := range texts {
		if _, ok := have.items[item]; !ok {
			if csItemSection(item) == csIfPolicy {
				return nil, fmt.Errorf("interface %s is not configured on this router", csItemIface(item))
			}
			return nil, &csUnreadable{map[string]string{item: "unknown to this version"}}
		}
		items = append(items, item)
	}
	slices.Sort(items)
	// the peer's text must hold lines of its section and nothing else
	parsed := map[string][]*cfgLine{}
	for _, item := range items {
		ls := parseCfgTree(texts[item])
		for _, l := range ls {
			ok := false
			if ifn := csItemIface(item); ifn != "" {
				own, _ := csPick(l, csIfPolicyLines)
				ok = l.text == "interface "+ifn && len(own.children) == 0
			} else {
				s, known := csClassify(l.text)
				if !known {
					return nil, &csUnreadable{map[string]string{item: fmt.Sprintf("%q is unknown to this version", l.text)}}
				}
				_, kept := csPick(l, csKept[s])
				ok = s == item && len(kept.children) == 0
			}
			if !ok {
				return nil, fmt.Errorf("section %s: %q does not belong to it: refused", item, redactFirst(l.text))
			}
		}
		parsed[item] = ls
	}

	var b strings.Builder
	line := 0
	var owner []string // item of each line, from line 1
	emit := func(item string, ls ...*cfgLine) {
		s := renderCfgTree(ls)
		b.WriteString(s)
		for range strings.Count(s, "\n") {
			owner = append(owner, item)
			line++
		}
	}
	with := func(l *cfgLine, extra []*cfgLine) *cfgLine {
		return &cfgLine{text: l.text, children: append(slices.Clone(extra), l.children...)}
	}
	// local lines first, then the sections, as if they were typed after them
	for _, l := range have.rest {
		item := ""
		if name, ok := strings.CutPrefix(l.text, "interface "); ok {
			item = csIfPolicy + " " + name
			text, replaced := texts[item]
			if !replaced {
				text = have.items[item]
			}
			// the owned lines, then the policy as a second visit of the block
			emit("", l)
			if text != "" {
				emit(item, parseCfgTree(text)...)
			}
			continue
		}
		emit(item, l)
	}
	for _, s := range csSections {
		if s.name == csIfPolicy {
			continue
		}
		ls, replaced := parsed[s.name]
		if !replaced {
			ls = parseCfgTree(have.items[s.name])
		}
		for _, l := range ls {
			emit(s.name, with(l, have.kept[l.text]))
		}
	}
	cfg, err := parseIOS(b.String())
	if err != nil {
		var ie *iosError
		if errors.As(err, &ie) && ie.line > 0 && ie.line <= len(owner) {
			if item := owner[ie.line-1]; texts[item] != "" {
				why, _ := redactLine(ie.text)
				return nil, &csUnreadable{map[string]string{item: fmt.Sprintf("%q: %s", why, ie.msg)}}
			}
		}
		return nil, csCulprit(c, texts, err)
	}
	cfg.InterfaceNaming = c.InterfaceNaming
	got := csSplit(cfg)
	for item, was := range have.items {
		want, sent := texts[item]
		if !sent {
			want = was
		}
		if got.items[item] == want {
			continue
		}
		d := csFirstDiff(want, got.items[item])
		if !sent {
			return nil, fmt.Errorf("it would also change section %s, which is not part of it (%s)", item, d)
		}
		return nil, &csUnreadable{map[string]string{item: "this version writes it differently (" + d + ")"}}
	}
	if a, b := renderCfgTree(have.rest), renderCfgTree(got.rest); a != b {
		return nil, fmt.Errorf("it would also change settings that belong to this router (%s)", csFirstDiff(a, b))
	}
	return cfg, nil
}

func redactFirst(l string) string { s, _ := redactLine(l); return s }

// csFirstDiff names the first difference of two texts, without secrets.
func csFirstDiff(a, b string) string {
	d := contextualDiff(a, b, false)
	if len(d) == 0 {
		return "the order of its lines"
	}
	return strings.Join(strings.Fields(strings.Join(d[:min(len(d), 2)], " / ")), " ")
}

// csCulprit names the section that makes a configuration fail validation: the one
// without which the rest is accepted.
func csCulprit(c *Config, texts map[string]string, err error) error {
	if len(texts) == 1 {
		for item := range texts {
			return fmt.Errorf("section %s: %w", item, err)
		}
	}
	var bad []string
	if len(texts) <= 64 {
		for item := range texts {
			less := map[string]string{}
			for k, v := range texts {
				if k != item {
					less[k] = v
				}
			}
			if _, e := csMergeQuick(c, less); e == nil {
				bad = append(bad, item)
			}
		}
	}
	if len(bad) == 0 {
		return err
	}
	slices.Sort(bad)
	return fmt.Errorf("section %s: %w", strings.Join(bad, ", "), err)
}

// csMergeQuick only asks whether a merge parses, without looking for a culprit.
func csMergeQuick(c *Config, texts map[string]string) (*Config, error) {
	p := csSplit(c)
	var b strings.Builder
	for item, t := range texts {
		p.items[item] = t
	}
	for _, l := range p.rest {
		b.WriteString(renderCfgTree([]*cfgLine{l}))
		if name, ok := strings.CutPrefix(l.text, "interface "); ok {
			b.WriteString(p.items[csIfPolicy+" "+name])
		}
	}
	for _, s := range csSections {
		b.WriteString(p.items[s.name])
		for _, l := range parseCfgTree(p.items[s.name]) {
			if k := p.kept[l.text]; len(k) > 0 {
				b.WriteString(renderCfgTree([]*cfgLine{{text: l.text, children: k}}))
			}
		}
	}
	return parseIOS(b.String())
}

// validateCfgSync checks "config sync". What is only missing is not an error, so that the
// lines can be typed one by one in any order: incomplete says why it does not run yet.
func validateCfgSync(c *Config) error {
	s := cfgSyncOf(c)
	if s == nil {
		return nil
	}
	if s.Interface == "" && s.Peer == "" && s.Key == "" && s.Port == 0 && s.Source == "" && s.Group == "" &&
		len(s.Include)+len(s.Exclude) == 0 && !s.Manual {
		c.Redundancy.ConfigSync = nil // every line was removed
		if c.Redundancy.ConntrackSync == nil && len(c.Redundancy.VRRPDelays) == 0 {
			c.Redundancy = nil
		}
		return nil
	}
	if s.Interface != "" || s.Peer != "" {
		a, err := netip.ParseAddr(s.Peer)
		if err != nil || a.IsMulticast() || a.IsUnspecified() || a.Zone() != "" {
			return fmt.Errorf("config sync: bad peer address %q", s.Peer)
		}
		if err := validIfname(s.Interface); err != nil {
			return fmt.Errorf("config sync: %w", err)
		}
	}
	if s.Key != "" && (len(s.Key) < csMinKey || len(s.Key) > 128 || strings.ContainsAny(s.Key, " \t")) {
		return fmt.Errorf("config sync: the key is %d-128 characters without spaces", csMinKey)
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Errorf("config sync: bad port %d", s.Port)
	}
	if s.Source != "" && s.Source != csSourceLocal && s.Source != csSourcePeer {
		return fmt.Errorf("config sync: source is vrrp-master, local or peer, not %q", s.Source)
	}
	if s.Source != "" && s.Group != "" {
		return errors.New("config sync: a VRRP sync group only goes with source vrrp-master")
	}
	for _, n := range append(slices.Clone(s.Include), s.Exclude...) {
		if csFindSection(n) == nil {
			return fmt.Errorf("config sync: no section %q", n)
		}
	}
	return nil
}

// csIncomplete says what "config sync" still needs before it can run, "" if nothing.
func csIncomplete(c *Config) string {
	s := cfgSyncOf(c)
	switch {
	case s == nil:
		return "not configured"
	case s.Interface == "":
		return "needs \"config sync interface NAME peer ADDRESS\""
	case s.Key == "":
		return "needs \"config sync key WORD\""
	case !c.hasInterface(s.Interface):
		return "interface " + s.Interface + " is not configured"
	case s.Source == "" && !hasFHRP(c):
		return "the source is the VRRP master (or active HSRP router), and there are no VRRP or HSRP groups: configure one, or \"config sync source local\" on one router and \"config sync source peer\" on the other"
	case s.Group != "" && !hasFHRPGroup(c, s.Group):
		return "no VRRP group has sync-group " + s.Group + ", and no HSRP group has that name"
	}
	return ""
}
