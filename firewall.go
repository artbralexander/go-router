package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ============================================================================
// Stateful firewall and NAT. The policy is compiled into an nftables ruleset
// (table inet bgprouter + table ip bgprouter_nat) and replaced atomically.
// The packet filtering itself is done by the kernel's nf_tables.
// ============================================================================

type FirewallConfig struct {
	InputPolicy   string        `json:"input_policy"`   // accept (default) | drop
	ForwardPolicy string        `json:"forward_policy"` // accept (default) | drop
	Rules         []FWRule      `json:"rules"`
	AccessLists   []AccessList  `json:"access_lists,omitempty"`
	NATPools      []NATPool     `json:"nat_pools,omitempty"`
	SourceNAT     []SourceNAT   `json:"source_nat,omitempty"`
	MACsec        []string      `json:"-"`                     // ports with MACsec, set by validateMACsec: XDP cannot filter there
	OutsideNAT    []OutsideNAT  `json:"outside_nat,omitempty"` // ip nat outside source (nat_outside.go)
	PortForwards  []StaticNAT   `json:"port_forwards"`
	NAT66         []NAT66Prefix `json:"nat66,omitempty"`
	NAT66Inside   []string      `json:"nat66_inside,omitempty"`
	NAT66Outside  []string      `json:"nat66_outside,omitempty"`
	NATHairpin    bool          `json:"nat_hairpin,omitempty"` // ip nat hairpin (nat.go)
	// ip|ipv6 conntrack exclude access-list NAME (ct_notrack.go)
	ConntrackExclude []CTExclude `json:"conntrack_exclude,omitempty"`
	// NAT64 and the IPv6 access lists its overload statements name (nat64.go)
	NAT64           *NAT64Config     `json:"nat64,omitempty"`
	IPv6AccessLists []IPv6AccessList `json:"ipv6_access_lists,omitempty"`
	// Interface access lists (acl.go) and their acceleration (fwaccel.go)
	ExtAccessLists  []ExtAccessList    `json:"extended_access_lists,omitempty"`
	AccessGroups    []AccessGroup      `json:"access_groups,omitempty"`
	Acceleration    *FWAcceleration    `json:"acceleration,omitempty"`
	AccelInterfaces []FWAccelInterface `json:"acceleration_interfaces,omitempty"`
	// Zones: LAN interfaces are trusted; traffic arriving on WAN interfaces is
	// dropped unless it is a reply, a port forward, DHCP or ICMP. LAN and WAN are
	// also NAT's inside and outside (nat.go).
	LAN      []string `json:"lan"`
	WAN      []string `json:"wan"`
	MSSClamp bool     `json:"mss_clamp"` // clamp TCP MSS to the path MTU (PPPoE, tunnels)

	// TimeRanges are "time-range NAME" (fw_timerange.go)
	TimeRanges []TimeRange `json:"time_ranges,omitempty"`
	// LogLevel is the syslog level of every firewall log line ("" warn)
	LogLevel string `json:"log_level,omitempty"`
	// Zones is the zone-based policy firewall (fw_zone.go)
	Zones *ZoneFirewall `json:"zone_firewall,omitempty"`
	// VerifyUnicast is "ip|ipv6 verify unicast source reachable-via" (fw_rpf.go)
	VerifyUnicast []VerifyUnicast `json:"verify_unicast,omitempty"`
	// DropBogons are the interfaces that drop packets from special-use sources
	DropBogons []string `json:"drop_bogons,omitempty"`
	// ACLLogInterval is "ip access-list logging interval MS" (fw_aclx.go)
	ACLLogInterval int `json:"acl_log_interval_ms,omitempty"`
	// NATServices are "ip nat service": conntrack helpers (ct_helper.go)
	NATServices []CTHelper `json:"nat_services,omitempty"`
	// MAC access lists and port access groups (fw_bridge.go)
	MACAccessLists  []MACAccessList  `json:"mac_access_lists,omitempty"`
	MACAccessGroups []MACAccessGroup `json:"mac_access_groups,omitempty"`
	// NATSourceRules are VyOS-style "nat source rule N" blocks (nat_rule.go)
	NATSourceRules []NATSourceRule `json:"nat_source_rules,omitempty"`
	// CGN is carrier-grade NAT: "ip nat settings" and what belongs to it (cgnat.go)
	CGN *CGNConfig `json:"cgn,omitempty"`
	// l2Ports are the layer 2 ports, by kind, bound before compiling (fw_bridge.go)
	l2Ports map[string]string
	// dot1xOpen are those with "authentication open" (dot1x_preauth.go)
	dot1xOpen map[string]bool

	// portMap is what port mapping needs of the ruleset, bound before compiling (portmap.go)
	portMap *pmForward

	// groups are the configuration's object groups (Config.ObjectGroups), bound by
	// bindObjectGroups before the firewall is compiled
	groups *ogSet
	// natVRFs are the VRFs NAT statements can name, bound by bindNATVRFs (nat_vrf.go)
	natVRFs map[string]natVRF
	// natRouteMaps are the route-maps "ip nat inside source route-map" can name
	// (nat_routemap.go), bound by bindObjectGroups
	natRouteMaps map[string][]RouteMapEntry
	// qosIfs are the interfaces a service policy keeps out of the flowtable, and why, set
	// by bindObjectGroups (qos_offload.go)
	qosIfs map[string]string
	// pbrSkips is what policy routing keeps from the flowtable (fw_ftskip.go)
	pbrSkips []AccelSkip
	// cryptoMapIfs are the interfaces with a crypto map, set by bindObjectGroups
	cryptoMapIfs []string
	// subIfs are the interfaces with subscribers whose traffic no flowtable may take, subAll
	// all of them (subscriber_config.go)
	subIfs, subAll []string
	// nbarIfs are the interfaces that application recognition keeps out of flowtables, and
	// why; nbar: it is in use (nbar_config.go)
	nbarIfs map[string]string
	nbar    bool
	getvpn  bool // some of them for a GETVPN group (gkm_config.go)
	srv6    bool // packets that got their headers for a policy may leave (srv6_policy.go)

	// utdIfs are those that intrusion detection keeps out (utd_config.go)
	utdIfs map[string]string
}

// objGroups returns the bound object groups; none (every reference fails) when
// nothing was bound.
func (f *FirewallConfig) objGroups() *ogSet {
	if f.groups == nil {
		s, _ := buildObjectGroups(nil)
		return s
	}
	return f.groups
}

// bindObjectGroups resolves the configuration's object groups and hands them to
// the firewall, and puts the firewall's lists in their canonical form.
func bindObjectGroups(c *Config) error {
	s, err := c.objGroups()
	if err != nil {
		return err
	}
	if f := c.Firewall; f != nil {
		f.groups = s
		f.natRouteMaps = natRouteMapsOf(c)
		f.qosIfs = qosNoOffload(c)
		f.pbrSkips = pbrSkips(c)
		f.cryptoMapIfs, f.getvpn = nil, c.IPsec.gkmActive()
		f.srv6 = c.SRv6 != nil
		if c.IPsec != nil {
			for _, b := range c.IPsec.MapBindings {
				f.cryptoMapIfs = append(f.cryptoMapIfs, b.Interface)
			}
		}
		f.subAll = subPorts(c)
		f.subIfs = subNoShortcut(c)
		f.nbarIfs, f.nbar = nbarNoOffload(c), nbarActive(c)
		f.utdIfs = utdNoOffload(c)
		if err := f.normalize(); err != nil {
			return err
		}
	}
	return nil
}

// normalize numbers the entries of the access lists and checks the settings
// they refer to.
func (f *FirewallConfig) normalize() error {
	if f.LogLevel != "" && !slices.Contains(fwLogLevels, f.LogLevel) {
		return fmt.Errorf("firewall: bad log level %q", f.LogLevel)
	}
	if f.ACLLogInterval < 0 || f.ACLLogInterval > 3600000 {
		return fmt.Errorf("ip access-list logging interval %d: 1-3600000 milliseconds", f.ACLLogInterval)
	}
	if _, err := planCTHelpers(f.NATServices); err != nil {
		return err
	}
	normalizeMACACLs(f)
	if err := validateMACACLs(f); err != nil {
		return err
	}
	seen := map[string]bool{}
	if err := f.checkRPF(); err != nil {
		return err
	}
	for i := range f.TimeRanges {
		t := &f.TimeRanges[i]
		if err := t.check(); err != nil {
			return err
		}
		if seen[t.Name] {
			return fmt.Errorf("time-range %s is configured twice", t.Name)
		}
		seen[t.Name] = true
	}
	for i := range f.ExtAccessLists {
		l := &f.ExtAccessLists[i]
		if numberedExtACL(l.Name) { // numbered lists have no sequence numbers in their text
			for j := range l.Entries {
				l.Entries[j].Sequence = (j + 1) * 10
			}
		}
		if err := numberEntries("access list "+l.Name, l.Entries); err != nil {
			return err
		}
	}
	for i := range f.IPv6AccessLists {
		if err := numberEntries("ipv6 access-list "+f.IPv6AccessLists[i].Name, f.IPv6AccessLists[i].Entries); err != nil {
			return err
		}
	}
	return nil
}

// numberEntries gives each entry without a sequence number the highest so far plus
// 10, as IOS does, and orders the entries by number.
func numberEntries(what string, es []ACE) error {
	top := 0
	for i := range es {
		if es[i].Sequence == 0 {
			es[i].Sequence = top + 10
		}
		top = max(top, es[i].Sequence)
	}
	slices.SortStableFunc(es, func(a, b ACE) int { return a.Sequence - b.Sequence })
	for i := 1; i < len(es); i++ {
		if es[i].Sequence == es[i-1].Sequence {
			return fmt.Errorf("%s: sequence number %d is used twice", what, es[i].Sequence)
		}
	}
	return nil
}

func nftIfset(names []string) (string, error) {
	q := make([]string, len(names))
	for i, n := range names {
		if err := validIfname(n); err != nil {
			return "", err
		}
		q[i] = nftQuote(n)
	}
	return "{ " + strings.Join(q, ", ") + " }", nil
}

type FWRule struct {
	Chain   string `json:"chain"`  // input | forward | output
	Action  string `json:"action"` // accept | drop | reject
	In      string `json:"in"`
	Out     string `json:"out"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Proto   string `json:"proto"`         // tcp | udp | icmp | icmpv6 | gre
	DPort   string `json:"dport"`         // "22" or "8000-8080"
	Log     bool   `json:"log,omitempty"` // write matches to the kernel log
	Comment string `json:"comment"`
}

func nftQuote(s string) string { return strconv.Quote(s) }

// validIfname accepts the names Linux accepts that are safe to put in an nftables
// script, an iproute2 argument or a sysfs path: 1 to 15 letters, digits, '.', '-' and
// '_', not "." or "..". It lists what is allowed rather than what is not, so a
// character nobody thought of (a newline, '#', '/') cannot slip through.
func validIfname(s string) error {
	if len(s) == 0 || len(s) > 15 || s == "." || s == ".." {
		return fmt.Errorf("bad interface name %q", s)
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return fmt.Errorf("bad interface name %q", s)
		}
	}
	return nil
}

func nftPrefixMatch(dir, s string) (string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return "", fmt.Errorf("bad address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	fam := "ip"
	if p.Addr().Is6() {
		fam = "ip6"
	}
	return fmt.Sprintf("%s %s %s", fam, dir, p.Masked()), nil
}

// ruleFamily rejects a rule that mixes IPv4 and IPv6: nftables would load some of
// these and they could never match.
func ruleFamily(r FWRule) error {
	family := ""
	want := func(f, what string) error {
		if family != "" && family != f {
			return fmt.Errorf("%s is IPv%s but the rule already matches IPv%s", what, f, family)
		}
		family = f
		return nil
	}
	for _, a := range []struct{ name, value string }{{"src", r.Src}, {"dst", r.Dst}} {
		if m, err := nftPrefixMatch("saddr", a.value); a.value != "" && err == nil {
			f := "4"
			if strings.HasPrefix(m, "ip6 ") {
				f = "6"
			}
			if err := want(f, a.name+" "+a.value); err != nil {
				return err
			}
		}
	}
	switch r.Proto {
	case "icmp":
		return want("4", "proto icmp")
	case "icmpv6":
		return want("6", "proto icmpv6")
	}
	return nil
}

func compileRule(r FWRule) (string, error) {
	var parts []string
	if r.In != "" {
		if err := validIfname(r.In); err != nil {
			return "", err
		}
		parts = append(parts, "iifname "+nftQuote(r.In))
	}
	if r.Out != "" {
		if err := validIfname(r.Out); err != nil {
			return "", err
		}
		parts = append(parts, "oifname "+nftQuote(r.Out))
	}
	if r.Src != "" {
		m, err := nftPrefixMatch("saddr", r.Src)
		if err != nil {
			return "", err
		}
		parts = append(parts, m)
	}
	if r.Dst != "" {
		m, err := nftPrefixMatch("daddr", r.Dst)
		if err != nil {
			return "", err
		}
		parts = append(parts, m)
	}
	if err := ruleFamily(r); err != nil {
		return "", err
	}
	switch r.Proto {
	case "":
		if r.DPort != "" {
			return "", fmt.Errorf("dport requires proto tcp or udp")
		}
	case "tcp", "udp":
		if r.DPort != "" {
			lo, hi, ok := strings.Cut(r.DPort, "-")
			if _, err := strconv.ParseUint(lo, 10, 16); err != nil {
				return "", fmt.Errorf("bad dport %q", r.DPort)
			}
			if ok {
				if _, err := strconv.ParseUint(hi, 10, 16); err != nil {
					return "", fmt.Errorf("bad dport %q", r.DPort)
				}
			}
			parts = append(parts, fmt.Sprintf("%s dport %s", r.Proto, r.DPort))
		} else {
			parts = append(parts, "meta l4proto "+r.Proto)
		}
	case "gre":
		if r.DPort != "" {
			return "", fmt.Errorf("GRE has no destination port")
		}
		parts = append(parts, "meta l4proto 47")
	case "icmp":
		parts = append(parts, "meta l4proto icmp")
	case "icmpv6":
		parts = append(parts, "meta l4proto icmpv6")
	default:
		return "", fmt.Errorf("bad proto %q", r.Proto)
	}
	switch r.Action {
	case "accept", "drop", "reject":
		if r.Log {
			parts = append(parts, fmt.Sprintf("log prefix %s", nftQuote("fw "+r.Action+": ")))
		}
		parts = append(parts, "counter", r.Action)
	default:
		return "", fmt.Errorf("bad action %q", r.Action)
	}
	if r.Comment != "" {
		parts = append(parts, "comment "+nftQuote(r.Comment))
	}
	return strings.Join(parts, " "), nil
}

func policy(s string) (string, error) {
	switch s {
	case "", "accept":
		return "accept", nil
	case "drop":
		return "drop", nil
	}
	return "", fmt.Errorf("bad policy %q", s)
}

// compileFirewall renders the nftables script (atomic replace of our tables).
func compileFirewall(c *FirewallConfig) (string, error) {
	return compileFirewallWithDHCP6(c, nil)
}
func compileFirewallWithDHCP6(c *FirewallConfig, d *DHCP6Config) (string, error) {
	return compileRuleset(c, d, nil, nil, nil)
}

// compileRouterFirewall is compileFirewall plus what the rest of the router needs.
func compileRouterFirewall(c *Config) (string, error) {
	s, _, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	return s, err
}

func compileRouterFirewallOpts(c *Config, opts fwCompileOpts) (string, *fwPolicy, error) {
	if err := bindObjectGroups(c); err != nil {
		return "", nil, err
	}
	bindNATVRFs(c)
	c.Firewall.l2Ports, c.Firewall.dot1xOpen = l2FilterPorts(c), dot1xOpenPorts(c)
	c.Firewall.portMap = pmForwardOf(c)
	n64, err := planNAT64(c)
	if err != nil {
		return "", nil, err
	}
	opts.Forward = accessForwardRules(c)
	return compileRulesetOpts(c.Firewall, c.DHCP6, controlPlaneRules(c), c.vrfOf, n64, opts)
}

func compileRuleset(c *FirewallConfig, d *DHCP6Config, control []string, vrfOf func(string) string, n64 []nat64Plan) (string, error) {
	s, _, err := compileRulesetOpts(c, d, control, vrfOf, n64, fwCompileOpts{})
	return s, err
}

// vrfOf tells which VRF each interface is in ("" for none); nil when unknown.
// n64 is what NAT64 translates.
func compileRulesetOpts(c *FirewallConfig, d *DHCP6Config, control []string, vrfOf func(string) string, n64 []nat64Plan, opts fwCompileOpts) (string, *fwPolicy, error) {
	s, pol, err := compileRulesetPol(c, d, control, vrfOf, n64, opts)
	return s, pol, err
}

func compileRulesetPol(c *FirewallConfig, d *DHCP6Config, control []string, vrfOf func(string) string, n64 []nat64Plan, opts fwCompileOpts) (_ string, pol *fwPolicy, err error) {
	inVRF := func(name string) bool { return vrfOf != nil && vrfOf(name) != "" }
	if pol, err = buildFWPolicy(c, vrfOf); err != nil {
		return "", nil, err
	}
	if opts.NoSynProxy {
		pol.dropSynProxy()
	}
	if pol.Bridge, err = planBridge(c, pol); err != nil {
		return "", nil, err
	}
	ftDevs := ftDevices(&pol.Accel, opts)
	zbf, err := planZones(c)
	if err != nil {
		return "", nil, err
	}
	pol.Accel.setSkips(c.pbrSkips, zbf.skips(), c.cgnSkips())
	inPol, err := policy(c.InputPolicy)
	if err != nil {
		return "", nil, err
	}
	fwdPol, err := policy(c.ForwardPolicy)
	if err != nil {
		return "", nil, err
	}
	chains := map[string][]string{}
	for i, r := range c.Rules {
		ch := r.Chain
		if ch == "" {
			ch = "forward"
		}
		if ch != "input" && ch != "forward" && ch != "output" {
			return "", nil, fmt.Errorf("rule %d: bad chain %q", i+1, ch)
		}
		line, err := compileRule(r)
		if err != nil {
			return "", nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		chains[ch] = append(chains[ch], line)
		if ch != "output" && r.In != "" && inVRF(r.In) {
			chains[ch] = append(chains[ch], viaVRF(line))
		}
	}
	lan, wan := "", ""
	// the zone members that are in a VRF need a second match (see viaVRF)
	lanVRF, wanVRF := "", ""
	for _, z := range []struct {
		names []string
		set   *string
	}{{c.trustedLAN(), &lanVRF}, {c.WAN, &wanVRF}} {
		var members []string
		for _, n := range z.names {
			if inVRF(n) {
				members = append(members, n)
			}
		}
		if len(members) > 0 {
			if *z.set, err = nftIfset(members); err != nil {
				return "", nil, err
			}
		}
	}
	if trusted := c.trustedLAN(); len(trusted) > 0 {
		if lan, err = nftIfset(trusted); err != nil {
			return "", nil, fmt.Errorf("lan: %w", err)
		}
	}
	if len(c.WAN) > 0 {
		if wan, err = nftIfset(c.WAN); err != nil {
			return "", nil, fmt.Errorf("wan: %w", err)
		}
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	// from writes a rule about the packets that arrived from a zone
	from := func(set, vrfSet, rest string) {
		w("    iifname %s %s", set, rest)
		if vrfSet != "" {
			w("    meta sdifname %s %s", vrfSet, rest)
		}
	}
	w("table inet bgprouter {}")
	w("delete table inet bgprouter")
	w("table ip bgprouter_nat {}")
	w("delete table ip bgprouter_nat")
	w("table ip6 bgprouter_nat {}")
	w("delete table ip6 bgprouter_nat")
	w("table ip bgprouter_rpf {}")
	w("delete table ip bgprouter_rpf")
	w("table ip6 bgprouter_rpf {}")
	w("delete table ip6 bgprouter_rpf")
	w("table inet bgprouter {")
	if err := nftFlowtable(ftDevs, &pol.Accel, opts, w); err != nil {
		return "", nil, err
	}
	pol.ExtraGroups = ctExcludeGroups(c)
	fwGroupDecls(pol, zbf, w)
	c.portMap.decls(w)
	// the zone firewall's chains, and the jumps into them
	zbfIn, zbfFwd, zbfOut := zbf.chains(w, vrfOf)
	w("  chain input {")
	w("    type filter hook input priority filter; policy %s;", inPol)
	fwStateRules(w)
	for _, l := range synproxyRules(pol, opts) {
		w("    %s", l)
	}
	w("    ct state invalid drop")
	w("    iifname \"lo\" accept")
	if d != nil && inPol == "drop" {
		for _, pool := range d.Interfaces {
			if err := validIfname(pool.Name); err != nil {
				return "", nil, err
			}
			w("    iifname %q ip6 saddr fe80::/10 udp sport 546 udp dport 547 counter accept comment \"dhcpv6 server\"", pool.Name)
		}
	}
	ndRulesInput(w)
	for _, l := range chains["input"] {
		w("    %s", l)
	}
	if inPol == "drop" || wan != "" || len(zbfIn) > 0 {
		for _, l := range control {
			w("    %s", l)
		}
	}
	for _, l := range zbfIn {
		w("    %s", l)
	}
	if lan != "" {
		from(lan, lanVRF, "counter accept comment \"lan\"")
	}
	if wan != "" {
		from(wan, wanVRF, "udp dport { 68, 546 } counter accept comment \"dhcp client\"")
		from(wan, wanVRF, "meta l4proto { icmp, icmpv6 } counter accept")
		from(wan, wanVRF, "counter drop comment \"wan\"")
	}
	w("  }")
	tr, err := compileNAT(c, inVRF)
	if err != nil {
		return "", nil, err
	}
	fwd64, snat64, err := nat64Rules(n64)
	if err != nil {
		return "", nil, err
	}
	tr.snat4 = append(tr.snat4, snat64...)
	fwd64 = append(fwd64, opts.Forward...)
	w("  chain forward {")
	w("    type filter hook forward priority filter; policy %s;", fwdPol)
	if c.MSSClamp {
		w("    tcp flags syn tcp option maxseg size set rt mtu")
	}
	for _, l := range tr.marks {
		w("    %s", l)
	}
	fwStateRules(w)
	if c.getvpn {
		w("    %s", gkmForwardRule())
	}
	if c.srv6 {
		w("    %s", srv6PolicyForwardRule)
	}
	for _, l := range synproxyRules(pol, opts) {
		w("    %s", l)
	}
	for _, l := range chains["forward"] {
		w("    %s", l)
	}
	if err := c.portMap.rules(from, inVRF); err != nil {
		return "", nil, err
	}
	for _, l := range fwd64 {
		w("    %s", l)
	}
	for _, l := range zbfFwd {
		w("    %s", l)
	}
	if lan != "" {
		from(lan, lanVRF, "counter accept comment \"lan out\"")
	}
	if wan != "" {
		// IPv6 is only translated by nat66, which must not open the inside to the outside
		from(wan, wanVRF, "meta nfproto ipv4 ct status dnat counter accept comment \"port forwards\"")
		from(wan, wanVRF, "meta l4proto icmpv6 counter accept")
		from(wan, wanVRF, "counter drop comment \"wan\"")
	}
	w("  }")
	w("  chain output {")
	w("    type filter hook output priority filter; policy accept;")
	for _, l := range chains["output"] {
		w("    %s", l)
	}
	for _, l := range zbfOut {
		w("    %s", l)
	}
	w("  }")
	rpf4, rpf6, err := nftRPFChain(c, w)
	if err != nil {
		return "", nil, err
	}
	if err := nftOffloadChain(ftDevs, pol, w); err != nil {
		return "", nil, err
	}
	aclNftChains(pol, w)
	if err := nftCTExclude(c, w); err != nil {
		return "", nil, err
	}
	if err := nftCTHelpers(c.NATServices, w); err != nil {
		return "", nil, err
	}
	w("}")
	// NAT: IPv4 and IPv6 need their own tables, loaded only when used
	nat := func(family string, lists, dnat, snat []string) {
		if len(dnat)+len(snat) == 0 && (family != "ip" || len(tr.zones) == 0) {
			return
		}
		w("table %s bgprouter_nat {", family)
		for _, l := range lists {
			w("    %s", l)
		}
		if family == "ip" {
			natVRFChains(tr, w)
		}
		w("  chain prerouting {")
		w("    type nat hook prerouting priority dstnat; policy accept;")
		for _, l := range dnat {
			w("    %s", l)
		}
		w("  }")
		w("  chain postrouting {")
		w("    type nat hook postrouting priority srcnat; policy accept;")
		for _, l := range snat {
			w("    %s", l)
		}
		w("  }")
		w("}")
	}
	nat("ip", tr.lists, tr.dnat4, tr.snat4)
	nat("ip6", nil, tr.dnat6, tr.snat6)
	nftRPFTables(rpf4, rpf6, w)
	nftBridgeTable(pol.Bridge, pol.Groups, w)
	return b.String(), pol, nil
}

// clearFirewallScript removes our tables; declaring them first makes it succeed
// when they are not there.
const clearFirewallScript = "table inet bgprouter {}\ndelete table inet bgprouter\ntable ip bgprouter_nat {}\ndelete table ip bgprouter_nat\ntable ip6 bgprouter_nat {}\ndelete table ip6 bgprouter_nat\n" +
	"table ip bgprouter_rpf {}\ndelete table ip bgprouter_rpf\ntable ip6 bgprouter_rpf {}\ndelete table ip6 bgprouter_rpf\n"

// runNft is replaced by tests.
var runNft = applyFirewall

// syncFirewall makes the kernel match the configuration: loads its ruleset, or removes
// what an earlier configuration left when there is no firewall now.
func syncFirewall(c *Config) error {
	fwMu.Lock()
	defer fwMu.Unlock()
	natBind.sync(c) // one-to-one NAT pools (nat_pool11.go)
	if c.Firewall == nil {
		if _, err := exec.LookPath("nft"); err == nil {
			if err := runNft(clearFirewallScript); err != nil {
				slog.Debug("no firewall ruleset to remove", "err", err)
			}
			bridgeTableRemove()
		}
		fwAccel.reset()
		portMaps.noFirewall()
		dot1xOwn.noFirewall()
	} else if err := loadFirewall(c); err != nil {
		return err
	}
	syncProxyARP(c)
	syncNATVRFRules(c)
	plans, _ := planNAT64(c) // compileRouterFirewall has checked it
	return nat64Sync(plans)
}

func init() {
	// the watcher reloads the current configuration when flowtable members
	// appear or vanish
	fwAccel.resync = func() {
		fwMu.Lock()
		defer fwMu.Unlock()
		if c := fwAccel.current(); c != nil && c.Firewall != nil {
			if err := loadFirewall(c); err != nil {
				slog.Warn("firewall reload for acceleration failed", "err", err)
			}
		}
	}
}

// fwMu serialises loads of the ruleset: configuration changes and the
// acceleration watcher.
var fwMu sync.Mutex

// loadFirewall loads the ruleset and then the XDP classifiers. When the kernel
// refuses the flowtable it retries without hardware offload, then without the
// flowtable's counter, then without the flowtable: acceleration is lost, the
// policy never is. The classifiers follow only a ruleset that loaded, so they
// never enforce a list nftables does not.
func loadFirewall(c *Config) error {
	var failures []string
	var opts fwCompileOpts
	loadCTHelperModules(c)
	for {
		script, pol, err := compileRouterFirewallOpts(c, opts)
		if err != nil {
			return err
		}
		devs := ftDevices(&pol.Accel, opts)
		if data, e := nftListTable(); e == nil {
			script = keepCounters(script, fwParseCounters(data))
			script = dynKeepMembers(script, c, dynParseSets(data))
		}
		script = natBind.keep(script)  // one-to-one NAT pools (nat_pool11.go)
		script = portMaps.keep(script) // port mappings (portmap_engine.go)
		script = dot1xOwn.keep(script) // hosts with their own list (dot1x_preauth.go)
		err = fibHint(runNft(script))
		if err != nil && pol.hasSynProxy() && !opts.NoSynProxy && strings.Contains(err.Error(), "synproxy") {
			opts.NoSynProxy = true
			slog.Warn("firewall: the kernel refused the SYN proxy (no nft_synproxy); synproxy entries permit without it", "err", err)
			continue
		}
		synproxySetNote(pol, opts, err)
		if err == nil && pol.Bridge.empty() {
			bridgeTableRemove()
		}
		if err != nil {
			if len(devs) == 0 {
				return err // the ruleset without a flowtable was refused: a real error
			}
			what := "flowtable"
			switch {
			case pol.Accel.HWOffload && !opts.NoHWOffload:
				what, opts.NoHWOffload = "flowtable hardware offload", true
			case !opts.NoCounter:
				what, opts.NoCounter = "flowtable counter", true
			default:
				opts.NoFlowtable = true
			}
			failures = append(failures, fmt.Sprintf("kernel refused the %s: %v", what, err))
			continue
		}
		fwAccel.loaded(c, pol, devs, opts, failures)
		warnShadows(c)
		if len(devs) > 0 {
			ftSetup()
		}
		fwAccel.applyXDP(pol.Accel.XDPIfaces)
		if pol.Accel.used() {
			fwAccel.startWatcher()
		}
		return nil
	}
}

// canonicalConfig spells a configuration the way its IOS text reads back. A file may
// leave out a default that the rewritten text states (a neighbor's address families),
// and that must not look like a change that needs a restart.
func canonicalConfig(c *Config) *Config {
	if d, err := parseIOS(renderIOS(c)); err == nil {
		d.copyVRFNumbers(c)
		maintain(d) // "system mode maintenance"
		return d
	}
	return c
}

// viaVRF turns a match on the input interface into one on the VRF member it arrived on.
// Past routing, a packet from an interface in a VRF shows the VRF device as iifname.
func viaVRF(rule string) string {
	return strings.Replace(rule, "iifname ", "meta sdifname ", 1)
}

// fwEmpty reports whether a firewall section holds nothing at all: every field is
// zero or an empty list. Such a section still turns the firewall on.
func fwEmpty(f *FirewallConfig) bool {
	v := reflect.ValueOf(*f)
	for i := range v.NumField() {
		if !v.Type().Field(i).IsExported() {
			continue
		}
		switch x := v.Field(i); x.Kind() {
		case reflect.Slice, reflect.Map:
			if x.Len() > 0 {
				return false
			}
		default:
			if !x.IsZero() {
				return false
			}
		}
	}
	return true
}

// applyFirewall loads the ruleset with nft(8), and with the sets of address lists that it
// names (nftset.go).
func applyFirewall(script string) error { return listSets.loadRuleset(script) }

// nftRun runs nft(8) on a script.
func nftRun(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func firewallStatus() (string, error) {
	out, err := exec.Command("nft", nftListArgs("list", "table", "inet", "bgprouter")...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	for _, t := range []string{"bgprouter_nat", "bgprouter_rpf", pmTable} {
		for _, family := range []string{"ip", "ip6"} {
			// the NAT and reverse-path tables only exist when used
			if more, err := exec.Command("nft", nftListArgs("list", "table", family, t)...).Output(); err == nil {
				out = append(out, more...)
			}
		}
	}
	// carrier-grade NAT's, without the elements: a subscriber has several
	if more, err := exec.Command("nft", "-t", "list", "table", "ip", cgnTable).Output(); err == nil {
		out = append(out, more...)
	}
	return string(out), nil
}

// trustedLAN is the LAN zone: the "ip nat inside" interfaces whose traffic the
// firewall accepts. An interface that is a member of a security zone is not in it:
// for a zone member, "ip nat inside" is NAT only, and the zone firewall (or, for
// traffic to the router with no zone-pair to self, the input policy) decides.
func (c *FirewallConfig) trustedLAN() []string {
	var out []string
	for _, l := range c.LAN {
		if c.Zones.zoneOf(l) == "" {
			out = append(out, l)
		}
	}
	return out
}

// ndRulesInput accepts the ICMPv6 a link needs before any user rule can drop it:
// neighbor and router discovery (hop limit 255, so only from the link itself) and
// MLD (link-local source). Only an inbound access list ("ipv6 traffic-filter",
// which runs earlier) can still drop them, with an explicit deny.
func ndRulesInput(w func(string, ...any)) {
	w("    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 counter accept comment \"ipv6 nd\"")
	w("    ip6 saddr { fe80::/10, :: } icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } counter accept comment \"ipv6 mld\"")
}
