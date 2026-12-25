package main

// ============================================================================
// Port mapping: hosts on the inside ask the router to forward a port of its
// outside address to them, with UPnP IGD, NAT-PMP (RFC 6886) or PCP (RFC 6887),
// and with PCP and UPnP to let a port of their own IPv6 address through the
// firewall. See docs/port-mapping.md. IOS has no such feature; the commands are
// ours:
//
//	ip nat port-mapping ...           (global: the policy, everything has a default)
//	interface lan0
//	 ip nat inside
//	 ip nat port-mapping              (hosts here may ask; nothing runs without it)
//
// The requests come from hosts nobody vouches for, so the policy is in the engine
// (portmap_engine.go), below every protocol: a mapping leads to the host that sent
// the request and nowhere else, its outside port is in the permitted range and
// used by nothing else, there are limits, and it expires. The protocols are in
// portmap_pmp.go (NAT-PMP and PCP), portmap_ssdp.go, portmap_http.go and
// portmap_gena.go (UPnP); portmap_run.go keeps the sockets.
//
// This file is the model: the configuration, its validation, and the plan, which
// says per routing table where the inside is, where the outside may be, and which
// interfaces do nothing and why. Lines that do not fit are idle, never an error.
// ============================================================================

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PortMapConfig is "ip nat port-mapping". Zero values are the defaults.
type PortMapConfig struct {
	Interfaces []string `json:"interfaces,omitempty"`     // where hosts may ask
	Outside    []string `json:"outside,omitempty"`        // the outside interfaces that may be used; none: every "ip nat outside" one
	AccessList string   `json:"access_list,omitempty"`    // who may map what
	FirstPort  int      `json:"first_port,omitempty"`     // outside ports
	LastPort   int      `json:"last_port,omitempty"`      //
	MaxLease   int      `json:"max_lease,omitempty"`      // seconds
	HostLimit  int      `json:"host_limit,omitempty"`     // mappings per host
	TotalLimit int      `json:"total_limit,omitempty"`    // mappings per address family
	Protocols  []string `json:"protocols,omitempty"`      // upnp, nat-pmp, pcp; none: all three
	Pinholes   bool     `json:"ipv6_pinholes,omitempty"`  // open ports of IPv6 hosts too
	IGDVersion int      `json:"upnp_version,omitempty"`   // 1 or 2
	HTTPPort   int      `json:"upnp_http_port,omitempty"` // TCP port of the UPnP description and control
}

const (
	pmFirstPort  = 1024
	pmLastPort   = 65535
	pmMaxLease   = 86400
	pmLeaseLimit = 604800 // the longest lease IGD version 2 allows
	pmHostLimit  = 32
	pmTotalLimit = 512
	pmMaxTotal   = 4096
	pmHTTPPort   = 2869
	pmUDPPort    = 5351 // NAT-PMP and PCP
	pmClientPort = 5350 // where clients listen for announcements
	ssdpPort     = 1900
)

var pmProtocols = []string{"upnp", "nat-pmp", "pcp"}

func (p *PortMapConfig) firstPort() int  { return orInt(p.FirstPort, pmFirstPort) }
func (p *PortMapConfig) lastPort() int   { return orInt(p.LastPort, pmLastPort) }
func (p *PortMapConfig) maxLease() int   { return orInt(p.MaxLease, pmMaxLease) }
func (p *PortMapConfig) hostLimit() int  { return orInt(p.HostLimit, pmHostLimit) }
func (p *PortMapConfig) totalLimit() int { return orInt(p.TotalLimit, pmTotalLimit) }
func (p *PortMapConfig) version() int    { return orInt(p.IGDVersion, 2) }
func (p *PortMapConfig) httpPort() int   { return orInt(p.HTTPPort, pmHTTPPort) }
func (p *PortMapConfig) speaks(proto string) bool {
	return len(p.Protocols) == 0 || slices.Contains(p.Protocols, proto)
}

func (p *PortMapConfig) validate() error {
	if p == nil {
		return nil
	}
	const what = "ip nat port-mapping"
	for _, n := range slices.Concat(p.Interfaces, p.Outside) {
		if err := validIfname(n); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	if (p.FirstPort == 0) != (p.LastPort == 0) || p.FirstPort < 0 || p.LastPort > 65535 || p.FirstPort > p.LastPort {
		return fmt.Errorf("%s ports %d %d: need a first and a last port, 1-65535", what, p.FirstPort, p.LastPort)
	}
	for _, x := range []struct {
		name       string
		v, lo, max int
	}{{"lease", p.MaxLease, 60, pmLeaseLimit}, {"limit host", p.HostLimit, 1, pmMaxTotal}, {"limit total", p.TotalLimit, 1, pmMaxTotal},
		{"upnp version", p.IGDVersion, 1, 2}, {"upnp port", p.HTTPPort, 1024, 65535}} {
		if x.v != 0 && (x.v < x.lo || x.v > x.max) {
			return fmt.Errorf("%s %s %d: must be %d-%d", what, x.name, x.v, x.lo, x.max)
		}
	}
	if len(p.AccessList) > 200 || strings.ContainsAny(p.AccessList, " \t\r\n\"") {
		return fmt.Errorf("%s: bad access list name %q", what, p.AccessList)
	}
	for _, s := range p.Protocols {
		if !slices.Contains(pmProtocols, s) {
			return fmt.Errorf("%s protocol %s: must be upnp, nat-pmp or pcp", what, s)
		}
	}
	return nil
}

// pmRealm is one routing table with hosts that may ask.
type pmRealmPlan struct {
	VRF string
	In  []string // the inside interfaces that listen
	Out []string // the outside interfaces, in the order of the configuration
	// Shared are the uplinks through an IPv6-only provider, which translates (464XLAT,
	// DS-Lite): nothing can be opened there. They need no "ip nat outside".
	Shared []string
}

// pmPlan is what the configuration asks for.
type pmPlan struct {
	Realms []pmRealmPlan
	Idle   map[string]string // interfaces with the command that do nothing, and why
}

func (p *pmPlan) realm(vrf string) *pmRealmPlan {
	for i := range p.Realms {
		if p.Realms[i].VRF == vrf {
			return &p.Realms[i]
		}
	}
	return nil
}

// planPortMap works out where hosts may ask. An outside interface never listens,
// whatever else its configuration says.
func planPortMap(c *Config) pmPlan {
	pl := pmPlan{Idle: map[string]string{}}
	if c == nil || c.PortMap == nil {
		return pl
	}
	f := c.Firewall
	if f == nil {
		f = &FirewallConfig{}
	}
	for _, n := range c.PortMap.Interfaces {
		vrf := c.vrfOf(n)
		switch {
		case slices.Contains(f.WAN, n):
			pl.Idle[n] = "it is an outside interface (ip nat outside)"
			continue
		case !slices.Contains(f.LAN, n):
			pl.Idle[n] = "it is not an inside interface (ip nat inside)"
			continue
		}
		r := pl.realm(vrf)
		if r == nil {
			var out []string
			mine := func(n string) bool {
				return c.vrfOf(n) == vrf && (len(c.PortMap.Outside) == 0 || slices.Contains(c.PortMap.Outside, n))
			}
			shared := pmSharedUplinks(c)
			for _, w := range f.WAN {
				if mine(w) && !slices.Contains(shared, w) {
					out = append(out, w)
				}
			}
			shared = slices.DeleteFunc(shared, func(n string) bool { return !mine(n) })
			if len(out)+len(shared) == 0 {
				pl.Idle[n] = "there is no outside interface (ip nat outside) in its routing table"
				if len(c.PortMap.Outside) > 0 {
					pl.Idle[n] = "none of the interfaces of \"ip nat port-mapping outside\" is an outside interface (ip nat outside) in its routing table"
				}
				continue
			}
			pl.Realms = append(pl.Realms, pmRealmPlan{VRF: vrf, Out: out, Shared: shared})
			r = &pl.Realms[len(pl.Realms)-1]
		}
		r.In = append(r.In, n)
	}
	slices.SortFunc(pl.Realms, func(a, b pmRealmPlan) int { return strings.Compare(a.VRF, b.VRF) })
	return pl
}

// pmSharedUplinks are the interfaces that carry IPv4 to a provider who translates it.
func pmSharedUplinks(c *Config) []string {
	var out []string
	for _, i := range c.Interfaces {
		if i.GRE.access() { // v6access.go
			out = append(out, i.Name)
		}
	}
	return out
}

// pmSettings is everything the engine takes from the configuration.
type pmSettings struct {
	conf     PortMapConfig
	plan     pmPlan
	acl      [2]*aclProg // IPv4, IPv6
	aclErr   string      // why the list permits nobody
	static   []StaticNAT
	pools    []pmPool // one-to-one pools
	vias     []pmVia  // the source NAT statements (portmap_cgn.go)
	cgnPools []pmPool // carrier-grade pools
	hairpin  bool
	router   map[pmPortKey]string // ports the router's own services are configured on
}

type pmPool struct {
	name        string
	first, last netip.Addr
}

type pmPortKey struct {
	proto uint8
	port  uint16
}

func pmSettingsOf(c *Config) *pmSettings {
	s := &pmSettings{plan: planPortMap(c), router: map[pmPortKey]string{}}
	if c.PortMap != nil {
		s.conf = *c.PortMap
	}
	f := c.Firewall
	if f == nil {
		return s
	}
	s.static, s.hairpin = slices.Clone(f.PortForwards), f.NATHairpin
	s.vias = pmViasOf(c)
	one := natOneToOnePools(f)
	for _, p := range f.NATPools {
		if a, err := poolAddrs(p); err == nil && len(a) > 0 && one[p.Name] {
			s.pools = append(s.pools, pmPool{p.Name, a[0], a[len(a)-1]})
		} else if err == nil && len(a) > 0 && slices.ContainsFunc(s.vias, func(v pmVia) bool { return v.pool == p.Name }) {
			s.cgnPools = append(s.cgnPools, pmPool{p.Name, a[0], a[len(a)-1]})
		}
	}
	if n := s.conf.AccessList; n != "" {
		var errs [2]error
		for i := range s.acl {
			if s.acl[i], errs[i] = lookupACL(f, n, i == 1); errs[i] == nil {
				errs[i] = checkFirewallOnly(s.acl[i], "port mapping")
			}
			if errs[i] != nil {
				s.acl[i], s.aclErr = nil, errs[i].Error()
			}
		}
		if s.acl[0] == nil && s.acl[1] == nil && s.aclErr == "" {
			s.aclErr = "it is not configured or has no entries"
		}
	}
	s.router = pmRouterPorts(c)
	return s
}

// permits asks the access list. Its source is the host; an extended list may also
// name the protocol, the outside address as destination and the outside port as
// destination port. A list that does not exist permits nobody.
func (s *pmSettings) permits(host, outside netip.Addr, proto uint8, port uint16) bool {
	if s.conf.AccessList == "" {
		return true
	}
	p := s.acl[0]
	if host.Is6() {
		p = s.acl[1]
	}
	if p == nil {
		return false
	}
	_, ok := p.eval(aclPkt{V6: host.Is6(), Src: host, Dst: outside, Proto: int(proto), SPort: -1, DPort: int(port), ICMPType: -1, ICMPCode: -1})
	return ok
}

// mayAsk tells whether the list can permit the host anything; the router does not
// even announce itself to a host for which it cannot.
func (s *pmSettings) mayAsk(host netip.Addr) bool {
	if s.conf.AccessList == "" {
		return true
	}
	p := s.acl[0]
	if host.Is6() {
		p = s.acl[1]
	}
	return pmListTakes(p, host) != pmNever
}

// staticUses names the static translation that has an outside port, or "".
func (s *pmSettings) staticUses(out string, ext netip.Addr, proto uint8, port uint16) string {
	for _, f := range s.static {
		if f.In != "" && f.In != out {
			continue
		}
		if g, ok := ipv4Addr(f.Glob); f.In == "" && (!ok || g != ext) {
			continue
		}
		if f.Proto == "" || f.Proto == pmProtoName(proto) && int(port) >= f.DPort && int(port) <= f.lastPort() {
			return "ip nat inside source static " + f.To
		}
	}
	return ""
}

// poolUses names the one-to-one pool that has the outside address, or "".
func (s *pmSettings) poolUses(ext netip.Addr) string {
	for _, p := range s.pools {
		if !ext.Less(p.first) && !p.last.Less(ext) {
			return p.name
		}
	}
	return ""
}

func pmProtoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.Itoa(int(p))
}

var (
	pmDportRE   = regexp.MustCompile(`\b(tcp|udp|th) dport (?:\{ ([0-9, -]+) \}|([0-9-]+))`)
	pmCommentRE = regexp.MustCompile(`comment "([^"]*)"`)
)

// pmRouterPorts are the ports the router's own services use, from the accept rules
// that the firewall makes for them (firewall_allow.go), which every service must
// have, and the services an operator opens himself.
func pmRouterPorts(c *Config) map[pmPortKey]string {
	out := map[pmPortKey]string{}
	add := func(proto string, port int, who string) {
		for _, p := range []struct {
			name string
			num  uint8
		}{{"tcp", 6}, {"udp", 17}} {
			k := pmPortKey{p.num, uint16(port)}
			if (proto == p.name || proto == "th") && port > 0 && port < 65536 && out[k] == "" {
				out[k] = who
			}
		}
	}
	for _, l := range controlPlaneRules(c) {
		who := "a service of the router"
		if m := pmCommentRE.FindStringSubmatch(l); m != nil {
			who = m[1]
		}
		if strings.HasPrefix(who, pmComment) {
			continue
		}
		for _, m := range pmDportRE.FindAllStringSubmatch(l, -1) {
			for _, s := range strings.Split(m[2]+m[3], ",") {
				lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
				a, b := atoi(lo), atoi(lo)
				if isRange {
					b = atoi(hi)
				}
				for p := a; p <= b && p < 65536; p++ {
					add(m[1], p, who)
				}
			}
		}
	}
	if c.SSH != nil {
		add("tcp", c.SSH.port(), "ssh")
	}
	if c.Web != nil {
		add("tcp", c.Web.port(), "web")
	}
	if c.GNMI.secure() {
		add("tcp", c.GNMI.tlsPort(), "gnmi")
	}
	if c.PortMap != nil {
		add("tcp", c.PortMap.httpPort(), "upnp")
	}
	add("udp", pmUDPPort, "nat-pmp and pcp")
	add("udp", ssdpPort, "upnp")
	return out
}

// ---------------------------------------------------------------- firewall

const pmComment = "port mapping" // of the rules here

// portMapping accepts the requests on the inside interfaces (firewall_allow.go).
// The sockets are bound to them, so nothing listens anywhere else.
func (a *allowList) portMapping() {
	p := a.c.PortMap
	if p == nil {
		return
	}
	var in []string
	for _, r := range planPortMap(a.c).Realms {
		in = append(in, r.In...)
	}
	m := a.ifaces(in)
	if m == "" {
		return
	}
	if p.speaks("nat-pmp") || p.speaks("pcp") {
		a.add(pmComment+" requests", "%sudp dport %d", m, pmUDPPort)
	}
	if p.speaks("upnp") {
		a.add(pmComment+", upnp discovery", "%sudp dport %d", m, ssdpPort)
		a.add(pmComment+", upnp control", "%stcp dport %d", m, p.httpPort())
	}
}

// pmForward is what the ruleset needs: the outside interfaces, and whether IPv6
// ports can be opened. Bound before compiling, like the object groups.
type pmForward struct {
	Out      []string
	Pinholes bool
}

func pmForwardOf(c *Config) *pmForward {
	pl := planPortMap(c)
	if len(pl.Realms) == 0 {
		return nil
	}
	f := &pmForward{Pinholes: c.PortMap.Pinholes}
	for _, r := range pl.Realms {
		f.Out = append(f.Out, r.Out...)
	}
	for _, i := range c.Interfaces { // IPv6 ports are opened on the interface below 464XLAT or DS-Lite
		if !f.Pinholes || !slices.ContainsFunc(pl.Realms, func(r pmRealmPlan) bool { return slices.Contains(r.Shared, i.Name) }) {
			continue
		}
		if n := accessUplinkName(c, i.GRE.Source); validIfname(n) == nil && !slices.Contains(f.Out, n) && !slices.Contains(c.Firewall.LAN, n) {
			f.Out = append(f.Out, n)
		}
	}
	if len(f.Out) == 0 {
		return nil
	}
	return f
}

// The sets of table inet bgprouter with what is mapped now: the engine fills them,
// also after every reload of the ruleset (pmEngine.keep). The kernel removes an
// element when its lease ends, whatever becomes of the daemon.
const (
	pmSet4  = "pm4"  // inside address, protocol, inside port
	pmSet6  = "pm6"  // the same of an IPv6 host
	pmSet6R = "pm6r" // a remote host before them: a pinhole for one remote host
)

// pmSetDecls declares the sets.
func (f *pmForward) decls(w func(string, ...any)) {
	if f == nil {
		return
	}
	w("  set %s { type ipv4_addr . inet_proto . inet_service; flags timeout; size %d; }", pmSet4, 2*pmMaxTotal)
	if f.Pinholes {
		w("  set %s { type ipv6_addr . inet_proto . inet_service; flags timeout; size %d; }", pmSet6, 2*pmMaxTotal)
		w("  set %s { type ipv6_addr . ipv6_addr . inet_proto . inet_service; flags timeout; size %d; }", pmSet6R, 2*pmMaxTotal)
	}
}

// rules accept new connections to what is mapped, from the outside interfaces only.
// They stand after the operator's own rules and before the zones: naming the
// interface in the configuration is the permission, and a zone policy could only
// repeat it with a much wider hole.
func (f *pmForward) rules(from func(set, vrfSet, rest string), inVRF func(string) bool) error {
	if f == nil {
		return nil
	}
	set, err := nftIfset(f.Out)
	if err != nil {
		return err
	}
	vrfSet := ""
	if members := slices.DeleteFunc(slices.Clone(f.Out), func(n string) bool { return !inVRF(n) }); len(members) > 0 {
		if vrfSet, err = nftIfset(members); err != nil {
			return err
		}
	}
	const l4 = "meta l4proto { tcp, udp } "
	from(set, vrfSet, fmt.Sprintf("%sct status dnat ip daddr . meta l4proto . th dport @%s counter accept comment %q", l4, pmSet4, pmComment))
	if f.Pinholes {
		from(set, vrfSet, fmt.Sprintf("%sip6 daddr . meta l4proto . th dport @%s counter accept comment %q", l4, pmSet6, pmComment+", ipv6"))
		from(set, vrfSet, fmt.Sprintf("%sip6 saddr . ip6 daddr . meta l4proto . th dport @%s counter accept comment %q", l4, pmSet6R, pmComment+", ipv6, one remote host"))
	}
	return nil
}
