package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ============================================================================
// Cisco IOS style configuration.
//
// One grammar (a tree of cliNodes per configuration mode) drives everything:
// parsing configuration files, "configure terminal" with abbreviations, '?'
// help and Tab completion, and the "no" forms. Each terminal node carries an
// apply function that interprets the canonical line into the Config model.
// renderIOS turns a Config back into text ("show running-config").
//
// The JSON configuration format remains supported; the file may be either.
// ============================================================================

// Configuration modes and their prompts.
const (
	modeGlobal   = "config"
	modeIf       = "config-if"
	modeBGP      = "config-router-bgp"
	modeMDNS     = "config-router-mdns"
	modeMDNSList = "config-mdns-sl"
	modeBGPAF    = "config-router-af"
	modeOSPF     = "config-router-ospf"
	modeISIS     = "config-router-isis"
	modeOSPF6    = "config-rtr"
	modeDHCPPool = "dhcp-config"
	modeEVPN     = "config-evpn"
	modeVNI      = "config-evpn-vni"
	modeFW       = "config-fw"
	modeACL      = "config-std-nacl"
	modeVRF      = "config-vrf"
	modeBGPVRF   = "config-router-af-vrf"
	modeBFD      = "config-bfd"
	modeBFDPeer  = "config-bfd-peer"
	modeBFDProf  = "config-bfd-profile"
)

var modePrompt = map[string]string{
	modeMDNS: "config-router-af", modeMDNSList: "config-mdns-sl",
	modeGlobal: "config", modeIf: "config-if", modeBGP: "config-router", modeBGPAF: "config-router-af",
	modeOSPF: "config-router", modeOSPF6: "config-rtr", modeISIS: "config-router", modeDHCPPool: "dhcp-config", modeDHCP6Pool: "dhcp6-config",
	modeEVPN: "config-evpn", modeVNI: "config-evpn-vni", modeFW: "config-fw", modeACL: "config-std-nacl",
	modeVRF: "config-vrf", modeBGPVRF: "config-router-af", modeIPv6ACL: "config-ipv6-acl", modeExtACL: "config-ext-nacl",
	modeBFD: "bfd", modeBFDPeer: "bfd-peer", modeBFDProf: "bfd-profile", modeVLAN: "config-vlan",
}

// iosB is the interpreter state while a configuration is being parsed.
type iosB struct {
	primary4 map[string]netip.Prefix // "ip address" without "secondary", per interface
	c        *Config

	iface     string                     // current "interface"
	monID     int                        // current "monitor session" (ios_span.go)
	acl       string                     // current "ip access-list standard"
	acl6      string                     // current "ipv6 access-list"
	ext       string                     // current "ip access-list extended"
	groups    map[string]*NeighborConfig // BGP peer groups
	tmpl      iosTmpl                    // BGP peer templates (bgp_template.go)
	listenLim int                        // bgp listen limit
	vrfLimits map[vrfLimitKey]int        // the same in the VRFs (bgp_vrfgroup.go)
	vrfAF     string                     // current "address-family" of a "vrf definition" (mvpn_config.go)
	bgpAF     string                     // current address family (ipv4, ipv6, evpn)
	pool      int                        // current "ip dhcp pool" index
	mapst     iosMAP                     // current MAP domain (map_config.go)
	vni       int                        // current "vni" index
	dialers   map[string]int
	pdHint    int
	autocfg   map[string]bool
	pdLAN     []PDLANConf

	nameServers []string
	sshOn       bool      // "ip ssh server" present: without it only the users are kept
	dnsb        *dnsBuild // DNS and dynamic DNS lines (ios_dns.go)

	vlan    int // current "vlan N"
	bfdPeer int // current BFD peer / profile index
	bfdProf int

	rmName string // current route-map
	rmIdx  int

	vrf    int    // current "vrf definition" index
	bgpVRF string // current "address-family ipv4|ipv6 vrf NAME"
	// igpVRF is the VRF of the current IGP router block ("router ospf 2 vrf red");
	// the *Explicit flags record a router block of a default instance (igp_vrf.go)
	igpVRF                                    string
	ospfExplicit, ospf6Explicit, isisExplicit bool
	pimExplicit                               bool   // a global line of the default multicast instance (ios_pim.go)
	mdnsList                                  string // current "mdns service-list"
	vrfDefined                                map[string]bool

	wgPeer int // current "wireguard peer" index

	srtest iosSRTE // current segment list and policy (srte_config.go)

	pwClass     string // current "pseudowire-class"
	l2vfi       string // current "l2vpn vfi context"
	l2tpClass   string // current "l2tp-class" (ios_l2tp.go)
	vpdnName    string // current "vpdn-group" (vpdn.go)
	bdomain     int    // current "bridge-domain"
	dv          iosDV  // RIP: current address family and process (ios_rip.go)
	babelVRF    string // VRF of the current "router babel" (ios_babel.go)
	ptpPortName string // current "clock-port" (ios_ptp.go)

	fwst     fwParseState // firewall: object groups, zones, policies (ios_objgroup.go)
	rtg      iosRouting   // routing area: current "ip sla" and "track" (ios_track.go)
	sysst    iosSystem    // system area: current "line" (ios_system.go)
	ha       iosHA        // multi-WAN and HA: current VRRP group and uplink (ios_vrrp.go)
	qosst    iosQoS       // QoS area: current class-map, policy-map, class (ios_qos.go)
	kc       iosKC        // protocols area: current key chain and key (keychain.go)
	subst    iosSub       // subscribers: current control policy and class (subscriber_config.go)
	supp     iosSupp      // 802.1X supplicant: current credentials and EAP profile (dot1x_supp_config.go)
	ms       iosMS        // MACsec: current policy, key chain and key (macsec_config.go)
	mon      iosMon       // monitoring: current flow record, exporter, monitor (ios_flow.go)
	aaast    iosAAA       // AAA area: current server and server group (ios_aaa.go)
	pki      iosPKI       // PKI: current trustpoint and certificate (ios_pki.go)
	ipsec    iosIPsec     // IPsec: current crypto block (ios_ipsec.go)
	addrList string       // firewall: current "address-list" (ios_addrlist.go)
	roleView int          // current "parser view" (ios_roles.go)
	eem      string       // monitoring: current event manager applet (ios_eem.go)
	utdSrc   string       // intrusion detection: current "signature update" (utd_config.go)
	evpnEVI  int          // EVPN over MPLS: current instance (evpn_mpls_config.go)
	evpnSvc  string       // and its service (evpn_vpws.go)
	evpnES   int          // EVPN multihoming: current Ethernet segment (evpn_mh_config.go)
	natRule  int          // NAT: current "nat source rule" (nat_rule.go)
	guard    iosGuard     // LAN guard: current policy, ARP list, VLANs (ios_languard.go)
	telID    int          // management: current telemetry subscription (ios_telemetry.go)
	chProf   string       // monitoring: current call-home profile (ios_callhome.go)
	oam      iosOAM       // Ethernet OAM: current domain and service (ios_cfm.go)
	srv6Loc  string       // segment-routing srv6: current locator (srv6_config.go)
	lispst   iosLISP      // router lisp: current block (ios_lisp.go)
	tePath   string       // current "ip explicit-path" (ios_te.go)
	v3       iosV3        // router ospfv3: current process and address family (ios_ospfv3.go)
	flexst   iosFlex      // flexible algorithms: current algorithm (flexalgo_config.go)
}

func (n *cliNode) set(f func(b *iosB, t []string) error) *cliNode { n.apply = f; return n }
func (n *cliNode) enter(mode string) *cliNode                     { n.mode = mode; return n }
func (n *cliNode) many() *cliNode                                 { n.multi = true; return n }
func (n *cliNode) key(k int) *cliNode                             { n.keyLen = k; return n }
func (n *cliNode) negatable() *cliNode                            { n.neg = true; return n }
func (n *cliNode) preferred() *cliNode                            { n.pref = true; return n }
func (n *cliNode) repeat() *cliNode                               { n.children = append(n.children, n); return n }
func (n *cliNode) with(c ...*cliNode) *cliNode                    { n.children = append(n.children, c...); return n }

// addrParam returns an IPv4 and an IPv6 parameter node sharing children and apply.
func addrParam(help string, f func(b *iosB, t []string) error, children ...*cliNode) []*cliNode {
	return []*cliNode{
		param("A.B.C.D", help, children...).set(f),
		param("X:X::X", help, children...).set(f),
	}
}

func asnArg(s string) uint32 {
	v, _ := strconv.ParseUint(s, 10, 32)
	return uint32(v)
}

// ifaceArea puts the current interface into an OSPF area. The first area named
// becomes the process default.
func (b *iosB) ifaceArea(area string) {
	o := b.ospf()
	if o.Area == "" {
		o.Area = area
	}
	b.ospfIf(b.iface).Area = area
}

// ifaceArea6 puts the current interface into an OSPFv3 area; the first area
// named becomes the process default.
func (b *iosB) ifaceArea6(area string) {
	o := b.ospf6()
	if o.Area == "" {
		o.Area = area
	}
	b.ospf6If(b.iface).Area = area
}

// ospfAuthOf returns the current interface's OSPF authentication, creating it.
func ospfAuthOf(b *iosB) *OSPFAuth {
	oi := b.ospfIf(b.iface)
	if oi.Auth == nil {
		oi.Auth = &OSPFAuth{}
	}
	return oi.Auth
}

func ospfAuthType(typ string) func(b *iosB, t []string) error {
	return func(b *iosB, _ []string) error {
		ospfAuthOf(b).setType(typ) // ospf_ifopts.go
		return nil
	}
}

func atoi(s string) int { v, _ := strconv.Atoi(s); return v }

func maskToBits(m string) (int, error) {
	a, err := netip.ParseAddr(m)
	if err != nil || !a.Is4() {
		return 0, fmt.Errorf("bad mask %q", m)
	}
	v := addrToU32(a)
	bits := maskBits(a)
	if v != 0 && v != ^uint32(0)<<(32-bits) {
		return 0, fmt.Errorf("non-contiguous mask %q", m)
	}
	return bits, nil
}

func maskString(bits int) string { return maskOf(bits).String() }

// ---------------------------------------------------------------- model helpers

func (b *iosB) ifConf(name string) *InterfaceConf { return b.c.ensureInterface(name) }

func (c *Config) ensureInterface(name string) *InterfaceConf {
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == name {
			return &c.Interfaces[i]
		}
	}
	c.Interfaces = append(c.Interfaces, InterfaceConf{Name: name})
	return &c.Interfaces[len(c.Interfaces)-1]
}

// ifRef splits an interface reference: a name, or an address (interface owning it).
func ifRef(s string) (name, addr string) {
	if _, err := netip.ParseAddr(s); err == nil {
		return "", s
	}
	return s, ""
}

func ifLabel(name, addr string) string {
	if name != "" {
		return name
	}
	return addr
}

func (b *iosB) ospf() *OSPFConfig {
	if b.igpVRF != "" {
		return b.vrfOSPF(b.igpVRF)
	}
	if b.c.OSPF == nil {
		b.c.OSPF = &OSPFConfig{}
	}
	return b.c.OSPF
}

func (b *iosB) ospfIf(ref string) *OSPFIfaceConf {
	o := b.ospf()
	name, addr := ifRef(ref)
	for i := range o.Interfaces {
		if o.Interfaces[i].Name == name && o.Interfaces[i].Address == addr {
			return &o.Interfaces[i]
		}
	}
	o.Interfaces = append(o.Interfaces, OSPFIfaceConf{Name: name, Address: addr})
	return &o.Interfaces[len(o.Interfaces)-1]
}

func (b *iosB) ssh() *SSHConfig {
	if b.c.SSH == nil {
		b.c.SSH = &SSHConfig{}
	}
	return b.c.SSH
}

func (b *iosB) sshUser(name string) *SSHUser {
	s := b.ssh()
	for i := range s.Users {
		if s.Users[i].Name == name {
			return &s.Users[i]
		}
	}
	s.Users = append(s.Users, SSHUser{Name: name})
	return &s.Users[len(s.Users)-1]
}

func (b *iosB) pim() *PIMConfig {
	if b.c.PIM == nil {
		b.c.PIM = &PIMConfig{}
	}
	return b.c.PIM
}

func (b *iosB) pimIf(ref string) *PIMIfaceConf {
	p := b.pim()
	name, addr := ifRef(ref)
	for i := range p.Interfaces {
		if p.Interfaces[i].Name == name && p.Interfaces[i].Address == addr {
			return &p.Interfaces[i]
		}
	}
	p.Interfaces = append(p.Interfaces, PIMIfaceConf{Name: name, Address: addr})
	return &p.Interfaces[len(p.Interfaces)-1]
}

func (b *iosB) ospf6() *OSPF6Config {
	if b.v3.settings != nil { // router ospfv3 (ios_ospfv3.go)
		return b.v3.settings
	}
	if b.igpVRF != "" {
		return b.vrfOSPF6(b.igpVRF)
	}
	if b.c.OSPF6 == nil {
		b.c.OSPF6 = &OSPF6Config{}
	}
	return b.c.OSPF6
}

func (b *iosB) ospf6If(ref string) *OSPF6IfaceConf {
	o := b.ospf6()
	for i := range o.Interfaces {
		if o.Interfaces[i].Name == ref {
			return &o.Interfaces[i]
		}
	}
	o.Interfaces = append(o.Interfaces, OSPF6IfaceConf{Name: ref})
	return &o.Interfaces[len(o.Interfaces)-1]
}

func (b *iosB) isis() *ISISConfig {
	if b.igpVRF != "" {
		return b.vrfISIS(b.igpVRF)
	}
	if b.c.ISIS == nil {
		b.c.ISIS = &ISISConfig{}
	}
	return b.c.ISIS
}

func (b *iosB) isisIf(ref string) *ISISIfaceConf {
	i := b.isis()
	name, addr := ifRef(ref)
	for k := range i.Interfaces {
		if i.Interfaces[k].Name == name && i.Interfaces[k].Address == addr {
			return &i.Interfaces[k]
		}
	}
	i.Interfaces = append(i.Interfaces, ISISIfaceConf{Name: name, Address: addr})
	return &i.Interfaces[len(i.Interfaces)-1]
}

func (b *iosB) raIf(ref string) *RAIfaceConf {
	if b.c.RA == nil {
		b.c.RA = &RAConfig{}
	}
	name, addr := ifRef(ref)
	for k := range b.c.RA.Interfaces {
		if b.c.RA.Interfaces[k].Name == name && b.c.RA.Interfaces[k].Address == addr {
			return &b.c.RA.Interfaces[k]
		}
	}
	b.c.RA.Interfaces = append(b.c.RA.Interfaces, RAIfaceConf{Name: name, Address: addr})
	return &b.c.RA.Interfaces[len(b.c.RA.Interfaces)-1]
}

func (b *iosB) fw() *FirewallConfig {
	if b.c.Firewall == nil {
		b.c.Firewall = &FirewallConfig{}
	}
	return b.c.Firewall
}

func (b *iosB) wan(iface string) (*WANConfig, error) {
	if b.c.WAN == nil {
		b.c.WAN = &WANConfig{Interface: iface, Mode: "none"}
	}
	if b.c.WAN.Interface != iface {
		return b.wanExtra(iface), nil // multi-WAN: a further uplink (ios_mwan.go)
	}
	return b.c.WAN, nil
}

func (b *iosB) neighbor(addr string) *NeighborConfig {
	if t := b.tmplNeighbor(addr); t != nil { // template mode (bgp_template.go)
		return t
	}
	// a name is an interface neighbor (bgp_unnum.go) if there is one, else a peer group:
	// one of the VRF in its address families (bgp_vrfgroup.go)
	isIface := func(n NeighborConfig) bool { return n.Interface && n.Address == addr }
	if _, err := netip.ParseAddr(addr); err != nil && !slices.ContainsFunc(b.c.BGP.Neighbors, isIface) {
		if b.groups == nil {
			b.groups = map[string]*NeighborConfig{}
		}
		if b.groups[addr] == nil {
			b.groups[addr] = &NeighborConfig{}
		}
		b.inVRFBlock(b.groups[addr])
		return b.groups[addr]
	}
	bg := b.c.BGP
	var n *NeighborConfig
	for i := range bg.Neighbors {
		if bg.Neighbors[i].Address == addr {
			n = &bg.Neighbors[i]
		}
	}
	if n == nil {
		bg.Neighbors = append(bg.Neighbors, NeighborConfig{Address: addr})
		n = &bg.Neighbors[len(bg.Neighbors)-1]
	}
	// in "address-family ipv4|ipv6 vrf NAME" a neighbor is active where it is
	// configured, unless "no neighbor X activate" says otherwise (bgp_af.go)
	b.inVRFBlock(n)
	return n
}

// vrfDef returns the VRF definition by name, creating it.
func (b *iosB) vrfDef(name string) int {
	for i := range b.c.VRFs {
		if b.c.VRFs[i].Name == name {
			return i
		}
	}
	b.c.VRFs = append(b.c.VRFs, VRFConfig{Name: name})
	return len(b.c.VRFs) - 1
}

func (b *iosB) curVRF() *VRFConfig { return &b.c.VRFs[b.vrf] }

func (b *iosB) evpnVNI() *EVPNVNIConf { return &b.c.EVPN.VNIs[b.vni] }

func appendUnique(list []string, v string) []string {
	if contains(list, v) {
		return list
	}
	return append(list, v)
}

var redistProtos = []string{"connected", "static", "bgp", "ospf", "ospf6", "isis", "rip", "ripng", "eigrp", "eigrp6", "babel", "dhcp"}

func redistNodes(self string, f func(b *iosB, proto string)) []*cliNode {
	var out []*cliNode
	for _, p := range redistProtos {
		if p == self {
			continue
		}
		p := p
		out = append(out, kw(p, "Redistribute "+p+" routes").set(func(b *iosB, _ []string) error { f(b, p); return nil }).many())
	}
	return out
}

// ---------------------------------------------------------------- grammar

var (
	iosOnce    sync.Once
	iosModes   map[string]*cliNode
	iosModeErr error
)

func iosGrammar() map[string]*cliNode {
	iosOnce.Do(func() { iosModes = buildIOSGrammar() })
	return iosModes
}

func buildIOSGrammar() map[string]*cliNode {
	g := map[string]*cliNode{}

	// ---- global
	v4routes, v6route := staticRouteGrammar() // ios_static.go
	namedACL, aclSub := namedACLGrammar()
	g[modeACL] = aclSub
	extACL, extACLSub := extACLGrammar()
	namedACL.children = append(namedACL.children, extACL, aclLoggingGrammar(), aclResequenceGrammar(false))
	g[modeExtACL] = extACLSub
	ipv6ACL, ipv6ACLSub := ipv6ACLGrammar()
	ipv6ACL.children = append(ipv6ACL.children, aclResequenceGrammar(true)) // acl_reseq.go
	g[modeIPv6ACL] = ipv6ACLSub
	addMAPGrammar(g) // map_config.go
	matchWords := []*cliNode{param("_SERVICE._tcp", "Service type, for example _http._tcp").set(mdnsMatch).many()}
	for _, a := range mdnsAliases {
		matchWords = append(matchWords, kw(a.name, a.help).set(mdnsMatch).many())
	}
	g[modeMDNSList] = kw("", "", kw("match", "Allow a service", matchWords...))
	g[modeGlobal] = kw("", "",
		kw("mdns", "Multicast DNS reflection",
			kw("service-list", "Named list of allowed services",
				param("WORD", "Service list name").enter(modeMDNSList).set(func(b *iosB, t []string) error {
					b.mdnsList = t[2]
					b.mdnsServiceList(t[2])
					return nil
				}))),
		accessListGrammar(),
		trackGrammar(),
		nat66Grammar(),
		nat64Grammar(),
		kw("hostname", "Set system's network name",
			param("WORD", "This system's network name").set(func(b *iosB, t []string) error { b.c.Hostname = t[1]; return nil })),
		kw("service", "Modify use of network based services",
			kw("commit-mode", `Hold configuration changes until "commit" (default: apply each line)`).
				set(func(b *iosB, _ []string) error { b.c.CommitMode = true; return nil }),
			kw("interface-naming", "How interfaces are named in the configuration and the CLI",
				kw("cisco", "GigabitEthernet0/0/1, Port-channel1, Vlan10").set(func(b *iosB, _ []string) error { b.c.InterfaceNaming = namingCisco; return nil }),
				kw("linux", "eth1, po1, vlan10 (the kernel's names)").set(func(b *iosB, _ []string) error { b.c.InterfaceNaming = namingLinux; return nil }))),
		kw("router-id", "Router identifier for all routing protocols",
			param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.c.RouterID = t[1]; return nil })),
		kw("fib-install", "Install selected routes in the kernel").negatable().set(func(b *iosB, t []string) error {
			v := t[0] != "no"
			b.c.InstallRoutes = &v
			return nil
		}),
		kw("api", "Local management API",
			kw("socket", "Unix socket the CLI connects to",
				param("WORD", "Absolute path, default "+defaultAPISocket).set(func(b *iosB, t []string) error { b.c.API = t[2]; return nil })),
			kw("listen", "Obsolete: the API has no TCP listener, the address is ignored",
				param("WORD", "address:port").set(func(b *iosB, t []string) error { return nil }))),
		kw("username", "Establish user name authentication (web UI; SSH with the ssh keyword)",
			param("WORD", "User name",
				kw("ssh", "SSH login for this user (the shell is the router CLI)",
					kw("secret", "Password for SSH login",
						param("LINE", "Plaintext password or a $6$ hash").set(func(b *iosB, t []string) error {
							b.sshUser(t[1]).Secret = t[4]
							return nil
						})),
					kw("public-key", "Authorized public key",
						param("LINE", "type base64 [comment]").set(func(b *iosB, t []string) error {
							u := b.sshUser(t[1])
							u.Keys = appendUnique(u.Keys, t[4])
							return nil
						}).many())),
				kw("secret", "Specify the password",
					param("LINE", "The password").set(func(b *iosB, t []string) error {
						b.webUser(t[1], t[3], privAdmin) // system area: several users (ios_system.go)
						return nil
					}).key(2)))),
		kw("ip", "Global IP configuration subcommands",
			pimMulticastRouting(), pimGlobal(), mrouteGlobal(), msdpGlobal(), // multicast (ios_pim.go)
			kw("routing", "Enable IP forwarding").negatable().set(func(b *iosB, t []string) error {
				v := t[0] != "no"
				b.c.IPForwarding = &v
				return nil
			}),
			slaGrammar(),
			kw("route", "Establish static routes", append(v4routes(0),
				kw("vrf", "Configure static route for a VPN Routing/Forwarding instance",
					param("WORD", "VPN Routing/Forwarding instance name", v4routes(2)...)))...),
			dhcpGlobal(),
			natGrammar(),
			ctExcludeGrammar(false),
			namedACL,
			kw("ssh", "Configure SSH server",
				kw("server", "Enable the SSH server").set(func(b *iosB, _ []string) error { b.sshOn = true; b.ssh(); return nil }),
				kw("port", "SSH port (default 22)",
					param("<1-65535>", "Port").set(func(b *iosB, t []string) error { b.ssh().Port = atoi(t[3]); return nil })),
				kw("listen-address", "Address to accept connections on",
					param("WORD", "IP address").set(func(b *iosB, t []string) error {
						s := b.ssh()
						s.Listen = appendUnique(s.Listen, t[3])
						return nil
					}).many()),
				kw("authentication-retries", "Number of authentication retries",
					param("<1-6>", "Retries").set(func(b *iosB, t []string) error { b.ssh().Retries = atoi(t[3]); return nil })),
				kw("time-out", "Seconds to log in",
					param("<1-600>", "Seconds").set(func(b *iosB, t []string) error { b.ssh().Timeout = atoi(t[3]); return nil })),
				kw("password-authentication", "Allow password logins").negatable().set(func(b *iosB, t []string) error {
					b.ssh().NoPassword = t[0] == "no"
					return nil
				}),
			),
			kw("http", "HTTP server configuration",
				kw("secure-server", "Serve the web UI over HTTPS").negatable().set(func(b *iosB, t []string) error {
					if b.c.Web == nil {
						b.c.Web = &WebConfig{}
					}
					b.c.Web.TLS = t[0] != "no"
					return nil
				}),
				kw("server", "Enable the web UI",
					param("WORD", "Listen address:port").set(func(b *iosB, t []string) error {
						if b.c.Web == nil {
							b.c.Web = &WebConfig{}
						}
						b.c.Web.Listen = t[3]
						return nil
					}))),
		),
		kw("ipv6", "Global IPv6 configuration commands", pim6MulticastRouting(), pim6Global(), mldGlobal(), // multicast (ios_pim6.go)
			dhcp6Global(), ipv6ACL, generalPrefixNode(), ctExcludeGrammar(true),
			kw("unicast-routing", "Enable unicast routing").negatable().set(func(b *iosB, t []string) error {
				v := t[0] != "no"
				b.c.IPForwarding = &v
				return nil
			}),
			kw("router", "Enable an IPv6 routing process",
				kw("ospf", "Open Shortest Path First (OSPFv3)", igpRouterNodes("ospf", modeOSPF6)...)),
			kw("route", "Configure static routes", v6route(0),
				kw("vrf", "Configure static route for a VPN Routing/Forwarding instance",
					param("WORD", "VPN Routing/Forwarding instance name", v6route(2)))),
		),
		kw("vrf", "VPN Routing/Forwarding instance",
			kw("definition", "VRF definition",
				param("WORD", "VRF name").enter(modeVRF).set(func(b *iosB, t []string) error {
					b.vrf = b.vrfDef(t[2])
					if b.vrfDefined == nil {
						b.vrfDefined = map[string]bool{}
					}
					b.vrfDefined[t[2]] = true
					return nil
				}))),
		kw("interface", "Select an interface to configure",
			newIfaceParam("Interface name (or an address to select the interface owning it)").enter(modeIf).set(func(b *iosB, t []string) error {
				b.iface = t[1]
				b.igpVRF = "" // its IGP lines go to the default instances until finish moves them (igp_vrf.go)
				if loopbackRE.MatchString(b.iface) || strings.HasPrefix(b.iface, "pw-ether") {
					b.ifConf(b.iface) // the block alone creates the interface
				}
				return nil
			})),
		kw("router", "Enable a routing process",
			kw("bgp", "Border Gateway Protocol (BGP)",
				param("<1-4294967295>", "Autonomous system number").enter(modeBGP).set(func(b *iosB, t []string) error {
					asn, _ := strconv.ParseUint(t[2], 10, 32)
					if b.c.BGP == nil {
						b.c.BGP = &BGPConfig{}
					}
					if b.c.BGP.ASN != 0 && b.c.BGP.ASN != uint32(asn) {
						return fmt.Errorf("BGP is already running; AS is %d", b.c.BGP.ASN)
					}
					b.c.BGP.ASN = uint32(asn)
					b.bgpAF = ""
					return nil
				})),
			kw("ospf", "Open Shortest Path First (OSPF)", igpRouterNodes("ospf", modeOSPF)...),
			kw("isis", "ISO IS-IS", igpRouterNodes("isis", modeISIS)...).enter(modeISIS).set(func(b *iosB, t []string) error { b.enterIGP("isis", t); return nil }),
		),
		fabricMACNode(), // evpn_irb_config.go
		kw("l2vpn", "Layer 2 VPN",
			kw("evpn", "Ethernet VPN").enter(modeEVPN).set(func(b *iosB, _ []string) error {
				if b.c.EVPN == nil {
					b.c.EVPN = &EVPNConfig{}
				}
				return nil
			}).with(evpnSegmentNode(), evpnInstanceNode())),
		evpnGlobalNode(), // evpn_multisite_config.go
		kw("bfd", "Bidirectional Forwarding Detection").enter(modeBFD).set(func(b *iosB, _ []string) error {
			if b.c.BFD == nil {
				b.c.BFD = &BFDConfig{}
			}
			return nil
		}),
		kw("firewall", "Stateful firewall policy").enter(modeFW).set(func(b *iosB, _ []string) error { b.fw(); return nil }),
	)

	// ---- interface
	ifAddr := func(b *iosB, t []string) error {
		ic := b.ifConf(b.iface)
		var p netip.Prefix
		if strings.Contains(t[2], "/") {
			p = netip.MustParsePrefix(t[2])
		} else {
			bits, err := maskToBits(t[3])
			if err != nil {
				return err
			}
			p = netip.PrefixFrom(netip.MustParseAddr(t[2]), bits)
		}
		if t[len(t)-1] != "secondary" && t[1] == "address" && p.Addr().Is4() {
			// a primary address replaces the previous primary, wherever its line was, and
			// nothing else; a secondary with the same address is promoted
			old, had := b.primary4[b.iface]
			keep := slices.DeleteFunc(ic.Addresses, func(a string) bool {
				x, err := netip.ParsePrefix(a)
				return err == nil && (had && x == old || x.Addr() == p.Addr())
			})
			ic.Addresses = append([]string{p.String()}, keep...)
			if b.primary4 == nil {
				b.primary4 = map[string]netip.Prefix{}
			}
			b.primary4[b.iface] = p
			ic.NoPrimary = false
			return nil
		}
		if _, had := b.primary4[b.iface]; t[len(t)-1] == "secondary" && !had {
			ic.NoPrimary = true // until a primary follows
		}
		ic.Addresses = appendUnique(ic.Addresses, p.String())
		return nil
	}
	secondary := func() *cliNode {
		return kw("secondary", "Make this IP address a secondary address").set(ifAddr).many().key(3)
	}
	natSide := func(lan bool) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error {
			f := b.fw()
			if lan {
				f.LAN = appendUnique(f.LAN, b.iface)
			} else {
				f.WAN = appendUnique(f.WAN, b.iface)
			}
			return nil
		}
	}
	dhcpClient := func(b *iosB, t []string) error {
		w, err := b.wan(b.iface)
		if err != nil {
			return err
		}
		w.Mode = "dhcp"
		if len(t) == 5 {
			w.Hostname = t[4]
		}
		return nil
	}
	pd := func(b *iosB, t []string) error {
		w, err := b.wan(b.iface)
		if err != nil {
			return err
		}
		w.DHCPv6PD = true
		if len(t) == 6 {
			w.PDLength = netip.MustParsePrefix(t[5]).Bits()
		}
		return nil
	}
	raSet := func(f func(r *RAIfaceConf, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.raIf(b.iface), t); return nil }
	}
	g[modeIf] = kw("", "",
		greGrammar(),
		overlayGrammar()[0], overlayGrammar()[1], overlayGrammar()[2], // tunnels area: vxlan, geneve, keepalive (tunnel_l2.go)
		kw("mdns", "Multicast DNS reflection",
			kw("service-list", "Limit the services crossing this link",
				param("WORD", "Service list name",
					kw("in", "Records this LAN may advertise").set(func(b *iosB, t []string) error {
						ic := b.ifConf(b.iface)
						ic.MDNSIn = appendUnique(ic.MDNSIn, t[2])
						return nil
					}).many(),
					kw("out", "Records sent to this LAN").set(func(b *iosB, t []string) error {
						ic := b.ifConf(b.iface)
						ic.MDNSOut = appendUnique(ic.MDNSOut, t[2])
						return nil
					}).many())),
			kw("group", "Share discovery with the other members of a group",
				param("<1-65535>", "Group number").set(func(b *iosB, t []string) error {
					b.ifConf(b.iface).MDNSGroup = atoi(t[2])
					return nil
				}))),
		wireGuardGrammar(),
		nat64IfGrammar(),
		kw("nat66", "IPv6 prefix translation on this interface",
			kw("inside", "Inside interface").set(func(b *iosB, _ []string) error {
				b.fw().NAT66Inside = appendUnique(b.fw().NAT66Inside, b.iface)
				return nil
			}),
			kw("outside", "Outside interface").set(func(b *iosB, _ []string) error {
				b.fw().NAT66Outside = appendUnique(b.fw().NAT66Outside, b.iface)
				return nil
			})),
		kw("vrf", "VPN Routing/Forwarding parameters on the interface",
			kw("forwarding", "Configure forwarding table",
				param("WORD", "VRF name").set(func(b *iosB, t []string) error {
					b.ifConf(b.iface).VRF = t[2]
					return nil
				}))),
		kw("mtu", "Set the interface Maximum Transmission Unit (MTU)",
			param("<68-9216>", "MTU size in bytes").set(func(b *iosB, t []string) error {
				b.ifConf(b.iface).MTU = atoi(t[1])
				return nil
			})),
		kw("description", "Interface specific description",
			param("LINE", "Characters describing this interface").set(func(b *iosB, t []string) error {
				b.ifConf(b.iface).Description = t[1]
				return nil
			})),
		kw("encapsulation", "Set encapsulation type for an interface",
			kw("dot1q", "IEEE 802.1Q Virtual LAN (subinterfaces)",
				param("<1-4094>", "VLAN id").set(func(b *iosB, t []string) error {
					b.ifConf(b.iface).VLANID = atoi(t[2])
					return nil
				}))),
		kw("ip", "Interface Internet Protocol config commands",
			pimInterface(), igmpInterface(), // multicast (ios_pim.go)
			kw("address", "Set the IP address of an interface",
				param("A.B.C.D", "IP address",
					param("A.B.C.D", "IP subnet mask", secondary()).set(ifAddr).key(2)),
				param("A.B.C.D/M", "IP address and prefix length", secondary()).set(ifAddr).key(2),
				kw("dhcp", "IP address negotiated via DHCP (WAN uplink)",
					kw("hostname", "Hostname sent to the DHCP server",
						param("WORD", "Hostname").set(dhcpClient)),
				).set(dhcpClient),
			),
			kw("nat", "NAT interface commands",
				kw("inside", "Inside interface (LAN: trusted)").set(natSide(true)),
				kw("outside", "Outside interface (WAN: unsolicited traffic dropped)").set(natSide(false)),
				portMapIfNode(), // portmap.go
			),
			kw("ospf", "OSPF interface commands",
				param("<1-65535>", "Process ID",
					kw("area", "Set the OSPF area ID",
						param("A.B.C.D", "OSPF area ID in IP address format").set(func(b *iosB, t []string) error {
							b.ifaceArea(t[4])
							return nil
						}),
						param("<0-4294967295>", "OSPF area ID as a decimal value").set(func(b *iosB, t []string) error {
							v, _ := strconv.ParseUint(t[4], 10, 32)
							b.ifaceArea(u32ToAddr(uint32(v)).String())
							return nil
						}),
					)),
				kw("bfd", "Fast failure detection with BFD").set(func(b *iosB, _ []string) error { b.ospfIf(b.iface).BFD = true; return nil }),
				kw("cost", "Interface cost",
					param("<1-65535>", "Cost").set(func(b *iosB, t []string) error { b.ospfIf(b.iface).Cost = atoi(t[3]); return nil })),
				kw("priority", "Router priority",
					param("<0-255>", "Priority").set(func(b *iosB, t []string) error {
						v := atoi(t[3])
						b.ospfIf(b.iface).Priority = &v
						return nil
					})),
				kw("hello-interval", "Time between HELLO packets",
					param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospfIf(b.iface).HelloInterval = atoi(t[3]); return nil })),
				kw("mtu-ignore", "Disable MTU mismatch detection").set(func(b *iosB, _ []string) error { b.ospfIf(b.iface).MTUIgnore = true; return nil }),
				kw("dead-interval", "Interval after which a neighbor is declared dead",
					param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error {
						i := b.ospfIf(b.iface)
						i.DeadInterval, i.HelloMultiplier = atoi(t[3]), 0
						return nil
					}).key(3)),
				kw("authentication", "Enable authentication",
					kw("message-digest", "Use message-digest authentication").set(ospfAuthType("md5")),
					kw("null", "Use no authentication").set(ospfAuthType("null")),
				).set(ospfAuthType("simple")),
				kw("authentication-key", "Authentication password (key)",
					param("WORD", "The OSPF password (key)").set(func(b *iosB, t []string) error {
						ospfAuthOf(b).setSimpleKey(t[3])
						return nil
					})),
				kw("message-digest-key", "Message digest authentication password (key)",
					param("<0-255>", "Key ID",
						kw("md5", "Use MD5 algorithm",
							param("WORD", "The OSPF password (key)").set(func(b *iosB, t []string) error {
								ospfAuthOf(b).addDigestKey(atoi(t[3]), t[5])
								return nil
							})))),
				kw("network", "Network type",
					kw("point-to-point", "Specify OSPF point-to-point network").set(func(b *iosB, _ []string) error {
						b.ospfIf(b.iface).Network = "point-to-point"
						return nil
					}),
					kw("broadcast", "Specify OSPF broadcast multi-access network").set(func(b *iosB, _ []string) error {
						b.ospfIf(b.iface).Network = "broadcast"
						return nil
					}),
				),
			),
			kw("router", "IP router interface commands",
				kw("isis", "IS-IS routing protocol",
					param("WORD", "Routing process tag").set(func(b *iosB, _ []string) error { b.isisIf(b.iface); return nil }),
				).set(func(b *iosB, _ []string) error { b.isisIf(b.iface); return nil })),
		),
		kw("isis", "IS-IS commands", isisIfNodes()...),
		kw("ipv6", "IPv6 interface subcommands",
			pim6Interface(), mldInterface(), // multicast (ios_pim6.go)
			kw("address", "Configure IPv6 address on interface",
				param("X:X::X/M", "IPv6 prefix").set(func(b *iosB, t []string) error {
					ic := b.ifConf(b.iface)
					ic.Addresses = appendUnique(ic.Addresses, netip.MustParsePrefix(t[2]).String())
					return nil
				}).many(),
				generalAddrNode(), // sixrd.go
				kw("autoconfig", "Learn the IPv6 default route from router advertisements (WAN)").set(func(b *iosB, _ []string) error {
					b.autocfg[b.iface] = true
					return nil
				}),
				kw("dhcp-pd", "Number this LAN from the prefix delegated on the WAN",
					kw("subnet-id", "Which /64 of the delegated prefix",
						param("<0-65535>", "Subnet number").set(func(b *iosB, t []string) error {
							b.pdLAN = append(b.pdLAN, PDLANConf{Interface: b.iface, SubnetID: uint32(atoi(t[4]))})
							return nil
						}))),
			),
			kw("ospf", "OSPF interface commands",
				param("<1-65535>", "Process ID",
					kw("area", "Set the OSPF area ID",
						param("A.B.C.D", "OSPF area ID in IP address format", ospf6InstanceNode()).set(func(b *iosB, t []string) error {
							b.ifaceArea6(t[4])
							return nil
						}).key(4),
						param("<0-4294967295>", "OSPF area ID as a decimal value", ospf6InstanceNode()).set(func(b *iosB, t []string) error {
							v, _ := strconv.ParseUint(t[4], 10, 32)
							b.ifaceArea6(u32ToAddr(uint32(v)).String())
							return nil
						}).key(4),
					)),
				kw("bfd", "Fast failure detection with BFD").set(func(b *iosB, _ []string) error { b.ospf6If(b.iface).BFD = true; return nil }),
				kw("cost", "Interface cost",
					param("<1-65535>", "Cost").set(func(b *iosB, t []string) error { b.ospf6If(b.iface).Cost = atoi(t[3]); return nil })),
				kw("priority", "Router priority",
					param("<0-255>", "Priority").set(func(b *iosB, t []string) error {
						v := atoi(t[3])
						b.ospf6If(b.iface).Priority = &v
						return nil
					})),
				kw("hello-interval", "Time between HELLO packets",
					param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf6If(b.iface).HelloInterval = atoi(t[3]); return nil })),
				kw("mtu-ignore", "Disable MTU mismatch detection").set(func(b *iosB, _ []string) error { b.ospf6If(b.iface).MTUIgnore = true; return nil }),
				kw("dead-interval", "Interval after which a neighbor is declared dead",
					param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf6If(b.iface).DeadInterval = atoi(t[3]); return nil })),
				kw("authentication", "Authentication trailer (RFC 7166)",
					kw("key-id", "Security association id",
						param("<1-65535>", "Key id",
							kw("hash-algo", "Cryptographic algorithm",
								param("hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512", "Algorithm",
									kw("key", "Authentication key",
										param("WORD", "Key string").set(func(b *iosB, t []string) error {
											b.ospf6If(b.iface).Auth = &OSPF6Auth{Algorithm: t[6], KeyID: atoi(t[4]), Key: t[8]}
											return nil
										}))))))),
				kw("network", "Network type",
					kw("point-to-point", "Specify OSPF point-to-point network").set(func(b *iosB, _ []string) error {
						b.ospf6If(b.iface).Network = "point-to-point"
						return nil
					}),
					kw("broadcast", "Specify OSPF broadcast multi-access network").set(func(b *iosB, _ []string) error {
						b.ospf6If(b.iface).Network = "broadcast"
						return nil
					}),
				),
			),
			kw("dhcp", "IPv6 DHCP interface subcommands",
				kw("client", "Act as an IPv6 DHCP client",
					kw("pd", "Request prefix delegation",
						kw("hint", "Requested prefix length",
							param("X:X::X/M", "Prefix hint, e.g. ::/56").set(pd))).
						set(pd))),
			kw("nd", "IPv6 Neighbor Discovery",
				kw("ra", "Router advertisement control",
					kw("interval", "Maximum RA interval",
						param("<4-1800>", "Seconds").set(raSet(func(r *RAIfaceConf, t []string) { r.Interval = atoi(t[4]) }))),
					kw("lifetime", "Router lifetime",
						param("<0-9000>", "Seconds").set(raSet(func(r *RAIfaceConf, t []string) { r.Lifetime = atoi(t[4]) }))),
					kw("mtu", "Advertised link MTU",
						param("<1280-65535>", "Bytes").set(raSet(func(r *RAIfaceConf, t []string) { r.MTU = atoi(t[4]) }))),
					kw("dns", "Recursive DNS servers (RDNSS)",
						kw("server", "DNS server address",
							param("X:X::X", "IPv6 address").set(raSet(func(r *RAIfaceConf, t []string) {
								r.RDNSS = appendUnique(r.RDNSS, t[5])
							})).many())),
					kw("no-default-route", "Advertise router lifetime 0 (not a default router)").set(raSet(func(r *RAIfaceConf, _ []string) { r.NoDefault = true })),
					kw("nat64-prefix", "Advertise a NAT64 prefix (PREF64, RFC 8781)",
						param("X:X::X/M", "NAT64 prefix of length 32, 40, 48, 56, 64 or 96").set(func(b *iosB, t []string) error {
							p, err := parsePREF64(t[4])
							if err != nil {
								return err
							}
							return raSet(func(r *RAIfaceConf, _ []string) { r.NAT64Prefix = p.String() })(b, t)
						})),
				).set(raSet(func(*RAIfaceConf, []string) {})).many(), // beside its parameters
				kw("prefix", "Advertise an on-link SLAAC prefix",
					param("X:X::X/M", "IPv6 prefix").set(raSet(func(r *RAIfaceConf, t []string) {
						r.Prefixes = appendUnique(r.Prefixes, netip.MustParsePrefix(t[3]).Masked().String())
					})).many()),
				kw("managed-config-flag", "Hosts should use DHCP for address config").set(raSet(func(r *RAIfaceConf, _ []string) { r.Managed = true })),
				kw("other-config-flag", "Hosts should use DHCP for non-address config").set(raSet(func(r *RAIfaceConf, _ []string) { r.Other = true })),
			),
		),
	)

	// ---- router bgp
	aggregate := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[1])
		if err != nil {
			return err
		}
		ag := AggregateConfig{Prefix: p.Masked().String()}
		for _, w := range t[2:] {
			switch w {
			case "summary-only":
				ag.SummaryOnly = true
			case "as-set":
				ag.ASSet = true
			}
		}
		for i := range b.c.BGP.Aggregates {
			if b.c.BGP.Aggregates[i].Prefix == ag.Prefix {
				b.c.BGP.Aggregates[i] = ag
				return nil
			}
		}
		b.c.BGP.Aggregates = append(b.c.BGP.Aggregates, ag)
		return nil
	}
	aggOpts := func(f func(*iosB, []string) error) []*cliNode {
		var so, as *cliNode
		so = kw("summary-only", "Filter more specific routes from updates").set(f)
		as = kw("as-set", "Generate AS set path information").set(f)
		so.children = append(so.children, kw("as-set", "Generate AS set path information").set(f))
		as.children = append(as.children, kw("summary-only", "Filter more specific routes from updates").set(f))
		return []*cliNode{so, as}
	}
	listenRange := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[3])
		if err != nil {
			return err
		}
		b.c.BGP.ListenRanges = append(b.c.BGP.ListenRanges, ListenRange{Prefix: p.Masked().String(), PeerGroup: t[5]})
		return nil
	}
	network := func(b *iosB, t []string) error {
		var p netip.Prefix
		if len(t) == 4 {
			bits, err := maskToBits(t[3])
			if err != nil {
				return err
			}
			p = netip.PrefixFrom(netip.MustParseAddr(t[1]), bits)
		} else if strings.Contains(t[1], "/") {
			p = netip.MustParsePrefix(t[1])
		} else {
			p = netip.PrefixFrom(netip.MustParseAddr(t[1]), 32) // classful default: host
		}
		if fam := b.bgpAF; strings.HasSuffix(fam, "-multicast") {
			if (fam == "ipv6-multicast") != p.Addr().Is6() {
				return fmt.Errorf("network %s does not belong to address family %s", p, fam)
			}
			b.c.BGP.MulticastNetworks = appendUnique(b.c.BGP.MulticastNetworks, p.Masked().String())
			return nil
		}
		if fam := b.bgpAF; (fam == "ipv6") != p.Addr().Is6() && fam != "" {
			return fmt.Errorf("network %s does not belong to address family %s", p, fam)
		}
		b.c.BGP.Networks = appendUnique(b.c.BGP.Networks, p.Masked().String())
		return nil
	}
	networkNodes := func() []*cliNode {
		return []*cliNode{kw("network", "Specify a network to announce via BGP",
			param("A.B.C.D", "Network number",
				kw("mask", "Network mask", param("A.B.C.D", "Network mask").set(network).many()),
			).set(network).many(),
			param("A.B.C.D/M", "IPv4 prefix").set(network).many(),
			param("X:X::X/M", "IPv6 prefix").set(network).many(),
		)}
	}
	redist := func() []*cliNode {
		return []*cliNode{kw("redistribute", "Redistribute information from another routing protocol",
			redistNodes("bgp", func(b *iosB, p string) { b.c.BGP.Redistribute = appendUnique(b.c.BGP.Redistribute, p) })...)}
	}
	nb := func(f func(n *NeighborConfig, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.neighbor(t[1]), t) }
	}
	bfdNeighbor := func() *cliNode {
		apply := nb(func(n *NeighborConfig, t []string) error {
			n.BFD = true
			for i := 3; i < len(t); i++ {
				switch t[i] {
				case "single-hop", "multi-hop":
					n.BFDMode = t[i]
				case "strict-mode":
					n.BFDStrict = true
				case "profile":
					n.BFDProfile = t[i+1]
					return nil
				}
			}
			return nil
		})
		profile := func() *cliNode { return kw("profile", "BFD profile", param("WORD", "Profile name").set(apply)) }
		strict := func() *cliNode {
			return kw("strict-mode", "Require BFD Up before BGP establishment", profile()).set(apply)
		}
		return kw("bfd", "Detect failure with BFD", profile(), strict(), kw("single-hop", "Direct BFD", strict(), profile()).set(apply), kw("multi-hop", "Multihop BFD", strict(), profile()).set(apply)).set(apply)
	}
	neighborCmds := func() []*cliNode {
		return []*cliNode{
			kw("remote-as", "Specify a BGP neighbor",
				param("<1-4294967295>", "AS of remote neighbor").set(nb(func(n *NeighborConfig, t []string) error {
					v, _ := strconv.ParseUint(t[3], 10, 32)
					n.RemoteAS, n.RemoteASType = uint32(v), ""
					return nil
				})),
				kw("external", "Any AS other than ours, learned from the OPEN").set(nb(func(n *NeighborConfig, _ []string) error {
					n.RemoteAS, n.RemoteASType = 0, "external"
					return nil
				})),
				kw("internal", "Our own AS").set(nb(func(n *NeighborConfig, _ []string) error {
					n.RemoteAS, n.RemoteASType = 0, "internal"
					return nil
				}))),
			localRoleGrammar(nb), // bgp_role.go
			kw("route-server", "The neighbor is a transparent route server: skip the first-AS check").set(nb(func(n *NeighborConfig, _ []string) error {
				n.RouteServer = true
				return nil
			})),
			kw("route-server-client", "Act as a route server toward this neighbor (RFC 7947)").set(nb(func(n *NeighborConfig, _ []string) error {
				n.RouteServerClient = true
				return nil
			})),
			kw("description", "Neighbor specific description",
				param("LINE", "Up to 80 characters describing this neighbor").set(nb(func(n *NeighborConfig, t []string) error {
					n.Description = t[3]
					return nil
				}))),
			kw("port", "Neighbor's BGP port",
				param("<1-65535>", "TCP port").set(nb(func(n *NeighborConfig, t []string) error { n.Port = atoi(t[3]); return nil }))),
			kw("transport", "Transport options",
				kw("overlay", "Use the WireGuard control tunnel").set(nb(func(n *NeighborConfig, _ []string) error { n.WGOverlay = true; return nil })),
				kw("connection-mode", "Specify passive or active connection",
					kw("passive", "Don't initiate connections").set(nb(func(n *NeighborConfig, _ []string) error { n.Passive = true; return nil })))),
			kw("update-source", "Source address of BGP sessions",
				interfaceNameParam("Interface whose address is used").set(nb(func(n *NeighborConfig, t []string) error { n.LocalAddress = t[3]; return nil })),
				param("A.B.C.D", "Local address").set(nb(func(n *NeighborConfig, t []string) error { n.LocalAddress = t[3]; return nil })),
				param("X:X::X", "Local address").set(nb(func(n *NeighborConfig, t []string) error { n.LocalAddress = t[3]; return nil }))),
			kw("next-hop-self", "Disable the next hop calculation for this neighbor").set(nb(func(n *NeighborConfig, _ []string) error {
				n.NextHopSelf, n.NextHopSelfAll = true, false
				return nil
			})).with(
				kw("all", "Enable next-hop-self for both eBGP and iBGP received paths").set(nb(nextHopSelfAll)),
				kw("force", "Set the next hop to self for reflected routes too (same as all)").set(nb(nextHopSelfAll))),
			kw("maximum-prefix", "Maximum number of prefixes accepted from this peer",
				param("<1-4294967295>", "Maximum number of prefixes").set(nb(func(n *NeighborConfig, t []string) error { n.MaxPrefix = atoi(t[3]); return nil })).
					with(kw("warning-only", "Only give a warning message when the limit is exceeded").set(nb(func(n *NeighborConfig, t []string) error {
						n.MaxPrefix, n.MaxPrefixWarnOnly = atoi(t[3]), true
						return nil
					})),
						kw("restart", "Restart bgp connection after limit is exceeded",
							param("<1-65535>", "Restart interval in minutes").set(nb(func(n *NeighborConfig, t []string) error {
								n.MaxPrefix, n.MaxPrefixRestart = atoi(t[3]), atoi(t[5])
								return nil
							}))))),
			kw("allowas-in", "Accept as-path with my AS present in it",
				param("<1-10>", "Number of occurrences of AS number").set(nb(func(n *NeighborConfig, t []string) error { n.AllowASIn = atoi(t[3]); return nil }))).
				set(nb(func(n *NeighborConfig, _ []string) error { n.AllowASIn = 3; return nil })),
			kw("as-override", "Override matching AS-number while sending update").set(nb(func(n *NeighborConfig, _ []string) error { n.ASOverride = true; return nil })),
			kw("remove-private-as", "Remove private ASNs in outbound updates",
				kw("all", "Remove all private ASNs",
					kw("replace-as", "Replace with our ASN").set(nb(func(n *NeighborConfig, _ []string) error { n.RemovePrivateAS = "replace"; return nil }))).
					set(nb(func(n *NeighborConfig, _ []string) error { n.RemovePrivateAS = "all"; return nil }))).
				set(nb(func(n *NeighborConfig, _ []string) error { n.RemovePrivateAS = "all"; return nil })),
			kw("local-as", "Specify a local-as number",
				param("<1-4294967295>", "AS number used as local AS").set(nb(func(n *NeighborConfig, t []string) error {
					n.LocalAS = asnArg(t[3])
					return nil
				})).with(kw("no-prepend", "Do not prepend local-as to updates from ebgp peers",
					kw("replace-as", "Replace the real AS with the local-as in updates to this neighbor").set(nb(func(n *NeighborConfig, t []string) error {
						n.LocalAS, n.LocalASNoPrepend, n.LocalASReplace = asnArg(t[3]), true, true
						return nil
					}))).set(nb(func(n *NeighborConfig, t []string) error {
					n.LocalAS, n.LocalASNoPrepend = asnArg(t[3]), true
					return nil
				})))),
			kw("ebgp-multihop", "Allow EBGP neighbors not on directly connected networks",
				param("<1-255>", "maximum hop count").set(nb(func(n *NeighborConfig, t []string) error { n.EBGPMultihop = atoi(t[3]); return nil }))).
				set(nb(func(n *NeighborConfig, _ []string) error { n.EBGPMultihop = 255; return nil })),
			kw("ttl-security", "BGP ttl security check",
				kw("hops", "Maximum number of hops", param("<1-254>", "Hop count").set(nb(func(n *NeighborConfig, t []string) error { n.TTLSecurity = atoi(t[4]); return nil })))),
			kw("tcp-ao", "Authenticate the session with TCP-AO",
				param("WORD", "hmac-sha-1-96 or aes-128-cmac-96",
					param("<0-255>", "Send key ID", param("<0-255>", "Receive key ID", param("WORD", "Master key").set(nb(func(n *NeighborConfig, t []string) error {
						send, e := strconv.ParseUint(t[4], 10, 8)
						if e != nil {
							return e
						}
						recv, e := strconv.ParseUint(t[5], 10, 8)
						if e != nil {
							return e
						}
						n.TCPAO = &TCPAOConfig{Algorithm: t[3], SendID: uint8(send), ReceiveID: uint8(recv), Key: t[6]}
						return nil
					})))))),
			kw("flowspec-accept", "Trust discard rules within destination", param("WORD", "Destination prefix").set(nb(func(n *NeighborConfig, t []string) error { n.FlowAccept = appendUnique(n.FlowAccept, t[3]); return nil })).many()),
			bfdNeighbor(),
			kw("fall-over", "Session failover on peer failure", bfdNeighbor()),
			kw("graceful-restart-disable", "Disable the graceful restart capability toward this neighbor").set(nb(func(n *NeighborConfig, _ []string) error { n.GracefulRestartDisable = true; return nil })),
			kw("capability", "Advertise capability to the peer",
				kw("extended-nexthop", "IPv4 routes with IPv6 next hops (RFC 8950)").set(nb(func(n *NeighborConfig, _ []string) error {
					n.ExtendedNextHop = true
					return nil
				}))),
			kw("disable-connected-check", "One-hop away EBGP peer using loopback address").set(nb(func(n *NeighborConfig, _ []string) error { n.DisableConnectedCheck = true; return nil })),
			kw("password", "Set a password",
				param("WORD", "The password").set(nb(func(n *NeighborConfig, t []string) error { n.Password = t[3]; return nil }))),
			kw("timers", "BGP per neighbor timers",
				param("<0-65535>", "Keepalive interval",
					param("<0-65535>", "Holdtime").set(nb(func(n *NeighborConfig, t []string) error {
						n.Keepalive, n.HoldTime = atoi(t[3]), atoi(t[4])
						return nil
					})))),
			kw("shutdown", "Administratively shut down this neighbor",
				kw("message", "Tell the neighbor why (RFC 8203)", param("LINE", "Shutdown communication, up to 255 bytes").set(nb(func(n *NeighborConfig, t []string) error {
					n.Shutdown, n.ShutdownMessage = true, t[4]
					return nil
				})))).set(nb(func(n *NeighborConfig, _ []string) error { n.Shutdown, n.ShutdownMessage = true, ""; return nil })),
			kw("addpath-tx-all-paths", "Advertise all paths to the neighbor (ADD-PATH, RFC 7911)").set(nb(func(n *NeighborConfig, _ []string) error {
				if n.AddPath == "rx" || n.AddPath == "both" {
					n.AddPath = "both"
				} else {
					n.AddPath = "tx-all"
				}
				return nil
			})),
			kw("addpath-tx-bestpath-per-as", "Advertise the best path of each neighboring AS (ADD-PATH)").set(nb(func(n *NeighborConfig, _ []string) error {
				n.AddPath = "tx-best-per-as"
				return nil
			})),
			kw("addpath-rx", "Receive multiple paths per prefix from the neighbor (ADD-PATH)").set(nb(func(n *NeighborConfig, _ []string) error {
				switch n.AddPath {
				case "tx-all":
					n.AddPath = "both"
				case "":
					n.AddPath = "rx"
				}
				n.AddPathRX = true
				return nil
			})),
			kw("addpath-limit", "Maximum paths advertised per prefix with ADD-PATH",
				param("<1-1000>", "Paths").set(nb(func(n *NeighborConfig, t []string) error { n.AddPathLimit = atoi(t[3]); return nil }))),
			kw("next-hop-unchanged", "Do not modify the next hop of advertised routes").set(nb(func(n *NeighborConfig, _ []string) error { n.NextHopUnchanged = true; return nil })),
			kw("default-originate", "Originate default route to this neighbor",
				kw("route-map", "Route-map to specify criteria to originate default",
					param("WORD", "route-map name").set(nb(func(n *NeighborConfig, t []string) error {
						n.DefaultOriginate, n.DefaultOriginateMap = true, t[4]
						return nil
					})))).
				set(nb(func(n *NeighborConfig, _ []string) error { n.DefaultOriginate = true; return nil })),
			kw("advertise-map", "Advertise only routes that match the route-map, depending on a condition",
				param("WORD", "Route-map of the routes to advertise",
					kw("exist-map", "Advertise while the condition route-map matches a route in the BGP table",
						param("WORD", "Condition route-map").set(nb(func(n *NeighborConfig, t []string) error {
							n.AdvertiseMap, n.ConditionType, n.ConditionMap = t[3], "exist", t[5]
							return nil
						}))),
					kw("non-exist-map", "Advertise while the condition route-map matches no route in the BGP table",
						param("WORD", "Condition route-map").set(nb(func(n *NeighborConfig, t []string) error {
							n.AdvertiseMap, n.ConditionType, n.ConditionMap = t[3], "non-exist", t[5]
							return nil
						}))))),
			kw("peer-group", "Member of the peer-group",
				param("WORD", "Peer-group name").set(nb(func(n *NeighborConfig, t []string) error {
					if _, err := netip.ParseAddr(t[1]); err != nil && !n.Interface {
						return fmt.Errorf("a peer group cannot join another (for an unnumbered neighbor: \"neighbor %s interface\" first)", t[1])
					}
					n.PeerGroup = t[3]
					return nil
				}))).set(func(b *iosB, t []string) error {
				if _, err := netip.ParseAddr(t[1]); err == nil {
					return fmt.Errorf("%s is an address: use \"neighbor %s peer-group NAME\"", t[1], t[1])
				}
				if n := b.neighbor(t[1]); n.Interface {
					return fmt.Errorf("%s is an interface neighbor: use \"neighbor %s peer-group NAME\"", t[1], t[1])
				}
				return nil
			}),
			kw("route-reflector-client", "Configure a neighbor as Route Reflector client").set(nb(func(n *NeighborConfig, _ []string) error {
				n.RRClient = true
				return nil
			})),
			kw("next-hop-ipv6", "IPv6 next hop to advertise over an IPv4 session",
				param("X:X::X", "IPv6 address").set(nb(func(n *NeighborConfig, t []string) error { n.NextHopIPv6 = t[3]; return nil }))),
		}
	}
	activate := func(b *iosB, t []string) error {
		no := t[0] == "no"
		if no {
			t = t[1:]
		}
		fam := b.bgpAF
		if fam == "" {
			fam = "ipv4"
		}
		if no {
			// an explicit deactivation: it overrides the peer group and the IPv4 default
			n := b.neighbor(t[1])
			n.Families, n.InheritedFamilies = withoutFamily(n.Families, fam), withoutFamily(n.InheritedFamilies, fam)
			n.Deactivated = appendUnique(n.Deactivated, fam)
			return nil
		}
		n := b.neighbor(t[1])
		n.Deactivated, n.InheritedFamilies = withoutFamily(n.Deactivated, fam), withoutFamily(n.InheritedFamilies, fam)
		n.Families = appendUnique(n.Families, fam)
		return nil
	}
	af := func(fam string) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error { b.bgpAF = fam; return nil }
	}
	afVRF := func(fam string) *cliNode {
		return kw("vrf", "Specify parameters for a VPN Routing/Forwarding instance",
			param("WORD", "VPN Routing/Forwarding instance name").enter(modeBGPVRF).set(func(b *iosB, t []string) error {
				b.bgpAF, b.bgpVRF = fam, t[3]
				return nil
			}))
	}
	g[modeBGP] = kw("", "",
		kw("bgp", "BGP specific commands",
			kw("listen", "Address and port to accept sessions on",
				kw("range", "Accept sessions from a prefix",
					param("A.B.C.D/M", "IPv4 prefix",
						kw("peer-group", "Member of the peer-group", param("WORD", "Peer-group name").set(listenRange))).many(),
					param("X:X::X/M", "IPv6 prefix",
						kw("peer-group", "Member of the peer-group", param("WORD", "Peer-group name").set(listenRange))).many()),
				kw("limit", "Maximum number of dynamic neighbors",
					param("<1-5000>", "Limit").set(func(b *iosB, t []string) error { b.listenLim = atoi(t[3]); return nil })),
				param("WORD", "[address]:port").set(func(b *iosB, t []string) error { b.c.BGP.Listen = t[2]; return nil })),
			kw("connect-retry", "Seconds between connection attempts",
				param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.c.BGP.ConnectRetry = atoi(t[2]); return nil })),
			kw("router-id", "Override configured router identifier",
				param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.c.RouterID = t[2]; return nil })),
			kw("flowspec", "Distributed traffic filtering",
				kw("interface", "Enforce on ingress", interfaceParam("Linux interface").set(func(b *iosB, t []string) error { b.c.BGP.FlowInterface = linuxName(t[3]); return nil })),
				kw("discard", "Originate discard rule", param("WORD", "Prefix[,protocol,dport]").set(func(b *iosB, t []string) error { b.c.BGP.FlowRules = appendUnique(b.c.BGP.FlowRules, t[3]); return nil }))),
			kw("bmp", "BGP Monitoring Protocol", kw("collector", "BMP v3 collector", param("WORD", "IP:port").set(func(b *iosB, t []string) error { b.c.BGP.BMPCollector = t[3]; return nil }))),
			kw("ebgp-requires-policy", "Require explicit import and export policies").set(func(b *iosB, _ []string) error { b.c.BGP.RequirePolicy = true; return nil }),
			kw("rpki", "Origin and path validation", kw("cache", "RTR validator", param("WORD", "IP:port").set(func(b *iosB, t []string) error { b.c.BGP.RPKICache = t[3]; return nil })),
				rpkiServerGrammar(), // bgp_rpki_multi.go
				aspaGrammar(),       // aspa.go
				kw("reject-invalid", "Reject invalid origins").set(func(b *iosB, _ []string) error { b.c.BGP.RejectInvalid = true; return nil })),
			kw("always-compare-med", "Allow comparing MED from different neighbors").set(func(b *iosB, _ []string) error { b.c.BGP.AlwaysCompareMED = true; return nil }),
			kw("dampening", "Enable route-flap dampening",
				param("<1-45>", "Half-life in minutes",
					param("<1-20000>", "Reuse limit",
						param("<1-20000>", "Suppress limit",
							param("<1-255>", "Maximum suppress time in minutes").set(func(b *iosB, t []string) error {
								b.c.BGP.Dampening = &DampeningConfig{HalfLife: atoi(t[2]), Reuse: atoi(t[3]), Suppress: atoi(t[4]), MaxSuppress: atoi(t[5])}
								return nil
							})))).set(func(b *iosB, t []string) error {
					b.c.BGP.Dampening = &DampeningConfig{HalfLife: atoi(t[2])}
					return nil
				})).set(func(b *iosB, _ []string) error { b.c.BGP.Dampening = &DampeningConfig{}; return nil }),
			kw("confederation", "AS confederation parameters",
				kw("identifier", "AS number of the confederation",
					param("<1-4294967295>", "Confederation AS").set(func(b *iosB, t []string) error { b.c.BGP.ConfedID = uint32(atoi(t[3])); return nil })),
				kw("peers", "Peer ASs in the BGP confederation",
					param("<1-4294967295>", "Member AS").set(func(b *iosB, t []string) error {
						if as := uint32(atoi(t[3])); !slices.Contains(b.c.BGP.ConfedPeers, as) {
							b.c.BGP.ConfedPeers = append(b.c.BGP.ConfedPeers, as)
						}
						return nil
					}).many())),
			kw("deterministic-med", "Pick the best-MED path among paths advertised by the neighboring AS").set(func(b *iosB, _ []string) error { b.c.BGP.DeterministicMED = true; return nil }),
			kw("bestpath", "Change the default bestpath selection",
				kw("as-path", "AS-path attribute",
					kw("ignore", "Ignore as-path length in selecting a route").set(func(b *iosB, _ []string) error { b.c.BGP.ASPathIgnore = true; return nil }),
					kw("multipath-relax", "Relax AS-path restriction when choosing multipaths").set(func(b *iosB, _ []string) error { b.c.BGP.ASPathMultipathRelax = true; return nil })),
				kw("compare-routerid", "Compare router-id for identical EBGP paths").set(func(b *iosB, _ []string) error { b.c.BGP.CompareRouterID = true; return nil }),
				kw("med", "MED attribute",
					kw("missing-as-worst", "Treat missing MED as the least preferred one").set(func(b *iosB, _ []string) error { b.c.BGP.MEDMissingAsWorst = true; return nil }))),
			kw("fast-external-fallover", "Reset directly connected eBGP sessions at once when their link goes down (default)").negatable().set(func(b *iosB, t []string) error {
				b.c.BGP.NoFastExternalFallover = t[0] == "no"
				return nil
			}),
			kw("default", "Configure BGP defaults",
				kw("ipv4-unicast", "Activate neighbors in IPv4 unicast by default (\"no\": only where activated)").negatable().set(func(b *iosB, t []string) error {
					on := t[0] != "no"
					b.c.BGP.DefaultIPv4Unicast = &on
					return nil
				}),
				kw("route-target", "Route target options",
					kw("filter", "Drop VPN routes no local VRF imports (\"no\": keep them, for an inter-AS option B ASBR)").negatable().set(func(b *iosB, t []string) error {
						b.c.BGP.NoRTFilter = t[0] == "no"
						return nil
					})),
				kw("local-preference", "local preference (higher=more preferred)",
					param("<0-4294967295>", "Configure default local preference value").set(func(b *iosB, t []string) error {
						b.c.BGP.DefaultLocalPref = uint32(atoi(t[3]))
						return nil
					}))),
			kw("graceful-restart", "Graceful restart capability parameters",
				kw("restart-time", "Set the time to wait to delete stale routes before a BGP open message is received",
					param("<1-4095>", "Delay value (seconds)").set(func(b *iosB, t []string) error {
						b.c.BGP.GracefulRestart, b.c.BGP.RestartTime = true, atoi(t[3])
						return nil
					})),
				kw("stalepath-time", "Set the max time to hold onto restarting peer's stale paths",
					param("<1-4095>", "Delay value (seconds)").set(func(b *iosB, t []string) error {
						b.c.BGP.GracefulRestart, b.c.BGP.StalePathTime = true, atoi(t[3])
						return nil
					})),
				kw("select-defer-time", "Set the time to wait for End-of-RIB from every neighbor after a restart",
					param("<1-3600>", "Delay value (seconds)").set(func(b *iosB, t []string) error {
						b.c.BGP.GracefulRestart, b.c.BGP.SelectDeferTime = true, atoi(t[3])
						return nil
					})),
			).set(func(b *iosB, _ []string) error { b.c.BGP.GracefulRestart = true; return nil }).many(), // its timers stay beside it
			kw("cluster-id", "Configure Route-Reflector Cluster-id",
				param("A.B.C.D", "Route-Reflector Cluster-id").set(func(b *iosB, t []string) error { b.c.BGP.ClusterID = t[2]; return nil })),
		),
		kw("timers", "Adjust routing timers",
			kw("bgp", "BGP timers",
				param("<1-65535>", "Keepalive interval",
					param("<3-65535>", "Holdtime").set(func(b *iosB, t []string) error { b.c.BGP.HoldTime = atoi(t[3]); return nil })))),
		kw("maximum-paths", "Forward packets over multiple paths",
			param("<1-64>", "Number of paths").set(func(b *iosB, t []string) error { b.c.BGP.MaximumPathsEBGP = atoi(t[1]); return nil }),
			kw("ibgp", "iBGP-multipath", param("<1-64>", "Number of paths").set(func(b *iosB, t []string) error { b.c.BGP.MaximumPathsIBGP = atoi(t[2]); return nil }))),
		kw("aggregate-address", "Configure BGP aggregate entries",
			param("A.B.C.D/M", "Aggregate prefix").set(aggregate).many().with(aggOpts(aggregate)...),
			param("X:X::X/M", "Aggregate prefix").set(aggregate).many().with(aggOpts(aggregate)...)),
		kw("neighbor", "Specify a neighbor router", append(addrParam("Neighbor address", nil, neighborCmds()...),
			neighborNameParam(groupOrIface, append(neighborCmds(), interfaceNeighborNode())...))...),
		kw("address-family", "Enter Address Family command mode",
			kw("mdns", "IPv4 and IPv6 multicast DNS").enter(modeMDNS).set(func(*iosB, []string) error { return nil }),
			kw("ipv4", "Address family", kw("unicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv4")),
				kw("flowspec", "Flow Specification").enter(modeBGPAF).set(af("ipv4-flowspec")), kw("multicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv4-multicast")),
				kw("mvpn", "Multicast VPN routes (RFC 6514)").enter(modeBGPAF).set(af("ipv4-mvpn")),
				kw("sr-policy", "Segment routing policies (RFC 9830)").enter(modeBGPAF).set(af("ipv4-sr-policy")), afVRF("ipv4")).enter(modeBGPAF).set(af("ipv4")),
			kw("ipv6", "Address family", kw("unicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv6")),
				kw("flowspec", "Flow Specification").enter(modeBGPAF).set(af("ipv6-flowspec")), kw("multicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv6-multicast")),
				kw("mvpn", "Multicast VPN routes (RFC 6514)").enter(modeBGPAF).set(af("ipv6-mvpn")),
				kw("sr-policy", "Segment routing policies (RFC 9830)").enter(modeBGPAF).set(af("ipv6-sr-policy")), afVRF("ipv6")).enter(modeBGPAF).set(af("ipv6")),
			kw("l2vpn", "Address family", kw("evpn", "Address Family modifier").enter(modeBGPAF).set(af("evpn")),
				kw("vpls", "Virtual Private LAN Service (BGP auto-discovery and signalling)").enter(modeBGPAF).set(af("vpls"))),
			kw("link-state", "Address family", kw("link-state", "Link state of the IGPs (RFC 9552)").enter(modeBGPAF).set(af("link-state"))).enter(modeBGPAF).set(af("link-state")),
			kw("rtfilter", "Route Target membership", kw("unicast", "Address Family modifier").enter(modeBGPAF).set(af("rtfilter"))).enter(modeBGPAF).set(af("rtfilter")),
			kw("vpnv4", "Address family", kw("unicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv4-vpn"))).enter(modeBGPAF).set(af("ipv4-vpn")),
			kw("vpnv6", "Address family", kw("unicast", "Address Family modifier").enter(modeBGPAF).set(af("ipv6-vpn"))).enter(modeBGPAF).set(af("ipv6-vpn")),
		),
	)
	g[modeBGP].children = append(g[modeBGP].children, networkNodes()...)
	g[modeBGP].children = append(g[modeBGP].children, redist()...)
	afNeighbor := []*cliNode{
		kw("activate", "Enable the Address Family for this Neighbor (\"no\": deactivate it)").negatable().set(activate).many(),
	}
	meshAF := append([]*cliNode{
		kw("tunnel-encapsulation", "Tunnel attribute", kw("wireguard", "Mesh discovery", kw("send", "Send sites", kw("receive", "Receive sites").set(func(b *iosB, t []string) error {
			n := b.neighbor(t[1])
			n.WGDiscovery = appendUnique(n.WGDiscovery, b.bgpAF)
			return nil
		}).many()))),
		kw("next-hop", "VPN resolution", kw("wireguard-overlay", "Resolve via signed sites").set(func(b *iosB, t []string) error {
			n := b.neighbor(t[1])
			n.WGVPN = appendUnique(n.WGVPN, b.bgpAF)
			return nil
		}).many()),
	}, afNeighbor...)
	// default-originate inside an address family applies to that family only.
	originate := func(b *iosB, t []string, routeMap string) error {
		fam := b.bgpAF
		if fam == "rtfilter" && routeMap == "" {
			b.neighbor(t[1]).RTCDefault = true
			return activate(b, t)
		}
		if fam != "ipv4" && fam != "ipv6" {
			return fmt.Errorf("default-originate applies to IPv4 and IPv6 unicast")
		}
		n := b.neighbor(t[1])
		if routeMap != "" && n.DefaultOriginateMap != "" && n.DefaultOriginateMap != routeMap {
			return fmt.Errorf("one default-originate route-map per neighbor: %s is already set", n.DefaultOriginateMap)
		}
		n.DefaultOriginate = true
		n.DefaultOriginateFamilies = appendUnique(n.DefaultOriginateFamilies, fam)
		if routeMap != "" {
			n.DefaultOriginateMap = routeMap
		}
		return nil
	}
	sendLabel := func(b *iosB, t []string) error {
		if b.bgpAF != "ipv4" && b.bgpAF != "ipv6" {
			return fmt.Errorf("send-label applies to IPv4 and IPv6 unicast")
		}
		n := b.neighbor(t[1])
		if n.SendLabel == nil {
			n.SendLabel = map[string]string{}
		}
		mode := "implicit-null"
		if len(t) > 3 {
			mode = "explicit-null"
		}
		n.SendLabel[b.bgpAF] = mode
		return activate(b, t)
	}
	// IOS sets these per address family; here they apply to the neighbor in every
	// family (and are written under router bgp). route-map, prefix-list and
	// filter-list are per family: addBGPPolicyGrammar adds them (bgp_afpolicy.go).
	for _, ch := range neighborCmds() {
		switch ch.word {
		case "next-hop-self", "next-hop-unchanged", "route-reflector-client", "allowas-in", "as-override":
			meshAF = append(meshAF, ch)
		}
	}
	meshAF = append(meshAF, kw("send-label", "Exchange labeled unicast routes", kw("explicit-null", "Advertise explicit null instead of implicit null").set(sendLabel)).set(sendLabel))
	meshAF = append(meshAF, kw("default-originate", "Originate default route to this neighbor",
		kw("route-map", "Route-map to specify criteria to originate default",
			param("WORD", "route-map name").set(func(b *iosB, t []string) error { return originate(b, t, t[4]) }))).
		set(func(b *iosB, t []string) error { return originate(b, t, "") }))
	mdnsActivate := func(b *iosB, t []string) error {
		b.neighbor(t[1]).MDNS = true
		return nil
	}
	mdnsAF := []*cliNode{
		kw("activate", "Carry multicast DNS on this session").set(mdnsActivate).many(),
		kw("service-list", "Limit the services on this session",
			param("WORD", "Service list name",
				kw("in", "Records accepted from this neighbor").set(func(b *iosB, t []string) error {
					n := b.neighbor(t[1])
					n.MDNSIn = appendUnique(n.MDNSIn, t[3])
					return nil
				}).many(),
				kw("out", "Records sent to this neighbor").set(func(b *iosB, t []string) error {
					n := b.neighbor(t[1])
					n.MDNSOut = appendUnique(n.MDNSOut, t[3])
					return nil
				}).many())),
	}
	g[modeMDNS] = kw("", "", kw("neighbor", "Specify a neighbor router",
		append(addrParam("Neighbor address", nil, mdnsAF...),
			kw("all", "Every BGP session, including VRF and mesh sessions",
				kw("activate", "Carry multicast DNS on every session").set(func(b *iosB, _ []string) error {
					b.c.BGP.MDNSAll = true
					return nil
				}).many()),
			neighborNameParam(groupOrIface, mdnsAF...))...))
	g[modeBGPAF] = kw("", "", kw("neighbor", "Specify a neighbor router", append(addrParam("Neighbor address", nil, meshAF...), neighborNameParam(groupOrIface, meshAF...))...))
	g[modeBGPAF].children = append(g[modeBGPAF].children, networkNodes()...)
	g[modeBGPAF].children = append(g[modeBGPAF].children, redist()...)
	g[modeBGPVRF] = kw("", "",
		kw("neighbor", "Specify a neighbor router", append(addrParam("Neighbor address", nil, append(neighborCmds(), afNeighbor...)...),
			neighborNameParam(groupOrIface, append(append(neighborCmds(), afNeighbor...), interfaceNeighborNode())...))...),
		kw("redistribute", "Redistribute information from another routing protocol",
			kw("connected", "Connected routes").set(func(b *iosB, _ []string) error {
				b.c.BGP.Redistribute = appendUnique(b.c.BGP.Redistribute, "connected")
				return nil
			}).many(),
			kw("static", "Static routes").set(func(b *iosB, _ []string) error {
				b.c.BGP.Redistribute = appendUnique(b.c.BGP.Redistribute, "static")
				return nil
			}).many(),
			vrfRedistIGP("ospf", "OSPF routes of the VRF's instance"), // igp_vrf.go
			vrfRedistIGP("ospf6", "OSPFv3 routes of the VRF's instance"),
			vrfRedistIGP("isis", "IS-IS routes of the VRF's instance"),
			vrfRedistIGP("rip", "RIP routes of the VRF's instance"),
			vrfRedistIGP("ripng", "RIPng routes of the VRF's instance"),
			vrfRedistIGP("eigrp", "EIGRP routes of the VRF's instance"),
			vrfRedistIGP("eigrp6", "EIGRP for IPv6 routes of the VRF's instance"),
			vrfRedistIGP("babel", "Babel routes of the VRF's instance")))
	g[modeBGPVRF].children = append(g[modeBGPVRF].children, networkNodes()...)

	// ---- vrf definition
	vrfSet := func(f func(v *VRFConfig, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.curVRF(), t) }
	}
	rtNode := func(dir string) *cliNode {
		return kw(dir, map[string]string{"both": "Both import and export Target-VPN community",
			"import": "Import Target-VPN community", "export": "Export Target-VPN community"}[dir],
			param("ASN:NN", "Target VPN Extended Community (ASN:NN or A.B.C.D:NN)").set(vrfSet(func(v *VRFConfig, t []string) error {
				if _, err := parseRouteTarget(t[2]); err != nil {
					return err
				}
				switch dir {
				case "both":
					v.RouteTargets = appendUnique(v.RouteTargets, t[2])
				case "import":
					v.ImportRT = appendUnique(v.ImportRT, t[2])
				default:
					v.ExportRT = appendUnique(v.ExportRT, t[2])
				}
				return nil
			})).many())
	}
	g[modeVRF] = kw("", "",
		kw("rd", "Specify Route Distinguisher",
			param("RD", "VPN Route Distinguisher (ASN:NN or A.B.C.D:NN)").set(vrfSet(func(v *VRFConfig, t []string) error {
				if _, err := parseRD(t[1]); err != nil {
					return err
				}
				v.RD = t[1]
				return nil
			}))),
		kw("route-target", "Specify Target VPN Extended Communities", rtNode("both"), rtNode("import"), rtNode("export")),
		kw("vni", "EVPN L3VNI (type-5 routes, symmetric IRB)",
			param("<1-16777215>", "VXLAN network identifier").set(vrfSet(func(v *VRFConfig, t []string) error {
				v.VNI = uint32(atoi(t[1]))
				return nil
			}))),
		kw("evpn", "EVPN of this VRF",
			kw("host-routes", "Install the host routes of other VTEPs, also without an interface in their VNI").set(vrfSet(func(v *VRFConfig, _ []string) error {
				v.HostRoutes = true
				return nil
			}))),
		kw("table", "Kernel routing table",
			param("<1-4294967295>", "Table ID").set(vrfSet(func(v *VRFConfig, t []string) error {
				n, err := strconv.ParseUint(t[1], 10, 32)
				v.Table = uint32(n)
				return err
			}))),
		kw("mpls", "MPLS parameters",
			kw("label", "VPN label (per-VRF)",
				param("<16-1048575>", "Label value").set(vrfSet(func(v *VRFConfig, t []string) error {
					v.Label = uint32(atoi(t[2]))
					return nil
				})))),
		kw("import", "VRF import",
			kw("map", "Route-map based VRF import",
				param("WORD", "Route-map name").set(vrfSet(func(v *VRFConfig, t []string) error { v.ImportMap = t[2]; return nil })))),
		kw("export", "VRF export",
			kw("map", "Route-map based VRF export",
				param("WORD", "Route-map name").set(vrfSet(func(v *VRFConfig, t []string) error { v.ExportMap = t[2]; return nil }))),
			kw("static", "Leak static routes to the VRFs that import this one, also when BGP does not have them").
				set(vrfSet(func(v *VRFConfig, t []string) error { on := t[0] != "no"; v.ExportStatic = &on; return nil })).negatable()),
		kw("snmp", "SNMP parameters of this VRF",
			kw("context", "SNMP context that shows this VRF",
				param("WORD", "Context name").set(vrfSet(func(v *VRFConfig, t []string) error { v.SNMPContext = t[2]; return nil })))),
	)
	addFabricVNIGrammar(g) // evpn_fabricvni.go

	// ---- router ospf
	areaID := func(next ...*cliNode) []*cliNode {
		return []*cliNode{
			param("A.B.C.D", "OSPF area ID in IP address format", next...),
			param("<0-4294967295>", "OSPF area ID as a decimal value", next...),
		}
	}
	areaConf := func(b *iosB, id string) *OSPFAreaConf {
		if v, err := strconv.ParseUint(id, 10, 32); err == nil {
			id = u32ToAddr(uint32(v)).String()
		}
		o := b.ospf()
		for i := range o.Areas {
			if o.Areas[i].ID == id {
				return &o.Areas[i]
			}
		}
		o.Areas = append(o.Areas, OSPFAreaConf{ID: id})
		return &o.Areas[len(o.Areas)-1]
	}
	g[modeOSPF] = kw("", "",
		kw("area", "OSPF area parameters", areaID(
			kw("stub", "Configure OSPF area as stub",
				kw("no-summary", "Do not send summary LSA into stub area").set(func(b *iosB, t []string) error {
					a := areaConf(b, t[1])
					a.Type, a.NoSummary = "stub", true
					return nil
				})).set(func(b *iosB, t []string) error { areaConf(b, t[1]).Type = "stub"; return nil }),
			kw("default-cost", "Set the summary default-cost of a NSSA/stub area",
				param("<0-16777215>", "Stub's advertised default summary cost").set(func(b *iosB, t []string) error {
					areaConf(b, t[1]).DefaultCost = atoi(t[3])
					return nil
				})),
		)...),
		kw("passive-interface", "Suppress routing updates on an interface",
			interfaceParam("Interface name or address").set(func(b *iosB, t []string) error { b.ospfIf(t[1]).Passive = true; return nil }).many()),
		kw("redistribute", "Redistribute information from another routing protocol",
			redistNodes("ospf", func(b *iosB, p string) { b.ospf().Redistribute = appendUnique(b.ospf().Redistribute, p) })...),
		kw("graceful-restart", "Graceful restart (RFC 3623)",
			kw("helper", "Help neighbors that restart",
				kw("disable", "Do not help restarting neighbors").set(func(b *iosB, _ []string) error { b.ospf().GRHelperDisable = true; return nil }))),
		kw("hello-interval", "Seconds between hello packets",
			param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf().HelloInterval = atoi(t[1]); return nil })),
		kw("dead-interval", "Seconds before a silent neighbor is declared dead",
			param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf().DeadInterval = atoi(t[1]); return nil })),
		kw("router-id", "Router ID for all routing protocols (in a vrf: of this instance)",
			param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.setIGPRouterID(false, t[1]); return nil })),
	)

	// ---- ipv6 router ospf
	area6 := func(b *iosB, id string) *OSPF6AreaConf {
		if v, err := strconv.ParseUint(id, 10, 32); err == nil {
			id = u32ToAddr(uint32(v)).String()
		}
		o := b.ospf6()
		for i := range o.Areas {
			if o.Areas[i].ID == id {
				return &o.Areas[i]
			}
		}
		o.Areas = append(o.Areas, OSPF6AreaConf{ID: id})
		return &o.Areas[len(o.Areas)-1]
	}
	range6 := func(b *iosB, t []string, notAdv bool, cost int) error {
		p, err := netip.ParsePrefix(t[3])
		if err != nil || !p.Addr().Is6() {
			return fmt.Errorf("bad IPv6 prefix %q", t[3])
		}
		a := area6(b, t[1])
		for i := range a.Ranges {
			if a.Ranges[i].Prefix == p.Masked().String() {
				a.Ranges[i].NotAdvertise, a.Ranges[i].Cost = notAdv, cost
				return nil
			}
		}
		a.Ranges = append(a.Ranges, OSPFRange{Prefix: p.Masked().String(), NotAdvertise: notAdv, Cost: cost})
		return nil
	}
	g[modeOSPF6] = kw("", "",
		kw("area", "OSPF area parameters", areaID(
			kw("stub", "Configure OSPF area as stub",
				kw("no-summary", "Do not send summary LSA into stub area").set(func(b *iosB, t []string) error {
					a := area6(b, t[1])
					a.Type, a.NoSummary, a.DefaultOriginate = "stub", true, false // an NSSA's option
					return nil
				})).set(func(b *iosB, t []string) error {
				a := area6(b, t[1])
				a.Type, a.DefaultOriginate = "stub", false
				return nil
			}),
			kw("nssa", "Specify a NSSA area",
				kw("no-summary", "Do not send summary LSA into NSSA",
					kw("default-information-originate", "Originate Type 7 default into NSSA area").set(func(b *iosB, t []string) error {
						a := area6(b, t[1])
						a.Type, a.NoSummary, a.DefaultOriginate = "nssa", true, true
						return nil
					})).set(func(b *iosB, t []string) error {
					a := area6(b, t[1])
					a.Type, a.NoSummary = "nssa", true
					return nil
				}),
				kw("default-information-originate", "Originate Type 7 default into NSSA area").set(func(b *iosB, t []string) error {
					a := area6(b, t[1])
					a.Type, a.DefaultOriginate = "nssa", true
					return nil
				})).set(func(b *iosB, t []string) error { area6(b, t[1]).Type = "nssa"; return nil }),
			kw("default-cost", "Set the summary default-route cost for a stub area",
				param("<0-16777215>", "Cost").set(func(b *iosB, t []string) error { area6(b, t[1]).DefaultCost = atoi(t[3]); return nil })),
			kw("range", "Summarize routes matching prefix (border routers only)",
				param("X:X::X/M", "Area range prefix",
					kw("not-advertise", "DoNotAdvertise this range").set(func(b *iosB, t []string) error { return range6(b, t, true, 0) }).many().key(4),
					kw("cost", "User specified metric for this range",
						param("<0-16777215>", "Advertised metric for this range").set(func(b *iosB, t []string) error {
							return range6(b, t, false, atoi(t[5]))
						}).many().key(4))).set(func(b *iosB, t []string) error { return range6(b, t, false, 0) }).many().key(4)),
		)...),
		kw("graceful-restart", "Graceful restart (RFC 5187)",
			kw("helper", "Help neighbors that restart",
				kw("disable", "Do not help restarting neighbors").set(func(b *iosB, _ []string) error { b.ospf6().GRHelperDisable = true; return nil }))),
		kw("passive-interface", "Suppress routing updates on an interface",
			interfaceParam("Interface name").set(func(b *iosB, t []string) error { b.ospf6If(t[1]).Passive = true; return nil }).many()),
		kw("redistribute", "Redistribute information from another routing protocol",
			redistNodes("ospf6", func(b *iosB, p string) { b.ospf6().Redistribute = appendUnique(b.ospf6().Redistribute, p) })...),
		kw("hello-interval", "Seconds between hello packets",
			param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf6().HelloInterval = atoi(t[1]); return nil })),
		kw("dead-interval", "Seconds before a silent neighbor is declared dead",
			param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error { b.ospf6().DeadInterval = atoi(t[1]); return nil })),
		kw("router-id", "Router ID for all routing protocols (in a vrf: of this instance)",
			param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.setIGPRouterID(true, t[1]); return nil })),
	)

	// ---- router isis
	g[modeISIS] = kw("", "", isisRouterNodes()...)

	g[modeDHCP6Pool] = dhcp6PoolMode()
	// ---- ip dhcp pool
	g[modeDHCPPool] = dhcpPoolMode()

	// ---- bfd
	bfdSettings := func(get func(b *iosB) *BFDProfile) []*cliNode {
		return []*cliNode{
			kw("detect-multiplier", "Configure the detection multiplier",
				param("<2-255>", "Multiplier").set(func(b *iosB, t []string) error { get(b).DetectMult = atoi(t[1]); return nil })),
			kw("receive-interval", "Minimum interval between received BFD control packets",
				param("<10-60000>", "Milliseconds").set(func(b *iosB, t []string) error { get(b).MinRx = atoi(t[1]); return nil })),
			kw("transmit-interval", "Minimum interval between transmitted BFD control packets",
				param("<10-60000>", "Milliseconds").set(func(b *iosB, t []string) error { get(b).MinTx = atoi(t[1]); return nil })),
			kw("echo-mode", "Enable the echo function (single-hop IPv4)").set(func(b *iosB, _ []string) error { get(b).Echo = true; return nil }),
			kw("echo", "Echo function intervals",
				kw("transmit-interval", "Minimum interval between transmitted echo packets",
					param("<10-60000>", "Milliseconds").set(func(b *iosB, t []string) error { get(b).EchoTx = atoi(t[2]); return nil })),
				kw("receive-interval", "Minimum interval between received echo packets",
					param("<10-60000>", "Milliseconds").set(func(b *iosB, t []string) error { get(b).EchoRx = atoi(t[2]); return nil }))),
			kw("demand-mode", "Ask the peer to stop periodic control packets while echo runs").set(func(b *iosB, _ []string) error { get(b).Demand = true; return nil }),
			kw("passive-mode", "Do not send packets until the peer does").set(func(b *iosB, _ []string) error { get(b).Passive = true; return nil }),
			kw("shutdown", "Disable this entry").set(func(b *iosB, _ []string) error { get(b).Shutdown = true; return nil }),
		}
	}
	bfdPeerAt := func(b *iosB) *BFDPeerConf { return &b.c.BFD.Peers[b.bfdPeer] }
	peerSet := func(b *iosB, t []string) error {
		pc := BFDPeerConf{Address: t[1]}
		for i := 2; i < len(t); i++ {
			switch t[i] {
			case "multihop":
				pc.Multihop = true
			case "local-address":
				i++
				if i < len(t) {
					pc.LocalAddress = t[i]
				}
			case "interface":
				i++
				if i < len(t) {
					pc.Interface = t[i]
				}
			case "vrf":
				i++
				if i < len(t) {
					pc.VRF = t[i]
				}
			}
		}
		for i, x := range b.c.BFD.Peers {
			if x.Address == pc.Address && x.LocalAddress == pc.LocalAddress && x.Interface == pc.Interface && x.VRF == pc.VRF && x.Multihop == pc.Multihop {
				b.bfdPeer = i
				return nil
			}
		}
		b.c.BFD.Peers = append(b.c.BFD.Peers, pc)
		b.bfdPeer = len(b.c.BFD.Peers) - 1
		return nil
	}
	peerVRF := func() *cliNode {
		return kw("vrf", "VRF of the session (not needed with an interface)", param("WORD", "VRF name").enter(modeBFDPeer).set(peerSet))
	}
	peerIface := func() *cliNode {
		return kw("interface", "Interface", interfaceParam("Interface name", peerVRF()).enter(modeBFDPeer).set(peerSet))
	}
	g[modeBFD] = kw("", "",
		kw("peer", "Configure a BFD peer",
			param("WORD", "Peer IP address",
				kw("multihop", "Multihop session",
					kw("local-address", "Local address", param("WORD", "Local IP address", peerVRF()).enter(modeBFDPeer).set(peerSet))),
				kw("local-address", "Local address", param("WORD", "Local IP address", peerIface(), peerVRF()).enter(modeBFDPeer).set(peerSet)),
				peerIface(), peerVRF(),
			).enter(modeBFDPeer).set(peerSet)),
		kw("profile", "Configure a BFD profile",
			param("WORD", "Profile name").enter(modeBFDProf).set(func(b *iosB, t []string) error {
				for i, x := range b.c.BFD.Profiles {
					if x.Name == t[1] {
						b.bfdProf = i
						return nil
					}
				}
				b.c.BFD.Profiles = append(b.c.BFD.Profiles, BFDProfile{Name: t[1]})
				b.bfdProf = len(b.c.BFD.Profiles) - 1
				return nil
			})),
	)
	g[modeBFDPeer] = kw("", "", append(bfdSettings(func(b *iosB) *BFDProfile { return &bfdPeerAt(b).BFDProfile }),
		kw("profile", "Use a named profile", param("WORD", "Profile name").set(func(b *iosB, t []string) error { bfdPeerAt(b).Profile = t[1]; return nil })),
		kw("description", "Describe the peer", param("LINE", "Text").set(func(b *iosB, t []string) error { bfdPeerAt(b).Description = t[1]; return nil })),
		kw("label", "Describe the peer", param("LINE", "Text").set(func(b *iosB, t []string) error { bfdPeerAt(b).Description = t[1]; return nil })),
		kw("minimum-ttl", "Minimum TTL accepted on a multihop session",
			param("<1-255>", "TTL").set(func(b *iosB, t []string) error { bfdPeerAt(b).MinimumTTL = atoi(t[1]); return nil })),
	)...)
	g[modeBFDProf] = kw("", "", bfdSettings(func(b *iosB) *BFDProfile { return &b.c.BFD.Profiles[b.bfdProf] })...)

	// ---- l2vpn evpn
	g[modeEVPN] = kw("", "",
		kw("vtep", "Local VXLAN tunnel endpoint",
			kw("source", "VTEP source address",
				param("A.B.C.D", "Address").set(func(b *iosB, t []string) error { b.c.EVPN.VTEP = t[2]; return nil }),
				param("X:X::X", "IPv6 address: VXLAN over IPv6").set(func(b *iosB, t []string) error {
					a, err := parseVTEP(t[2])
					b.c.EVPN.VTEP = a.String()
					return err
				}))),
		kw("vni", "Configure a VXLAN network identifier",
			param("<1-16777215>", "VNI").enter(modeVNI).set(func(b *iosB, t []string) error {
				v := uint32(atoi(t[1]))
				for i, x := range b.c.EVPN.VNIs {
					if x.VNI == v {
						b.vni = i
						return nil
					}
				}
				b.c.EVPN.VNIs = append(b.c.EVPN.VNIs, EVPNVNIConf{VNI: v})
				b.vni = len(b.c.EVPN.VNIs) - 1
				return nil
			})),
	)
	g[modeEVPN].with(evpnSegmentGlobals(), evpnRouterIDNode())
	g[modeEVPN].with(duplicationNodes()...)
	g[modeEVPNES] = evpnSegmentMode()
	g[modeVNI] = kw("", "",
		evpnRouteTargetNode(), // evpn_sites_config.go
		kw("bridge", "Linux bridge for this VNI",
			param("WORD", "Bridge name").set(func(b *iosB, t []string) error { b.evpnVNI().Bridge = t[1]; return nil })),
		kw("vxlan-interface", "VXLAN device for this VNI",
			param("WORD", "Device name").set(func(b *iosB, t []string) error { b.evpnVNI().VXLAN = t[1]; return nil })),
		kw("member", "Access ports",
			kw("interface", "Add an access interface to the bridge",
				interfaceParam("Interface name").set(func(b *iosB, t []string) error {
					v := b.evpnVNI()
					name, addr := ifRef(t[2])
					for _, p := range v.Ports {
						if p.Name == name && p.Address == addr {
							return nil
						}
					}
					v.Ports = append(v.Ports, IfaceRef{Name: name, Address: addr})
					return nil
				}).many())),
	)

	// ---- firewall
	g[modeFW] = kw("", "",
		kw("input-policy", "Default policy for traffic to the router",
			kw("accept", "Accept").set(func(b *iosB, _ []string) error { b.fw().InputPolicy = "accept"; return nil }),
			kw("drop", "Drop").set(func(b *iosB, _ []string) error { b.fw().InputPolicy = "drop"; return nil })),
		kw("forward-policy", "Default policy for routed traffic",
			kw("accept", "Accept").set(func(b *iosB, _ []string) error { b.fw().ForwardPolicy = "accept"; return nil }),
			kw("drop", "Drop").set(func(b *iosB, _ []string) error { b.fw().ForwardPolicy = "drop"; return nil })),
		kw("mss-clamp", "Clamp TCP MSS to the path MTU").set(func(b *iosB, _ []string) error { b.fw().MSSClamp = true; return nil }),
		kw("rule", "Add a filter rule", fwRuleChains()...),
		fwAccelGrammar(),
	)
	g[modeIf].children = append(g[modeIf].children, fwInterfaceGrammar())
	for _, c := range g[modeIf].children {
		switch c.word {
		case "ip":
			c.children = append(c.children, accessGroupGrammar(false))
		case "ipv6":
			c.children = append(c.children, accessGroupGrammar(true))
		}
	}
	addPolicyGrammar(g)
	g[modeGlobal].children = append(g[modeGlobal].children, pppoeGrammar(), mplsGlobal())
	g[modeIf].children = append(g[modeIf].children, mplsInterface())
	g[modeGlobal].children = append(g[modeGlobal].children, l2Global()...)
	g[modeIf].children = append(g[modeIf].children, l2Interface()...)
	g[modeIf].children = append(g[modeIf].children, pppoeInterfaceGrammar()...)
	g[modeVLAN] = l2VLANMode()
	g[modeMST] = mstMode() // ios_stp.go
	addWGMeshGrammar(g)
	addMVPNGrammar(g) // mvpn_config.go
	addVPPGrammar(g)
	addL2VPNGrammar(g)
	addDHCPGrammar(g)
	addRAGrammar(g)
	addDNSGrammar(g)
	addObjGroupGrammar(g) // firewall: object groups
	g[modeVNI].with(evpnVNINodes()...)
	g[modeVNI].with(staticMACNode())
	g[modeIf].with(fabricInterfaceNode())
	addAddrListGrammar(g) // firewall: address lists from URLs (ios_addrlist.go)
	addIfaceGrammar(g)    // interfaces area (ios_iface.go)
	addTCPMSSGrammar(g)   // tunnels area (tcp_mss.go)
	addNHRPGrammar(g)     // tunnels area: ip nhrp (nhrp.go)
	addFWGrammar(g)       // firewall: time ranges, policies
	routingGrammar(g)
	addDHCP6PDGrammar(g)                                                         // DHCP area: ipv6 local pool, ipv6 dhcp-relay (ios_dhcp6pd.go)
	addVPCGrammar(g)                                                             // multichassis port-channels (mlag_config.go)
	haGrammar(g)                                                                 // multi-WAN and HA: vrrp, wan uplink (ios_vrrp.go, ios_mwan.go)
	addCfgMgmtGrammar(g)                                                         // configuration management (ios_cfgmgmt.go)
	addSystemGrammar(g)                                                          // system area: clock, NTP, logging, lines, banners (ios_system.go)
	addMacroGrammar(g)                                                           // CLI macros (climacro.go)
	addSystem2Grammar(g)                                                         // system area, wave B: watchdog, kron, password policy (ios_system2.go)
	addPortSecGrammar(g)                                                         // layer 2: switchport port-security (ios_portsec.go)
	addPVLANGrammar(g)                                                           // layer 2: private VLANs (pvlan.go)
	addMonitorGrammar(g)                                                         // layer 2: port mirroring (ios_span.go)
	g[modeGlobal].children = append(g[modeGlobal].children, errDisableGrammar()) // layer 2: err-disabled ports (errdisable.go)
	g[modeIf].children = append(g[modeIf].children, stormGrammar())              // layer 2: storm control (storm.go)
	g[modeGlobal].children = append(g[modeGlobal].children, cdpGrammar(), udldGrammar())
	g[modeIf].children = append(g[modeIf].children, cdpInterfaceGrammar(), udldInterfaceGrammar())
	addOAMGrammar(g)                                                       // Ethernet OAM: ethernet cfm (ios_cfm.go)
	addPTPGrammar(g)                                                       // PTP (ios_ptp.go)
	addSFlowGrammar(g)                                                     // monitoring: sFlow agent (ios_sflow.go)
	addNBARGrammar(g)                                                      // application recognition (nbar_config.go)
	addUTDGrammar(g)                                                       // intrusion detection (utd_config.go)
	addEEMGrammar(g)                                                       // monitoring: event manager applets (ios_eem.go)
	addCallHomeGrammar(g)                                                  // monitoring: alerts (ios_callhome.go)
	addHistoryGrammar(g)                                                   // monitoring: history graphs (ios_history.go)
	addTelemetryGrammar(g)                                                 // management: restconf, telemetry ietf subscription (ios_telemetry.go)
	addNetconfGrammar(g)                                                   // management: netconf-yang (ios_netconf.go)
	addGNMIGrammar(g)                                                      // management: gnxi (gnmi_unit.go)
	addNATRuleGrammar(g)                                                   // NAT: VyOS-style nat source rule (nat_rule.go)
	addAAAGrammar(g)                                                       // AAA area: aaa, radius/tacacs servers, ip ssh server vrf (ios_aaa.go)
	g[modeGlobal].children = append(g[modeGlobal].children, tftpGrammar()) // services: tftp-server (tftp.go)
	addQoSGrammar(g)                                                       // QoS area: class-map, policy-map, service-policy (ios_qos.go)
	addLDPLabelGrammar(g)                                                  // mpls ldp label sub-mode (ldp_label.go)
	addKeyChainGrammar(g)                                                  // protocols area: key chain (keychain.go)
	addOSPFKeyChainGrammar(g)                                              // ip ospf authentication key-chain (ospf_keychain.go)
	addPKIGrammar(g)                                                       // PKI: crypto pki, ip http secure-trustpoint (ios_pki.go)
	addIPsecGrammar(g)                                                     // IPsec: crypto ikev2, crypto ipsec (ios_ipsec.go)
	addRoleGrammar(g)                                                      // parser views, privilege levels (ios_roles.go)
	addPPPServerGrammar(g)                                                 // PPPoE server: username password, ip local pool (pppoe_server.go)
	addVPDNGrammar(g)                                                      // L2TP version 2: vpdn-group, PPP Virtual-Template (vpdn.go)

	addProtocolGrammar(g) // protocols area: OSPF and route-map options (ios_protocols.go)
	// services: sysctl (sysctl.go)
	g[modeGlobal].children = append(g[modeGlobal].children, sysctlGrammar())
	// services: ip forward-protocol udp (udp_forward.go)
	for _, n := range g[modeGlobal].children {
		if n.word == "ip" && !n.param {
			n.children = append(n.children, udpForwardGrammar())
			break
		}
	}
	addOSPFP2MPGrammar(g) // OSPF point-to-multipoint and NBMA (ospf_p2mp.go)
	addIGPGRGrammar(g)    // IGP graceful restart (ios_igpgr.go)
	// monitoring: snmp-server, flow, ip http metrics (ios_snmp.go, ios_flow.go)
	addMonitoringGrammar(g)
	addDot1xGrammar(g)       // layer 2: port access control (ios_dot1x.go)
	addSubscriberGrammar(g)  // ip subscriber, policy-map type control (subscriber_config.go)
	addSupplicantGrammar(g)  // the router logs in itself (dot1x_supp_config.go)
	addMACsecGrammar(g)      // MACsec, after the key chains (macsec_config.go)
	addLANGuardGrammar(g)    // layer 2: DHCP snooping, ARP inspection, IPv6 guards (ios_languard.go)
	bgpAFOptionsGrammar(g)   // bgp_afopts.go
	addSRv6Grammar(g)        // segment-routing srv6 (srv6_config.go)
	addBGPTemplateGrammar(g) // peer templates, after every neighbor command (bgp_template.go)
	addVRFGroupGrammar(g)    // bgp listen in a VRF (bgp_vrfgroup.go)
	addLLGRGrammar(g)        // bgp long-lived-graceful-restart (bgp_llgr.go)
	addRIPGrammar(g)         // router rip, ipv6 router rip (ios_rip.go)
	addEIGRPGrammar(g)       // router eigrp (ios_eigrp.go)
	addBabelGrammar(g)       // router babel, interface babel (ios_babel.go)
	addLISPGrammar(g)        // router lisp (ios_lisp.go)
	addSRGrammar(g)          // segment-routing (ios_sr.go)
	addTEGrammar(g)          // mpls traffic-eng, ip rsvp, ip explicit-path (ios_te.go)
	addFlexAlgoGrammar(g)    // flexible algorithms, after segment-routing (flexalgo_config.go)
	addOSPFv3Grammar(g)      // router ospfv3 and interface ospfv3, after every ipv6 router ospf command (ios_ospfv3.go)
	addOSPFv3Redist(g)       // redistribute ospfv3 N, after every option of redistribute ospf6 (ospfv3_redist.go)
	return g
}

// ipWord is the command word for an address's family.
func ipWord(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ipv6"
}

// fwRuleChains builds "rule CHAIN ACTION [in IF] [out IF] [src P] [dst P]
// [proto P] [dport N[-M]] [log] [comment LINE]" with the options in that order.
func fwRuleChains() []*cliNode {
	apply := func(b *iosB, t []string) error {
		r := FWRule{Chain: t[1], Action: t[2]}
		for i := 3; i < len(t); i += 2 {
			if t[i] == "log" {
				r.Log = true
				i-- // a flag: it takes no value
				continue
			}
			v := t[i+1]
			switch t[i] {
			case "in":
				r.In = v
			case "out":
				r.Out = v
			case "src":
				r.Src = v
			case "dst":
				r.Dst = v
			case "proto":
				r.Proto = v
			case "dport":
				r.DPort = v
			case "comment":
				r.Comment = v
			}
		}
		if _, err := compileRule(r); err != nil {
			return err
		}
		b.fw().Rules = append(b.fw().Rules, r)
		return nil
	}
	type opt struct {
		word, help string
		params     func(children []*cliNode) []*cliNode
	}
	p := func(word, help string) func([]*cliNode) []*cliNode {
		return func(ch []*cliNode) []*cliNode { return []*cliNode{param(word, help, ch...).set(apply).many()} }
	}
	ifaceOpt := func(ch []*cliNode) []*cliNode {
		return []*cliNode{interfaceParam("Interface name", ch...).set(apply).many()}
	}
	opts := []opt{
		{"in", "Ingress interface", ifaceOpt},
		{"out", "Egress interface", ifaceOpt},
		{"src", "Source prefix", func(ch []*cliNode) []*cliNode {
			return []*cliNode{param("A.B.C.D/M", "IPv4 prefix", ch...).set(apply).many(), param("X:X::X/M", "IPv6 prefix", ch...).set(apply).many()}
		}},
		{"dst", "Destination prefix", func(ch []*cliNode) []*cliNode {
			return []*cliNode{param("A.B.C.D/M", "IPv4 prefix", ch...).set(apply).many(), param("X:X::X/M", "IPv6 prefix", ch...).set(apply).many()}
		}},
		{"proto", "Protocol", func(ch []*cliNode) []*cliNode {
			var out []*cliNode
			for _, pr := range []string{"tcp", "udp", "icmp", "icmpv6", "gre"} {
				out = append(out, kw(pr, strings.ToUpper(pr), ch...).set(apply).many())
			}
			return out
		}},
		{"dport", "Destination port or range", p("WORD", "Port or first-last")},
		{"log", "Write matching packets to the kernel log", nil},
		{"comment", "Rule comment", func([]*cliNode) []*cliNode { return []*cliNode{param("LINE", "Text").set(apply).many()} }},
	}
	// build from the last option backwards: each option's children are the options after it
	var after []*cliNode
	for i := len(opts) - 1; i >= 0; i-- {
		o := opts[i]
		rest := append([]*cliNode(nil), after...)
		var node *cliNode
		if o.params == nil {
			node = kw(o.word, o.help, rest...).set(apply).many()
		} else {
			node = kw(o.word, o.help, o.params(rest)...)
		}
		after = append([]*cliNode{node}, after...)
	}
	var chains []*cliNode
	for _, ch := range []string{"input", "forward", "output"} {
		var acts []*cliNode
		for _, a := range []string{"accept", "drop", "reject"} {
			acts = append(acts, kw(a, strings.ToUpper(a[:1])+a[1:]+" matching packets", after...).set(apply).many())
		}
		chains = append(chains, kw(ch, "Chain: "+ch, acts...))
	}
	return chains
}

// ---------------------------------------------------------------- text tree

// cfgLine is one configuration line with its sub-mode lines.
type cfgLine struct {
	text     string
	lineNo   int
	children []*cfgLine
}

// parseCfgTree splits configuration text into a tree by indentation.
// "!" lines and blank lines are ignored, as are "end" and "exit" lines.
func parseCfgTree(text string) []*cfgLine {
	var root []*cfgLine
	type frame struct {
		indent int
		list   *[]*cfgLine
	}
	stack := []frame{{-1, &root}}
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "end" || trimmed == "exit" || trimmed == "exit-address-family" || trimmed == "exit-vni" || trimmed == "exit-peer-session" || trimmed == "exit-peer-policy" || trimmed == "exit-af-interface" || trimmed == "exit-af-topology" || isLISPExitLine(trimmed) || isFlexExit("affinity", trimmed) {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		for len(stack) > 1 && indent <= stack[len(stack)-1].indent {
			stack = stack[:len(stack)-1]
		}
		l := &cfgLine{text: trimmed, lineNo: i + 1}
		top := stack[len(stack)-1]
		*top.list = append(*top.list, l)
		if len(stack) == 1 && strings.HasPrefix(trimmed, macroHead) { // its lines are text (climacro.go)
			body, n := macroBlock(lines[i+1:], indent)
			for _, t := range body {
				l.children = append(l.children, &cfgLine{text: t, lineNo: i + 1})
			}
			l.children = append(l.children, &cfgLine{text: macroEnd, lineNo: i + 1})
			i += n
			continue
		}
		stack = append(stack, frame{indent, &l.children})
	}
	return root
}

func renderCfgTree(lines []*cfgLine) string {
	var b strings.Builder
	var walk func(ls []*cfgLine, depth int)
	walk = func(ls []*cfgLine, depth int) {
		for _, l := range ls {
			b.WriteString(strings.Repeat(" ", depth))
			b.WriteString(l.text)
			b.WriteByte('\n')
			walk(l.children, depth+1)
			if depth == 0 && len(l.children) > 0 {
				b.WriteString("!\n")
			}
		}
	}
	walk(lines, 0)
	return b.String()
}

// ---------------------------------------------------------------- parsing

type iosError struct {
	line int
	text string
	msg  string
}

func (e *iosError) Error() string {
	if e.line > 0 {
		return fmt.Sprintf("line %d: %q: %s", e.line, e.text, e.msg)
	}
	return fmt.Sprintf("%q: %s", e.text, e.msg)
}

// isJSONConfig reports whether a configuration file is in the JSON format.
func isJSONConfig(data []byte) bool {
	t := bytes.TrimSpace(data)
	return len(t) > 0 && t[0] == '{'
}

// parseIOS interprets IOS-style configuration text into a validated Config.
func parseIOS(text string) (*Config, error) {
	c, err := iosToConfig(text)
	if err != nil {
		return nil, err
	}
	// reuse the JSON validation and defaults
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return parseConfig(data)
}

// iosToConfig is parseIOS before validation and defaults.
func iosToConfig(text string) (*Config, error) {
	text = ifaceTextToLinux(text)
	b := &iosB{c: &Config{}, autocfg: map[string]bool{}}
	g := iosGrammar()
	var walk func(ls []*cfgLine, mode string) error
	walk = func(ls []*cfgLine, mode string) error {
		for _, l := range ls {
			line := l.text
			neg := false
			if strings.HasPrefix(line, "no ") {
				neg = true
				line = strings.TrimSpace(line[3:])
			}
			n, canon, _, err := parseCanon(g[mode], line, false)
			if err != nil {
				msg := err.Error()
				if ce, ok := err.(*cliError); ok {
					msg = strings.TrimPrefix(ce.msg, "% ")
				}
				return &iosError{l.lineNo, l.text, msg}
			}
			if neg {
				if !n.neg {
					return &iosError{l.lineNo, l.text, "\"no\" form not allowed in a configuration file"}
				}
				canon = append([]string{"no"}, canon...)
			}
			if err := n.apply(b, canon); err != nil {
				return &iosError{l.lineNo, l.text, err.Error()}
			}
			if n.mode == modeMacro {
				b.macroLines(l.children) // climacro.go
				continue
			}
			if len(l.children) > 0 {
				if n.mode == "" {
					return &iosError{l.children[0].lineNo, l.children[0].text, "unexpected indentation (not a sub-mode)"}
				}
				if n.mode == modeBGPVRF {
					if err := b.inVRFBGP(func() error { return walk(l.children, n.mode) }); err != nil {
						return err
					}
				} else if err := walk(l.children, n.mode); err != nil {
					return err
				}
			}
			if n.mode == modeBGPAF || n.mode == modeBGPVRF {
				b.bgpAF, b.bgpVRF = "", ""
			}
			if n.mode == modeRIPVRF {
				b.dv.ripVRF = "" // back in "router rip"
			}
			if n.mode == modeEIGRPVRF {
				b.dv.e.af = 0 // back in "router eigrp AS"
			}
			b.leaveOSPFv3(n.mode) // ios_ospfv3.go
		}
		return nil
	}
	if err := walk(parseCfgTree(text), modeGlobal); err != nil {
		return nil, err
	}
	if err := b.finish(); err != nil {
		return nil, err
	}
	b.moveVRFIGPIfaces()  // IGP instances in VRFs (igp_vrf.go)
	b.movePIMIfaces()     // multicast in VRFs (ios_pim.go)
	markInactiveOSPF(b.c) // protocols area (ospf_network.go)
	b.finishOSPFv3()      // ios_ospfv3.go
	for _, r := range b.v3.redist {
		if err := r.check(b.c); err != nil { // ospfv3_redist.go
			return nil, err
		}
	}
	return b.c, nil
}

// curVRFNamed returns a VRF definition by name (creating it: validation
// reports VRFs referenced but never defined).
func (b *iosB) curVRFNamed(name string) *VRFConfig { return &b.c.VRFs[b.vrfDef(name)] }

// inVRFBGP runs f with b.c.BGP standing for the BGP settings of the current
// VRF, so the neighbor/network/redistribute commands are shared with the
// global instance.
func (b *iosB) inVRFBGP(f func() error) error {
	v := b.curVRFNamed(b.bgpVRF)
	if v.BGP == nil {
		v.BGP = &VRFBGPConfig{}
	}
	vb, save := v.BGP, b.c.BGP
	done := b.vrfGroups(vb) // bgp_vrfgroup.go
	b.c.BGP = &BGPConfig{ASN: save.ASN, Networks: vb.Networks, Redistribute: vb.Redistribute, Neighbors: vb.Neighbors, ListenRanges: vb.ListenRanges,
		NetworkRouteMap: vb.NetworkRouteMap, RedistRouteMap: vb.RedistRouteMap, Distance: vb.Distance,
		AFOptions: vb.AFOptions, Backdoor: vb.Backdoor}
	err := f()
	t := b.c.BGP
	vb.Networks, vb.Redistribute, vb.Neighbors = t.Networks, t.Redistribute, t.Neighbors
	vb.NetworkRouteMap, vb.RedistRouteMap = t.NetworkRouteMap, t.RedistRouteMap
	vb.Distance = t.Distance
	vb.AFOptions, vb.Backdoor = t.AFOptions, t.Backdoor // bgp_afopts.go
	vb.ListenRanges = t.ListenRanges
	done()
	b.c.BGP = save
	return err
}

func (b *iosB) finish() error {
	c := b.c
	b.orderZones() // firewall: zone order follows the "zone security" blocks (ios_zone.go)
	for dev, i := range b.dialers {
		p := c.PPPoE[i]
		if p.Interface == "" || p.Username == "" {
			return fmt.Errorf("interface %s: PPPoE needs source interface and ppp chap hostname", dev)
		}
	}
	if c.BGP != nil {
		for name, g := range b.groups {
			if c.BGP.PeerGroups == nil {
				c.BGP.PeerGroups = map[string]NeighborConfig{}
			}
			c.BGP.PeerGroups[name] = *g
		}
		for i := range c.BGP.ListenRanges {
			c.BGP.ListenRanges[i].Limit = b.listenLim
		}
		b.finishTemplates() // bgp_template.go
		b.finishVRFGroups() // bgp_vrfgroup.go
	}
	b.settleSTP() // ios_stp.go
	if c.L2 != nil {
		sort.SliceStable(c.L2.Ports, func(i, j int) bool { return ifaceLess(c.L2.Ports[i].Name, c.L2.Ports[j].Name) })
	}
	if !b.sshOn {
		b.idleSSHUsers() // ssh_users.go
	}
	if err := b.finishDNS(); err != nil {
		return err
	}
	if c.WAN == nil && len(b.pdLAN) == 0 {
		c.WAN = accessRAClient(c, b.autocfg) // v6access.go
	}
	if w := c.WAN; w != nil {
		v := b.autocfg[w.Interface]
		w.AcceptRA = &v
		w.PDLAN = b.pdLAN
	} else if len(b.pdLAN) > 0 {
		return fmt.Errorf("ipv6 address dhcp-pd needs \"ipv6 dhcp client pd\" on the WAN interface")
	}
	b.finishWANExtra(b.autocfg) // multi-WAN (ios_mwan.go)
	if c.BGP != nil && c.BGP.ASN == 0 {
		return fmt.Errorf("router bgp is missing its AS number")
	}
	for _, v := range c.VRFs {
		if !b.vrfDefined[v.Name] {
			return fmt.Errorf("vrf %s is used but not defined (\"vrf definition %s\")", v.Name, v.Name)
		}
	}
	return nil
}

// ---------------------------------------------------------------- rendering

// renderIOS renders a Config as IOS-style text. It is the inverse of
// parseIOS: parseIOS(renderIOS(c)) describes the same router.
// renderIOS prints the configuration as IOS text, with Cisco-style interface names if the
// configuration asks for them.
func renderIOS(c *Config) string {
	return renderWithPorts(c, nil)
}
func renderWithPorts(c *Config, ports []ifaceView) string {
	text := renderIOSLinux(c, ports)
	if c.InterfaceNaming == namingCisco {
		text = ifaceTextToCisco(text)
	}
	return text
}

func renderIOSLinux(c *Config, ports []ifaceView) string {
	if w := c.idleWeb(); w != nil && c.Web == nil { // users without a server (web_users.go)
		x := *c
		x.Web, c = w, &x
	}
	var b strings.Builder
	w := func(depth int, f string, a ...any) {
		b.WriteString(strings.Repeat(" ", depth))
		fmt.Fprintf(&b, f, a...)
		b.WriteByte('\n')
	}
	sep := func() { b.WriteString("!\n") }
	if c.Hostname != "" {
		w(0, "hostname %s", c.Hostname)
	}
	if c.InterfaceNaming == namingCisco {
		w(0, "service interface-naming cisco")
	}
	if c.CommitMode {
		w(0, "service commit-mode")
	}
	renderCfgMgmt(w, c.ConfigMgmt) // configuration management (ios_cfgmgmt.go)
	w(0, "router-id %s", c.RouterID)
	if c.IPForwarding != nil {
		// A default parseConfig filled in is not written out: that would keep forwarding
		// on after the features that implied it are gone. "ip routing" that was
		// configured is, even while it equals the default: left out, removing the last
		// access list or DHCP pool would turn forwarding off.
		homeDefault := c.WAN != nil || c.DHCP != nil || c.DHCP6 != nil || c.Firewall != nil
		if *c.IPForwarding && !c.ForwardingImplied {
			w(0, "ip routing")
			w(0, "ipv6 unicast-routing")
		} else if !*c.IPForwarding && homeDefault {
			w(0, "no ip routing")
		}
	}
	if c.InstallRoutes != nil && !*c.InstallRoutes {
		w(0, "no fib-install")
	}
	if c.API != "" && c.API != defaultAPISocket {
		w(0, "api socket %s", c.API)
	}
	renderRoles(w, c) // parser views, privilege levels, enable secrets (ios_roles.go)
	if c.Web != nil {
		if c.Web.Listen != "" {
			w(0, "ip http server %s", c.Web.Listen)
		}
		if c.Web.TLS {
			w(0, "ip http secure-server")
		}
		if c.Web.TrustPoint != "" { // PKI (ios_pki.go)
			w(0, "ip http secure-trustpoint %s", c.Web.TrustPoint)
		}
		if c.Web.Password != "" && c.Web.Privilege != 0 { // system area: privilege levels
			w(0, "username %s privilege %d secret %s", c.Web.Username, c.Web.Privilege, c.Web.Password)
		} else if c.Web.Password != "" && c.Web.View != "" { // ios_roles.go
			w(0, "username %s view %s secret %s", c.Web.Username, c.Web.View, c.Web.Password)
		} else if c.Web.Password != "" {
			w(0, "username %s secret %s", c.Web.Username, c.Web.Password)
		}
	}
	if s := c.SSH; s != nil {
		w(0, "ip ssh server")
		if s.Port != 0 && s.Port != 22 {
			w(0, "ip ssh port %d", s.Port)
		}
		for _, l := range s.Listen {
			w(0, "ip ssh listen-address %s", l)
		}
		if s.Retries != 0 {
			w(0, "ip ssh authentication-retries %d", s.Retries)
		}
		if s.Timeout != 0 {
			w(0, "ip ssh time-out %d", s.Timeout)
		}
		if s.NoPassword {
			w(0, "no ip ssh password-authentication")
		}
	}
	for _, u := range c.sshUsers() {
		if u.Secret != "" {
			w(0, "username %s ssh secret %s", u.Name, u.Secret)
		}
		for _, k := range u.Keys {
			w(0, "username %s ssh public-key %s", u.Name, k)
		}
	}
	renderSystem(w, c)  // system area (ios_system.go)
	renderSystem2(w, c) // system area, wave B (ios_system2.go)
	renderMacros(w, c)  // CLI macros (climacro.go)
	renderEEM(w, c)     // monitoring: event manager applets (ios_eem.go)
	renderAAA(w, c)     // AAA area (ios_aaa.go)
	sep()
	renderMonitoring(w, sep, c) // monitoring: snmp-server, ip http metrics, flow (ios_snmp.go, ios_flow.go)
	// monitoring: sFlow agent (ios_sflow.go)
	renderSFlow(w, sep, c)
	renderPTP(w, sep, c)  // ios_ptp.go
	renderNBAR(w, sep, c) // application recognition (nbar_config.go)
	renderUTD(w, sep, c)  // intrusion detection (utd_config.go)
	renderCallHome(w, c)  // monitoring: alerts (ios_callhome.go)
	// monitoring: history graphs (ios_history.go)
	renderHistory(w, sep, c)
	renderTelemetry(w, sep, c) // management: restconf, telemetry (ios_telemetry.go)
	renderNetconf(w, sep, c)   // management: netconf-yang (ios_netconf.go)
	renderGNMI(w, sep, c)      // management: gnxi (gnmi_unit.go)

	renderL2Global(w, sep, c.L2)
	renderMonitor(w, sep, c) // layer 2: port mirroring (ios_span.go)
	renderErrDisable(w, sep, c)
	renderCDP(w, sep, c.CDP)
	renderUDLD(w, sep, c.UDLD)
	renderERPS(w, sep, c.ERPS)
	renderCFM(w, sep, c.CFM)   // Ethernet OAM (ios_cfm.go)
	renderFabric(w, sep, c)    // EVPN gateways (evpn_irb_config.go)
	renderNeighbors(w, sep, c) // interfaces area (ios_iface.go)
	for _, p := range c.PPPoE {
		if p.Role == "server" {
			if p.VPDNGroup == "" { // else there is nothing on it (vpdn.go)
				w(0, "%s", p.serverLine())
			}
			for _, l := range p.serverOptionLines() { // pppoe_server.go
				w(0, "%s", l)
			}
		}
	}
	sep()

	// DNS
	renderDNS(w, sep, c)

	renderDHCP6(w, sep, c.DHCP6)
	renderDHCP(w, sep, c.DHCP, c.DHCPRelay)

	// interfaces: everything configured per interface, grouped
	ifLines := map[string][]string{}
	var order []string
	add := func(ref, line string) {
		if _, ok := ifLines[ref]; !ok {
			order = append(order, ref)
		}
		ifLines[ref] = append(ifLines[ref], line)
	}
	touch := func(ref string) {
		if _, ok := ifLines[ref]; !ok {
			order = append(order, ref)
			ifLines[ref] = nil
		}
	}
	for _, port := range ports {
		if port.Physical {
			touch(port.Name)
		}
	}
	for _, ic := range c.Interfaces {
		touch(ic.Name)
		if ic.VRF != "" {
			add(ic.Name, "vrf forwarding "+ic.VRF)
		}
		if ic.GRE != nil {
			for _, line := range ic.GRE.lines() {
				add(ic.Name, line)
			}
		}
		for _, line := range ic.PPP.lines() { // vpdn.go
			add(ic.Name, line)
		}
		if ic.WireGuard != nil {
			for _, line := range ic.WireGuard.lines() {
				add(ic.Name, line)
			}
		}
		if ic.MDNSGroup != 0 {
			add(ic.Name, fmt.Sprintf("mdns group %d", ic.MDNSGroup))
		}
		for _, n := range ic.MDNSIn {
			add(ic.Name, "mdns service-list "+n+" in")
		}
		for _, n := range ic.MDNSOut {
			add(ic.Name, "mdns service-list "+n+" out")
		}
		if l := ic.encapLine(); l != "" { // interfaces area: QinQ (ios_iface.go)
			add(ic.Name, l)
		}
		if ic.Description != "" {
			add(ic.Name, "description "+ic.Description)
		}
		if ic.MacroDescription != "" {
			add(ic.Name, "macro description "+ic.MacroDescription) // climacro.go
		}
		if ic.MTU != 0 {
			add(ic.Name, fmt.Sprintf("mtu %d", ic.MTU))
		}
		v4 := 0
		for _, a := range ic.Addresses {
			p := netip.MustParsePrefix(a)
			if p.Addr().Is4() {
				line := fmt.Sprintf("ip address %s %s", p.Addr(), maskString(p.Bits()))
				if v4 > 0 || ic.NoPrimary {
					line += " secondary"
				}
				v4++
				add(ic.Name, line)
			} else {
				add(ic.Name, "ipv6 address "+p.String())
			}
		}
		for _, a := range ic.GeneralAddrs { // sixrd.go
			add(ic.Name, "ipv6 address "+a.String())
		}
		for _, l := range ifaceSettingLines(ic) { // interfaces area (ios_iface.go)
			add(ic.Name, l)
		}
		for _, l := range tcpMSSLines(ic) { // tunnels area (tcp_mss.go)
			add(ic.Name, l)
		}
	}
	renderQoSInterfaces(c.QoS, add) // QoS area (ios_qos.go)
	renderNBARInterfaces(c, add)    // ip nbar protocol-discovery (nbar_config.go)
	renderUTDInterfaces(c, add)     // utd enable (utd_config.go)
	for _, p := range c.PPPoE {
		if p.Role == "client" {
			for _, line := range p.clientLines() {
				add(p.Device, line)
			}
		}
	}
	if c.L2 != nil {
		for _, p := range c.L2.Ports {
			touch(p.Name)
			for _, l := range l2InterfaceLines(p) {
				add(p.Name, l)
			}
		}
	}
	if wn := c.WAN; wn != nil {
		switch wn.Mode {
		case "dhcp":
			if wn.Hostname != "" {
				add(wn.Interface, "ip address dhcp hostname "+wn.Hostname)
			} else {
				add(wn.Interface, "ip address dhcp")
			}
		case "static":
			p := netip.MustParsePrefix(wn.Address)
			add(wn.Interface, fmt.Sprintf("ip address %s %s", p.Addr(), maskString(p.Bits())))
		default:
			touch(wn.Interface)
		}
		for _, l := range wanDHCPClientLines(wn) {
			add(wn.Interface, l)
		}
		if wn.AcceptRA == nil || *wn.AcceptRA {
			add(wn.Interface, "ipv6 address autoconfig")
		}
		if wn.DHCPv6PD {
			if wn.PDLength > 0 {
				add(wn.Interface, fmt.Sprintf("ipv6 dhcp client pd hint ::/%d", wn.PDLength))
			} else {
				add(wn.Interface, "ipv6 dhcp client pd")
			}
		}
		for _, l := range wn.PDLAN {
			add(l.Interface, fmt.Sprintf("ipv6 address dhcp-pd subnet-id %d", l.SubnetID))
		}
	}
	if f := c.Firewall; f != nil {
		for _, l := range f.LAN {
			add(l, "ip nat inside")
		}
		for _, l := range f.WAN {
			add(l, "ip nat outside")
		}
		for _, l := range f.NAT66Inside {
			add(l, "nat66 inside")
		}
		for _, l := range f.NAT66Outside {
			add(l, "nat66 outside")
		}
		renderFWInterface(f, add)
		if f.NAT64 != nil {
			for _, l := range f.NAT64.Interfaces {
				add(l, "nat64 enable")
			}
		}
	}
	renderCMapInterface(c.IPsec, add) // IPsec: crypto map (ios_cmap.go)
	for _, l := range c.SRLG {        // flexalgo_config.go
		for _, g := range l.Groups {
			add(l.Interface, fmt.Sprintf("srlg gid %d", g))
		}
	}
	renderPortMapInterface(c, add) // NAT: ip nat port-mapping (ios_portmap.go)
	renderPBRInterface(c, add)     // routing: ip policy route-map (ios_pbr.go)
	// HA: vrrp and the further DHCP uplinks of multi-WAN (ios_vrrp.go, ios_mwan.go)
	renderVRRPInterface(c, add)
	renderHSRPInterface(c, add) // standby (ios_hsrp.go)
	// monitoring: ip flow monitor (ios_flow.go)
	renderFlowInterface(c, add)
	renderWANExtra(c, add)
	renderPIMInterfaces(c, add) // multicast (ios_pim.go)
	renderPIM6Interfaces(c, add)
	for _, in := range c.igpInstances() {
		if o := in.OSPF; o != nil {
			for _, i := range o.Interfaces {
				ref := ifLabel(i.Name, i.Address)
				if i.Inactive { // settings only (ospf_network.go)
					touch(ref)
				} else if !i.Passive || i.Cost != 0 || i.Network != "" || i.Priority != nil {
					add(ref, "ip ospf "+in.ospfProc(o.Process)+" area "+orStr(i.Area, o.Area))
				} else {
					touch(ref)
				}
				if i.BFD {
					add(ref, "ip ospf bfd")
				}
				if i.Network != "" && i.Network != "broadcast" {
					add(ref, "ip ospf network "+i.Network)
				}
				if i.Cost != 0 {
					add(ref, fmt.Sprintf("ip ospf cost %d", i.Cost))
				}
				if i.Priority != nil {
					add(ref, fmt.Sprintf("ip ospf priority %d", *i.Priority))
				}
				if i.HelloInterval != 0 {
					add(ref, fmt.Sprintf("ip ospf hello-interval %d", i.HelloInterval))
				}
				if i.DeadInterval != 0 {
					add(ref, fmt.Sprintf("ip ospf dead-interval %d", i.DeadInterval))
				}
				if i.MTUIgnore {
					add(ref, "ip ospf mtu-ignore")
				}
				if i.NoNodeSID { // ios_sr.go
					add(ref, "ip ospf prefix-attributes n-flag-clear")
				}
				for _, l := range i.FlexAlgoIface.lines("ip ospf") { // flexalgo_config.go
					add(ref, l)
				}
				for _, l := range i.FRRIface.lines() { // igp_frr.go
					add(ref, "ip ospf "+l)
				}
				switch a := i.Auth; {
				case a == nil:
				case a.Type == "key-chain": // ospf_keychain.go
					add(ref, "ip ospf authentication key-chain "+a.KeyChain)
				default:
					for _, l := range a.lines() { // ospf_ifopts.go
						add(ref, "ip ospf "+l)
					}
				}
				for _, l := range i.timerLines() { // ospf_ifopts.go
					add(ref, "ip ospf "+l)
				}
			}
		}
	}
	for _, in := range c.igpInstances() {
		if o := in.OSPF6; o != nil && !o.v3 {
			for _, i := range o.Interfaces {
				if !i.Inactive { // settings only (ospf_network.go)
					l := "ipv6 ospf " + in.ospfProc(o.Process) + " area " + orStr(i.Area, o.Area)
					if i.InstanceID != 0 {
						l += fmt.Sprintf(" instance %d", i.InstanceID)
					}
					add(i.Name, l)
				}
				if i.Network != "" && i.Network != "broadcast" {
					add(i.Name, "ipv6 ospf network "+i.Network)
				}
				if i.Cost != 0 {
					add(i.Name, fmt.Sprintf("ipv6 ospf cost %d", i.Cost))
				}
				if i.Priority != nil {
					add(i.Name, fmt.Sprintf("ipv6 ospf priority %d", *i.Priority))
				}
				if i.BFD {
					add(i.Name, "ipv6 ospf bfd")
				}
				if i.HelloInterval != 0 {
					add(i.Name, fmt.Sprintf("ipv6 ospf hello-interval %d", i.HelloInterval))
				}
				if i.DeadInterval != 0 {
					add(i.Name, fmt.Sprintf("ipv6 ospf dead-interval %d", i.DeadInterval))
				}
				if i.MTUIgnore {
					add(i.Name, "ipv6 ospf mtu-ignore")
				}
				for _, l := range i.OSPF6IfaceOpts.lines() { // ospf6_ifopts.go
					add(i.Name, "ipv6 ospf "+l)
				}
				for _, l := range i.FlexAlgoIface.lines("ipv6 ospf") { // flexalgo_config.go
					add(i.Name, l)
				}
				if a := i.Auth; a != nil && a.KeyChain != "" {
					add(i.Name, "ipv6 ospf authentication key-chain "+a.KeyChain)
				} else if a != nil {
					add(i.Name, fmt.Sprintf("ipv6 ospf authentication key-id %d hash-algo %s key %s", a.KeyID, a.Algorithm, a.Key))
				}
			}
		}
	}
	for _, i := range c.ospfv3Ifaces() { // ios_ospfv3.go
		for _, l := range i.lines() {
			add(i.Name, l)
		}
	}
	for _, in := range c.igpInstances() {
		if is := in.ISIS; is != nil {
			for _, i := range is.Interfaces {
				ref := ifLabel(i.Name, i.Address)
				if !i.Passive {
					add(ref, "ip router isis")
				} else {
					touch(ref)
				}
				for _, ln := range isisIfLines(i) {
					add(ref, ln)
				}
			}
		}
	}
	for i := range c.RoutingIfaces { // RIP (ios_rip.go)
		for _, ln := range routingIfaceLines(&c.RoutingIfaces[i]) {
			add(c.RoutingIfaces[i].Name, ln)
		}
	}
	for i := range c.BabelIfaces { // ios_babel.go
		for _, ln := range babelIfaceLines(&c.BabelIfaces[i]) {
			add(c.BabelIfaces[i].Name, ln)
		}
	}
	if ra := c.RA; ra != nil {
		for _, r := range ra.Interfaces {
			ref := ifLabel(r.Name, r.Address)
			add(ref, "ipv6 nd ra")
			if r.Interval != 0 && r.MinInterval != 0 {
				add(ref, fmt.Sprintf("ipv6 nd ra interval %d %d", r.Interval, r.MinInterval))
			} else if r.Interval != 0 {
				add(ref, fmt.Sprintf("ipv6 nd ra interval %d", r.Interval))
			}
			if r.Lifetime != 0 {
				add(ref, fmt.Sprintf("ipv6 nd ra lifetime %d", r.Lifetime))
			}
			if r.MTU != 0 {
				add(ref, fmt.Sprintf("ipv6 nd ra mtu %d", r.MTU))
			}
			for _, d := range r.RDNSS {
				add(ref, "ipv6 nd ra dns server "+d)
			}
			if r.NoDefault {
				add(ref, "ipv6 nd ra no-default-route")
			}
			if r.NAT64Prefix != "" {
				add(ref, "ipv6 nd ra nat64-prefix "+r.NAT64Prefix)
			}
			for _, p := range r.Prefixes {
				add(ref, "ipv6 nd prefix "+p)
			}
			if r.Managed {
				add(ref, "ipv6 nd managed-config-flag")
			}
			if r.Other {
				add(ref, "ipv6 nd other-config-flag")
			}
			for _, l := range raExtraLines(r) {
				add(ref, l)
			}
		}
	}
	if m := c.MPLS; m != nil {
		for _, n := range m.Interfaces {
			add(n, "mpls ip")
		}
		for _, b := range m.IfBackends {
			add(b.Name, "mpls forwarding backend "+b.Backend)
		}
		for _, n := range m.IGPSyncOff { // ldp_igp_sync.go
			add(n, "no mpls ldp igp sync")
		}
	}
	if c.TE != nil { // ios_te.go
		for _, i := range c.TE.Interfaces {
			for _, l := range i.lines() {
				add(i.Name, l)
			}
		}
	}
	for _, n := range c.MPLSBGPForwarding { // mpls_bgp.go
		add(n, "mpls bgp forwarding")
	}
	renderVPP(w, sep, c.VPP)
	xcIfs, xcLines := l2vpnInterfaceLines(c.L2VPN)
	for i := range xcIfs {
		for _, line := range xcLines[i] {
			add(xcIfs[i], line)
		}
	}
	dhcpInterfaceLines(c.DHCPRelay, add)
	portSecInterfaceLines(c, add)     // layer 2: port security (ios_portsec.go)
	dot1xInterfaceLines(c.Dot1x, add) // layer 2: port access control (ios_dot1x.go)
	supplicantInterfaceLines(c.Supplicant, add)
	subscriberInterfaceLines(c.Subscribers, add) // subscriber_config.go
	macsecInterfaceLines(c.MACsec, add)
	stormInterfaceLines(c, add)
	cdpInterfaceLines(c, add)
	udldInterfaceLines(c, add)
	cfmInterfaceLines(c.CFM, add) // Ethernet OAM (ios_cfm.go)
	linkOAMLines(c.LinkOAM, add)
	if c.L2 != nil {
		for _, s := range c.L2.PVLANSVIs { // pvlan.go
			add(s.Interface, "private-vlan mapping "+s.Secondary)
		}
	}
	renderDot1x(w, sep, c.Dot1x)
	renderControlPolicies(w, sep, c.Subscribers)
	renderSupplicant(c.Supplicant, w, sep)
	guardInterfaceLines(c.LANGuard, add)
	renderLANGuard(w, sep, c.LANGuard) // ios_languard.go
	for _, l := range dnsInterfaceLines(c) {
		add(l[0], l[1])
	}
	srv6InterfaceLines(c, add)
	renderSRv6(w, sep, c.SRv6) // srv6_config.go
	renderMPLS(w, sep, c.MPLS)
	if c.L2VPNXDP != "" {
		w(0, "l2vpn xdp-mode %s", c.L2VPNXDP)
		sep()
	}
	renderSegmentRouting(w, sep, c.SegmentRouting) // ios_sr.go
	renderTE(w, sep, c.TE)                         // ios_te.go
	renderPerfMeasure(w, sep, c.PerfMeasure)       // flexalgo_config.go
	renderL2VPN(w, sep, c.L2VPN)
	renderVRFDefs(w, sep, c.VRFs)
	renderWGMesh(w, sep, c.WGMesh)
	for _, l := range c.MDNSLists {
		w(0, "mdns service-list %s", l.Name)
		for _, m := range l.Match {
			w(1, "match %s", m)
		}
		sep()
	}
	sort.SliceStable(order, func(i, j int) bool { return ifaceLess(order[i], order[j]) })
	for _, ref := range order {
		w(0, "interface %s", ref)
		for _, l := range ifLines[ref] {
			w(1, "%s", l)
		}
		sep()
	}

	// BGP
	if bg := c.BGP; bg != nil {
		if bg.legacyActivation() {
			bg = bg.settledCopy() // written out with explicit activation states (bgp_af.go)
		}
		w(0, "router bgp %d", bg.ASN)
		if bg.defaultIPv4() { // always written: text without it is read with the old rule (bgp_af.go)
			w(1, "bgp default ipv4-unicast")
		} else {
			w(1, "no bgp default ipv4-unicast")
		}
		if bg.NoRTFilter { // bgp_labels.go
			w(1, "no bgp default route-target filter")
		}
		if bg.NoFastExternalFallover { // bgp_fallover.go
			w(1, "no bgp fast-external-fallover")
		}
		if bg.Listen != "" && bg.Listen != ":179" {
			w(1, "bgp listen %s", bg.Listen)
		}
		if bg.ConnectRetry != 0 && bg.ConnectRetry != 5 {
			w(1, "bgp connect-retry %d", bg.ConnectRetry)
		}
		if bg.BMPCollector != "" {
			w(1, "bgp bmp collector %s", bg.BMPCollector)
		}
		if bg.FlowInterface != "" {
			w(1, "bgp flowspec interface %s", bg.FlowInterface)
		}
		for _, r := range bg.FlowRules {
			w(1, "bgp flowspec discard %s", r)
		}
		if bg.ClusterID != "" {
			w(1, "bgp cluster-id %s", bg.ClusterID)
		}
		if bg.GracefulRestart {
			w(1, "bgp graceful-restart")
			if bg.RestartTime != 0 {
				w(1, "bgp graceful-restart restart-time %d", bg.RestartTime)
			}
			if bg.StalePathTime != 0 {
				w(1, "bgp graceful-restart stalepath-time %d", bg.StalePathTime)
			}
			if bg.SelectDeferTime != 0 {
				w(1, "bgp graceful-restart select-defer-time %d", bg.SelectDeferTime)
			}
			renderLLGR(w, bg) // bgp_llgr.go
		}
		for _, o := range []struct {
			on   bool
			text string
		}{{bg.RequirePolicy, "bgp ebgp-requires-policy"}, {bg.RPKICache != "", "bgp rpki cache " + bg.RPKICache}, {bg.RejectInvalid, "bgp rpki reject-invalid"}, {bg.AlwaysCompareMED, "bgp always-compare-med"}, {bg.DeterministicMED, "bgp deterministic-med"},
			{bg.ASPathIgnore, "bgp bestpath as-path ignore"}, {bg.ASPathMultipathRelax, "bgp bestpath as-path multipath-relax"},
			{bg.CompareRouterID, "bgp bestpath compare-routerid"}, {bg.MEDMissingAsWorst, "bgp bestpath med missing-as-worst"}} {
			if o.on {
				w(1, "%s", o.text)
			}
		}
		for _, l := range append(renderRPKIServers(bg), renderASPA(bg)...) { // bgp_rpki_multi.go, aspa.go
			w(1, "%s", l)
		}
		if bg.ConfedID != 0 {
			w(1, "bgp confederation identifier %d", bg.ConfedID)
			for _, p := range bg.ConfedPeers {
				w(1, "bgp confederation peers %d", p)
			}
		}
		if dp := bg.Dampening; dp != nil {
			c := dp.withDefaults()
			w(1, "bgp dampening %d %d %d %d", c.HalfLife, c.Reuse, c.Suppress, c.MaxSuppress)
		}
		if bg.DefaultLocalPref != 0 {
			w(1, "bgp default local-preference %d", bg.DefaultLocalPref)
		}
		if bg.GracefulShutdown { // protocols area (bgp_gshut.go)
			w(1, "bgp graceful-shutdown")
		}
		for _, l := range renderBGPExtras(bg) { // bgp_afopts.go
			w(1, "%s", l)
		}
		if bg.MaximumPathsEBGP > 0 {
			w(1, "maximum-paths %d", bg.MaximumPathsEBGP)
		}
		if d := bg.Distance; d != nil { // protocols area (bgp_qol.go)
			w(1, "distance bgp %d %d %d", d.External, d.Internal, d.Local)
		}
		if bg.MaximumPathsIBGP > 0 {
			w(1, "maximum-paths ibgp %d", bg.MaximumPathsIBGP)
		}
		for _, ag := range bg.Aggregates {
			l := "aggregate-address " + ag.Prefix
			if ag.ASSet {
				l += " as-set"
			}
			if ag.SummaryOnly {
				l += " summary-only"
			}
			w(1, "%s", l)
		}
		if bg.HoldTime != 0 && bg.HoldTime != 90 {
			w(1, "timers bgp %d %d", max(bg.HoldTime/3, 1), bg.HoldTime)
		}
		if lim := bg.listenLimit(); lim > 0 {
			w(1, "bgp listen limit %d", lim)
		}
		renderBGPTemplates(w, bg) // bgp_template.go
		groups := make([]string, 0, len(bg.PeerGroups))
		for name := range bg.PeerGroups {
			groups = append(groups, name)
		}
		sort.Strings(groups)
		for _, name := range groups {
			g := bg.PeerGroups[name]
			g.Address = name
			w(1, "neighbor %s peer-group", name)
			if g.hasRemoteAS() {
				w(1, "neighbor %s remote-as %s", name, remoteASText(g))
			}
			renderNeighbor(w, g)
		}
		// after the peer groups they name: the text is typed back in this order
		for _, lr := range bg.ListenRanges {
			w(1, "bgp listen range %s peer-group %s", lr.Prefix, lr.PeerGroup)
		}
		for _, n := range bg.Neighbors {
			if n.Interface { // ios_unnum.go
				for _, l := range interfaceNeighborLines(n) {
					w(1, "%s", l)
				}
				renderNeighbor(w, n)
				continue
			}
			if n.hasRemoteAS() {
				w(1, "neighbor %s remote-as %s", n.Address, remoteASText(n))
			}
			if n.PeerGroup != "" {
				w(1, "neighbor %s peer-group %s", n.Address, n.PeerGroup)
			}
			renderNeighbor(w, n)
		}
		for _, fam := range []string{"ipv4", "ipv6", "ipv4-multicast", "ipv6-multicast", "ipv4-vpn", "ipv6-vpn", "rtfilter", "ipv4-flowspec", "ipv6-flowspec", "evpn", "vpls", "link-state", "ipv4-mvpn", "ipv6-mvpn", "ipv4-sr-policy", "ipv6-sr-policy"} {
			var lines []string
			meshLines := func(name string, n NeighborConfig) {
				if mode := n.SendLabel[fam]; mode != "" {
					line := "neighbor " + name + " send-label"
					if mode == "explicit-null" {
						line += " explicit-null"
					}
					lines = append(lines, line)
				}
				if contains(n.WGDiscovery, fam) {
					lines = append(lines, "neighbor "+name+" tunnel-encapsulation wireguard send receive")
				}
				if contains(n.WGVPN, fam) {
					lines = append(lines, "neighbor "+name+" next-hop wireguard-overlay")
				}
			}
			activation := func(name string, n NeighborConfig) {
				if hasFamily(n.Families, fam) {
					lines = append(lines, fmt.Sprintf("neighbor %s activate", name))
				} else if hasFamily(n.Deactivated, fam) {
					lines = append(lines, fmt.Sprintf("no neighbor %s activate", name))
				}
			}
			for _, name := range groups {
				meshLines(name, bg.PeerGroups[name])
				activation(name, bg.PeerGroups[name])
				lines = append(lines, renderAFPolicy(name, bg.PeerGroups[name].AFPolicy[fam])...) // bgp_afpolicy.go
				lines = append(lines, renderNeighborAFOptions(name, bg.PeerGroups[name].AFOptions[fam])...)
			}
			for _, n := range bg.Neighbors {
				meshLines(n.Address, n)
				activation(n.Address, n)
				lines = append(lines, renderAFPolicy(n.Address, n.AFPolicy[fam])...)
				lines = append(lines, renderNeighborAFOptions(n.Address, n.AFOptions[fam])...) // bgp_afopts.go
			}
			withRM := func(line, rm string) string {
				if rm != "" {
					return line + " route-map " + rm
				}
				return line
			}
			originate := func(name string, n NeighborConfig) {
				if fam == "rtfilter" && n.RTCDefault {
					lines = append(lines, "neighbor "+name+" default-originate")
				}
				if n.DefaultOriginate && contains(n.DefaultOriginateFamilies, fam) {
					lines = append(lines, withRM("neighbor "+name+" default-originate", n.DefaultOriginateMap))
				}
			}
			for _, name := range groups {
				originate(name, bg.PeerGroups[name])
			}
			for _, n := range bg.Neighbors {
				originate(n.Address, n)
			}
			for _, nw := range bg.Networks {
				p := netip.MustParsePrefix(nw)
				switch {
				case fam == "ipv4" && p.Addr().Is4():
					lines = append(lines, withRM(fmt.Sprintf("network %s mask %s", p.Addr(), maskString(p.Bits())), bg.NetworkRouteMap[nw]))
				case fam == "ipv6" && p.Addr().Is6():
					lines = append(lines, withRM("network "+p.String(), bg.NetworkRouteMap[nw]))
				}
			}
			lines = append(lines, renderBackdoor(bg.Backdoor, fam)...) // bgp_afopts.go
			lines = append(lines, renderBGPAFOptions(bg.AFOptions[fam])...)
			for _, nw := range bg.MulticastNetworks {
				p := netip.MustParsePrefix(nw)
				if fam == "ipv4-multicast" && p.Addr().Is4() {
					lines = append(lines, fmt.Sprintf("network %s mask %s", p.Addr(), maskString(p.Bits())))
				} else if fam == "ipv6-multicast" && p.Addr().Is6() {
					lines = append(lines, "network "+p.String())
				}
			}
			if fam == "ipv4" {
				for _, r := range bg.Redistribute {
					lines = append(lines, withRM("redistribute "+r, bg.RedistRouteMap[r]))
				}
			}
			if len(lines) == 0 {
				continue
			}
			w(1, "!")
			w(1, "address-family %s", map[string]string{"ipv4": "ipv4 unicast", "ipv6": "ipv6 unicast", "ipv4-multicast": "ipv4 multicast", "ipv6-multicast": "ipv6 multicast", "evpn": "l2vpn evpn", "vpls": "l2vpn vpls", "link-state": "link-state link-state",
				"ipv4-mvpn": "ipv4 mvpn", "ipv6-mvpn": "ipv6 mvpn", "ipv4-sr-policy": "ipv4 sr-policy", "ipv6-sr-policy": "ipv6 sr-policy",
				"ipv4-flowspec": "ipv4 flowspec", "ipv6-flowspec": "ipv6 flowspec", "rtfilter": "rtfilter unicast", "ipv4-vpn": "vpnv4 unicast", "ipv6-vpn": "vpnv6 unicast"}[fam])
			for _, l := range lines {
				w(2, "%s", l)
			}
			w(1, "exit-address-family")
		}
		renderVRFBGP(w, c.VRFs)
		var mdnsLines []string
		if bg.MDNSAll {
			mdnsLines = append(mdnsLines, "neighbor all activate")
		}
		mdnsNeighbor := func(name string, n NeighborConfig) {
			if n.MDNS {
				mdnsLines = append(mdnsLines, "neighbor "+name+" activate")
			}
			for _, l := range n.MDNSIn {
				mdnsLines = append(mdnsLines, "neighbor "+name+" service-list "+l+" in")
			}
			for _, l := range n.MDNSOut {
				mdnsLines = append(mdnsLines, "neighbor "+name+" service-list "+l+" out")
			}
		}
		for _, name := range groups {
			mdnsNeighbor(name, bg.PeerGroups[name])
		}
		for _, n := range bg.Neighbors {
			mdnsNeighbor(n.Address, n)
		}
		if len(mdnsLines) > 0 {
			w(1, "!")
			w(1, "address-family mdns")
			for _, l := range mdnsLines {
				w(2, "%s", l)
			}
			w(1, "exit-address-family")
		}
		sep()
	}
	for _, in := range c.igpInstances() {
		if o := in.OSPF6; o != nil && !o.v3 {
			w(0, "%s", in.routerLine("ipv6 router ospf"))
			if o.RouterID != "" {
				w(1, "router-id %s", o.RouterID)
			}
			if o.GRHelperDisable {
				w(1, "graceful-restart helper disable")
			}
			renderIGPGR(w, "graceful-restart", o.GR) // ios_igpgr.go
			if o.HelloInterval != 0 && o.HelloInterval != 10 {
				w(1, "hello-interval %d", o.HelloInterval)
			}
			if o.DeadInterval != 0 && o.DeadInterval != 4*max(o.HelloInterval, 10) && !(o.HelloInterval != 0 && o.DeadInterval == 4*o.HelloInterval) {
				w(1, "dead-interval %d", o.DeadInterval)
			}
			for _, i := range o.Interfaces {
				if i.Passive {
					w(1, "passive-interface %s", i.Name)
				}
			}
			renderIGPOptions(w, &o.IGPOptions) // protocols area (ios_protocols.go)
			renderOSPFRedistOpts(w, "ospf6", &o.IGPOptions)
			renderOSPF6Options(w, &o.OSPF6Options)
			renderMaxMetric(w, o.MaxMetric) // ospf6_maxmetric.go
			for _, r := range o.Redistribute {
				w(1, "%s", igpRedistLine(r, o.RedistOptions[r]))
			}
			renderAreas6(w, o.Areas) // ios_ospfv3.go
			sep()
		}
	}
	renderOSPFv3(w, sep, c.OSPFv3) // ios_ospfv3.go
	renderLISP(w, sep, c.LISP)     // ios_lisp.go
	for _, in := range c.igpInstances() {
		if o := in.OSPF; o != nil {
			w(0, "%s", in.routerLine("router ospf"))
			if o.RouterID != "" {
				w(1, "router-id %s", o.RouterID)
			}
			if o.GRHelperDisable {
				w(1, "graceful-restart helper disable")
			}
			renderIGPGR(w, "nsf ietf", o.GR)                                  // ios_igpgr.go
			for _, l := range append(srIGPLines(o.SR), teIGPLines(o.TE)...) { // ios_sr.go, ios_te.go
				w(1, "%s", l)
			}
			for _, l := range o.FlexAlgoIGP.lines(true) { // flexalgo_config.go
				w(1, "%s", l)
			}
			if o.LDPSync { // ldp_igp_sync.go
				w(1, "mpls ldp sync")
			}
			if o.HelloInterval != 0 && o.HelloInterval != 10 {
				w(1, "hello-interval %d", o.HelloInterval)
			}
			if o.DeadInterval != 0 && o.DeadInterval != 4*max(o.HelloInterval, 10) && !(o.HelloInterval != 0 && o.DeadInterval == 4*o.HelloInterval) {
				w(1, "dead-interval %d", o.DeadInterval)
			}
			for _, i := range o.Interfaces {
				if i.Passive {
					w(1, "passive-interface %s", ifLabel(i.Name, i.Address))
				}
			}
			renderIGPOptions(w, &o.IGPOptions) // protocols area (ios_protocols.go)
			renderOSPFv2(w, o)
			for _, r := range o.Redistribute {
				w(1, "%s", igpRedistLine(r, o.RedistOptions[r]))
			}
			for _, a := range o.Areas {
				for _, l := range ospfAreaLines(a) { // ospf_areaopts.go
					w(1, "%s", l)
				}
			}
			sep()
		}
	}
	for _, in := range c.igpInstances() {
		if is := in.ISIS; is != nil {
			w(0, "%s", in.routerLine("router isis"))
			if is.NET != "" {
				w(1, "net %s", is.NET)
			}
			if is.Hostname != "" {
				w(1, "hostname %s", is.Hostname)
			}
			for _, ln := range isisRouterLines(is) {
				w(1, "%s", ln)
			}
			for _, i := range is.Interfaces {
				if i.Passive {
					w(1, "passive-interface %s", ifLabel(i.Name, i.Address))
				}
			}
			for _, r := range is.Redistribute {
				w(1, "%s", isisRedistLine(is, r)) // protocols area (isis_redist.go, isis_levels.go)
			}
			for _, ln := range isisAFLines(is) { // isis_opts.go
				w(1, "%s", ln)
			}
			sep()
		}
	}
	renderRIP(c, w, sep)                                                // ios_rip.go
	renderEIGRP(c, w, sep)                                              // ios_eigrp.go
	renderBabel(c, w, sep)                                              // ios_babel.go
	if renderPIMGlobal(c, func(f string, a ...any) { w(0, f, a...) }) { // multicast (ios_pim.go)
		sep()
	}
	if renderPIM6Global(c, func(f string, a ...any) { w(0, f, a...) }) {
		sep()
	}
	if bf := c.BFD; bf != nil {
		w(0, "bfd")
		bset := func(d int, p BFDProfile) {
			if p.DetectMult != 0 {
				w(d, "detect-multiplier %d", p.DetectMult)
			}
			if p.MinRx != 0 {
				w(d, "receive-interval %d", p.MinRx)
			}
			if p.MinTx != 0 {
				w(d, "transmit-interval %d", p.MinTx)
			}
			if p.Echo {
				w(d, "echo-mode")
			}
			if p.EchoTx != 0 {
				w(d, "echo transmit-interval %d", p.EchoTx)
			}
			if p.EchoRx != 0 {
				w(d, "echo receive-interval %d", p.EchoRx)
			}
			if p.Demand {
				w(d, "demand-mode")
			}
			if p.Passive {
				w(d, "passive-mode")
			}
			if p.Shutdown {
				w(d, "shutdown")
			}
		}
		for _, p := range bf.Profiles {
			w(1, "profile %s", p.Name)
			bset(2, p)
		}
		for _, p := range bf.Peers {
			line := "peer " + p.Address
			if p.Multihop {
				line += " multihop"
			}
			if p.LocalAddress != "" {
				line += " local-address " + p.LocalAddress
			}
			if p.Interface != "" {
				line += " interface " + p.Interface
			}
			if p.VRF != "" {
				line += " vrf " + p.VRF
			}
			w(1, "%s", line)
			if p.Profile != "" {
				w(2, "profile %s", p.Profile)
			}
			if p.Description != "" {
				w(2, "description %s", p.Description)
			}
			if p.MinimumTTL != 0 {
				w(2, "minimum-ttl %d", p.MinimumTTL)
			}
			bset(2, p.BFDProfile)
		}
		sep()
	}
	if e := c.EVPN; e != nil {
		if e.Site != 0 {
			w(0, "evpn multisite border-gateway %d", e.Site)
		}
	}
	if e := c.EVPN; e != nil && !e.onlySite() {
		// instances and segments have blocks of their own: a header that says nothing is not
		// shown beside them, or it would stay when the last of them is removed
		if !e.onlyBlocks() {
			w(0, "l2vpn evpn")
		}
		if e.VTEP != "" {
			w(1, "vtep source %s", e.VTEP)
		}
		renderEVPNGlobals(w, e)
		for _, v := range e.VNIs {
			w(1, "vni %d", v.VNI)
			if v.RouteTarget != "" {
				w(2, "route-target both %s", v.RouteTarget)
			}
			for _, rt := range v.ImportRT {
				w(2, "route-target import %s", rt)
			}
			for _, rt := range v.ExportRT {
				w(2, "route-target export %s", rt)
			}
			if v.Bridge != "" {
				w(2, "bridge %s", v.Bridge)
			}
			if v.VXLAN != "" {
				w(2, "vxlan-interface %s", v.VXLAN)
			}
			for _, l := range irbVNILines(v) { // evpn_irb_config.go
				w(2, "%s", l)
			}
			for _, p := range v.Ports {
				w(2, "member interface %s", ifLabel(p.Name, p.Address))
			}
			for _, l := range staticMACLines(v) { // evpn_mobility.go
				w(2, "%s", l)
			}
		}
		sep()
		renderEVPNSegments(w, sep, e)
		renderEVPNInstances(w, sep, e)
	}

	renderPolicy(w, sep, c.Policy)
	renderTracking(c, w, sep)
	renderMWAN(c, w, sep) // multi-WAN (ios_mwan.go)
	// HA: conntrack sync (ios_ha.go)
	renderFHRP(c, w, sep) // fhrp version vrrp (fhrp.go)
	renderRedundancy(c, w, sep)
	renderVPC(c, w, sep)     // multichassis port-channels (mlag_config.go)
	renderPortMap(c, w, sep) // NAT: ip nat port-mapping (ios_portmap.go)
	renderTFTP(c, w, sep)    // services: tftp-server (tftp.go)
	// services: sysctl, ip forward-protocol (sysctl.go, udp_forward.go)
	renderSysctls(c, w, sep)
	renderUDPForward(c, w, sep)

	// static routes
	for _, sr := range c.StaticRoutes {
		w(0, "%s", staticRouteLine(sr, ""))
	}
	if wn := c.WAN; wn != nil && wn.Mode == "static" {
		w(0, "ip route 0.0.0.0 0.0.0.0 %s", wn.Gateway)
	}
	vrfRoutes := false
	for _, v := range c.VRFs {
		for _, sr := range v.StaticRoutes {
			w(0, "%s", staticRouteLine(sr, v.Name))
			vrfRoutes = true
		}
	}
	if len(c.StaticRoutes) > 0 || vrfRoutes || (c.WAN != nil && c.WAN.Mode == "static") {
		sep()
	}

	renderAddressLists(c, w, sep) // firewall: address lists (ios_addrlist.go)
	renderObjectGroups(c, w, sep) // firewall: object groups
	// NAT and firewall
	renderConntrack(c.Conntrack, w, sep)
	renderMAPDomains(c, w, sep) // map_config.go
	if f := c.Firewall; f != nil {
		renderTimeRanges(f, w, sep)
		renderExtACLs(f, w, sep)
		renderMACACLs(f, w, sep) // bridge firewall (ios_fwbridge.go)
		renderZones(f, w, sep)
		renderNAT(f, w, sep)
		renderNATRules(f, w, sep) // VyOS-style source rules (nat_rule.go)
		renderNAT64(f, w, sep)
		// a firewall with nothing configured (a bare "firewall" line) is still on: its
		// ruleset is loaded. Nothing else would bring it back when the text is read.
		if f.InputPolicy != "" || f.ForwardPolicy != "" || f.MSSClamp || len(f.Rules) > 0 || f.Acceleration != nil || fwEmpty(f) || fwModeUsed(f) {
			w(0, "firewall")
			renderFWMode(f, w)
			if f.InputPolicy != "" {
				w(1, "input-policy %s", f.InputPolicy)
			}
			if f.ForwardPolicy != "" {
				w(1, "forward-policy %s", f.ForwardPolicy)
			}
			if f.MSSClamp {
				w(1, "mss-clamp")
			}
			renderFWAccel(f, w)
			for _, r := range f.Rules {
				ch := r.Chain
				if ch == "" {
					ch = "forward"
				}
				line := fmt.Sprintf("rule %s %s", ch, r.Action)
				for _, kv := range [][2]string{{"in", r.In}, {"out", r.Out}, {"src", r.Src}, {"dst", r.Dst}, {"proto", r.Proto}, {"dport", r.DPort}} {
					if kv[1] != "" {
						line += " " + kv[0] + " " + kv[1]
					}
				}
				if r.Log {
					line += " log"
				}
				if r.Comment != "" {
					line += " comment " + r.Comment
				}
				w(1, "%s", line)
			}
		}
		if len(f.SourceNAT)+len(f.OutsideNAT)+len(f.NATPools)+len(f.PortForwards)+len(f.NAT66) > 0 || f.CGN != nil || f.InputPolicy != "" || f.ForwardPolicy != "" || f.MSSClamp || len(f.Rules) > 0 || f.Acceleration != nil || fwEmpty(f) || fwModeUsed(f) {
			sep()
		}
	}
	renderQoS(c.QoS, w, sep)             // QoS area (ios_qos.go)
	renderKeyChains(c.KeyChains, w, sep) // protocols area (keychain.go)
	renderMACsec(c.MACsec, w, sep)       // key chains and MKA policies (macsec_config.go)
	renderPKI(c, w, sep)                 // PKI (ios_pki.go)
	renderIPsec(c.IPsec, w, sep)         // IPsec (ios_ipsec.go)
	renderPPPServer(c, w, sep)           // PPPoE server: users and pools (pppoe_server.go)
	renderVPDN(c.VPDN, w, sep)           // L2TP version 2 (vpdn.go)
	w(0, "end")
	return b.String()
}

// ifaceLess orders interface names naturally (eth2 < eth10), addresses last.
func ifaceLess(a, b string) bool {
	_, ea := netip.ParseAddr(a)
	_, eb := netip.ParseAddr(b)
	if (ea == nil) != (eb == nil) {
		return ea != nil
	}
	split := func(s string) (string, int) {
		i := len(s)
		for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
			i--
		}
		n, _ := strconv.Atoi(s[i:])
		return s[:i], n
	}
	pa, na := split(a)
	pb, nb := split(b)
	if pa != pb {
		return pa < pb
	}
	if na != nb {
		return na < nb
	}
	return a < b
}

// ---------------------------------------------------------------- loading

// configFromBytes parses a configuration that somebody sends, in either format. Stored
// ones, which an older release may have written, take configFromFile.
func configFromBytes(data []byte) (*Config, error) {
	if isJSONConfig(data) {
		return configFromFile(data) // nobody types JSON: what is missing is what older releases did
	}
	return parseIOS(string(data))
}

func renderVRFDefs(w func(depth int, f string, a ...any), sep func(), vrfs []VRFConfig) {
	for _, v := range vrfs {
		w(0, "vrf definition %s", v.Name)
		if v.RD != "" {
			w(1, "rd %s", v.RD)
		}
		for _, rt := range v.RouteTargets {
			w(1, "route-target both %s", rt)
		}
		for _, rt := range v.ImportRT {
			w(1, "route-target import %s", rt)
		}
		for _, rt := range v.ExportRT {
			w(1, "route-target export %s", rt)
		}
		if v.VNI != 0 {
			w(1, "vni %d", v.VNI)
		}
		if v.VNIExternal != 0 {
			w(1, "vni %d %s", v.VNIExternal, fabricWord)
		}
		renderFabricRTs(w, &v) // evpn_fabricvni.go
		if v.HostRoutes {
			w(1, "evpn host-routes")
		}
		if v.Table != 0 {
			w(1, "table %d", v.Table)
		}
		if v.Label != 0 {
			w(1, "mpls label %d", v.Label)
		}
		if v.ImportMap != "" {
			w(1, "import map %s", v.ImportMap)
		}
		if v.ExportMap != "" {
			w(1, "export map %s", v.ExportMap)
		}
		if s := v.ExportStatic; s != nil { // vrfleak_static.go
			if *s {
				w(1, "export static")
			} else {
				w(1, "no export static")
			}
		}
		if v.SNMPContext != "" {
			w(1, "snmp context %s", v.SNMPContext)
		}
		renderVRFWG(w, v.WG)
		renderVRFMVPN(w, &v) // mvpn_config.go
		sep()
	}
}

// renderVRFBGP renders the "address-family ipv4|ipv6 vrf NAME" blocks.
func renderVRFBGP(w func(depth int, f string, a ...any), vrfs []VRFConfig) {
	withRM := func(line, rm string) string {
		if rm != "" {
			return line + " route-map " + rm
		}
		return line
	}
	for _, v := range vrfs {
		vb := v.BGP
		if vb == nil {
			continue
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			lines := vrfGroupLines(vb, fam) // bgp_vrfgroup.go
			for _, n := range vb.Neighbors {
				lines = append(lines, vrfNeighborLines(n, fam)...)
			}
			for _, nw := range vb.Networks {
				p := netip.MustParsePrefix(nw)
				switch {
				case fam == "ipv4" && p.Addr().Is4():
					lines = append(lines, withRM(fmt.Sprintf("network %s mask %s", p.Addr(), maskString(p.Bits())), vb.NetworkRouteMap[nw]))
				case fam == "ipv6" && p.Addr().Is6():
					lines = append(lines, withRM("network "+p.String(), vb.NetworkRouteMap[nw]))
				}
			}
			lines = append(lines, renderBackdoor(vb.Backdoor, fam)...) // bgp_afopts.go
			lines = append(lines, renderBGPAFOptions(vb.AFOptions[fam])...)
			lines = append(lines, renderVRFSRv6(vb.SRv6[fam])...) // srv6_config.go
			if fam == "ipv4" || len(lines) > 0 {
				for _, r := range vb.Redistribute {
					lines = append(lines, withRM("redistribute "+r, vb.RedistRouteMap[r]))
				}
			}
			if d := vb.Distance; d != nil && fam == "ipv4" {
				lines = append(lines, fmt.Sprintf("distance bgp %d %d %d", d.External, d.Internal, d.Local))
			}
			if len(lines) == 0 {
				continue
			}
			w(1, "!")
			w(1, "address-family %s vrf %s", fam, v.Name)
			for _, l := range lines {
				w(2, "%s", l)
			}
			w(1, "exit-address-family")
		}
	}
}

// renderNeighborOptions writes the per-neighbor options that have no address
// family: limits, AS rewriting, timers and security.
func renderNeighborOptions(w func(int, string, ...any), n NeighborConfig) {
	for _, l := range n.SlowPeer.lines() { // bgp_slowpeer.go
		w(1, "neighbor %s %s", n.Address, l)
	}
	for _, p := range n.FlowAccept {
		w(1, "neighbor %s flowspec-accept %s", n.Address, p)
	}
	if n.MaxPrefix > 0 {
		l := fmt.Sprintf("neighbor %s maximum-prefix %d", n.Address, n.MaxPrefix)
		if n.MaxPrefixWarnOnly {
			l += " warning-only"
		}
		if n.MaxPrefixRestart > 0 {
			l += fmt.Sprintf(" restart %d", n.MaxPrefixRestart)
		}
		w(1, "%s", l)
	}
	if n.AllowASIn > 0 {
		w(1, "neighbor %s allowas-in %d", n.Address, n.AllowASIn)
	}
	if n.ASOverride {
		w(1, "neighbor %s as-override", n.Address)
	}
	switch n.RemovePrivateAS {
	case "all":
		w(1, "neighbor %s remove-private-as all", n.Address)
	case "replace":
		w(1, "neighbor %s remove-private-as all replace-as", n.Address)
	}
	if n.LocalAS != 0 {
		l := fmt.Sprintf("neighbor %s local-as %d", n.Address, n.LocalAS)
		if n.LocalASNoPrepend {
			l += " no-prepend"
			if n.LocalASReplace {
				l += " replace-as"
			}
		}
		w(1, "%s", l)
	}
	if n.EBGPMultihop > 0 {
		w(1, "neighbor %s ebgp-multihop %d", n.Address, n.EBGPMultihop)
	}
	if n.TTLSecurity > 0 {
		w(1, "neighbor %s ttl-security hops %d", n.Address, n.TTLSecurity)
	}
	if n.ExtendedNextHop {
		w(1, "neighbor %s capability extended-nexthop", n.Address)
	}
	if n.DisableConnectedCheck {
		w(1, "neighbor %s disable-connected-check", n.Address)
	}
	if n.GracefulRestartDisable {
		w(1, "neighbor %s graceful-restart-disable", n.Address)
	}
	if n.BFD {
		line := "bfd"
		if n.BFDMode != "" {
			line += " " + n.BFDMode
		}
		if n.BFDStrict {
			line += " strict-mode"
		}
		if n.BFDProfile != "" {
			line += " profile " + n.BFDProfile
		}
		w(1, "neighbor %s %s", n.Address, line)
	}
	if k := n.TCPAO; k != nil {
		w(1, "neighbor %s tcp-ao %s %d %d %s", n.Address, k.Algorithm, k.SendID, k.ReceiveID, k.Key)
	}
	if n.Password != "" {
		w(1, "neighbor %s password %s", n.Address, n.Password)
	}
	if n.HoldTime > 0 || n.Keepalive > 0 {
		w(1, "neighbor %s timers %d %d", n.Address, n.Keepalive, n.HoldTime)
	}
	if n.Shutdown && n.ShutdownMessage != "" { // bgp_shutdown_msg.go
		w(1, "neighbor %s shutdown message %s", n.Address, n.ShutdownMessage)
	} else if n.Shutdown {
		w(1, "neighbor %s shutdown", n.Address)
	}
	if n.NextHopUnchanged {
		w(1, "neighbor %s next-hop-unchanged", n.Address)
	}
	switch n.AddPath {
	case "tx-all", "both":
		w(1, "neighbor %s addpath-tx-all-paths", n.Address)
	case "tx-best-per-as":
		w(1, "neighbor %s addpath-tx-bestpath-per-AS", n.Address)
	}
	if n.AddPath == "rx" || n.AddPath == "both" || n.AddPathRX {
		w(1, "neighbor %s addpath-rx", n.Address)
	}
	if n.AddPathLimit > 0 {
		w(1, "neighbor %s addpath-limit %d", n.Address, n.AddPathLimit)
	}
	if n.AdvertiseMap != "" {
		w(1, "neighbor %s advertise-map %s %s-map %s", n.Address, n.AdvertiseMap, n.ConditionType, n.ConditionMap)
	}
	if n.DefaultOriginate && len(n.DefaultOriginateFamilies) == 0 { // else in the address family
		if n.DefaultOriginateMap != "" {
			w(1, "neighbor %s default-originate route-map %s", n.Address, n.DefaultOriginateMap)
		} else {
			w(1, "neighbor %s default-originate", n.Address)
		}
	}
}

// nextHopSelfAll is "neighbor X next-hop-self all" (IOS) or "... force" (FRR):
// reflected iBGP routes get this router's next hop too.
func nextHopSelfAll(n *NeighborConfig, _ []string) error {
	n.NextHopSelf, n.NextHopSelfAll = true, true
	return nil
}

// renderNeighbor writes one neighbor's (or peer group's) settings, except its
// remote-as for a neighbor, which comes first.
func renderNeighbor(w func(int, string, ...any), n NeighborConfig) {
	if n.WGOverlay {
		w(1, "neighbor %s transport overlay", n.Address)
	}
	if n.Description != "" {
		w(1, "neighbor %s description %s", n.Address, n.Description)
	}
	if n.Port != 0 && n.Port != 179 {
		w(1, "neighbor %s port %d", n.Address, n.Port)
	}
	if n.Passive {
		w(1, "neighbor %s transport connection-mode passive", n.Address)
	}
	if n.LocalAddress != "" {
		w(1, "neighbor %s update-source %s", n.Address, n.LocalAddress)
	}
	if n.NextHopSelfAll {
		w(1, "neighbor %s next-hop-self all", n.Address)
	} else if n.NextHopSelf {
		w(1, "neighbor %s next-hop-self", n.Address)
	}
	if n.LocalRole != "" { // bgp_role.go
		w(1, "%s", n.localRoleLine())
	}
	if n.RouteServer {
		w(1, "neighbor %s route-server", n.Address)
	}
	if n.RouteServerClient {
		w(1, "neighbor %s route-server-client", n.Address)
	}
	if n.RRClient {
		w(1, "neighbor %s route-reflector-client", n.Address)
	}
	renderNeighborOptions(w, n)
	if n.NextHopIPv6 != "" {
		w(1, "neighbor %s next-hop-ipv6 %s", n.Address, n.NextHopIPv6)
	}
	renderNeighborPolicy(w, n)
	renderNeighborInherit(w, n) // bgp_template.go
}

// remoteASText is the remote-as argument: a number, "external" or "internal".
func remoteASText(n NeighborConfig) string {
	if n.RemoteASType != "" {
		return n.RemoteASType
	}
	return strconv.FormatUint(uint64(n.RemoteAS), 10)
}
