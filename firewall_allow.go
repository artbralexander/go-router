package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The firewall must not cut off what the router itself is configured to run. These
// accept rules are derived from the configuration, so nothing is open for a feature
// that is off, and a protocol is open only to its configured peers or interfaces.
// They are added when the input chain would otherwise drop the traffic: under
// "input-policy drop", or on a WAN ("ip nat outside") interface. User rules come
// first, so an operator can still block any of it.

type allowList struct {
	c     *Config
	lines []string
	seen  map[string]bool
}

func (a *allowList) add(comment, format string, args ...any) {
	l := fmt.Sprintf(format, args...) + " counter accept comment " + nftQuote(comment)
	if !a.seen[l] {
		a.seen[l] = true
		a.lines = append(a.lines, l)
	}
}

// ifaces matches a protocol's interfaces. A packet arriving on an interface of a VRF
// shows the VRF device as its input interface, so that name is included too. An
// interface configured by address only has no name to match: match any.
func (a *allowList) ifaces(names []string) string {
	var set []string
	for _, n := range names {
		if validIfname(n) != nil {
			return ""
		}
		for _, x := range []string{n, a.c.vrfOf(n)} {
			if x != "" && !slices.Contains(set, nftQuote(x)) {
				set = append(set, nftQuote(x))
			}
		}
	}
	if len(set) == 0 {
		return ""
	}
	return "iifname { " + strings.Join(set, ", ") + " } "
}

// notWAN excludes the WAN interfaces, for protocols whose peers are not configured.
func (a *allowList) notWAN() string {
	if a.c.Firewall == nil || len(a.c.Firewall.WAN) == 0 {
		return ""
	}
	set, err := nftIfset(a.c.Firewall.WAN)
	if err != nil {
		return ""
	}
	out := "iifname != " + set + " "
	var members []string
	for _, n := range a.c.Firewall.WAN {
		if a.c.vrfOf(n) != "" {
			members = append(members, n)
		}
	}
	if len(members) > 0 {
		if set, err = nftIfset(members); err == nil {
			out += "meta sdifname != " + set + " "
		}
	}
	return out
}

// from matches a configured peer address or prefix.
func fromPeer(s string) (string, bool) {
	s, _, _ = strings.Cut(s, "%")
	m, err := nftPrefixMatch("saddr", s)
	return m + " ", err == nil
}

func (a *allowList) bgp() {
	b := a.c.BGP
	if b == nil {
		return
	}
	port := "179"
	if _, p, err := net.SplitHostPort(b.Listen); err == nil {
		if _, err := strconv.ParseUint(p, 10, 16); err == nil {
			port = p
		}
	}
	for _, bg := range append([]*BGPConfig{b}, a.c.vrfInstances()...) {
		a.bgpInstance(bg, port)
	}
}

// bgpInstance is the rules for the neighbors and listen ranges of one instance, with what
// they inherit from its peer groups.
func (a *allowList) bgpInstance(b *BGPConfig, port string) {
	for _, n := range b.Neighbors {
		if e := b.effective(n); e.meshPeer() {
			continue // only inside wg-ctl: wireguard()
		}
		if n.Interface { // bgp_unnum.go; router discovery is ICMPv6, accepted above
			m := a.ifaces([]string{n.Address}) + "ip6 saddr fe80::/10 ip6 daddr fe80::/10 "
			a.add("bgp interface neighbor", "%stcp dport %s", m, port)
			if b.effective(n).BFD {
				a.add("bfd interface neighbor", "%sudp dport { 3784, 3785 }", m)
			}
			continue
		}
		if m, ok := fromPeer(n.Address); ok {
			a.add("bgp neighbor", "%stcp dport %s", m, port)
			if b.effective(n).BFD {
				a.add("bfd peer", "%sudp dport { 3784, 3785, 4784 }", m)
			}
		}
	}
	for _, r := range b.ListenRanges {
		if e := b.effective(NeighborConfig{PeerGroup: r.PeerGroup}); e.meshPeer() {
			continue
		}
		if m, ok := fromPeer(r.Prefix); ok {
			a.add("bgp listen range", "%stcp dport %s", m, port)
		}
	}
}

// bfd covers explicit peers, and sessions whose peers are only known once an
// adjacency is up: those are accepted from any interface but the WAN.
func (a *allowList) bfd() {
	const ports = "udp dport { 3784, 3785, 4784 }"
	dynamic := false
	if b := a.c.BFD; b != nil {
		for _, p := range b.Peers {
			if m, ok := fromPeer(p.Address); ok {
				a.add("bfd peer", "%s%s", m, ports)
			}
		}
		// Our echo packets return with our own address as their source, whatever the
		// peer. The one hop through the neighbor leaves the TTL at 254.
		if slices.ContainsFunc(b.Profiles, func(p BFDProfile) bool { return p.Echo }) ||
			slices.ContainsFunc(b.Peers, func(p BFDPeerConf) bool { return p.Echo }) {
			a.add("bfd echo, returned", "ip ttl 254-255 udp dport 3785")
		}
	}
	static := slices.Clone(a.c.StaticRoutes)
	for _, v := range a.c.VRFs {
		static = append(static, v.StaticRoutes...)
	}
	for _, r := range static {
		if m, ok := fromPeer(r.NextHop); ok && r.BFD {
			a.add("bfd peer", "%s%s", m, ports)
		}
	}
	for _, in := range a.c.igpInstances() { // instances in VRFs (igp_vrf.go)
		if o := in.OSPF; o != nil {
			dynamic = dynamic || slices.ContainsFunc(o.Interfaces, func(i OSPFIfaceConf) bool { return i.BFD })
		}
		for _, o := range in.ospf6s() {
			dynamic = dynamic || slices.ContainsFunc(o.Interfaces, func(i OSPF6IfaceConf) bool { return i.BFD })
		}
		if s := in.ISIS; s != nil {
			dynamic = dynamic || slices.ContainsFunc(s.Interfaces, func(i ISISIfaceConf) bool { return i.BFD })
		}
	}
	if dynamic || ripWantsBFD(a.c) || eigrpWantsBFD(a.c) || babelWantsBFD(a.c) {
		a.add("bfd", "%s%s", a.notWAN(), ports)
	}
}

// ifAddrs lists the configured IPv4 addresses in a VRF ("": the default table), which
// OSPF's network statements select interfaces by.
func (c *Config) ifAddrs(vrf string) (out []ifAddr) {
	for _, ic := range c.Interfaces {
		if ic.VRF != vrf {
			continue
		}
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
				out = append(out, ifAddr{ic.Name, p})
			}
		}
	}
	return out
}

func (a *allowList) protocols() {
	c := a.c
	var ospf, ospf6 []string
	for _, in := range c.igpInstances() { // instances in VRFs (igp_vrf.go)
		if o := in.OSPF; o != nil {
			for _, i := range expandNetworks(o, c.ifAddrs(in.VRF)).Interfaces {
				if !i.Passive && !slices.Contains(ospf, i.Name) {
					ospf = append(ospf, i.Name)
				}
			}
		}
		for _, o := range in.ospf6s() {
			for _, i := range o.Interfaces {
				ospf6 = append(ospf6, i.Name)
			}
		}
	}
	a.rip()                                     // rip_status.go
	a.eigrp()                                   // eigrp_status.go
	c.eachSham(func(_ string, l OSPFShamConf) { // ospf_sham.go: packets come over the VPN
		if m, ok := fromPeer(l.Destination); ok {
			a.add("ospf sham link", "%smeta l4proto 89", m)
			if l.BFD {
				a.add("bfd peer", "%sudp dport { 3784, 3785, 4784 }", m)
			}
		}
	})
	a.babel() // babel_status.go
	if len(ospf) > 0 {
		a.add("ospf", "%smeta nfproto ipv4 meta l4proto 89", a.ifaces(ospf))
	}
	if len(ospf6) > 0 {
		a.add("ospfv3", "%smeta nfproto ipv6 meta l4proto 89", a.ifaces(ospf6))
	}
	if names := c.pimIfaceNames(); len(names) > 0 {
		a.add("pim, igmp", "%smeta l4proto { 2, 103 }", a.ifaces(names))
	}
	if names := c.pim6IfaceNames(); len(names) > 0 {
		a.add("pim for ipv6", "%smeta nfproto ipv6 meta l4proto 103", a.ifaces(names))
		a.add("mld", "%sicmpv6 type { 130, 131, 132, 143 }", a.ifaces(names))
	}
	for _, in := range c.pimInstances() { // Auto-RP (pim_autorp.go)
		for _, x := range in.C.MSDP.active() {
			if m, ok := fromPeer(x.Address); ok {
				a.add("msdp", "%stcp dport 639", m)
			}
		}
		if in.C.AutoRP != nil && len(in.C.Interfaces) > 0 {
			var names []string
			for _, i := range in.C.Interfaces {
				names = append(names, i.Name)
			}
			a.add("auto-rp", "%sip daddr { 224.0.1.39, 224.0.1.40 } udp dport 496", a.ifaces(names))
		}
	}
	if m := c.MPLS; m != nil && len(m.Interfaces) > 0 {
		a.add("ldp", "%smeta l4proto { tcp, udp } th dport 646", a.ifaces(m.Interfaces))
	}
	if names := c.teIfaces(); len(names) > 0 {
		a.add("rsvp", "%smeta nfproto ipv4 meta l4proto 46", a.ifaces(names))
	}
	for _, p := range c.L2VPN.l2tpPeers() { // L2TPv3 pseudowires: control and data (l2tp_run.go)
		if m, ok := fromPeer(p); ok {
			a.add("l2tpv3 peer", "%smeta l4proto 115", m)
		}
	}
	if d := c.DHCP; d != nil && len(d.Interfaces) > 0 {
		var names []string
		relayed := false
		for _, i := range d.Interfaces {
			if i.Network != "" {
				relayed = true // a pool for relay agents: requests come from anywhere
				continue
			}
			names = append(names, i.Name)
		}
		if len(names) > 0 {
			a.add("dhcp server", "%sudp dport 67", a.ifaces(names))
		}
		if relayed {
			a.add("dhcp server, relayed requests", "udp sport 67 udp dport 67")
		}
	}
	if r := c.DHCPRelay; r != nil && (len(r.Interfaces) > 0 || len(r.Interfaces6) > 0) {
		var v4, v6 []string
		for _, i := range r.Interfaces {
			v4 = append(v4, i.Name)
		}
		for _, i := range r.Interfaces6 {
			v6 = append(v6, i.Name)
		}
		if len(v4) > 0 && len(c.UDPForwardPorts) > 0 { // ip forward-protocol udp (udp_forward.go)
			a.add("udp broadcast forwarding", "%sudp dport %s", a.ifaces(v4), nftPortSet(c.UDPForwardPorts))
		}
		if len(v4) > 0 {
			a.add("dhcp relay, clients", "%sudp dport 67", a.ifaces(v4))
			a.add("dhcp relay, server replies", "udp sport 67 udp dport 67")
		}
		if len(v6) > 0 {
			a.add("dhcpv6 relay, clients", "%sip6 saddr fe80::/10 udp sport 546 udp dport 547", a.ifaces(v6))
			a.add("dhcpv6 relay, server replies", "meta nfproto ipv6 udp sport 547 udp dport 547")
		}
	}
	if d := c.DHCP6; d != nil && len(d.Interfaces) > 0 {
		var names []string
		relayed := false
		for _, i := range d.Interfaces {
			if i.relayed() { // DHCP area: a pool for relayed requests has no interface
				relayed = true
				continue
			}
			names = append(names, i.Name)
		}
		if len(names) > 0 {
			a.add("dhcpv6 server", "%sip6 saddr fe80::/10 udp sport 546 udp dport 547", a.ifaces(names))
			a.add("dhcpv6 server, relay agents on the link", "%sudp sport 547 udp dport 547", a.ifaces(names))
		}
		if relayed {
			a.add("dhcpv6 server, relayed requests", "meta nfproto ipv6 udp sport 547 udp dport 547")
		}
	}
	if w := c.WAN; w != nil && validIfname(w.Interface) == nil {
		if w.Mode == "dhcp" {
			a.add("dhcp client", "%sudp dport 68", a.ifaces([]string{w.Interface}))
		}
		if w.DHCPv6PD {
			a.add("dhcpv6 client", "%sudp dport 546", a.ifaces([]string{w.Interface}))
		}
	}
	// multi-WAN: the DHCP clients of further uplinks (mwan.go)
	for _, w := range c.WANExtra {
		if w.Mode == "dhcp" && validIfname(w.Interface) == nil {
			a.add("dhcp client", "%sudp dport 68", a.ifaces([]string{w.Interface}))
		}
	}
	// the DNS forwarder: on the interfaces and addresses it listens on (dns_listen.go)
	if c.DNS != nil {
		addrs, ifaces := dnsListenScope(c)
		in := []string{a.notWAN()}
		if b := c.DNS.bind(); len(b) > 0 {
			in = a.boundMatches(b)
		}
		// the listeners are bound to their interface (dns_listen.go), so a query
		// arriving on another interface finds no socket
		if m := a.ifaces(ifaces); m != "" {
			a.add("dns server", "%smeta l4proto { tcp, udp } th dport 53", m)
		}
		for _, ad := range addrs {
			fam := "ip"
			if ad.Is6() {
				fam = "ip6"
			}
			for _, m := range in {
				a.add("dns server", "%s%s daddr %s meta l4proto { tcp, udp } th dport 53", m, fam, ad)
			}
		}
	}
	a.slaResponderAllow()
	a.twampAllow()
	a.ptp() // ptp_config.go
	if c.TFTPServer != nil && len(c.TFTPServer.Files) > 0 {
		for _, in := range a.boundMatches(c.TFTPServer.bind()) {
			a.add("tftp server", "%sudp dport 69", in)
		}
	}
	if c.vxlanEVPN() || slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.VNI != 0 }) {
		a.add("vxlan", "%sudp dport 4789", a.notWAN())
	}
	a.cryptoMaps() // IPsec: crypto maps (cmap_config.go)
	a.gkmAllow()   // GETVPN (gkm_config.go)
	for _, ic := range c.Interfaces {
		if w := ic.WireGuard; w != nil && w.ListenPort != 0 {
			a.add("wireguard interface", "udp dport %d", w.ListenPort)
		}
		if ic.GRE != nil && ic.GRE.mode().proto != "" {
			if m, ok := fromPeer(ic.GRE.Destination); ok {
				a.add("gre tunnel", "%smeta l4proto "+ic.GRE.mode().proto, m) // tunnels: per mode (gre.go)
			}
		}
		if ic.GRE != nil && isIPsecMode(ic.GRE.Mode) { // ipsec_run.go
			a.ipsecPeer(ic)
		} else if ic.GRE != nil {
			if ic.GRE.greProtected() {
				a.ipsecPeer(ic)
			}
			a.tunnelsWaveB(ic) // tunnels area: multipoint, host names, VXLAN, GENEVE (tunnel_fw.go)
		}
	}
	a.vpdn()
	a.pppPD()
}

// pppPD lets the subscribers of the PPPoE server and of an LNS ask for their delegated
// prefix. Requests go to a multicast group: the kernel names the session's device as
// input, in a VRF too.
func (a *allowList) pppPD() {
	entries, _ := a.c.pppSessions()
	if slices.ContainsFunc(entries, func(p PPPoEConfig) bool {
		return p.Role == "server" && p.VPDNGroup == "" && (p.PDPool != "" || p.aaa && p.IPv6Pool != "")
	}) {
		a.add("dhcpv6 server, pppoe sessions", "iifname \"ppp*\" ip6 saddr fe80::/10 udp sport 546 udp dport 547")
	}
	if a.c.VPDN == nil {
		return
	}
	for i := range a.c.VPDN.Groups {
		if g := &a.c.VPDN.Groups[i]; g.Dialin == vpdnAccept && a.c.vpdnProblem(g) == "" {
			if p, err := a.c.vpdnTemplate(g); err == nil && p.aaa && p.IPv6Pool != "" {
				a.add("dhcpv6 server, l2tp sessions", "iifname \"vt%d-*\" ip6 saddr fe80::/10 udp sport 546 udp dport 547", g.VirtualTemplate)
			}
		}
	}
}

// vpdn opens L2TP's port (vpdn.go). For a protected group the kernel's policies refuse
// what does not come out of IPsec (xfrm_gre.go).
func (a *allowList) vpdn() {
	for _, ic := range a.c.vpdnProtected() {
		if ic.GRE.Destination != "" {
			a.ipsecPeer(ic)
		} else {
			a.add("ipsec ikev2", "ip daddr %s udp dport { 500, 4500 }", ic.GRE.Source)
			a.add("ipsec esp", "ip daddr %s meta l4proto 50", ic.GRE.Source)
		}
	}
	if a.c.VPDN == nil {
		return
	}
	for i := range a.c.VPDN.Groups {
		g := &a.c.VPDN.Groups[i]
		switch {
		case a.c.vpdnProblem(g) != "":
		case g.Dialin == vpdnAccept && g.SourceIP != "":
			a.add("l2tp server", "ip daddr %s udp dport 1701", g.SourceIP)
		case g.Dialin == vpdnAccept:
			a.add("l2tp server", "meta nfproto ipv4 udp dport 1701")
		default:
			for _, to := range g.InitiateTo {
				if m, ok := fromPeer(to); ok {
					a.add("l2tp peer", "%sudp dport 1701", m)
				}
			}
		}
	}
}

// erspan opens the addresses ERSPAN destination sessions receive on (span.go).
func (a *allowList) erspan() {
	for i := range a.c.MonitorSessions {
		s := &a.c.MonitorSessions[i]
		if e := s.er(); s.Type == spanERDest && s.running() && e.Address != "" {
			a.add("erspan destination", "ip daddr %s meta l4proto 47", e.Address)
		}
	}
}

// wireguard opens the mesh's UDP ports and the sessions that run inside its tunnels.
func (a *allowList) wireguard() {
	m := a.c.WGMesh
	if m == nil {
		return
	}
	a.add("wireguard mesh", "udp dport %d", m.listenPort())
	if m.role() == wgRoleAnchor {
		a.add("wireguard mesh enrollment", "udp dport %d", m.enrollPort())
		if m.Relay != nil && a.c.wgRelayProblem() == "" {
			first, n := m.Relay.ports()
			a.add("wireguard mesh relay", "udp dport %d-%d", first, first+n-1)
		}
	}
	inside := []string{nftQuote("wg-ctl")}
	for _, v := range a.c.VRFs {
		if v.WG != nil {
			if v.WG.ListenPort != 0 {
				a.add("wireguard overlay", "udp dport %d", v.WG.ListenPort)
			}
			inside = append(inside, nftQuote("wg-"+v.Name), nftQuote(v.Name))
		}
	}
	a.add("bgp over the mesh", "iifname { %s } tcp dport 179", strings.Join(inside, ", "))
}

// controlPlaneRules lists the accept rules the configuration needs.
func controlPlaneRules(c *Config) []string {
	a := &allowList{c: c, seen: map[string]bool{}}
	a.add("icmp", "meta l4proto { icmp, icmpv6 }")
	a.bgp()
	for _, ic := range a.c.Interfaces {
		if ic.MDNSGroup != 0 {
			a.add("mdns", "iifname %s ip6 daddr ff02::fb udp sport 5353 udp dport 5353", nftQuote(ic.Name))
			a.add("mdns", "iifname %s ip daddr 224.0.0.251 udp sport 5353 udp dport 5353", nftQuote(ic.Name))
		}
	}
	a.bfd()
	a.protocols()
	a.erspan()
	a.lisp()        // router lisp (lisp_run.go)
	a.portMapping() // NAT: UPnP, NAT-PMP and PCP requests (portmap.go)
	a.wireguard()
	a.system() // system area: NTP server (system_unit.go)
	// monitoring: SNMP agent (mon_unit.go)
	a.monitoring()
	a.conntrackSync() // HA: conntrack sync (ctsync_unit.go)
	a.dynAuthor()     // AAA: radius dynamic-author (dot1x_unit.go)
	a.acme()          // PKI: port 80 while an ACME challenge runs (acme_solve.go)
	a.configSync()    // HA: config sync (cfgsync_unit.go)
	a.vpc()           // multichassis port-channels (mlag_run.go)
	return a.lines
}
