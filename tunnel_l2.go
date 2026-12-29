package main

// Layer 2 tunnels and the other tunnel kinds of wave B, all in the per-tunnel "gre"
// unit (units.go) and the GREConfig model (gre.go):
//
//   - Ethernet over GRE ("tunnel mode ethernet gre ipv4|ipv6", Linux gretap and
//     ip6gretap), a bridge port like any Ethernet interface (switchport, bridge-group);
//   - VXLAN outside EVPN ("interface vxlanN" with "vxlan ..." lines): a static flood
//     list (head-end replication through all-zero FDB entries) or a multicast group,
//     an underlay VRF and UDP port;
//   - GENEVE ("interface geneveN" with "geneve ..." lines): one remote, VNI and port.
//
// Every device carries the alias bgprouter:gre, so cleanGRE removes it and nothing
// else. EVPN's own VXLAN devices (vxlan<VNI>, l3vx<VNI>) have no alias and are refused
// as names here.

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	vxlanIfRE  = regexp.MustCompile(`^vxlan[0-9]+$`)
	geneveIfRE = regexp.MustCompile(`^geneve[0-9]+$`)
	dnsNameRE  = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)
)

// port is the UDP port of a VXLAN or GENEVE interface.
func (g *GREConfig) port() int {
	if g.Port != 0 {
		return g.Port
	}
	return g.mode().udp
}

// hostDestination reports a "tunnel destination" given as a host name.
func (g *GREConfig) hostDestination() bool {
	if g.Destination == "" {
		return false
	}
	_, err := netip.ParseAddr(g.Destination)
	return err != nil
}

// validHostname accepts a DNS name that cannot be read as an address.
func validDNSName(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil || len(s) > 253 {
		return false
	}
	return dnsNameRE.MatchString(s) && strings.IndexFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) >= 0
}

// validateWaveB checks what the modes and settings of this wave add; validateGRE does
// the rest. source is "tunnel source" resolved to an address.
func (g *GREConfig) validateWaveB(c *Config, ic InterfaceConf, m tunnelMode, source string) error {
	overlay := m.udp != 0
	switch {
	case g.Mode == "vxlan" && !vxlanIfRE.MatchString(ic.Name):
		return fmt.Errorf("a VXLAN interface is named vxlanN")
	case g.Mode == "geneve" && !geneveIfRE.MatchString(ic.Name):
		return fmt.Errorf("a GENEVE interface is named geneveN")
	case !overlay && (vxlanIfRE.MatchString(ic.Name) || geneveIfRE.MatchString(ic.Name)):
		return fmt.Errorf("vxlanN and geneveN are VXLAN and GENEVE interfaces: configure them with \"vxlan\" or \"geneve\" lines")
	}
	if !overlay && (g.VNI != 0 || len(g.Peers) > 0 || g.Group != "" || g.Port != 0) {
		return fmt.Errorf("vni, ingress-replication, mcast-group and udp-port belong to VXLAN and GENEVE interfaces")
	}
	if g.Keepalive != nil {
		k := g.Keepalive
		if g.Mode != "" {
			return fmt.Errorf("keepalive needs tunnel mode gre ip (IOS GRE keepalives are IPv4 point-to-point)")
		}
		if k.Period < 1 || k.Period > 32767 || k.Retries < 1 || k.Retries > 255 {
			return fmt.Errorf("keepalive: period 1-32767 seconds, retries 1-255")
		}
	}
	if g.NHRP != nil {
		if g.Mode != "" && g.Mode != "gre-multipoint" {
			return fmt.Errorf("ip nhrp needs tunnel mode gre ip or gre multipoint")
		}
		if err := g.NHRP.validate(ic); err != nil {
			return err
		}
	}
	switch {
	case m.multipoint:
		if g.Destination != "" {
			return fmt.Errorf("tunnel mode gre multipoint has no tunnel destination: NHRP maps the far ends")
		}
		if g.NHRP == nil {
			return fmt.Errorf("tunnel mode gre multipoint needs NHRP: add \"ip nhrp network-id N\"")
		}
		if g.TTL == 0 && g.NoPMTUDisc {
			return fmt.Errorf("tunnel mode gre multipoint: \"no tunnel path-mtu-discovery\" is not supported")
		}
	case !overlay && g.Destination == "" && !isVTemplate(ic.Name):
		return fmt.Errorf("tunnel mode %s needs a tunnel destination", m.words)
	case !overlay && g.hostDestination():
		if !validDNSName(g.Destination) {
			return fmt.Errorf("tunnel destination %q is neither an address nor a host name", g.Destination)
		}
	}
	if !overlay {
		return nil
	}
	// VXLAN and GENEVE
	if g.VNI < 1 || g.VNI > 1<<24-1 {
		return fmt.Errorf("%s vni must be 1-16777215", m.words)
	}
	if g.Port < 0 || g.Port > 65535 {
		return fmt.Errorf("%s udp-port must be 1-65535", m.words)
	}
	if g.NoPMTUDisc {
		return fmt.Errorf("%s: no path-mtu-discovery setting", m.words)
	}
	if g.TOS < 0 || g.TOS > 255 || g.TTL < 0 || g.TTL > 255 {
		return fmt.Errorf("%s: invalid ttl or tos", m.words)
	}
	unicast := func(s string, v6 bool) bool {
		a, err := netip.ParseAddr(s)
		return err == nil && a.Is6() == v6 && !a.Is4In6() && (a.IsGlobalUnicast() || a.IsLinkLocalUnicast())
	}
	if g.Mode == "geneve" {
		if g.Source != "" || g.VRF != "" || len(g.Peers) > 0 || g.Group != "" {
			return fmt.Errorf("geneve takes a destination, vni, udp-port, ttl and tos only (Linux has no GENEVE source address or underlay VRF)")
		}
		a, err := netip.ParseAddr(g.Destination)
		if err != nil || !unicast(g.Destination, a.Is6()) {
			return fmt.Errorf("geneve destination must be a unicast address, got %q", g.Destination)
		}
		return nil
	}
	// VXLAN
	if g.Destination != "" {
		return fmt.Errorf("vxlan: use \"vxlan ingress-replication\" (static peers) or \"vxlan mcast-group\"")
	}
	src, err := netip.ParseAddr(source)
	if err != nil || !unicast(source, src.Is6()) {
		return fmt.Errorf("vxlan source must be a unicast address or an interface with one, got %q", source)
	}
	v6 := src.Is6()
	for _, p := range g.Peers {
		if !unicast(p, v6) || p == source {
			return fmt.Errorf("vxlan ingress-replication %s: expected a unicast address of the source's family, not the source", p)
		}
	}
	if g.Group != "" {
		a, err := netip.ParseAddr(g.Group)
		if err != nil || !a.IsMulticast() || a.Is6() != v6 {
			return fmt.Errorf("vxlan mcast-group %s: expected a multicast address of the source's family", g.Group)
		}
		if len(g.Peers) > 0 {
			return fmt.Errorf("vxlan: mcast-group and ingress-replication exclude each other")
		}
		if g.VRF != "" {
			return fmt.Errorf("vxlan: mcast-group and an underlay vrf exclude each other (Linux binds the device to one of them)")
		}
		if vxlanMcastDev(c, g) == "" {
			return fmt.Errorf("vxlan mcast-group: no interface in the configuration has the source address %s", source)
		}
	}
	if c.EVPN != nil {
		for _, v := range c.EVPN.VNIs {
			if v.VNI == g.VNI && g.port() == 4789 {
				return fmt.Errorf("vni %d is an EVPN VNI", g.VNI)
			}
			if orStr(v.VXLAN, fmt.Sprintf("vxlan%d", v.VNI)) == ic.Name {
				return fmt.Errorf("the name is EVPN's VXLAN device for vni %d", v.VNI)
			}
		}
	}
	for _, v := range c.VRFs {
		if v.VNI != 0 && (v.VNI == g.VNI || v.externalVNI() == g.VNI) && g.port() == 4789 {
			return fmt.Errorf("vni %d is the L3VNI of vrf %s", g.VNI, v.Name)
		}
	}
	return nil
}

// vxlanMcastDev is the underlay device a multicast VXLAN joins its group on: the
// interface that owns the source address.
func vxlanMcastDev(c *Config, g *GREConfig) string {
	if g.Group == "" {
		return ""
	}
	src, err := g.resolveSource(c.Interfaces)
	if err != nil {
		return ""
	}
	for _, ic := range c.Interfaces {
		if ic.GRE != nil {
			continue
		}
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().String() == src {
				return ic.Name
			}
		}
	}
	return ""
}

// overlayMTU is the inner MTU when none is set: 1500 less the headers, as Linux
// computes it from a lower device.
func (g *GREConfig) overlayHeaders() int {
	h := 50 // outer IPv4, UDP, VXLAN/GENEVE header, inner Ethernet
	if a, err := netip.ParseAddr(g.Source); err == nil && a.Is6() {
		h = 70
	}
	if a, err := netip.ParseAddr(g.Destination); err == nil && a.Is6() {
		h = 70
	}
	return h
}

// createOverlay creates a VXLAN or GENEVE device; g.Source is already an address and
// mcastDev the group's underlay device.
func (g *GREConfig) createOverlay(name string, run l2Runner) error {
	m := g.mode()
	args := []string{"add", "name", name, "type", m.kind, "id", strconv.FormatUint(uint64(g.VNI), 10)}
	if g.Mode == "geneve" {
		args = append(args, "remote", g.Destination)
	} else {
		args = append(args, "local", g.Source)
		switch {
		case g.Group != "":
			args = append(args, "group", g.Group, "dev", g.mcastDev)
		case g.VRF != "":
			args = append(args, "dev", g.VRF)
		}
	}
	args = append(args, "dstport", strconv.Itoa(g.port()))
	if g.TTL != 0 {
		args = append(args, "ttl", strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		args = append(args, "tos", fmt.Sprintf("%02x", g.TOS))
	}
	if err := greLink(run, args...); err != nil {
		return err
	}
	// head-end replication: broadcast, unknown unicast and multicast go to every peer
	for _, p := range g.Peers {
		if out, err := run("bridge", "fdb", "append", "00:00:00:00:00:00", "dev", name, "dst", p); err != nil {
			_ = greLink(run, "delete", "dev", name)
			return fmt.Errorf("bridge fdb append 00:00:00:00:00:00 dev %s dst %s: %w: %s", name, p, err, strings.TrimSpace(string(out)))
		}
	}
	return g.finishLink(name, run)
}

// overlayGrammar is "vxlan ..." and "geneve ..." in interface mode.
func overlayGrammar() []*cliNode {
	set := func(mode string, f func(g *GREConfig, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			ic.GRE.Mode = mode
			f(ic.GRE, t)
			return nil
		}
	}
	addr := func(s string) string { return netip.MustParseAddr(s).String() }
	common := func(mode string) []*cliNode {
		return []*cliNode{
			kw("vni", "Virtual network identifier", param("<1-16777215>", "VNI").set(set(mode, func(g *GREConfig, t []string) { g.VNI = uint32(atoi(t[2])) }))),
			kw("udp-port", "UDP destination port", param("<1-65535>", "Port").set(set(mode, func(g *GREConfig, t []string) { g.Port = atoi(t[2]) }))),
			kw("ttl", "Outer TTL", param("<1-255>", "Hop limit").set(set(mode, func(g *GREConfig, t []string) { g.TTL = atoi(t[2]) }))),
			kw("tos", "Outer TOS or traffic class", param("<0-254>", "Even byte value, DSCP x 4").set(set(mode, func(g *GREConfig, t []string) { g.TOS = atoi(t[2]) }))),
		}
	}
	vx := kw("vxlan", "VXLAN interface (outside EVPN)", append(common("vxlan"),
		kw("source", "Local VTEP address", param("A.B.C.D", "Local address").set(set("vxlan", func(g *GREConfig, t []string) { g.Source = t[2] })),
			param("X:X::X", "Local IPv6 address").set(set("vxlan", func(g *GREConfig, t []string) { g.Source = addr(t[2]) })),
			interfaceNameParam("Interface whose address is used").set(set("vxlan", func(g *GREConfig, t []string) { g.Source = t[2] }))),
		kw("ingress-replication", "Static flood list: a remote VTEP", param("A.B.C.D", "Remote VTEP").set(set("vxlan", func(g *GREConfig, t []string) { g.Peers = appendUnique(g.Peers, t[2]) })).many(),
			param("X:X::X", "Remote IPv6 VTEP").set(set("vxlan", func(g *GREConfig, t []string) { g.Peers = appendUnique(g.Peers, addr(t[2])) })).many()),
		kw("mcast-group", "Flood to a multicast group", param("A.B.C.D", "Group").set(set("vxlan", func(g *GREConfig, t []string) { g.Group = t[2] })),
			param("X:X::X", "IPv6 group").set(set("vxlan", func(g *GREConfig, t []string) { g.Group = addr(t[2]) }))),
		kw("vrf", "Underlay routing table", param("WORD", "Transport VRF").set(set("vxlan", func(g *GREConfig, t []string) { g.VRF = t[2] }))))...)
	gn := kw("geneve", "GENEVE interface", append(common("geneve"),
		kw("destination", "Remote endpoint", param("A.B.C.D", "Remote address").set(set("geneve", func(g *GREConfig, t []string) { g.Destination = t[2] })),
			param("X:X::X", "Remote IPv6 address").set(set("geneve", func(g *GREConfig, t []string) { g.Destination = addr(t[2]) }))))...)
	ka := func(b *iosB, t []string) error {
		ic := b.ifConf(b.iface)
		if ic.GRE == nil {
			ic.GRE = &GREConfig{}
		}
		k := &GREKeepalive{Period: 10, Retries: 3}
		if len(t) > 1 {
			k.Period = atoi(t[1])
		}
		if len(t) > 2 {
			k.Retries = atoi(t[2])
		}
		ic.GRE.Keepalive = k
		return nil
	}
	keep := kw("keepalive", "GRE keepalives: line protocol down when the far end stops reflecting them",
		param("<1-32767>", "Seconds between keepalives (10)",
			param("<1-255>", "Unanswered keepalives before the tunnel goes down (3)").set(ka)).set(ka)).set(ka)
	return []*cliNode{vx, gn, keep}
}

// overlayLines renders a VXLAN or GENEVE interface.
func (g *GREConfig) overlayLines() []string {
	w := g.mode().words
	lines := []string{fmt.Sprintf("%s vni %d", w, g.VNI)}
	if g.Source != "" {
		lines = append(lines, w+" source "+g.Source)
	}
	if g.Destination != "" {
		lines = append(lines, w+" destination "+g.Destination)
	}
	for _, p := range g.Peers {
		lines = append(lines, w+" ingress-replication "+p)
	}
	if g.Group != "" {
		lines = append(lines, w+" mcast-group "+g.Group)
	}
	if g.VRF != "" {
		lines = append(lines, w+" vrf "+g.VRF)
	}
	if g.Port != 0 {
		lines = append(lines, w+" udp-port "+strconv.Itoa(g.Port))
	}
	if g.TTL != 0 {
		lines = append(lines, w+" ttl "+strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		lines = append(lines, w+" tos "+strconv.Itoa(g.TOS))
	}
	return lines
}

// tunnelRemotes are the outer addresses a tunnel exchanges packets with, for the
// firewall: the destination, or the flood list of a VXLAN interface.
func (g *GREConfig) tunnelRemotes() []string {
	if g.Destination != "" && !g.hostDestination() {
		return []string{g.Destination}
	}
	return slices.Clone(g.Peers)
}
