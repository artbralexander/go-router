package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Configuration modes are narrowed to what the thing being configured can use:
// an interface by its type, and a BGP address family by the family. A command that
// does not apply is left out of '?' and Tab and refused when typed. "no" is not
// narrowed, so anything that is configured can be removed.

var pppNameRE = regexp.MustCompile(`(?i)^(?:dialer|dial|pppoe|ppp)[0-9]+$`)
var tunnelNameRE = regexp.MustCompile(`(?i)^(?:tunnel|gre)[0-9]+$`)
var ethNameRE = regexp.MustCompile(`^eth[0-9]+$`)

// Command words (or "word argument" paths) that each kind of interface does not take.
var (
	l2Words = []string{"switchport", "bridge-group", "channel-group", "lacp", "spanning-tree", "lldp", "evpn",
		"storm-control", "cdp", "udld", "authentication", "dot1x", "mab", "macsec", "mka", "ethernet", "vpc"}
	pppoeWords  = []string{"source", "ppp", "peer"}
	routedOnly  = slices.Concat(l2Words, pppoeWords, []string{"tunnel", "wireguard"}) // plus encapsulation
	notLoopback = slices.Concat(routedOnly, []string{"encapsulation", "mpls", "mdns", "xconnect",
		"ip nat", "nat66", "nat64", "ip igmp", "ip subscriber", "service-policy type", "ipv6 dhcp", "ipv6 nd", "fabric", "crypto", "ipv6 crypto"})
	notInterface = map[string][]string{
		"physical":     slices.Concat(pppoeWords, []string{"tunnel", "wireguard", "encapsulation", "evpn ethernet-segment", "fabric"}),
		"port-channel": slices.Concat(pppoeWords, []string{"tunnel", "wireguard", "encapsulation", "channel-group", "lldp", "cdp", "udld", "authentication", "dot1x", "mab", "macsec", "mka", "fabric"}),
		"subinterface": slices.DeleteFunc(slices.Concat(routedOnly, []string{"fabric"}), // a subinterface can be a bridge-group port, as on IOS
			func(w string) bool { return w == "bridge-group" || w == "ethernet" }),
		"vlan":      slices.Concat(routedOnly, []string{"encapsulation", "xconnect", "fabric"}),
		"bridge":    slices.Concat(routedOnly, []string{"encapsulation", "xconnect"}),
		"tunnel":    slices.Concat(l2Words, pppoeWords, []string{"wireguard", "encapsulation", "xconnect", "fabric", "ip subscriber", "service-policy type"}),
		"WireGuard": slices.Concat(l2Words, pppoeWords, []string{"tunnel", "encapsulation", "xconnect", "fabric", "ip subscriber", "service-policy type"}),
		"PPPoE": slices.Concat(l2Words, []string{"tunnel", "wireguard", "encapsulation", "ip address", "xconnect", "fabric", "peer",
			"ppp authentication", "ppp authorization", "ppp accounting", "ppp timeout", "ppp ipcp", "ip subscriber", "service-policy type"}),
		"virtual": slices.Concat(routedOnly, []string{"encapsulation"}),
		"PPP template": slices.Concat(l2Words, []string{"source", "ppp chap", "ppp ipv6", "ppp default-route", "ppp reject-dns", "wireguard", "encapsulation",
			"xconnect", "fabric", "mpls", "mdns", "ip subscriber", "service-policy type"}),
		"loopback":        notLoopback,
		"system loopback": slices.Concat(notLoopback, []string{"vrf"}),
	}
)

// interfaceKind classifies the interface of an "interface NAME" block. It returns ""
// when nothing is known about it (not created yet), which narrows nothing.
func (s *cfgSession) interfaceKind(block *cfgLine) string {
	name := linuxName(strings.TrimPrefix(block.text, "interface "))
	has := func(prefixes ...string) bool {
		for _, l := range block.children {
			for _, p := range prefixes {
				if strings.HasPrefix(l.text, p) {
					return true
				}
			}
		}
		return false
	}
	var port *ifaceView
	ports, _ := s.c.interfaces("")
	for i, p := range ports {
		if linuxName(p.Name) == name || slices.ContainsFunc(p.Addrs, func(a string) bool { return strings.HasPrefix(a, name+"/") }) {
			port, name = &ports[i], linuxName(p.Name) // "interface ADDRESS" selects its owner
			break
		}
	}
	dialDevice := slices.ContainsFunc(s.tree, func(l *cfgLine) bool {
		f := strings.Fields(l.text)
		return len(f) >= 4 && f[0] == "pppoe" && f[1] == "client" && f[3] == name
	})
	_, _, sub := subInterface(name)
	switch {
	case name == "lo":
		return "system loopback"
	case loopbackRE.MatchString(name):
		return "loopback"
	case sviRE.MatchString(name):
		return "vlan"
	case sub:
		return "subinterface"
	case poIfRE.MatchString(name):
		return "port-channel"
	case bgIfRE.MatchString(name) || isL2VPNDevice(name): // a bridge group, or the interface of a bridge domain
		return "bridge"
	case dialDevice || pppNameRE.MatchString(name) || !isVTemplate(name) && has("source interface ", "ppp "):
		return "PPPoE"
	case wgIfNameRE.MatchString(name) || has("wireguard "):
		return "WireGuard"
	case vxlanIfRE.MatchString(name) || has("vxlan "): // tunnels area, wave B (tunnel_scope.go)
		return "VXLAN"
	case geneveIfRE.MatchString(name) || has("geneve "):
		return "GENEVE"
	case has("tunnel mode ethernet "):
		return "Ethernet tunnel"
	case isVTemplate(name) && !has("tunnel "): // it may still become one for IKEv2 clients
		return "PPP template"
	case tunnelNameRE.MatchString(name) || isVTemplate(name) || has("tunnel "):
		return "tunnel"
	case ethNameRE.MatchString(name) || port != nil && port.Physical || s.vppPort(name):
		return "physical"
	case port != nil:
		return "virtual"
	}
	return ""
}

// vppPort reports whether "dataplane vpp" defines the port: Linux only has a mirror of
// it, a virtual device, but it is a real port whatever its name.
func (s *cfgSession) vppPort(name string) bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool {
		return l.text == "dataplane vpp" && slices.ContainsFunc(l.children, func(p *cfgLine) bool {
			f := strings.Fields(p.text)
			return len(f) > 2 && f[0] == "port" && linuxName(f[1]) == name
		})
	})
}

// borderOnly are the commands of a border gateway, which only the VPN families have.
var borderOnly = []string{"import", "domain"}

// notInFamily lists what "address-family ..." (the line that entered the mode) refuses.
func notInFamily(line string) (string, []string) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", nil
	}
	switch f[1] {
	case "ipv4":
		return "the IPv4 address family", append([]string{"network X:X::X/M", "enable-resolve-overlay-index"}, borderOnly...)
	case "ipv6":
		return "the IPv6 address family", append([]string{"network A.B.C.D", "network A.B.C.D/M", "enable-resolve-overlay-index"}, borderOnly...)
	}
	// VPN and EVPN families only choose neighbors; routes come from the VRFs
	out := []string{"network", "redistribute", "table-map", "bgp dmzlink-bw"}
	if f[1] != "vpnv4" && f[1] != "vpnv6" {
		out = append(out, "bgp additional-paths") // bgp_afopts.go
	}
	if len(f) < 3 || f[1] != "l2vpn" || f[2] != "evpn" {
		out = append(out, "enable-resolve-overlay-index") // evpn_gwip.go
	}
	switch { // evpn_border.go
	case f[1] == "vpnv4" || f[1] == "vpnv6":
		out = append(out, "import vpnv4", "import vpnv6")
	case len(f) > 2 && f[1] == "l2vpn" && f[2] == "evpn":
		out = append(out, "import l2vpn")
	default:
		out = append(out, borderOnly...)
	}
	return "the " + f[1] + " address family", out
}

// modeGrammar is the grammar of the mode at depth (0 is global), narrowed to the block
// being configured. what names that block for the refusal message.
func (s *cfgSession) modeGrammar(depth int) (g *cliNode, what string) {
	g = iosGrammar()[s.modes[depth]]
	if depth == 0 || depth > len(s.stack) {
		return g, ""
	}
	var excluded []string
	switch s.modes[depth] {
	case modeIf:
		kind := s.interfaceKind(s.stack[depth-1])
		excluded, what = notInterface[kind], "a "+kind+" interface"
		if kind != "" && kind != "WireGuard" {
			excluded = append(slices.Clone(excluded), "qos") // qos_preclass.go
		}
	case modeBGPAF, modeBGPVRF:
		what, excluded = notInFamily(s.stack[depth-1].text)
	}
	if len(excluded) == 0 {
		return g, ""
	}
	return prune(g, excluded), what
}

// prune copies a grammar without the listed words or "word child" paths.
func prune(n *cliNode, excluded []string) *cliNode {
	out := *n
	out.children = nil
	for _, ch := range n.children {
		if slices.Contains(excluded, ch.word) {
			continue
		}
		var below []string
		for _, e := range excluded {
			if rest, ok := strings.CutPrefix(e, ch.word+" "); ok {
				below = append(below, rest)
			}
		}
		if below != nil {
			ch = prune(ch, below)
		}
		out.children = append(out.children, ch)
	}
	return &out
}

func errNotHere(what string) error {
	return fmt.Errorf("%% Command does not apply to %s", what)
}
