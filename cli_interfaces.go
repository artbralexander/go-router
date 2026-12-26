package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// Inventory belongs to the daemon, including when the CLI runs remotely.
// A physical device has a sysfs device link. Veth endpoints are the ports
// presented to a container, unlike VLANs, bridges and other managed links.
func (r *Router) interfaceViews() ([]ifaceView, error) {
	all, err := r.allInterfaceViews()
	if err != nil {
		return nil, err
	}
	hidden := r.config().internalDevices()
	for dev, t := range qosTargets(r.config()) { // queues of received traffic (qos_ingress.go)
		if t.ingress() {
			hidden[dev] = true
		}
	}
	// also any VRF device that is not in the running configuration
	if r.inventory == nil && runtime.GOOS == "linux" {
		if data, err := execRunner("ip", "-j", "link", "show", "type", "vrf"); err == nil {
			links, _ := parseIPLinks(data)
			for name := range links {
				hidden[name] = true
			}
		}
	}
	out := slices.DeleteFunc(all, func(v ifaceView) bool { return hidden[v.Name] || r.config().hiddenL2VPN(v.Name) })
	vrfs := map[string]string{}
	for _, ic := range r.config().Interfaces {
		if ic.VRF != "" {
			vrfs[ic.Name] = ic.VRF
		}
	}
	for i := range out {
		out[i].VRF = vrfs[out[i].Name]
	}
	ifStats.decorate(out) // cleared counters, rates, link history (iface_stats.go)
	return out, nil
}

func (r *Router) allInterfaceViews() ([]ifaceView, error) {
	if r.inventory != nil {
		return r.inventory()
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var veth map[string]l2Link
	if runtime.GOOS == "linux" {
		if data, err := execRunner("ip", "-j", "link", "show", "type", "veth"); err == nil {
			veth, _ = parseIPLinks(data)
		}
	}
	groups := readIGMP6() // joined IPv6 multicast groups, by device (iface_ipv6.go)
	out := make([]ifaceView, 0, len(ifs))
	for _, i := range ifs {
		v := ifaceView{Name: i.Name, Index: i.Index, Up: i.Flags&net.FlagUp != 0, MTU: i.MTU, MAC: i.HardwareAddr.String()}
		_, virtualPort := veth[i.Name]
		virtualPort = virtualPort && !isPWEther(i.Name) // ours: configured, and removable
		_, deviceErr := os.Stat("/sys/class/net/" + i.Name + "/device")
		v.Physical = i.Flags&net.FlagLoopback == 0 && (deviceErr == nil || virtualPort)
		fillIfaceCounters(&v)
		fillLinkDetails(&v)
		v.IPv6 = readIfaceIPv6(i.Name, groups[i.Name])
		if loopbackRE.MatchString(i.Name) {
			v.MAC = "" // the dummy device has one, a loopback does not
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			v.Addrs = append(v.Addrs, a.String())
		}
		out = append(out, v)
	}
	return out, nil
}

func (r *Router) runningIOS() string {
	ports, _ := r.interfaceViews()
	return renderWithPorts(r.config(), ports)
}

// Empty interface headers are inventory, not unsaved settings.
func configuredText(text string) string {
	lines := parseCfgTree(text)
	keep := lines[:0]
	for _, l := range lines {
		if name, ok := strings.CutPrefix(l.text, "interface "); ok && len(l.children) == 0 && !loopbackRE.MatchString(linuxName(name)) && !isPWEther(name) {
			continue
		}
		keep = append(keep, l)
	}
	return renderCfgTree(keep)
}

// ifaceType is a kind of interface that "interface TYPE N" can create.
type ifaceType struct{ name, help string }

// newInterfaceTypes are completed after "interface", as IOS completes its interface types,
// so a new Loopback or PPPoE interface can be typed with Tab. Keep them in step with
// validNewInterface.
var newInterfaceTypes = []ifaceType{
	{"Loopback", "Loopback interface"},
	{"Dialer", "Dialer interface (PPPoE client)"},
	{"pppoe", "PPPoE client interface"},
	{"Tunnel", "Tunnel interface"},
	{"gre", "GRE tunnel interface"},
	{"Virtual-Template", "IKEv2 clients (remote access)"},
	{"wg", "WireGuard interface"},
	{"Vlan", "Switch VLAN interface"},
	{"Port-channel", "Ethernet channel of interfaces"},
	{"bg", "Bridge interface"},
	{"pw-ether", "Pseudowire Ethernet interface (ends an xconnect in the router)"},
}

func interfaceParam(help string, children ...*cliNode) *cliNode {
	n := param("WORD", help, children...)
	n.interfaceArg = true
	return n
}

// interfaceNameParam is interfaceParam for a place that also takes an address: it matches
// only what cannot be one.
func interfaceNameParam(help string, children ...*cliNode) *cliNode {
	n := param("IFNAME", help, children...)
	n.interfaceArg = true
	return n
}

// Include interfaces configured in a paste before their kernel links exist.
func interfaceBlocks(tree []*cfgLine) map[string]bool {
	names := map[string]bool{}
	for _, l := range tree {
		w := strings.Fields(l.text)
		if len(w) < 2 {
			continue
		}
		if len(w) >= 4 && w[0] == "pppoe" && w[1] == "client" {
			names[w[3]] = true // the PPP device this line creates
		}
		switch w[0] {
		case "interface":
			names[linuxName(w[1])] = true
			for _, child := range l.children {
				f := strings.Fields(child.text)
				if len(f) >= 2 && f[0] == "channel-group" {
					names["po"+f[1]] = true
				}
			}
		case "bridge":
			if atoi(w[1]) > 0 {
				names["bg"+w[1]] = true
			}
		case "port-channel":
			if atoi(w[1]) > 0 {
				names["po"+w[1]] = true
			}
		}
	}
	return names
}

func (c *cliCtx) interfaceNames() []string {
	var tree []*cfgLine
	if c.candidate != nil {
		tree = c.candidate.tree
	} else if text, err := c.getText("/api/config/ios"); err == nil {
		tree = parseCfgTree(text)
	}
	names := interfaceBlocks(tree)
	ports, _ := c.interfaces("")
	for _, p := range ports {
		names[linuxName(p.Name)] = true
	}
	var out []string
	for name := range names {
		out = append(out, displayName(name, c.cisco))
	}
	return out
}

func interfacePrefix(name, partial string) bool {
	kernel := linuxName(name)
	ios := strings.ToLower(ciscoName(kernel))
	if strings.HasPrefix(strings.ToLower(kernel), partial) || strings.HasPrefix(ios, partial) {
		return true
	}
	if suffix, ok := strings.CutPrefix(ios, "gigabitethernet"); ok {
		for _, abbrev := range []string{"g", "gi", "gig"} {
			if strings.HasPrefix(abbrev+suffix, partial) {
				return true
			}
		}
	}
	return false
}

// Links that the router creates from their own interface block. They need both
// ends (GRE) or a source and identity (PPPoE) before they are applied.
var newVirtualPort = regexp.MustCompile(`(?i)^(?:tunnel|gre|wg|dialer|dial|pppoe|ppp|vtemplate)[0-9]+$`)

// Port-channels and bridge interfaces may be configured before their members, as on IOS.
var newBundleRE = regexp.MustCompile(`^(?:po|bg)[1-9][0-9]{0,3}$`)

func validNewInterface(name string, known map[string]bool) bool {
	if validIfname(name) != nil {
		return false
	}
	if m := sviRE.FindStringSubmatch(name); m != nil {
		return m[1][0] != '0' && atoi(m[1]) <= 4094
	}
	if id, ok := strings.CutPrefix(name, "l2bd"); ok { // BDI, before or after its bridge-domain
		return isL2VPNDevice(name) && id[0] != '0' && len(id) <= 5 && atoi(id) <= 16384
	}
	if parent, id, sub := subInterface(name); sub {
		tag := name[len(parent)+1:]
		return known[parent] && !sviRE.MatchString(parent) && tag[0] != '0' && id <= 4094
	}
	if newBundleRE.MatchString(name) || loopbackRE.MatchString(name) || isPWEther(name) {
		return true
	}
	if strings.HasPrefix(name, "vtemplate") {
		return isVTemplate(name)
	}
	return newVirtualPort.MatchString(name) && !strings.EqualFold(name, "gre0")
}

// Resolve both spellings against the same inventory before mutating the
// candidate. Address selectors must identify a single port across all VRFs.
func (s *cfgSession) checkInterface(canon []string, remove bool) bool {
	label := canon[1]
	ports, err := s.c.interfaces("")
	if err != nil {
		fmt.Fprintf(s.c.out, "%% Cannot verify interfaces: %v\n", err)
		return false
	}
	known := interfaceBlocks(s.tree)
	name := linuxName(label)
	addr, addrErr := netip.ParseAddr(name)
	var owner string
	for _, p := range ports {
		k := linuxName(p.Name)
		known[k] = true
		match := k == name
		if addrErr == nil {
			for _, a := range p.Addrs {
				prefix, err := netip.ParsePrefix(a)
				if err == nil && prefix.Addr() == addr {
					if owner != "" && owner != k {
						fmt.Fprintf(s.c.out, "%% Ambiguous interface address %s, specify the interface name\n", label)
						return false
					}
					owner = k
					match = true
				}
			}
		}
		if remove && match && p.Physical {
			fmt.Fprintf(s.c.out, "%% Cannot remove physical interface %s\n", p.Name)
			return false
		}
	}
	if !remove && slices.ContainsFunc(s.tree, func(l *cfgLine) bool {
		return strings.HasPrefix(l.text, "interface ") && linuxName(strings.TrimPrefix(l.text, "interface ")) == name && plainTunnel(l)
	}) {
		s.create(name) // there is a block, but no tunnel yet: its lines are held until they describe one
	}
	if remove || known[name] {
		return true
	}
	if owner != "" {
		canon[1] = displayName(owner, s.c.cisco)
		return true
	}
	if validNewInterface(name, known) {
		if newVirtualPort.MatchString(name) {
			s.create(name)
		}
		return true
	}
	fmt.Fprintf(s.c.out, "%% Invalid interface %q\n", label)
	return false
}

// create notes an interface that is not defined yet (needsDefinition).
func (s *cfgSession) create(name string) {
	if s.creating == nil {
		s.creating = map[string]bool{}
	}
	s.creating[name] = true
}

func (s *cfgSession) needsDefinition(l *cfgLine) bool {
	name, ok := strings.CutPrefix(l.text, "interface ")
	if !ok {
		return false
	}
	// a WireGuard peer without its key cannot be applied, on a new interface or not
	for _, child := range l.children {
		if strings.HasPrefix(child.text, "wireguard peer ") &&
			!slices.ContainsFunc(child.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "public-key ") }) {
			return true
		}
	}
	if halfIPsec(l) {
		return true
	}
	if len(s.creating) == 0 || !s.creating[linuxName(name)] {
		return false
	}
	var src, dst, transport, user bool
	for _, line := range l.children {
		src = src || strings.HasPrefix(line.text, "tunnel source ")
		dst = dst || strings.HasPrefix(line.text, "tunnel destination ")
		transport = transport || strings.HasPrefix(line.text, "source interface ")
		user = user || strings.HasPrefix(line.text, "ppp chap hostname ")
	}
	if wgIfNameRE.MatchString(linuxName(name)) {
		return !slices.ContainsFunc(l.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "wireguard private-key ") })
	}
	if isVTemplate(linuxName(name)) { // ipsec_access.go
		if !slices.ContainsFunc(l.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "tunnel ") }) {
			return false // for PPP sessions (vpdn.go)
		}
		return !src || !slices.ContainsFunc(l.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "tunnel mode ipsec ") })
	}
	if slices.ContainsFunc(l.children, func(x *cfgLine) bool { return x.text == "tunnel mode gre multipoint" }) {
		// no destination: NHRP finds the far ends (nhrp.go), and needs an address for it
		return !src || !slices.ContainsFunc(l.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "ip nhrp network-id ") }) ||
			!slices.ContainsFunc(l.children, func(x *cfgLine) bool { return strings.HasPrefix(x.text, "ip address ") })
	}
	// v6access.go: these have no destination
	clat := slices.ContainsFunc(l.children, func(x *cfgLine) bool {
		m := strings.TrimPrefix(x.text, "tunnel mode ")
		return slices.ContainsFunc([]string{modeCLAT, modeMAPT, modeMAPE, mode6RD}, func(k string) bool { return tunnelModes[k].words == m })
	})
	if slices.ContainsFunc(l.children, func(x *cfgLine) bool { return x.text == "tunnel mode mpls traffic-eng" }) {
		return false // what is missing is a reason in "show mpls traffic-eng tunnels" (te_config.go)
	}
	return !(src && (dst || clat) || transport && user)
}

// plainTunnel: a tunnel interface with settings, but nothing yet about the tunnel. As on IOS
// (and in a file) that is accepted: the interface comes up when the tunnel is described.
func plainTunnel(l *cfgLine) bool {
	name := linuxName(strings.TrimPrefix(l.text, "interface "))
	return tunnelNameRE.MatchString(name) && !slices.ContainsFunc(l.children, func(x *cfgLine) bool {
		return strings.HasPrefix(x.text, "tunnel ") || strings.HasPrefix(x.text, "wireguard ") || strings.HasPrefix(x.text, "source ") || strings.HasPrefix(x.text, "ppp ")
	})
}

// halfIPsec: "tunnel mode ipsec" is not valid without "tunnel protection", and the two are
// typed one after the other. The other way around it is a protected GRE tunnel.
func halfIPsec(l *cfgLine) bool {
	var mode, prot bool
	for _, x := range l.children {
		mode = mode || strings.HasPrefix(x.text, "tunnel mode ipsec ")
		prot = prot || strings.HasPrefix(x.text, "tunnel protection ipsec ")
	}
	return mode && !prot
}

// newIfaceParam is interfaceParam for "interface": it also completes the types that can be created.
func newIfaceParam(help string, children ...*cliNode) *cliNode {
	n := interfaceParam(help, children...)
	n.newIface = true
	return n
}
