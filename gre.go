package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// GREConfig describes a point-to-point IP tunnel ("interface TunnelN") and its
// underlay. InterfaceConf carries the inner addresses. Despite the name it holds every
// "tunnel mode": GRE over IPv4 (the default) or IPv6, IPv4 in IPv4, IPv6 in IPv4 and
// IPv4/IPv6 in IPv6 (tunnelModes).
type GREConfig struct {
	Mode        string  `json:"mode,omitempty"` // "" (gre ip), see tunnelModes
	VRF         string  `json:"vrf,omitempty"`
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	Key         *uint32 `json:"key,omitempty"`
	TTL         int     `json:"ttl,omitempty"`
	MTU         int     `json:"mtu,omitempty"`
	// TOS is the outer TOS (IPv4) or traffic class (IPv6) byte; 0 is the kernel default.
	TOS int `json:"tos,omitempty"`
	// NoPMTUDisc clears DF on the outer IPv4 header ("no tunnel path-mtu-discovery").
	NoPMTUDisc bool `json:"no_path_mtu_discovery,omitempty"`
	// VXLAN and GENEVE interfaces (tunnel_l2.go): the VNI, the static flood list
	// (head-end replication), the multicast group and the UDP port (0: 4789 or 6081).
	VNI   uint32   `json:"vni,omitempty"`
	Peers []string `json:"peers,omitempty"`
	Group string   `json:"group,omitempty"`
	Port  int      `json:"port,omitempty"`
	// Keepalive sends IOS GRE keepalives (gre_keepalive.go).
	Keepalive *GREKeepalive `json:"keepalive,omitempty"`
	// NHRP runs NHRP on the tunnel (nhrp.go): DMVPN.
	NHRP *NHRPConfig `json:"nhrp,omitempty"`

	// Protection is "tunnel protection ipsec profile NAME" (ipsec_config.go).
	Protection string `json:"protection,omitempty"`
	// ProtectionShared is "shared": tunnels with the same source share its SAs (ipsec_gre.go).
	ProtectionShared bool `json:"protection_shared,omitempty"`

	// NAT64Prefix is "tunnel nat64 prefix", the provider's; "" is discovered. CLATSource is
	// "tunnel clat source": a prefix or address, clatFromPD or clatFromAutoconf (clat.go).
	NAT64Prefix string `json:"nat64_prefix,omitempty"`
	CLATSource  string `json:"clat_source,omitempty"`
	CLATSubnet  uint32 `json:"clat_subnet,omitempty"` // with clatFromPD: which /64

	// MAP is "tunnel map ..." (map_config.go), SixRD "tunnel 6rd ..." (sixrd.go).
	MAP   *MAPTunnel   `json:"map,omitempty"`
	SixRD *SixRDTunnel `json:"six_rd,omitempty"`

	// TE is "tunnel mpls traffic-eng ..." (te_config.go).
	TE *TETunnel `json:"mpls_traffic_eng,omitempty"`

	mcastDev string // run time: the underlay device of a VXLAN group
}

// tunnelMode is one "tunnel mode" and the Linux link that carries it.
type tunnelMode struct {
	words          string // after "tunnel mode"
	kind           string // Linux link kind
	outer6         bool   // transport is IPv6
	inner4, inner6 bool   // the families it carries
	proto          string // outer IP protocol(s), as nft writes them
	overhead       int    // outer header bytes (IPv6: with the encapsulation limit option)
	key            bool   // "tunnel key" applies
	l2             bool   // carries Ethernet frames: a bridge port (tunnel_l2.go)
	multipoint     bool   // no destination: NBMA, NHRP maps the far ends (nhrp.go)
	udp            int    // VXLAN and GENEVE: the default UDP port; their own interface names
}

var tunnelModes = map[string]tunnelMode{
	"":         {words: "gre ip", kind: "gre", inner4: true, inner6: true, proto: "47", overhead: 24, key: true},
	"gre-ipv6": {words: "gre ipv6", kind: "ip6gre", outer6: true, inner4: true, inner6: true, proto: "47", overhead: 52, key: true},
	"ipip":     {words: "ipip", kind: "ipip", inner4: true, proto: "4", overhead: 20},
	"ipv6ip":   {words: "ipv6ip", kind: "sit", inner6: true, proto: "41", overhead: 20},
	"ipv6":     {words: "ipv6", kind: "ip6tnl", outer6: true, inner4: true, inner6: true, proto: "{ 4, 41 }", overhead: 48},
	// tunnels area, wave B (tunnel_l2.go, nhrp.go)
	"gretap":         {words: "ethernet gre ipv4", kind: "gretap", inner4: true, inner6: true, proto: "47", overhead: 38, key: true, l2: true},
	"gretap-ipv6":    {words: "ethernet gre ipv6", kind: "ip6gretap", outer6: true, inner4: true, inner6: true, proto: "47", overhead: 66, key: true, l2: true},
	"gre-multipoint": {words: "gre multipoint", kind: "gre", inner4: true, inner6: true, proto: "47", overhead: 24, key: true, multipoint: true},
	"vxlan":          {words: "vxlan", kind: "vxlan", inner4: true, inner6: true, overhead: 50, l2: true, udp: 4789},
	"ipsec-ipv4":     {words: "ipsec ipv4", kind: "xfrm", inner4: true, inner6: true, overhead: 62}, // ipsec_run.go
	"ipsec-ipv6":     {words: "ipsec ipv6", kind: "xfrm", outer6: true, inner4: true, inner6: true, overhead: 82},
	modeCLAT:         {words: "nat64 clat", kind: "tun", outer6: true, inner4: true, overhead: 20},             // clat.go
	modeDSLite:       {words: "ds-lite", kind: "ip6tnl", outer6: true, inner4: true, proto: "4", overhead: 40}, // dslite.go
	modeMAPT:         {words: "nat64 map-t", kind: "tun", outer6: true, inner4: true, overhead: 20},            // map_run.go
	modeMAPE:         {words: "map-e", kind: "ip6tnl", outer6: true, inner4: true, proto: "4", overhead: 40},
	modeMPLSTE:       {words: "mpls traffic-eng", kind: "dummy", inner4: true, overhead: 4},       // te.go
	mode6RD:          {words: "ipv6ip 6rd", kind: "sit", inner6: true, proto: "41", overhead: 20}, // sixrd.go
	"geneve":         {words: "geneve", kind: "geneve", inner4: true, inner6: true, overhead: 50, l2: true, udp: 6081},
}

func (g *GREConfig) mode() tunnelMode { return tunnelModes[g.Mode] }

// resolveSource is "tunnel source" as an address of the tunnel's transport family.
func (g *GREConfig) resolveSource(interfaces []InterfaceConf) (string, error) {
	return tunnelSourceFamily(interfaces, g.Source, g.mode().outer6)
}

// tunnelFallback are the kernel's fallback tunnel devices, which cannot be configured.
var tunnelFallback = map[string]bool{"gre0": true, "gretap0": true, "erspan0": true, "tunl0": true, "sit0": true, "ip6tnl0": true, "ip6gre0": true, "ip6gretap0": true, "ip6erspan0": true}

var greName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

func validateGRE(c *Config) error {
	names := map[string]bool{}
	type tunnel struct {
		kind, local, remote string
		key                 uint32
	}
	seen := map[tunnel]string{}
	for _, ic := range c.Interfaces {
		g := ic.GRE
		if old, ok := names[ic.Name]; ok && (old || g != nil) {
			return fmt.Errorf("duplicate GRE interface %s", ic.Name)
		}
		names[ic.Name] = g != nil
		if g == nil {
			continue
		}
		m, ok := tunnelModes[g.Mode]
		if !ok {
			return fmt.Errorf("interface %s: unknown tunnel mode %q", ic.Name, g.Mode)
		}
		if !greName.MatchString(ic.Name) || managedRE.MatchString(ic.Name) || tunnelFallback[ic.Name] || (c.L2.port(ic.Name) != nil && !m.l2) {
			return fmt.Errorf("interface %s: GRE needs a dedicated routed interface name", ic.Name)
		}
		if g.Mode == modeMPLSTE { // te_config.go
			if g.MTU != 0 && (g.MTU < 68 || g.MTU > 65535) {
				return fmt.Errorf("interface %s: tunnel MTU must be 68-65535", ic.Name)
			}
			continue
		}
		if g.access() { // v6access.go
			if err := g.validateAccess(c, ic); err != nil {
				return fmt.Errorf("interface %s: %w", ic.Name, err)
			}
			if g.Mode == modeDSLite {
				id := tunnel{kind: m.kind, local: g.Source, remote: g.Destination}
				if other := seen[id]; other != "" {
					return fmt.Errorf("interfaces %s and %s share tunnel mode, endpoints and key", other, ic.Name)
				}
				seen[id] = ic.Name
			}
			continue
		}
		family := "IPv4"
		if m.outer6 {
			family = "IPv6"
		}
		source, err := g.resolveSource(c.Interfaces)
		if err != nil && isIPsecMode(g.Mode) && ipsecSourceIface(c, g.Source) {
			source, err = "", nil // a DHCP or PPP address, read at run time
		}
		if err != nil {
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
		if err := g.validateWaveB(c, ic, m, source); err != nil { // tunnels area, wave B (tunnel_l2.go)
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
		ends := []string{source, g.Destination}
		switch {
		case m.udp != 0:
			ends = nil // tunnel_l2.go
		case m.multipoint:
			ends = ends[:1]
		case g.hostDestination() && !isIPsecMode(g.Mode):
			ends = ends[:1] // resolved at run time (tunnel_resolve.go)
		case isVTemplate(ic.Name) && source == "":
			ends = nil
		case isVTemplate(ic.Name):
			ends = ends[:1]
		case source == "" && isIPsecMode(g.Mode):
			ends = ends[1:]
		}
		for _, s := range ends {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Is4() == m.outer6 || a.Is4In6() || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
				return fmt.Errorf("interface %s: tunnel mode %s: expected a unicast %s endpoint, got %q", ic.Name, m.words, family, s)
			}
		}
		if isVTemplate(ic.Name) { // ipsec_access.go
			switch {
			case !isIPsecMode(g.Mode):
				return fmt.Errorf("interface %s: a virtual-template needs tunnel mode ipsec ipv4 or ipsec ipv6", ic.Name)
			case g.Destination != "":
				return fmt.Errorf("interface %s: a virtual-template has no tunnel destination: clients connect to it", ic.Name)
			case g.Source == "":
				return fmt.Errorf("interface %s: a virtual-template needs a tunnel source", ic.Name)
			}
		}
		if source == g.Destination && m.udp == 0 && source != "" {
			return fmt.Errorf("interface %s: tunnel endpoints must differ", ic.Name)
		}
		if g.TTL < 0 || g.TTL > 255 {
			return fmt.Errorf("interface %s: invalid tunnel TTL", ic.Name)
		}
		if g.TOS < 0 || g.TOS > 255 || g.TOS&1 != 0 {
			// Linux reads an odd TOS as "inherit from the inner packet"
			return fmt.Errorf("interface %s: tunnel tos must be an even value 0-254", ic.Name)
		}
		if g.NoPMTUDisc && m.outer6 {
			return fmt.Errorf("interface %s: tunnel mode %s: IPv6 transport always does path MTU discovery", ic.Name, m.words)
		}
		if g.NoPMTUDisc && g.TTL != 0 {
			return fmt.Errorf("interface %s: \"no tunnel path-mtu-discovery\" needs the inner TTL copied: remove \"tunnel ttl\"", ic.Name)
		}
		if g.Key != nil && !m.key {
			return fmt.Errorf("interface %s: tunnel mode %s has no key", ic.Name, m.words)
		}
		for _, s := range ic.Addresses {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			if p.Addr().Is4() && !m.inner4 {
				return fmt.Errorf("interface %s: tunnel mode %s carries IPv6 only: remove \"ip address %s\"", ic.Name, m.words, s)
			}
			if p.Addr().Is6() && !m.inner6 {
				return fmt.Errorf("interface %s: tunnel mode %s carries IPv4 only: remove \"ipv6 address %s\"", ic.Name, m.words, s)
			}
		}
		id := tunnel{kind: m.kind, local: source, remote: g.Destination}
		maxMTU := 65535 - m.overhead
		if g.Key != nil {
			id.key = *g.Key
			maxMTU -= 4
		}
		if m.udp != 0 { // a VNI per UDP port and source
			id.remote, id.key = strconv.Itoa(g.port()), g.VNI
		}
		if other := seen[id]; other != "" {
			return fmt.Errorf("interfaces %s and %s share tunnel mode, endpoints and key", other, ic.Name)
		}
		seen[id] = ic.Name
		minMTU := 68
		for _, s := range ic.Addresses {
			if strings.Contains(s, ":") {
				minMTU = 1280
			}
		}
		if g.MTU != 0 && (g.MTU < minMTU || g.MTU > maxMTU) {
			return fmt.Errorf("interface %s: tunnel MTU must be %d-%d", ic.Name, minMTU, maxMTU)
		}
	}
	return nil
}

func greGrammar() *cliNode {
	apply := func(f func(*GREConfig, string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			f(ic.GRE, t[2])
			return nil
		}
	}
	mode := func(m string) func(*iosB, []string) error {
		return func(b *iosB, _ []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			ic.GRE.Mode = m
			return nil
		}
	}
	return kw("tunnel", "Point-to-point tunnel",
		kw("mode", "Encapsulation",
			kw("gre", "Generic Routing Encapsulation",
				kw("ip", "Over IPv4").set(mode("")).key(2),
				kw("ipv6", "Over IPv6").set(mode("gre-ipv6")).key(2),
				kw("multipoint", "Multipoint GRE over IPv4 (DMVPN, with NHRP)").set(mode("gre-multipoint")).key(2)),
			kw("ethernet", "Ethernet frames (a bridge port)",
				kw("gre", "Ethernet over GRE",
					kw("ipv4", "Over IPv4 (gretap)").set(mode("gretap")).key(2),
					kw("ipv6", "Over IPv6 (ip6gretap)").set(mode("gretap-ipv6")).key(2))),
			kw("ipsec", "IPsec tunnel (needs tunnel protection)",
				kw("ipv4", "Over IPv4").set(mode("ipsec-ipv4")).key(2),
				kw("ipv6", "Over IPv6").set(mode("ipsec-ipv6")).key(2)),
			kw("ipip", "IPv4 over IPv4").set(mode("ipip")).key(2),
			kw("ipv6ip", "IPv6 over IPv4 (6in4, protocol 41)",
				kw("6rd", "Rapid deployment: the provider's 6rd prefix and border relay").set(mode(mode6RD)).key(2)).set(mode("ipv6ip")).key(2),
			kw("nat64", "Stateless translation to IPv6",
				kw("clat", "464XLAT customer side: IPv4 through the provider's NAT64").set(mode(modeCLAT)).key(2),
				kw("map-t", "MAP-T: a shared IPv4 address by stateless translation").set(mode(modeMAPT)).key(2)),
			kw("map-e", "MAP-E: a shared IPv4 address, IPv4 over IPv6").set(mode(modeMAPE)).key(2),
			kw("ds-lite", "IPv4 over IPv6 to the provider's AFTR (DS-Lite B4)").set(mode(modeDSLite)).key(2),
			kw("ipv6", "IPv4 and IPv6 over IPv6").set(mode("ipv6")).key(2)),
		kw("nat64", "Stateless translation (tunnel mode nat64 clat)",
			kw("prefix", "The provider's NAT64 prefix; discovered without this line",
				param("X:X::X/M", "Prefix of length 32, 40, 48, 56, 64 or 96").set(func(b *iosB, t []string) error {
					p, err := netip.ParsePrefix(t[3])
					if err != nil {
						return err
					}
					return apply(func(g *GREConfig, _ string) { g.NAT64Prefix = p.Masked().String() })(b, t)
				}))),
		kw("clat", "464XLAT customer side (tunnel mode nat64 clat)", clatSourceNode(apply)),
		mapTunnelNode(apply),   // map_config.go
		sixrdNode(apply),       // sixrd.go
		tunnelProtectionNode(), // ios_ipsec.go
		kw("vrf", "Outer routing table", param("WORD", "Transport VRF").set(apply(func(g *GREConfig, s string) { g.VRF = s }))),
		kw("source", "Outer source", param("A.B.C.D", "Local address").set(apply(func(g *GREConfig, s string) { g.Source = s })),
			param("X:X::X", "Local IPv6 address").set(apply(func(g *GREConfig, s string) { g.Source = netip.MustParseAddr(s).String() })),
			interfaceNameParam("Interface whose address is used").set(apply(func(g *GREConfig, s string) { g.Source = s }))),
		kw("destination", "Outer destination", param("A.B.C.D", "Remote address").set(apply(func(g *GREConfig, s string) { g.Destination = s })),
			param("X:X::X", "Remote IPv6 address").set(apply(func(g *GREConfig, s string) { g.Destination = netip.MustParseAddr(s).String() })),
			param("HOSTNAME", "Remote host name, resolved again every minute").set(apply(func(g *GREConfig, s string) { g.Destination = strings.ToLower(s) }))),
		kw("ttl", "Outer TTL", param("<1-255>", "Hop limit").set(apply(func(g *GREConfig, s string) { g.TTL = atoi(s) }))),
		kw("tos", "Outer TOS (IPv4) or traffic class (IPv6)", param("<0-254>", "Even byte value, DSCP x 4").set(apply(func(g *GREConfig, s string) { g.TOS = atoi(s) }))),
		kw("path-mtu-discovery", "Set DF on the outer IPv4 header (the default)").negatable().set(func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			ic.GRE.NoPMTUDisc = t[0] == "no"
			return nil
		}),
		kw("mtu", "Tunnel MTU", param("<68-65511>", "Inner packet bytes").set(apply(func(g *GREConfig, s string) { g.MTU = atoi(s) }))),
		kw("key", "Symmetric GRE key", param("<0-4294967295>", "Key").set(apply(func(g *GREConfig, s string) { v, _ := strconv.ParseUint(s, 10, 32); k := uint32(v); g.Key = &k }))))
}

func (g *GREConfig) lines() []string {
	if g.mode().udp != 0 {
		return g.overlayLines() // tunnel_l2.go
	}
	lines := []string{"tunnel mode " + g.mode().words}
	if g.Source != "" || g.Mode != modeMPLSTE {
		lines = append(lines, "tunnel source "+g.Source)
	}
	if g.Destination != "" {
		lines = append(lines, "tunnel destination "+g.Destination)
	}
	if g.NAT64Prefix != "" {
		lines = append(lines, "tunnel nat64 prefix "+g.NAT64Prefix)
	}
	switch {
	case g.CLATSource == clatFromPD:
		lines = append(lines, fmt.Sprintf("tunnel clat source dhcp-pd subnet-id %d", g.CLATSubnet))
	case g.CLATSource != "":
		lines = append(lines, "tunnel clat source "+g.CLATSource)
	}
	lines = append(append(lines, g.MAP.lines()...), g.SixRD.lines()...)
	if g.VRF != "" {
		lines = append(lines, "tunnel vrf "+g.VRF)
	}
	if g.Key != nil {
		lines = append(lines, fmt.Sprintf("tunnel key %d", *g.Key))
	}
	if g.TTL != 0 {
		lines = append(lines, "tunnel ttl "+strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		lines = append(lines, "tunnel tos "+strconv.Itoa(g.TOS))
	}
	if g.NoPMTUDisc {
		lines = append(lines, "no tunnel path-mtu-discovery")
	}
	if g.MTU != 0 {
		lines = append(lines, "tunnel mtu "+strconv.Itoa(g.MTU))
	}
	if g.Protection != "" {
		l := "tunnel protection ipsec profile " + g.Protection
		if g.ProtectionShared {
			l += " shared"
		}
		lines = append(lines, l)
	}
	if k := g.Keepalive; k != nil {
		lines = append(lines, fmt.Sprintf("keepalive %d %d", k.Period, k.Retries))
	}
	return append(append(lines, g.TE.lines()...), g.NHRP.lines()...) // ios_te.go, nhrp.go
}

const greAlias = "bgprouter:gre"

// Only delete GRE devices marked by this daemon, including leftovers after a crash.
func cleanGRE(run l2Runner) error {
	out, err := run("ip", "-j", "-d", "link", "show")
	if err != nil {
		return fmt.Errorf("list tunnel links: %w: %s", err, out)
	}
	links, err := parseIPLinks(out)
	if err != nil {
		return err
	}
	kinds := map[string]bool{}
	for _, m := range tunnelModes {
		kinds[m.kind] = true
	}
	for _, name := range slices.Sorted(maps.Keys(links)) {
		if link := links[name]; kinds[link.Kind] && link.Alias == greAlias && !liveTunnel(name) {
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

func greLink(run l2Runner, args ...string) error {
	out, err := run(append([]string{"ip", "link"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip link %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func startGRE(interfaces []InterfaceConf, run l2Runner) (func(), error) {
	var tunnels []InterfaceConf
	for _, ic := range interfaces {
		if ic.GRE != nil {
			tunnels = append(tunnels, ic)
		}
	}
	if runtime.GOOS != "linux" && len(tunnels) == 0 {
		return func() {}, nil
	}
	err := cleanGRE(run)
	if len(tunnels) == 0 {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	stop := func() {
		if err := cleanGRE(run); err != nil {
			slog.Warn("GRE cleanup", "err", err)
		}
	}
	for _, ic := range tunnels {
		g := *ic.GRE
		if err = g.prepare(&Config{Interfaces: interfaces}); err != nil {
			stop()
			return nil, err
		}
		if g.MTU == 0 {
			g.MTU = ic.MTU
		}
		if err := g.create(ic.Name, run); err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

// make creates the device; create (live_adopt.go) may find it there.
func (g *GREConfig) make(name string, run l2Runner) error {
	m := g.mode()
	if m.udp != 0 {
		return g.createOverlay(name, run) // tunnel_l2.go
	}
	args := []string{"add", "name", name, "type", m.kind}
	if g.Mode == modeMPLSTE { // a dummy for the address: packets take the LSP (te_rib.go)
		if err := greLink(run, args...); err != nil {
			return err
		}
		return g.finishLink(name, run)
	}
	// one mode each, as IOS: Linux's default "any" would make sit take IPv4 in IPv4
	// and ipip take MPLS in IPv4
	switch m.kind {
	case "ip6tnl":
		args = append(args, "mode", "any")
	case "sit":
		args = append(args, "mode", "ip6ip")
	case "ipip":
		args = append(args, "mode", "ipip")
	}
	args = append(args, "local", g.Source)
	if !m.multipoint {
		args = append(args, "remote", g.Destination)
	}
	if g.VRF != "" {
		args = append(args, "dev", g.VRF)
	}
	if g.Key != nil {
		args = append(args, "key", strconv.FormatUint(uint64(*g.Key), 10))
	}
	if g.TTL != 0 {
		args = append(args, "ttl", strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		// iproute2 reads both in hex
		word := "tos"
		if m.outer6 {
			word = "tclass"
		}
		args = append(args, word, fmt.Sprintf("0x%02x", g.TOS))
	}
	if g.NoPMTUDisc {
		args = append(args, "nopmtudisc")
	}
	if err := greLink(run, args...); err != nil {
		return err
	}
	return g.finishLink(name, run)
}

// finishLink marks a new device as the daemon's and brings it up; on failure it is deleted.
func (g *GREConfig) finishLink(name string, run l2Runner) error {
	args := []string{"set", "dev", name, "alias", greAlias, "up"}
	if g.MTU != 0 {
		args = append(args, "mtu", strconv.Itoa(g.MTU))
	}
	if err := greLink(run, args...); err != nil {
		if delErr := greLink(run, "delete", "dev", name); delErr != nil {
			slog.Warn("GRE rollback", "err", delErr)
		}
		return err
	}
	return nil
}
