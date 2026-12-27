package main

// The VPP dataplane ("dataplane vpp"): FD.io VPP forwards for the ports listed
// here, taking the NICs away from the kernel with DPDK (or reading them through
// AF_PACKET, for labs). VPP's linux-cp plugin gives each port a TAP mirror in
// Linux under the port's name, so the rest of the router (addresses, the IGPs,
// BGP, LDP, the services) keeps working on a kernel interface of that name; the
// linux-nl plugin copies the kernel's addresses, neighbours and routes into
// VPP's FIB. Labels are programmed into VPP by the MPLS backend "vpp"
// (vpp_mpls.go). This file is the model, its validation and the two files VPP
// starts from; vpp.go runs it. See docs/vpp.md.

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type VPPConfig struct {
	Ports []VPPPort `json:"ports"`
	// MainCore and Workers are VPP's "cpu" section: the core of the main thread
	// (VPP's default when nil) and the number of worker threads (none by default:
	// the main thread forwards).
	MainCore *int `json:"main_core,omitempty"`
	Workers  int  `json:"workers,omitempty"`
	// Buffers per NUMA node (VPP's default when 0).
	Buffers int `json:"buffers,omitempty"`
	// Hugepages is the number of 2 MiB pages the router reserves before VPP
	// starts (vm.nr_hugepages), when DPDK ports need them; 0 leaves the system's
	// setting alone.
	Hugepages int `json:"hugepages,omitempty"`

	// plugins VPP loads besides the fixed ones, from the rest of the
	// configuration (vppPlugins); not part of "dataplane vpp".
	plugins []string
}

// vppPlugins are the plugins the configuration needs VPP to load for its
// tunnels. Each claims traffic (GRE IP protocol 47, WireGuard its UDP
// ports), so it is loaded only when VPP carries a tunnel of its kind.
func vppPlugins(c *Config) []string {
	if c.VPP == nil {
		return nil
	}
	set := map[string]bool{}
	for _, ic := range c.Interfaces {
		if vppTunnelModes(c)[ic.Name] != "" {
			continue
		}
		switch {
		case ic.GRE != nil:
			set["gre"] = true
		case ic.WireGuard != nil:
			set["wireguard"] = true
		}
	}
	if on, _ := vppEVPN(c); on {
		set["vxlan"] = true // EVPN (vpp_evpn.go)
	}
	if slices.ContainsFunc(c.igpInstances(), func(in igpInstance) bool { return in.ISIS != nil }) {
		// IS-IS (in any VRF, igp_vrf.go) frames reach the mirrors through osi (lcp_osi_proto_enable).
		// Its init registers with ppp and fails, and VPP exits, without it.
		set["osi"] = true
		set["ppp"] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// VPPPort is one interface VPP forwards for. Name is the Linux name of its TAP
// mirror, the name the rest of the configuration uses.
type VPPPort struct {
	Name string `json:"name"`
	// PCI hands a NIC to DPDK (0000:00:08.0); the VPP interface takes Name too.
	PCI      string `json:"pci,omitempty"`
	RxQueues int    `json:"rx_queues,omitempty"`
	// AFPacket reads a kernel device through AF_PACKET instead (VPP interface
	// host-<device>); it must not be Name, which the mirror takes.
	AFPacket string `json:"af_packet,omitempty"`
}

const (
	vppDriverDPDK     = "dpdk"
	vppDriverAFPacket = "af-packet"
)

func (p VPPPort) driver() string {
	if p.PCI != "" {
		return vppDriverDPDK
	}
	return vppDriverAFPacket
}

// vppName is the port's interface name inside VPP.
func (p VPPPort) vppName() string {
	if p.PCI != "" {
		return p.Name
	}
	return "host-" + p.AFPacket
}

func (v *VPPConfig) port(name string) (VPPPort, bool) {
	if v == nil {
		return VPPPort{}, false
	}
	i := slices.IndexFunc(v.Ports, func(p VPPPort) bool { return p.Name == name })
	if i < 0 {
		return VPPPort{}, false
	}
	return v.Ports[i], true
}

func (v *VPPConfig) dpdk() bool {
	return v != nil && slices.ContainsFunc(v.Ports, func(p VPPPort) bool { return p.PCI != "" })
}

var pciAddrRE = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

func (v *VPPConfig) validate() error {
	if len(v.Ports) == 0 {
		return fmt.Errorf("dataplane vpp: configure at least one port")
	}
	names, devs := map[string]bool{}, map[string]bool{}
	for _, p := range v.Ports {
		if err := validIfname(p.Name); err != nil {
			return fmt.Errorf("dataplane vpp port: %w", err)
		}
		if names[p.Name] {
			return fmt.Errorf("dataplane vpp port %s is listed twice", p.Name)
		}
		names[p.Name] = true
		switch {
		case (p.PCI == "") == (p.AFPacket == ""):
			return fmt.Errorf("dataplane vpp port %s: give either a PCI address (dpdk) or a device (af-packet)", p.Name)
		case p.PCI != "" && !pciAddrRE.MatchString(p.PCI):
			return fmt.Errorf("dataplane vpp port %s: bad PCI address %q (want 0000:00:08.0)", p.Name, p.PCI)
		case p.RxQueues < 0 || p.RxQueues > 64:
			return fmt.Errorf("dataplane vpp port %s: rx-queues must be 1-64", p.Name)
		case p.RxQueues != 0 && p.PCI == "":
			return fmt.Errorf("dataplane vpp port %s: rx-queues needs a dpdk port", p.Name)
		}
		dev := p.PCI
		if p.AFPacket != "" {
			if err := validIfname(p.AFPacket); err != nil {
				return fmt.Errorf("dataplane vpp port %s: %w", p.Name, err)
			}
			if p.AFPacket == p.Name {
				return fmt.Errorf("dataplane vpp port %s: the af-packet device must have another name: the TAP mirror takes %s", p.Name, p.Name)
			}
			dev = p.AFPacket
		}
		if devs[dev] {
			return fmt.Errorf("dataplane vpp: %s is used by two ports", dev)
		}
		devs[dev] = true
	}
	for _, p := range v.Ports {
		if names[p.AFPacket] {
			return fmt.Errorf("dataplane vpp port %s: af-packet device %s is another port's mirror", p.Name, p.AFPacket)
		}
	}
	switch {
	case v.MainCore != nil && (*v.MainCore < 0 || *v.MainCore > 1023):
		return fmt.Errorf("dataplane vpp cpu main-core must be 0-1023")
	case v.Workers < 0 || v.Workers > 64:
		return fmt.Errorf("dataplane vpp cpu workers must be 0-64")
	case v.Buffers != 0 && (v.Buffers < 4096 || v.Buffers > 4194304):
		return fmt.Errorf("dataplane vpp buffers must be 4096-4194304")
	case v.Hugepages < 0 || v.Hugepages > 1048576:
		return fmt.Errorf("dataplane vpp hugepages must be 0-1048576")
	}
	return nil
}

// validateVPP checks what the rest of the configuration asks of VPP's ports.
func (c *Config) validateVPP() error {
	v := c.VPP
	if m := c.MPLS; m != nil {
		uses := map[string]bool{}
		for _, name := range m.Interfaces {
			b := m.ifBackend(name)
			if _, inVPP := v.port(name); b == mplsBackendVPP && !inVPP {
				b = mplsBackendLinux // the global "vpp" leaves the kernel's interfaces to it
			}
			uses[b] = true
		}
		if m.backend() == mplsBackendVPP || uses[mplsBackendVPP] {
			if v == nil {
				return fmt.Errorf("mpls forwarding backend vpp needs dataplane vpp")
			}
			if uses[mplsBackendTC] || uses[mplsBackendXDP] || uses[mplsBackendHybrid] {
				return fmt.Errorf("mpls forwarding backend vpp cannot be combined with the eBPF backends")
			}
		}
	}
	if v == nil {
		return nil
	}
	if err := v.validate(); err != nil {
		return err
	}
	if err := vppValidateTunnels(c); err != nil {
		return err
	}
	for _, ic := range c.Interfaces {
		if _, ok := v.port(ic.Name); !ok {
			continue
		}
		switch {
		case ic.GRE != nil, ic.WireGuard != nil, loopbackRE.MatchString(ic.Name):
			return fmt.Errorf("dataplane vpp port %s must be an Ethernet interface", ic.Name)
		}
	}
	// Everything else the kernel dataplane does stays available: a port whose
	// traffic the kernel must see runs in kernel mode (vppPortModes), and VPP
	// hands the kernel what it cannot forward itself (docs/vpp.md#parity).
	if m := c.MPLS; m != nil {
		for _, name := range m.Interfaces {
			if _, inVPP := v.port(name); !inVPP && m.ifBackend(name) == mplsBackendVPP && slices.ContainsFunc(m.IfBackends, func(x MPLSIfBackend) bool { return x.Name == name }) {
				return fmt.Errorf("interface %s: mpls forwarding backend vpp needs the interface to be a dataplane vpp port", name)
			}
		}
	}
	return nil
}

// vppPortModes says, per port, why the kernel must handle its traffic ("": VPP
// forwards it). Such a port is cross-connected to its mirror at layer 2, so
// that every frame reaches Linux as it would without VPP: netfilter and NAT,
// bridges and VLANs, IS-IS and PIM, DHCP and PPPoE all keep working, at the
// kernel's speed. The firewall features act on all forwarded traffic, so they
// put every port there.
func vppPortModes(c *Config) map[string]string {
	out := vppBaseModes(c)
	if out == nil {
		return nil
	}
	// EVPN's access ports are bridge-domain members when EVPN runs in VPP
	// (vpp_evpn.go), and the kernel bridges them otherwise
	if on, why := vppEVPN(c); !on && c.EVPN != nil {
		for _, vn := range c.EVPN.VNIs {
			for _, p := range vn.Ports {
				if _, ok := c.VPP.port(p.Name); ok && out[p.Name] == "" {
					out[p.Name] = fmt.Sprintf("EVPN VNI %d access port (EVPN in the kernel: %s)", vn.VNI, why)
				}
			}
		}
	}
	return out
}

// vppBaseModes is vppPortModes without EVPN, which depends on it.
func vppBaseModes(c *Config) map[string]string {
	if c.VPP == nil {
		return nil
	}
	out := vppModeReasons(c)
	vppL2Modes(c, func(name, why string) { out[name] = orStr(out[name], why) })
	maps.DeleteFunc(out, func(name, _ string) bool { _, ok := c.VPP.port(name); return !ok })
	return out
}

// vppModeReasons are the features that need an interface's traffic in the kernel, without
// L2VPN and EVPN, which depend on it. Interfaces that are no ports have reasons too: that
// of a bridge domain decides where the domain can be.
func vppModeReasons(c *Config) map[string]string {
	v := c.VPP
	out := map[string]string{}
	set := func(name, why string) { out[name] = orStr(out[name], why) }
	if why := vppFirewallConflict(c.Firewall); why != "" {
		for _, p := range v.Ports {
			set(p.Name, why)
		}
	}
	for _, ic := range c.Interfaces {
		if m := subIfaceRE.FindStringSubmatch(ic.Name); m != nil {
			set(m[1], "VLAN subinterface "+ic.Name)
		}
		if ic.VLANID != 0 {
			set(ic.Name, "VLAN")
		}
	}
	if l := c.L2; l != nil {
		for _, p := range l.Ports {
			switch {
			case p.Mode != "" || p.Switchport:
				set(p.Name, "switchport")
			case p.BridgeGroup != 0:
				set(p.Name, "bridge-group")
			case p.ChannelGroup != 0:
				set(p.Name, "port-channel member")
			}
		}
	}
	srv6VPPModes(c, set)                 // srv6_vrf.go
	for _, p := range dot1xEnforced(c) { // the programs that close it are on the kernel's port (dot1x_bpf.go)
		set(p, "port access control (802.1X, MAB)")
	}
	for _, p := range subPorts(c) { // likewise (subscriber_bpf.go)
		set(p, "subscriber sessions (ip subscriber)")
	}
	for _, p := range suppPorts(c) { // the login is spoken on the kernel's port (dot1x_supp.go)
		set(p, "802.1X supplicant")
	}
	for _, p := range macsecPorts(c) { // VPP has no MACsec plugin (macsec.go)
		set(p, "MACsec")
	}
	ifaceVPPModes(c, set) // interfaces area: proxy ARP/ND, static neighbors, unnumbered (iface_config.go)
	if c.IPsec != nil {
		for _, b := range c.IPsec.MapBindings {
			set(b.Interface, "crypto map (IPsec runs in the kernel)") // cmap_config.go
		}
	}
	tunnelVPPModes(c, set) // tunnels area: TCP MSS clamping, sources of kernel tunnels (tcp_mss.go)
	qosVPPModes(c, set)    // QoS area: service-policy (qos_config.go)
	// monitoring: flow monitors read kernel conntrack (mon_unit.go)
	monitoringVPPModes(c, set)
	for _, name := range c.pimIfaceNames() {
		set(name, "PIM (multicast forwarding)")
	}
	// routing: the kernel's ip rules and nft marks do policy routing (pbr.go)
	if p := c.PBR; p != nil {
		for _, i := range p.Interfaces {
			set(i.Name, "policy routing (ip policy route-map)")
		}
	}
	if d := c.DHCP; d != nil {
		for _, i := range d.Interfaces {
			if i.Network == "" {
				set(i.Name, "DHCP server")
				continue
			}
			// a network pool serves relayed requests, sent to the router's address,
			// and also the broadcasts on every interface of its VRF with an address
			// in its subnet (dhcp.go), which VPP does not hand to the kernel
			pfx, err := netip.ParsePrefix(i.Network)
			if err != nil {
				continue
			}
			for _, ic := range c.Interfaces {
				if ic.VRF != i.VRF {
					continue
				}
				for _, a := range ic.Addresses {
					if ap, err := netip.ParsePrefix(a); err == nil && pfx.Masked().Contains(ap.Addr()) {
						set(ic.Name, "DHCP server")
					}
				}
			}
		}
	}
	// DHCP area: a prefix delegation pool routes the prefixes through link-local next
	// hops learned from multicast requests; the kernel forwards them (dhcp6_pd.go)
	if d := c.DHCP6; d != nil {
		for _, i := range d.Interfaces {
			if i.delegates() && !i.relayed() {
				set(i.Name, "DHCPv6 prefix delegation")
			}
		}
	}
	// VPP does not hand broadcast DHCP requests to the kernel's relay agent
	if r := c.DHCPRelay; r != nil {
		for _, i := range r.Interfaces {
			set(i.Name, "DHCP relay")
		}
		for _, i := range r.Interfaces6 {
			set(i.Name, "DHCPv6 relay")
		}
	}
	if w := c.WAN; w != nil {
		set(w.Interface, "WAN")
	}
	// multi-WAN and HA: further DHCP uplinks; VRRP sends and receives on the kernel port (vrrp_linux.go)
	for _, w := range c.WANExtra {
		set(w.Interface, "WAN")
	}
	for _, g := range c.VRRP {
		set(g.Interface, "VRRP")
	}
	for _, g := range c.HSRP { // the same (hsrp_linux.go)
		set(g.Interface, "HSRP")
	}
	haVPPModes(c, set) // HA: the conntrack sync link (ctsync_unit.go)
	// VPP's pppoe plugin is an access concentrator for a control plane in
	// VPP: it cannot send a client's broadcast discovery, nor pass the
	// server's own IP packets to subscribers (docs/vpp.md#pppoe)
	for _, p := range c.PPPoE {
		set(p.Interface, "PPPoE")
	}
	if b := c.BGP; b != nil && b.FlowInterface != "" {
		for _, p := range v.Ports {
			set(p.Name, "BGP FlowSpec filter")
		}
	}
	if m := c.MPLS; m != nil {
		for _, name := range m.Interfaces {
			if b := m.ifBackend(name); b != mplsBackendVPP {
				set(name, "mpls forwarding backend "+b)
			}
		}
	}
	// labelled packets from BGP neighbors (mpls_bgp.go): VPP forwards them with
	// the vpp backend, the kernel otherwise
	for _, name := range c.mplsBGPIfaces() {
		if c.MPLS == nil {
			set(name, "mpls bgp forwarding: mpls forwarding backend linux")
		} else if b := c.MPLS.ifBackend(name); b != mplsBackendVPP && !slices.Contains(c.MPLS.Interfaces, name) {
			set(name, "mpls bgp forwarding: mpls forwarding backend "+b)
		}
	}
	for _, name := range c.teIfaces() { // label switched paths of RSVP-TE (te_unit.go)
		if c.MPLS == nil {
			set(name, "mpls traffic-eng tunnels: mpls forwarding backend linux")
		} else if b := c.MPLS.ifBackend(name); b != mplsBackendVPP {
			set(name, "mpls traffic-eng tunnels: mpls forwarding backend "+b)
		}
	}
	// LISP (lisp_dp.go): the ports of its locators and of its EIDs
	if ts := lispPortTables(c); len(ts) > 0 {
		for _, p := range v.Ports {
			if ts[c.vrfOf(p.Name)] {
				set(p.Name, "LISP (tunnels in the kernel)")
			}
		}
	}
	return out
}

// vppFirewallConflict names a firewall feature that filters or translates
// forwarded traffic. Traffic VPP forwards never reaches netfilter, so the router
// refuses the combination instead of silently not filtering. The input chain
// still protects the router: what VPP hands to Linux goes through it.
func vppFirewallConflict(f *FirewallConfig) string {
	if f == nil {
		return ""
	}
	switch {
	case f.ForwardPolicy == "drop":
		return "forward-policy drop"
	case slices.ContainsFunc(f.Rules, func(r FWRule) bool { return r.Chain == "forward" || r.Chain == "" }):
		return "a forward rule"
	// NAT before the WAN zone: "ip nat outside" also makes its interface a WAN
	// zone member, and NAT is what the operator configured
	case f.CGN != nil && (f.cgnPaired() || len(f.CGN.Deterministic) > 0):
		return "carrier-grade NAT (port blocks)"
	case len(f.NATPools)+len(f.SourceNAT)+len(f.OutsideNAT)+len(f.PortForwards)+len(f.NATSourceRules) > 0:
		return "NAT"
	case len(f.WAN) > 0:
		return "a WAN zone (ip nat outside)"
	case len(f.NAT66) > 0:
		return "NAT66"
	case len(f.NATServices) > 0:
		return "conntrack helpers (ip nat service)"
	case f.NAT64 != nil:
		return "NAT64"
	case len(f.AccessGroups) > 0:
		return "an interface access-group"
	case f.Acceleration != nil:
		return "firewall acceleration"
	case f.MSSClamp:
		return "TCP MSS clamping"
	case f.Zones != nil && len(f.Zones.Zones) > 0:
		return "the zone-based firewall"
	case len(f.VerifyUnicast) > 0:
		return "ip verify unicast"
	case len(f.DropBogons) > 0:
		return "firewall drop-bogons"
	}
	return ""
}

// ---------------------------------------------------------------- VPP's files

// vppPaths are where a running VPP keeps its files.
type vppPaths struct {
	Dir, Conf, Setup, CLI, API, Stats, Log, PID string
}

func newVPPPaths(dir string) vppPaths {
	j := func(f string) string { return dir + "/" + f }
	return vppPaths{Dir: dir, Conf: j("startup.conf"), Setup: j("setup.vpp"), CLI: j("cli.sock"),
		API: j("api.sock"), Stats: j("stats.sock"), Log: j("vpp.log"), PID: j("vpp.pid")}
}

// vppStartupConf renders VPP's startup.conf.
func vppStartupConf(v *VPPConfig, p vppPaths) string {
	var b strings.Builder
	f := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	f("# written by bgprouter: changes are overwritten")
	f("unix {")
	f("  nodaemon")
	f("  cli-listen %s", p.CLI)
	f("  cli-no-pager")
	f("  log %s", p.Log)
	f("  runtime-dir %s", p.Dir)
	f("  startup-config %s", p.Setup)
	f("}")
	// a private shared memory prefix and sockets: another VPP on the host is not ours
	f("api-segment { prefix bgprouter }")
	f("socksvr { socket-name %s }", p.API)
	f("statseg { socket-name %s }", p.Stats)
	if v.MainCore != nil || v.Workers > 0 {
		f("cpu {")
		if v.MainCore != nil {
			f("  main-core %d", *v.MainCore)
		}
		if v.Workers > 0 {
			f("  workers %d", v.Workers)
		}
		f("}")
	}
	dpdk := v.dpdk()
	if v.Buffers > 0 || !dpdk {
		f("buffers {")
		if v.Buffers > 0 {
			f("  buffers-per-numa %d", v.Buffers)
		}
		if !dpdk {
			f("  page-size 4k") // AF_PACKET needs no hugepages
		}
		f("}")
	}
	// Only the plugins bgprouter uses: linux-cp for the mirrors (punt and
	// inject, not its netlink syncing: bgprouter is the only writer of VPP's
	// interfaces and FIB), taps for them, and the port drivers. The others would
	// take traffic that belongs to Linux: VXLAN, WireGuard, GRE, IKEv2 and DHCP
	// claim their UDP ports or protocols, LLDP and OSI (IS-IS) their frames.
	f("plugins {")
	f("  plugin default { disable }")
	f("  plugin linux_cp_plugin.so { enable }")
	f("  plugin tap_plugin.so { enable }")
	if slices.ContainsFunc(v.Ports, func(p VPPPort) bool { return p.AFPacket != "" }) {
		f("  plugin af_packet_plugin.so { enable }")
	}
	if dpdk {
		f("  plugin dpdk_plugin.so { enable }")
	}
	for _, pl := range v.plugins {
		// WireGuard's ChaCha20-Poly1305 comes from VPP's crypto engines
		// (package vpp-crypto-engines), which VPP loads without a plugin entry
		f("  plugin %s_plugin.so { enable }", pl)
	}
	f("}")
	if dpdk {
		f("dpdk {")
		for _, pt := range v.Ports {
			if pt.PCI == "" {
				continue
			}
			if pt.RxQueues > 0 {
				f("  dev %s { name %s num-rx-queues %d }", pt.PCI, pt.Name, pt.RxQueues)
			} else {
				f("  dev %s { name %s }", pt.PCI, pt.Name)
			}
		}
		f("}")
	}
	return b.String()
}

// vppSetup renders the CLI script VPP runs at every start (unix startup-config):
// the ports and their Linux mirrors, which only a restart of VPP can change.
// Everything that can change live (link state, tables, addresses, MTU, routes,
// labels) bgprouter sets over the API once VPP is up.
func vppSetup(v *VPPConfig, macOf func(dev string) net.HardwareAddr) string {
	var b strings.Builder
	for _, p := range v.Ports {
		if p.AFPacket != "" {
			fmt.Fprintf(&b, "create host-interface name %s", p.AFPacket)
			if mac := vppAFPacketMAC(p.AFPacket, macOf(p.AFPacket)); mac != nil {
				fmt.Fprintf(&b, " hw-addr %s", mac)
			}
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "lcp create %s host-if %s\n", p.vppName(), p.Name)
	}
	return b.String()
}

// vppAFPacketMAC is the MAC address of an AF_PACKET port: the same one at every
// start. Left to itself VPP picks a random one each time it starts, and every
// neighbour then goes on sending to the old address until its ARP or ND entry
// expires: tens of seconds for a Linux host, up to four hours for some routers.
// It must not be the device's own address either: the kernel would then take the
// frames as its own and forward them a second time. nil: the device has none.
func vppAFPacketMAC(dev string, own net.HardwareAddr) net.HardwareAddr {
	if len(own) != 6 {
		return nil
	}
	h := sha256.Sum256([]byte("bgprouter vpp af-packet " + dev + " " + own.String()))
	mac := net.HardwareAddr(h[:6])
	mac[0] = mac[0]&^0x01 | 0x02 // unicast, locally administered
	return mac
}

// ---------------------------------------------------------------- IOS grammar
//
//	dataplane vpp
//	 cpu main-core 1
//	 cpu workers 2
//	 buffers 65536
//	 hugepages 1024
//	 port eth1 dpdk 0000:00:08.0 rx-queues 2
//	 port eth2 af-packet veth2

const modeVPP = "config-dataplane-vpp"

func init() { modePrompt[modeVPP] = "config-dp-vpp" }

func (b *iosB) vpp() *VPPConfig {
	if b.c.VPP == nil {
		b.c.VPP = &VPPConfig{}
	}
	return b.c.VPP
}

func (b *iosB) vppPort(name string) *VPPPort {
	v := b.vpp()
	for i := range v.Ports {
		if v.Ports[i].Name == name {
			return &v.Ports[i]
		}
	}
	v.Ports = append(v.Ports, VPPPort{Name: name})
	return &v.Ports[len(v.Ports)-1]
}

func addVPPGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("dataplane", "Forwarding plane",
			kw("vpp", "FD.io VPP forwards for the ports configured here (DPDK)").enter(modeVPP).set(func(b *iosB, _ []string) error {
				b.vpp()
				return nil
			})))
	dpdk := func(b *iosB, t []string) error {
		p := b.vppPort(t[1])
		*p = VPPPort{Name: t[1], PCI: strings.ToLower(t[3])}
		if len(t) > 5 {
			p.RxQueues = atoi(t[5])
		}
		return nil
	}
	g[modeVPP] = kw("", "",
		kw("port", "An interface VPP forwards for, mirrored into Linux under this name",
			interfaceParam("Linux name of the port (its TAP mirror)",
				kw("dpdk", "Hand a NIC to VPP through DPDK",
					param("WORD", "PCI address, for example 0000:00:08.0",
						kw("rx-queues", "Receive queues",
							param("<1-64>", "Queues").set(dpdk).key(2)),
					).set(dpdk).key(2)),
				kw("af-packet", "Read a kernel device through AF_PACKET (labs, no DPDK)",
					param("WORD", "Kernel device").set(func(b *iosB, t []string) error {
						*b.vppPort(t[1]) = VPPPort{Name: t[1], AFPacket: t[3]}
						return nil
					}).key(2)))),
		kw("cpu", "Threads",
			kw("main-core", "Core of the main thread",
				param("<0-1023>", "Core").set(func(b *iosB, t []string) error { n := atoi(t[2]); b.vpp().MainCore = &n; return nil })),
			kw("workers", "Worker threads (default none: the main thread forwards)",
				param("<0-64>", "Threads").set(func(b *iosB, t []string) error { b.vpp().Workers = atoi(t[2]); return nil }))),
		kw("buffers", "Packet buffers per NUMA node",
			param("<4096-4194304>", "Buffers").set(func(b *iosB, t []string) error { b.vpp().Buffers = atoi(t[1]); return nil })),
		kw("hugepages", "2 MiB huge pages to reserve before VPP starts",
			param("<0-1048576>", "Pages").set(func(b *iosB, t []string) error { b.vpp().Hugepages = atoi(t[1]); return nil })),
	)
}

func renderVPP(w func(depth int, f string, a ...any), sep func(), v *VPPConfig) {
	if v == nil {
		return
	}
	w(0, "dataplane vpp")
	if v.MainCore != nil {
		w(1, "cpu main-core %d", *v.MainCore)
	}
	if v.Workers != 0 {
		w(1, "cpu workers %d", v.Workers)
	}
	if v.Buffers != 0 {
		w(1, "buffers %d", v.Buffers)
	}
	if v.Hugepages != 0 {
		w(1, "hugepages %d", v.Hugepages)
	}
	for _, p := range v.Ports {
		switch {
		case p.PCI != "" && p.RxQueues != 0:
			w(1, "port %s dpdk %s rx-queues %d", p.Name, p.PCI, p.RxQueues)
		case p.PCI != "":
			w(1, "port %s dpdk %s", p.Name, p.PCI)
		default:
			w(1, "port %s af-packet %s", p.Name, p.AFPacket)
		}
	}
	sep()
}
