package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// EVPN integrated routing and bridging: the router's own address in a VNI. The model,
// the IOS grammar and what the EVPN instance is given to run (irbPlan). See
// docs/evpn-irb.md.
//
// The interface of the router in a VNI (the SVI of a switch) is the VNI's bridge,
// "interface br10100". The anycast gateway has the syntax of NX-OS: one MAC address for
// the whole fabric in one global line, and one line on each interface.

// FabricConfig is the global "fabric forwarding ..." line.
type FabricConfig struct {
	GatewayMAC string `json:"anycast_gateway_mac,omitempty"`
}

// irbVNI is what one VNI does with addresses.
type irbVNI struct {
	Bridge   string
	Gateway  bool // anycast: the fabric's MAC, no route for the gateway itself
	Addrs    []netip.Prefix
	VRF      string
	L3VNI    uint32
	L3RT     []uint64
	L3Label  uint32 // over MPLS: the VRF's label, instead of an L3VNI
	Learn    bool   // advertise the addresses of local hosts
	Neigh    bool   // keep neighbour entries for the hosts of other VTEPs
	Suppress bool
	SVI      bool // advertise the router's own address
	DefGW    bool // the same, as the default gateway of VTEPs without one
}

type irbPlan struct {
	MAC  string // the anycast gateway MAC
	VNIs map[uint32]irbVNI
	Idle []irbIdle
}

// irbIdle is a line that is configured but not in effect, and why.
type irbIdle struct {
	Interface string `json:"interface,omitempty"`
	VNI       uint32 `json:"vni,omitempty"`
	Why       string `json:"why"`
}

func (c *Config) gatewayMAC() string {
	if c.Fabric == nil {
		return ""
	}
	return c.Fabric.GatewayMAC
}

// vniOfBridge is the VNI an interface is the router's side of.
func (c *Config) vniOfBridge(name string) *EVPNVNIConf {
	if c.EVPN == nil || c.BGP == nil || name == "" {
		return nil
	}
	for i := range c.EVPN.VNIs {
		if evpnBridgeName(c.EVPN.VNIs[i]) == name {
			return &c.EVPN.VNIs[i]
		}
	}
	return nil
}

// anycastGateway reports whether an interface is an anycast gateway in effect; why says
// what is missing.
func (c *Config) anycastGateway(ic InterfaceConf) (on bool, why string) {
	switch {
	case !ic.AnycastGateway:
		return false, ""
	case c.vniOfBridge(ic.Name) == nil && c.eviOfBridge(ic.Name) == 0:
		return false, "not the bridge of a VNI (l2vpn evpn, vni N) or of an EVPN instance (bridge-domain N, member evpn-instance N)"
	case c.gatewayMAC() == "":
		return false, "no gateway MAC address (fabric forwarding anycast-gateway-mac)"
	}
	return true, ""
}

func (v *EVPNVNIConf) irb() bool {
	return v.LocalLearning != "" || v.SuppressARP || v.AdvertiseSVI || v.DefaultGateway
}

// hasIRB: something in the configuration needs the kernel's neighbour table and bridge.
func (c *Config) hasIRB() bool {
	return c.EVPN != nil && slices.ContainsFunc(c.EVPN.VNIs, func(v EVPNVNIConf) bool { return v.irb() }) ||
		slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool {
			on, _ := c.anycastGateway(ic)
			return on && c.vniOfBridge(ic.Name) != nil
		}) ||
		slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.HostRoutes })
}

func planIRB(c *Config) irbPlan {
	p := irbPlan{MAC: c.gatewayMAC(), VNIs: map[uint32]irbVNI{}}
	for _, ic := range c.Interfaces {
		if _, why := c.anycastGateway(ic); why != "" {
			p.Idle = append(p.Idle, irbIdle{Interface: ic.Name, Why: "anycast gateway: " + why})
		}
	}
	if c.EVPN == nil || c.BGP == nil {
		return p
	}
	for i := range c.EVPN.VNIs {
		vc := &c.EVPN.VNIs[i]
		if b := c.bridgeOfVNI(vc.VNI); b != nil {
			// hosts are routed by the instance over MPLS or elsewhere, not through the VNI
			if vc.SuppressARP || vc.AdvertiseSVI || vc.DefaultGateway || vc.LocalLearning == "enable" {
				p.Idle = append(p.Idle, irbIdle{VNI: vc.VNI, Why: fmt.Sprintf("suppress-arp, advertise-svi-ip, default-gateway and ip local-learning: the vni is a member of bridge-domain %d", b.ID)})
			}
			p.VNIs[vc.VNI] = irbVNI{Bridge: l2BridgeName(b.ID)}
			continue
		}
		v := irbVNI{Bridge: evpnBridgeName(*vc), Suppress: vc.SuppressARP, SVI: vc.AdvertiseSVI, DefGW: vc.DefaultGateway}
		if ic := c.ifaceByName(v.Bridge); ic != nil {
			v.Gateway, _ = c.anycastGateway(*ic)
			for _, a := range ic.Addresses {
				if a, err := netip.ParsePrefix(a); err == nil {
					v.Addrs = append(v.Addrs, a)
				}
			}
			v.VRF = ic.VRF
			if v.Gateway && ic.MACAddress != "" {
				p.Idle = append(p.Idle, irbIdle{Interface: ic.Name, Why: "mac-address: the anycast gateway MAC is used"})
			}
			if v.Gateway && c.vrrpOn(ic.Name) {
				p.Idle = append(p.Idle, irbIdle{Interface: ic.Name, Why: "vrrp on an anycast gateway: every VTEP already answers for the gateway address, remove one of the two"})
			}
		}
		if v.VRF != "" {
			if j := slices.IndexFunc(c.VRFs, func(x VRFConfig) bool { return x.Name == v.VRF }); j >= 0 && c.VRFs[j].VNI != 0 {
				if vp, err := c.VRFs[j].params(c.BGP.ASN, c.routerID); err == nil {
					v.L3VNI, v.L3RT = c.VRFs[j].VNI, vp.evpnExportRT
				}
			}
		}
		if v.Gateway && (v.SVI || v.DefGW) {
			p.Idle = append(p.Idle, irbIdle{VNI: vc.VNI, Why: "advertise-svi-ip and default-gateway: the address of an anycast gateway is on every VTEP and not advertised"})
			v.SVI, v.DefGW = false, false
		}
		if (v.SVI || v.DefGW) && len(v.Addrs) == 0 {
			p.Idle = append(p.Idle, irbIdle{VNI: vc.VNI, Why: "advertise-svi-ip and default-gateway: interface " + v.Bridge + " has no address"})
		}
		v.Learn = vc.LocalLearning == "enable" || vc.LocalLearning == "" && (v.Gateway || v.Suppress)
		v.Neigh = v.Learn || v.Gateway || v.Suppress
		p.VNIs[vc.VNI] = v
	}
	return p
}

// vrfHostRoutes reports whether a VRF installs the host routes of other VTEPs: when it
// says so, or when it has an interface in a VNI that learns addresses. Without the latter
// the hosts of a stretched subnet that are elsewhere would be reached through the bridge
// only, and return traffic would take another way.
func (c *Config) vrfHostRoutes(name string) bool {
	i := slices.IndexFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name })
	if i < 0 {
		return false
	}
	if c.VRFs[i].VNI == 0 {
		return c.vrfHostsMPLS(name) // evpn_mpls_l3.go
	}
	if c.VRFs[i].HostRoutes {
		return true
	}
	for _, v := range planIRB(c).VNIs {
		if v.VRF == name && v.Neigh {
			return true
		}
	}
	return false
}

func (c *Config) vrrpOn(name string) bool {
	return slices.ContainsFunc(c.VRRP, func(g VRRPGroup) bool { return g.Interface == name })
}

// subnet reports whether an address is in a subnet of the router in the VNI: then it is
// a host the VRF can route to.
func (v irbVNI) subnet(a netip.Addr) bool {
	return !a.IsLinkLocalUnicast() && slices.ContainsFunc(v.Addrs, func(p netip.Prefix) bool { return p.Contains(a) })
}

// asks reports whether the router has an address to ask a host from.
func (v irbVNI) asks(a netip.Addr) bool {
	return a.Is6() || slices.ContainsFunc(v.Addrs, func(p netip.Prefix) bool { return p.Addr().Is4() })
}

func (v irbVNI) own(a netip.Addr) bool {
	return slices.ContainsFunc(v.Addrs, func(p netip.Prefix) bool { return p.Addr() == a })
}

// takes reports whether an address can be that of a host in the VNI. Where the router
// has a subnet of the family, a host's address is in it: a host with another one (its own
// other interface, a forged one) must not get a route.
func (v irbVNI) takes(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || v.own(a) || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if a.IsLinkLocalUnicast() {
		return a.Is6()
	}
	family := false
	for _, p := range v.Addrs {
		if p.Addr().Is4() == a.Is4() {
			family = true
			if p.Contains(a) {
				return true
			}
		}
	}
	return !family
}

// validateIRB checks the lines on their own; what does not fit together is idle.
func (c *Config) validateIRB() error {
	if m := c.gatewayMAC(); m != "" {
		if err := unicastMAC(m); err != nil {
			return fmt.Errorf("fabric forwarding anycast-gateway-mac: %w", err)
		}
	}
	if c.EVPN == nil {
		return nil
	}
	for _, v := range c.EVPN.VNIs {
		switch v.LocalLearning {
		case "", "enable", "disable":
		default:
			return fmt.Errorf("evpn vni %d: ip local-learning is enable or disable", v.VNI)
		}
		if v.RD != "" {
			if _, err := parseRD(v.RD); err != nil {
				return fmt.Errorf("evpn vni %d: %w", v.VNI, err)
			}
		}
	}
	return c.validateEVPNMcast()
}

// ---------------------------------------------------------------- grammar

func fabricMACNode() *cliNode {
	return kw("fabric", "VXLAN fabric",
		kw("forwarding", "Forwarding of the fabric",
			kw("anycast-gateway-mac", "MAC address of the anycast gateways, the same on every VTEP",
				param("H.H.H", "MAC address").set(func(b *iosB, t []string) error {
					if err := unicastMAC(t[3]); err != nil {
						return err
					}
					m, _ := net.ParseMAC(t[3])
					b.c.Fabric = &FabricConfig{GatewayMAC: m.String()}
					return nil
				}))))
}

func fabricInterfaceNode() *cliNode {
	return kw("fabric", "VXLAN fabric",
		kw("forwarding", "Forwarding of the fabric",
			kw("mode", "Gateway mode",
				kw("anycast-gateway", "The interface has the same address and MAC on every VTEP of the VNI").set(func(b *iosB, _ []string) error {
					b.ifConf(b.iface).AnycastGateway = true
					return nil
				}))))
}

// evpnVNINodes are the lines of "vni N" mode about addresses.
func evpnVNINodes() []*cliNode {
	set := func(f func(v *EVPNVNIConf, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.evpnVNI(), t); return nil }
	}
	return []*cliNode{
		kw("rd", "Route distinguisher (default: router ID and VNI)",
			param("ASN:NN", "Route distinguisher").set(func(b *iosB, t []string) error {
				if _, err := parseRD(t[1]); err != nil {
					return err
				}
				b.evpnVNI().RD = t[1]
				return nil
			})),
		kw("ip", "IP addresses of the hosts",
			kw("local-learning", "Learn the addresses of local hosts from ARP and ND, and advertise them",
				kw("enable", "Learn").set(set(func(v *EVPNVNIConf, _ []string) { v.LocalLearning = "enable" })).key(2),
				kw("disable", "Do not learn, also on an anycast gateway").set(set(func(v *EVPNVNIConf, _ []string) { v.LocalLearning = "disable" })).key(2))),
		kw("suppress-arp", "Answer ARP requests and neighbor solicitations for hosts of other VTEPs here").set(set(func(v *EVPNVNIConf, _ []string) { v.SuppressARP = true })),
		kw("advertise-svi-ip", "Advertise this router's own address in the VNI").set(set(func(v *EVPNVNIConf, _ []string) { v.AdvertiseSVI = true })),
		kw("default-gateway", "Default gateway of VTEPs that only bridge",
			kw("advertise", "Advertise this router's own address with the default gateway community").set(set(func(v *EVPNVNIConf, _ []string) { v.DefaultGateway = true }))),
		evpnMcastNode(),
		evpnStitchNode(),
	}
}

func irbVNILines(v EVPNVNIConf) (out []string) {
	if v.RD != "" {
		out = append(out, "rd "+v.RD)
	}
	if v.LocalLearning != "" {
		out = append(out, "ip local-learning "+v.LocalLearning)
	}
	if v.SuppressARP {
		out = append(out, "suppress-arp")
	}
	if v.AdvertiseSVI {
		out = append(out, "advertise-svi-ip")
	}
	if v.DefaultGateway {
		out = append(out, "default-gateway advertise")
	}
	return append(append(out, mcastVNILines(v.Multicast)...), stitchLines(v.Stitch)...)
}

func renderFabric(w func(int, string, ...any), sep func(), c *Config) {
	if m := c.gatewayMAC(); m != "" {
		w(0, "fabric forwarding anycast-gateway-mac %s", ciscoMAC(m))
		sep()
	}
}

// ---------------------------------------------------------------- devices

// sviWant is a VNI's bridge that has an interface section: it must exist before the
// interfaces unit gives it its addresses and VRF.
type sviWant struct {
	VNI     uint32
	Bridge  string
	Gateway bool
}

func wantSVIs(c *Config) (out []sviWant) {
	if c.EVPN == nil || c.BGP == nil {
		return nil
	}
	mirrors := vppL2Mirrors(c) // VPP makes them as well
	for _, ic := range c.Interfaces {
		if evi := c.eviOfBridge(ic.Name); evi != 0 && !slices.Contains(mirrors, ic.Name) {
			gw, _ := c.anycastGateway(ic)
			out = append(out, sviWant{evi, ic.Name, gw})
		}
	}
	if on, _ := vppEVPN(c); on {
		return out // VPP makes them, and vppMirrorAdded sets their addresses
	}
	for _, v := range c.EVPN.VNIs {
		if ic := c.ifaceByName(evpnBridgeName(v)); ic != nil {
			gw, _ := c.anycastGateway(*ic)
			out = append(out, sviWant{v.VNI, ic.Name, gw})
		}
	}
	return out
}

// dadKeys are the settings of duplicate address detection. On an anycast gateway it
// would always find the other VTEPs' address, and the kernel would not use its own.
func dadKeys(dev string) []string {
	return []string{"net/ipv6/conf/" + dev + "/accept_dad", "net/ipv6/conf/" + dev + "/dad_transmits"}
}

// ensureSVIs creates missing bridges and reports whether it created one.
func (r *Router) ensureSVIs(c *Config) (created bool, err error) {
	want := wantSVIs(c)
	for _, w := range want {
		made, err := makeSVI(w.Bridge)
		if err != nil {
			return created, fmt.Errorf("evpn %d: %w", w.VNI, err)
		}
		if made {
			created = true
			for _, k := range dadKeys(w.Bridge) {
				delete(r.st.dad, k) // saved from a device that is gone
			}
		}
	}
	keep := map[string]bool{}
	for _, w := range want {
		if !w.Gateway {
			continue
		}
		for _, k := range dadKeys(w.Bridge) {
			keep[k] = true
			if _, saved := r.st.dad[k]; saved {
				continue
			}
			old, err := readSysctl(k)
			if err != nil {
				continue // no IPv6 in this kernel
			}
			r.st.dad[k] = strings.TrimSpace(old)
			_ = writeSysctl(k, "0")
		}
	}
	for k, v := range r.st.dad {
		if !keep[k] {
			_ = writeSysctl(k, v) // fails when the device is gone
			delete(r.st.dad, k)
		}
	}
	return created, nil
}
