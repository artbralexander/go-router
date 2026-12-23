package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
)

// Interface settings beyond addresses and VRFs: administrative state ("shutdown"), MAC
// address override, link speed, duplex and autonegotiation, QinQ subinterfaces
// ("second-dot1q", "encapsulation dot1ad"), IPv4 unnumbered, proxy ARP and proxy ND,
// and static ARP and IPv6 neighbor entries. See docs/interfaces.md.

// StaticNeighbor is a static ARP ("arp [vrf V] A.B.C.D H.H.H arpa [IF]") or IPv6
// neighbor ("ipv6 neighbor X:X::X IF H.H.H") entry.
type StaticNeighbor struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	Interface string `json:"interface,omitempty"` // IPv4: optional, found from the connected subnet
	VRF       string `json:"vrf,omitempty"`       // IPv4 only: the table to look the subnet up in
}

// linkSpeeds are the speeds "speed" accepts, in Mb/s.
var linkSpeeds = []int{10, 100, 1000, 2500, 5000, 10000, 25000, 40000, 50000, 100000}

// qinqOuter names the device that carries the outer tag of a double-tagged subinterface:
// the parent, a dot, "q" (802.1Q) or "ad" (802.1ad) and the outer VLAN (eth1.ad100).
func (ic InterfaceConf) qinqOuter() (name, parent string, ok bool) {
	parent, _, sub := subInterface(ic.Name)
	if !sub || ic.InnerVLAN == 0 {
		return "", "", false
	}
	kind := "q"
	if ic.VLANProtocol == "802.1ad" {
		kind = "ad"
	}
	return parent + "." + kind + strconv.Itoa(ic.vlan()), parent, true
}

// vlanProto is the ethertype name of the (outer) tag iproute2 takes.
func (ic InterfaceConf) vlanProto() string {
	if ic.VLANProtocol == "802.1ad" {
		return "802.1ad"
	}
	return "802.1Q"
}

// parseMACAddr reads a MAC in any of the usual forms (0011.2233.4455, 00:11:22:33:44:55)
// and returns it as aa:bb:cc:dd:ee:ff.
func parseMACAddr(s string) (string, error) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("bad MAC address %q", s)
	}
	return hw.String(), nil
}

// unicastMAC checks that a MAC can be an interface's or a neighbor's address.
func unicastMAC(s string) error {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return fmt.Errorf("bad MAC address %q", s)
	}
	if hw[0]&1 != 0 {
		return fmt.Errorf("MAC address %s is a multicast address", s)
	}
	if slices.Equal(hw, make(net.HardwareAddr, 6)) {
		return fmt.Errorf("MAC address %s is all zeros", s)
	}
	return nil
}

func (c *Config) ifaceByName(name string) *InterfaceConf {
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == name {
			return &c.Interfaces[i]
		}
	}
	return nil
}

// virtualLink reports whether an interface has no Ethernet PHY of its own, so that
// speed, duplex and autonegotiation do not apply.
func (c *Config) virtualLink(ic InterfaceConf) bool {
	_, _, sub := subInterface(ic.Name)
	return sub || isLoopback(ic.Name) || ic.GRE != nil || ic.WireGuard != nil || ic.Name == switchBridge ||
		sviRE.MatchString(ic.Name) || bgIfRE.MatchString(ic.Name) || poIfRE.MatchString(ic.Name) ||
		isPWEther(ic.Name) || c.dialDevice(ic.Name) || c.meshDevice(ic.Name)
}

func ifaceV4(addrs []string) (out []netip.Prefix) {
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// validateIfaceSettings checks the settings of this file.
func (c *Config) validateIfaceSettings() error {
	single := map[string]string{} // parent|proto|vlan of single-tagged subinterfaces
	for _, ic := range c.Interfaces {
		if parent, _, sub := subInterface(ic.Name); sub && ic.InnerVLAN == 0 {
			single[parent+"|"+ic.vlanProto()+"|"+strconv.Itoa(ic.vlan())] = ic.Name
		}
	}
	for _, ic := range c.Interfaces {
		fail := func(format string, a ...any) error {
			return fmt.Errorf("interface %s: "+format, append([]any{ic.Name}, a...)...)
		}
		l2 := c.L2.port(ic.Name)
		l2port := l2 != nil && (l2.isSwitchport() || l2.BridgeGroup != 0 || l2.ChannelGroup != 0)
		vppPort := false
		if _, ok := c.VPP.port(ic.Name); ok {
			vppPort = true
		}
		if ic.Shutdown && (ic.Name == "lo" || c.dialDevice(ic.Name)) {
			return fail("shutdown does not apply here (the system loopback or a PPPoE dialer)")
		}
		if ic.MACAddress != "" {
			if err := unicastMAC(ic.MACAddress); err != nil {
				return fail("mac-address: %v", err)
			}
			switch {
			case isLoopback(ic.Name), ic.GRE != nil, ic.WireGuard != nil, c.dialDevice(ic.Name), c.meshDevice(ic.Name):
				return fail("mac-address needs an Ethernet interface")
			case l2 != nil && l2.ChannelGroup != 0:
				return fail("mac-address on a port-channel member: set it on interface po%d", l2.ChannelGroup)
			case vppPort:
				return fail("mac-address is not supported on a VPP port (VPP owns the NIC)")
			}
		}
		if ic.Speed != 0 && !slices.Contains(linkSpeeds, ic.Speed) {
			return fail("speed must be one of %v (Mb/s)", linkSpeeds)
		}
		switch ic.Duplex {
		case "", "full":
		case "half":
			if ic.Speed > 100 {
				return fail("half duplex needs speed 10 or 100")
			}
		default:
			return fail("duplex must be full or half")
		}
		if ic.Speed != 0 || ic.Duplex != "" || ic.NoNegotiation {
			if c.virtualLink(ic) {
				return fail("speed, duplex and negotiation apply to Ethernet ports only")
			}
			if vppPort {
				return fail("speed, duplex and negotiation are not supported on a VPP port (VPP owns the NIC)")
			}
		}
		_, _, sub := subInterface(ic.Name)
		if ic.InnerVLAN != 0 || ic.VLANProtocol != "" {
			if !sub {
				return fail("second-dot1q and dot1ad apply to a subinterface (name.N)")
			}
			if ic.InnerVLAN < 0 || ic.InnerVLAN > 4094 {
				return fail("second-dot1q VLAN %d out of range 1-4094", ic.InnerVLAN)
			}
			if ic.VLANProtocol != "" && ic.VLANProtocol != "802.1ad" {
				return fail("vlan_protocol must be 802.1ad or empty")
			}
		}
		if outer, parent, ok := ic.qinqOuter(); ok {
			if err := validIfname(outer); err != nil {
				return fail("the outer VLAN device %q needs a name of at most 15 characters: use a shorter parent", outer)
			}
			if other, dup := single[parent+"|"+ic.vlanProto()+"|"+strconv.Itoa(ic.vlan())]; dup {
				return fail("outer VLAN %d on %s is already subinterface %s", ic.vlan(), parent, other)
			}
		}
		if ic.Unnumbered != "" {
			src := c.ifaceByName(ic.Unnumbered)
			switch {
			case ic.Unnumbered == ic.Name:
				return fail("ip unnumbered names the interface itself")
			case src == nil || len(ifaceV4(src.Addresses)) == 0:
				return fail("ip unnumbered %s: that interface has no IPv4 address", ic.Unnumbered)
			case src.Unnumbered != "":
				return fail("ip unnumbered %s: that interface is unnumbered itself", ic.Unnumbered)
			case len(ifaceV4(ic.Addresses)) > 0:
				return fail("ip unnumbered and an IPv4 address exclude each other")
			case src.VRF != ic.VRF:
				return fail("ip unnumbered %s: both interfaces must be in the same VRF", ic.Unnumbered)
			case l2port || isLoopback(ic.Name):
				return fail("ip unnumbered needs a routed, non-loopback interface")
			}
		}
		if ic.ProxyARP && (ic.Name == "lo" || l2port) {
			return fail("ip proxy-arp needs a routed interface")
		}
		seen := map[string]bool{}
		for _, a := range ic.ProxyND {
			ip, err := netip.ParseAddr(a)
			if err != nil || !ip.Is6() || ip.Is4In6() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
				return fail("ipv6 nd proxy %s: need a global IPv6 unicast address", a)
			}
			if seen[ip.String()] {
				return fail("ipv6 nd proxy %s is listed twice", a)
			}
			seen[ip.String()] = true
			if l2port || ic.Name == "lo" {
				return fail("ipv6 nd proxy needs a routed interface")
			}
		}
	}
	return c.validateNeighbors()
}

// neighborInterface is the interface a static neighbor is on: the one named, or for
// IPv4 the interface in the same VRF whose subnet contains the address.
func (c *Config) neighborInterface(n StaticNeighbor) (string, error) {
	ip, err := netip.ParseAddr(n.Address)
	if err != nil {
		return "", fmt.Errorf("bad address %q", n.Address)
	}
	if n.Interface != "" {
		return n.Interface, nil
	}
	for _, ic := range c.Interfaces {
		if ic.VRF != n.VRF {
			continue
		}
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Bits() < p.Addr().BitLen() && p.Masked().Contains(ip) {
				return ic.Name, nil
			}
		}
	}
	where := ""
	if n.VRF != "" {
		where = " in vrf " + n.VRF
	}
	return "", fmt.Errorf("no interface%s has a subnet containing %s: name the interface", where, ip)
}

func (c *Config) validateNeighbors() error {
	seen := map[string]bool{}
	for _, n := range c.Neighbors {
		fail := func(format string, a ...any) error {
			return fmt.Errorf("static neighbor %s: "+format, append([]any{n.Address}, a...)...)
		}
		ip, err := netip.ParseAddr(n.Address)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("static neighbor: bad address %q", n.Address)
		}
		if ip.Is4In6() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLoopback() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fail("not a unicast address")
		}
		if err := unicastMAC(n.MAC); err != nil {
			return fail("%v", err)
		}
		if mac, _ := parseMACAddr(n.MAC); mac != n.MAC {
			return fail("MAC %q is not in the form aa:bb:cc:dd:ee:ff", n.MAC)
		}
		if ip.Is6() && n.Interface == "" {
			return fail("an IPv6 neighbor needs an interface")
		}
		if ip.Is6() && n.VRF != "" {
			return fail("an IPv6 neighbor takes its VRF from the interface")
		}
		if n.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == n.VRF }) {
			return fail("vrf %s is not defined", n.VRF)
		}
		if n.Interface != "" {
			if err := validIfname(n.Interface); err != nil {
				return fail("%v", err)
			}
			if ic := c.ifaceByName(n.Interface); ic != nil && ip.Is4() && ic.VRF != n.VRF {
				return fail("interface %s is in vrf %q, not %q", n.Interface, ic.VRF, n.VRF)
			}
		}
		dev, err := c.neighborInterface(n)
		if err != nil {
			return fail("%v", err)
		}
		key := dev + "|" + ip.String()
		if seen[key] {
			return fail("configured twice on %s", dev)
		}
		seen[key] = true
	}
	return nil
}

// unnumberedAddrs is what "ip unnumbered" borrows: the source's IPv4 addresses as /32.
func (c *Config) unnumberedAddrs(ic InterfaceConf) []string {
	if ic.Unnumbered == "" {
		return nil
	}
	src := c.ifaceByName(ic.Unnumbered)
	if src == nil {
		return nil
	}
	var out []string
	for _, p := range ifaceV4(src.Addresses) {
		out = append(out, netip.PrefixFrom(p.Addr(), 32).String())
	}
	return out
}

func (c *Config) ifaceShutdown(name string) bool {
	ic := c.ifaceByName(name)
	return ic != nil && ic.Shutdown
}

// ifaceVPPModes names the VPP ports that settings of this file keep in kernel mode:
// VPP has its own ARP/ND and does not proxy, nor borrow addresses for unnumbered links.
func ifaceVPPModes(c *Config, set func(name, why string)) {
	for _, ic := range c.Interfaces {
		switch {
		case ic.ProxyARP:
			set(ic.Name, "ip proxy-arp")
		case len(ic.ProxyND) > 0:
			set(ic.Name, "ipv6 nd proxy")
		case ic.Unnumbered != "":
			set(ic.Name, "ip unnumbered")
		case len(ic.GeneralAddrs) > 0: // VPP gets the configured addresses only
			set(ic.Name, "address from a general prefix")
		}
	}
	for _, n := range c.Neighbors {
		if dev, err := c.neighborInterface(n); err == nil {
			set(dev, "static ARP/ND entry")
		}
	}
}
