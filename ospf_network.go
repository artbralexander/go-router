package main

// OSPFv2 "network PREFIX WILDCARD area AREA" (protocols area): OSPF runs on every
// interface with an IPv4 address inside a network statement, as on IOS, and
// follows addresses that come and go. The secondary addresses of such an interface
// are advertised when a network statement of the same area covers them (secondaries).
// An interface configured explicitly
// ("ip ospf 1 area" or "passive-interface") keeps its own settings; when it
// names no area, the matching network statement supplies it.

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// OSPFNetwork is one network statement.
type OSPFNetwork struct {
	Prefix string `json:"prefix"`
	Area   string `json:"area"`
}

// ifAddr is one IPv4 address of an interface, as the network scan sees it.
type ifAddr struct {
	Name   string
	Prefix netip.Prefix // address/length
}

// scanIPv4 lists the IPv4 addresses of the interfaces that are not enslaved
// to another device (a VRF member belongs to its VRF, not to this process).
func scanIPv4() []ifAddr { return scanIPv4In("") }

// scanIPv4In lists the addresses of the members of VRF vrf instead ("" is scanIPv4).
func scanIPv4In(vrf string) []ifAddr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifAddr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if vrf != "" {
			if ifaceMaster(ifc.Name) != vrf {
				continue
			}
		} else if _, err := os.Readlink("/sys/class/net/" + ifc.Name + "/master"); err == nil {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ifAddr{ifc.Name, p})
		}
	}
	return out
}

func parseNetworks(ns []OSPFNetwork) (nets []netip.Prefix, areas []string) {
	for _, n := range ns {
		p, err := netip.ParsePrefix(n.Prefix)
		if err != nil {
			continue
		}
		nets, areas = append(nets, p.Masked()), append(areas, n.Area)
	}
	return nets, areas
}

// networkFor returns the area of the most specific network statement covering a.
func networkFor(nets []netip.Prefix, areas []string, a netip.Addr) (string, bool) {
	best := -1
	for i, p := range nets {
		if p.Contains(a) && (best < 0 || p.Bits() > nets[best].Bits()) {
			best = i
		}
	}
	if best < 0 {
		return "", false
	}
	return areas[best], true
}

// expandNetworks returns cfg with the interfaces its network statements match
// added (one address per interface: the primary if it matches, as on IOS, else the
// first secondary that does, which IOS would not run OSPF on), and the area of
// matching explicit interfaces that name none filled in. It returns cfg itself
// when there are no network statements.
func expandNetworkStatements(cfg *OSPFConfig, addrs []ifAddr) *OSPFConfig {
	if len(cfg.Networks) == 0 {
		if !slices.ContainsFunc(cfg.Interfaces, func(ic OSPFIfaceConf) bool { return ic.Inactive }) {
			return cfg
		}
		out := *cfg
		out.Interfaces = slices.DeleteFunc(slices.Clone(cfg.Interfaces), func(ic OSPFIfaceConf) bool { return ic.Inactive })
		return &out
	}
	nets, areas := parseNetworks(cfg.Networks)
	// by name; the addresses of one interface keep the kernel's order, primary first
	slices.SortStableFunc(addrs, func(x, y ifAddr) int { return strings.Compare(x.Name, y.Name) })
	out := *cfg
	out.Interfaces = slices.Clone(cfg.Interfaces)
	explicit := map[string]bool{}
	for i, ic := range out.Interfaces {
		name := ic.Name
		for _, a := range addrs {
			if name == "" && ic.Address == a.Prefix.Addr().String() {
				name = a.Name
			}
			if a.Name != name || (ic.Address != "" && ic.Address != a.Prefix.Addr().String()) {
				continue
			}
			if area, ok := networkFor(nets, areas, a.Prefix.Addr()); ok && ic.Area == "" {
				out.Interfaces[i].Area, out.Interfaces[i].Inactive = area, false
				break
			}
		}
		explicit[name] = true
	}
	// settings-only interfaces that no network statement covers do not run OSPF
	out.Interfaces = slices.DeleteFunc(out.Interfaces, func(ic OSPFIfaceConf) bool { return ic.Inactive })
	for _, a := range addrs {
		if explicit[a.Name] {
			continue
		}
		if area, ok := networkFor(nets, areas, a.Prefix.Addr()); ok {
			explicit[a.Name] = true // the first matching address only
			out.Interfaces = append(out.Interfaces, OSPFIfaceConf{Name: a.Name, Address: a.Prefix.Addr().String(), Area: area})
		}
	}
	return &out
}

// secondaries lists the networks of i's secondary addresses that OSPF advertises, as IOS
// does: all of them when the interface was given its area itself ("ip ospf 1 area"), and
// those that a network statement of the same area covers when a network statement
// enabled it. An unnumbered link advertises no network at all. Caller holds o.mu.
func (o *OSPF) secondaries(i *ospfIface) []netip.Prefix {
	if i.virt != nil || i.parent != nil || i.unnum || len(i.ifc.Secondary) == 0 {
		return nil
	}
	nets, areas := o.networkStatements()
	if !o.byNetwork(i, nets, areas) {
		return i.ifc.secondaryNets()
	}
	return slices.DeleteFunc(i.ifc.secondaryNets(), func(p netip.Prefix) bool {
		return !slices.ContainsFunc(i.ifc.Secondary, func(s netip.Prefix) bool {
			area, ok := networkFor(nets, areas, s.Addr())
			return s.Masked() == p && ok && area == u32ToAddr(i.area).String()
		})
	})
}

func (o *OSPF) networkStatements() (nets []netip.Prefix, areas []string) {
	if o.qol.user == nil {
		return nil, nil
	}
	return parseNetworks(o.qol.user.Networks)
}

// byNetwork reports whether a network statement enabled OSPF on i.
func (o *OSPF) byNetwork(i *ospfIface, nets []netip.Prefix, areas []string) bool {
	if _, ok := networkFor(nets, areas, i.ifc.Addr); !ok {
		return false
	}
	for _, ic := range o.qol.user.Interfaces {
		if (ic.Name == i.ifc.Name || ic.Name == "" && ic.Address == i.ifc.Addr.String()) && ic.Area != "" {
			return false
		}
	}
	return true
}

// parseOSPFNetwork reads "A.B.C.D WILDCARD" or "A.B.C.D/M".
func parseOSPFNetwork(addr, wildcard string) (netip.Prefix, error) {
	if wildcard == "" {
		p, err := netip.ParsePrefix(addr)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("bad network %q", addr)
		}
		return p.Masked(), nil
	}
	a, err1 := netip.ParseAddr(addr)
	w, err2 := netip.ParseAddr(wildcard)
	if err1 != nil || err2 != nil || !a.Is4() || !w.Is4() {
		return netip.Prefix{}, fmt.Errorf("bad network %s %s", addr, wildcard)
	}
	inv := ^addrToU32(w)
	bits := maskBits(u32ToAddr(inv))
	if addrToU32(maskOf(bits)) != inv {
		return netip.Prefix{}, fmt.Errorf("wildcard %s is not contiguous", wildcard)
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

func wildcardOf(p netip.Prefix) string { return u32ToAddr(^addrToU32(maskOf(p.Bits()))).String() }

// syncNetworks re-expands the network statements against the interfaces and
// applies a change. Caller holds o.mu.
func (o *OSPF) syncNetworks() {
	if o.qol.user == nil || len(o.qol.user.Networks) == 0 {
		return
	}
	addrs, ok := o.scans.ask(struct{}{}, o.qol.scan)
	if !ok {
		return // the kernel has not answered yet (late.go)
	}
	eff := expandNetworks(o.qol.user, slices.Clone(addrs))
	if jsonEqual(eff.Interfaces, o.cfg.Interfaces) {
		return
	}
	o.log.Info("network statements match other interfaces", "interfaces", len(eff.Interfaces))
	o.reconfigureLocked(eff)
}

func validateOSPFNetworks(c *OSPFConfig) error {
	for _, n := range c.Networks {
		p, err := netip.ParsePrefix(n.Prefix)
		if err != nil || !p.Addr().Is4() || p.Masked() != p {
			return fmt.Errorf("ospf: bad network %q", n.Prefix)
		}
		if a, err := netip.ParseAddr(n.Area); err != nil || !a.Is4() {
			return fmt.Errorf("ospf: network %s: area must be dotted quad, got %q", n.Prefix, n.Area)
		}
	}
	return nil
}

// markInactiveOSPF marks the OSPF and OSPFv3 interfaces that IOS text gave
// settings ("ip ospf cost", "ip ospf bfd", ...) but no area: as on IOS, such
// settings do not run OSPF on the interface. "passive-interface X" alone still does
// (it advertises the interface's network), as it always has.
func markInactiveOSPF(c *Config) {
	for _, in := range c.igpInstances() {
		markInactiveOSPFIn(in)
	}
}

func markInactiveOSPFIn(c igpInstance) {
	if o := c.OSPF; o != nil {
		for i := range o.Interfaces {
			ic := &o.Interfaces[i]
			ic.Inactive = ic.Area == "" && !ic.Passive
		}
	}
	if o := c.OSPF6; o != nil {
		for i := range o.Interfaces {
			ic := &o.Interfaces[i]
			ic.Inactive = ic.Area == "" && !ic.Passive
		}
	}
}

// activeOSPF6 is cfg without its inactive interfaces.
func activeOSPF6(cfg *OSPF6Config) *OSPF6Config {
	if !slices.ContainsFunc(cfg.Interfaces, func(ic OSPF6IfaceConf) bool { return ic.Inactive }) {
		return cfg
	}
	out := *cfg
	out.Interfaces = slices.DeleteFunc(slices.Clone(cfg.Interfaces), func(ic OSPF6IfaceConf) bool { return ic.Inactive })
	return &out
}
