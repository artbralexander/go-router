package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
)

// ifaceInfo describes a local IPv4 interface used by an IGP.
type ifaceInfo struct {
	Name   string
	Index  int
	MTU    int
	MAC    net.HardwareAddr
	Addr   netip.Addr   // our address on the interface
	Prefix netip.Prefix // the attached subnet (masked)
	Bits   int          // prefix length of the address
	Loop   bool
	Addr6  []netip.Prefix // global IPv6 addresses (with prefix length)
	MTU6   int            // IPv6 MTU where it matters apart from MTU (ospf6_af.go), 0: unknown
	LL     netip.Addr     // IPv6 link-local address

	Secondary []netip.Prefix // the other IPv4 addresses (address/length), see secondaryNets
}

// resolveIface finds an interface by name or by one of its IPv4 addresses.
func resolveIface(name, addr string) (*ifaceInfo, error) { return resolveIfaceIn(name, addr, nil) }

// resolveIfaceIn is resolveIface over the interfaces keep accepts (nil: all): an
// IGP instance in a VRF sees only that VRF's (igp_vrf.go).
func resolveIfaceIn(name, addr string, keep func(string) bool) (*ifaceInfo, error) {
	var want netip.Addr
	if addr != "" {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("bad interface address %q", addr)
		}
		want = a
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifc := range ifs {
		if name != "" && ifc.Name != name || keep != nil && !keep(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLinkLocalUnicast() {
				continue
			}
			if want.IsValid() && ip != want {
				continue
			}
			if !want.IsValid() && ip.IsLoopback() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			info := &ifaceInfo{
				Name:   ifc.Name,
				Index:  ifc.Index,
				MTU:    ifaceIPMTU(ifc.Name, ifc.MTU),
				MAC:    ifc.HardwareAddr,
				Addr:   ip,
				Prefix: netip.PrefixFrom(ip, ones).Masked(),
				Bits:   ones,
				Loop:   ifc.Flags&net.FlagLoopback != 0 || isLoopback(ifc.Name),
			}
			info.Addr6, info.LL = ipv6Addrs(addrs)
			info.Secondary = otherIPv4(addrs, ip)
			return info, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 interface matching name=%q address=%q", name, addr)
}

// otherIPv4 lists the IPv4 addresses of an interface except used, link-local and
// 127.0.0.0/8 ones, in a stable order.
func otherIPv4(addrs []net.Addr, used netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() || p.Addr() == used || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
			continue
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// secondaryNets are the networks of the secondary addresses, which an IGP advertises
// next to the primary's. A host address inside another attached subnet of the same link
// (a VRRP virtual address) adds nothing and is left out; on a loopback every address counts.
func (i *ifaceInfo) secondaryNets() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range i.Secondary {
		p := s.Masked()
		inside := func(q netip.Prefix) bool {
			return !i.Loop && q.Bits() < p.Bits() && q.Contains(p.Addr())
		}
		if p == i.Prefix || slices.Contains(out, p) || inside(i.Prefix) || slices.ContainsFunc(i.Secondary, func(o netip.Prefix) bool { return inside(o.Masked()) }) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ifaceMaster returns the master device of an interface (a bridge or a VRF), or "".
func ifaceMaster(name string) string {
	t, err := os.Readlink("/sys/class/net/" + name + "/master")
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// connectedPrefixes returns the attached subnets (excluding loopback and
// link-local) of the interfaces accepted by keep (nil: all). When several have a subnet, the
// one connectedBefore names first gets it.
func connectedPrefixes(keep func(ifname string) bool) map[netip.Prefix]int {
	out, _ := connectedShared(keep)
	return out
}

// connectedShared is connectedPrefixes, and tells which subnets several interfaces have.
func connectedShared(keep func(ifname string) bool) (out map[netip.Prefix]int, shared map[netip.Prefix]bool) {
	out, shared = map[netip.Prefix]int{}, map[netip.Prefix]bool{}
	owner := map[netip.Prefix]string{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out, shared
	}
	users := map[int]bool{} // devices of PPP users (ppp_aaa_run.go)
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || keep != nil && !keep(ifc.Name) {
			continue
		}
		if isPPPUserDevice(ifc.Name) {
			users[ifc.Index] = true
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			p := netip.PrefixFrom(ip, ones).Masked()
			if had, ok := owner[p]; ok {
				if had != ifc.Name {
					shared[p] = true
				}
				if !connectedBefore(ifc.Name, had) {
					continue
				}
			}
			out[p], owner[p] = ifc.Index, ifc.Name
		}
	}
	if len(users) > 0 {
		for idx, peer := range pppPeers() {
			if users[idx] {
				out[netip.PrefixFrom(peer, 32)] = idx
			}
		}
	}
	return out, shared
}

// connectedBefore orders interfaces that have the same subnet. Routes through it must not
// depend on which one was there first, which a restart changes. A port, behind which its hosts
// can be, goes before a loopback, and both before the device of an L2TP user, whose address is
// borrowed from another interface; among equals the name decides.
func connectedBefore(a, b string) bool {
	rank := func(n string) int {
		switch {
		case isVPDNDevice(n):
			return 2
		case loopbackRE.MatchString(n):
			return 1
		}
		return 0
	}
	if x, y := rank(a), rank(b); x != y {
		return x < y
	}
	return a < b
}

func maskOf(bits int) netip.Addr {
	m := uint32(0)
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return u32ToAddr(m)
}

func maskBits(mask netip.Addr) int {
	m := addrToU32(mask)
	n := 0
	for m&0x80000000 != 0 {
		n++
		m <<= 1
	}
	return n
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func addr4(b []byte) netip.Addr {
	return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
}

// ipv6Addrs splits an interface's addresses into global IPv6 prefixes and its link-local address.
func ipv6Addrs(addrs []net.Addr) (global []netip.Prefix, ll netip.Addr) {
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok || !ip.Is6() || ip.Is4In6() {
			continue
		}
		ones, _ := ipn.Mask.Size()
		switch {
		case ip.IsLinkLocalUnicast():
			if !ll.IsValid() {
				ll = ip
			}
		case !ip.IsLoopback():
			global = append(global, netip.PrefixFrom(ip, ones))
		}
	}
	return global, ll
}

// localAddrsFor finds the interface that owns address a and returns its first IPv4
// address, first global IPv6 address, IPv6 link-local address and index.
func localAddrsFor(a netip.Addr) (v4, v6, ll netip.Addr, idx int) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		owns := false
		var c4 netip.Addr
		for _, x := range addrs {
			ipn, ok := x.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip == a {
				owns = true
			}
			// 127.0.0.1 is on lo beside the real addresses and is no next hop
			if ip.Is4() && !c4.IsValid() && !ip.IsLoopback() {
				c4 = ip
			}
		}
		if !owns {
			continue
		}
		g, l := ipv6Addrs(addrs)
		if a.Is4() {
			v4 = a
		} else {
			v4 = c4
		}
		if len(g) > 0 {
			v6 = g[0].Addr()
		}
		if a.Is6() && !a.IsLinkLocalUnicast() {
			v6 = a
		}
		return v4, v6, l, ifc.Index
	}
	return
}

// resolveIface6 finds an interface by name for OSPFv3: it needs a link-local
// address, but no IPv4 address.
// pendingIface6 is resolveIface6 for a service that can wait: an interface that exists
// but has no link-local address yet (down, or no cable) is returned without one.
func pendingIface6(name string) (*ifaceInfo, error) {
	info, err := resolveIface6(name)
	if err == nil {
		return info, nil
	}
	ifc, e := net.InterfaceByName(name)
	if e != nil {
		return nil, err
	}
	addrs, e := ifc.Addrs()
	if e != nil {
		return nil, e
	}
	info = &ifaceInfo{Name: ifc.Name, Index: ifc.Index, MTU: ifaceIPMTU(ifc.Name, ifc.MTU), MAC: ifc.HardwareAddr}
	info.Addr6, info.LL = ipv6Addrs(addrs)
	return info, nil
}

func resolveIface6(name string) (*ifaceInfo, error) { return resolveIface6In(name, nil) }

// resolveIface6In is resolveIface6 over the interfaces keep accepts (nil: all).
func resolveIface6In(name string, keep func(string) bool) (*ifaceInfo, error) {
	var ifc *net.Interface
	if want, err := netip.ParseAddr(name); err == nil {
		// an address names the interface that owns it
		all, _ := net.Interfaces()
		for i := range all {
			if keep != nil && !keep(all[i].Name) {
				continue
			}
			as, _ := all[i].Addrs()
			for _, a := range as {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == want {
					ifc = &all[i]
				}
			}
		}
		if ifc == nil {
			return nil, fmt.Errorf("no interface owns %s", name)
		}
	} else if ifc, err = net.InterfaceByName(name); err != nil {
		return nil, fmt.Errorf("no interface %q", name)
	} else if keep != nil && !keep(name) {
		return nil, fmt.Errorf("interface %q is not in this instance's vrf", name)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	info := &ifaceInfo{Name: ifc.Name, Index: ifc.Index, MTU: ifaceIPMTU(ifc.Name, ifc.MTU), MAC: ifc.HardwareAddr, Loop: ifc.Flags&net.FlagLoopback != 0 || isLoopback(ifc.Name)}
	info.Addr6, info.LL = ipv6Addrs(addrs)
	if !info.LL.IsValid() && !info.Loop {
		return nil, fmt.Errorf("interface %q has no IPv6 link-local address", name)
	}
	return info, nil
}
