package main

import (
	"net"
	"net/netip"
	"slices"
)

// Our addresses on a session, and whether the neighbor is on the link they belong to.
//
// RFC 2545 section 3: the link-local address goes into an IPv6 next hop beside the global
// one only when the neighbor is on the link it belongs to. A neighbor reached over other
// routers, between loopbacks for one, cannot use it: FRR prefers it to the global address,
// looks for it on its own interface and rejects the route. So session.local6LL is set only
// when the neighbor is on the link, and nothing that builds a next hop has to ask again.

// bgpIface is an interface with what BGP needs to know of it.
type bgpIface struct {
	name   string
	index  int
	loop   bool           // a loopback or a VRF's own device: nobody else is on it
	master string         // the VRF (or bridge) it belongs to
	addrs  []netip.Prefix // in the kernel's order, IPv4 unmapped
}

// sessionAddrs are our addresses for the next hops sent on a session.
type sessionAddrs struct {
	v4, v6, ll netip.Addr // ll only when the neighbor is on the link
	ifindex    int
}

// bgpIfaces lists the interfaces that have one of our addresses.
func bgpIfaces(own netip.Addr) []bgpIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []bgpIface
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		x := bgpIface{name: ifc.Name, index: ifc.Index, loop: ifc.Flags&net.FlagLoopback != 0 || isLoopback(ifc.Name)}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					ones, _ := ipn.Mask.Size()
					if ip.Is4In6() && len(ipn.Mask) == net.IPv6len {
						ones -= 96
					}
					x.addrs = append(x.addrs, netip.PrefixFrom(ip.Unmap(), ones))
				}
			}
		}
		if !x.has(own) {
			continue
		}
		x.master = ifaceMaster(ifc.Name)
		x.loop = x.loop || isVRFDevice(ifc.Name)
		out = append(out, x)
	}
	return out
}

func (x *bgpIface) has(a netip.Addr) bool {
	return slices.ContainsFunc(x.addrs, func(p netip.Prefix) bool { return p.Addr() == a })
}

// pick returns the first address that f accepts.
func (x *bgpIface) pick(f func(netip.Addr) bool) netip.Addr {
	for _, p := range x.addrs {
		if f(p.Addr()) {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// sessionLink chooses among ifs the interface of a session from own to peer and returns our
// addresses there. vrf is the session's VRF. via are the gateways toward peer as the
// routing table has them, nothing when it has none yet. oneHop says that the configuration
// has an external neighbor one hop away.
func sessionLink(ifs []bgpIface, own, peer netip.Addr, vrf string, via []PathNH, oneHop bool) (a sessionAddrs) {
	// where the routing table reaches the neighbor without a gateway
	direct := func(idx int) bool {
		return slices.ContainsFunc(via, func(h PathNH) bool {
			return h.Ifindex == idx && len(h.Labels) == 0 && (!h.Addr.IsValid() || h.Addr == peer)
		})
	}
	// Several interfaces can have the address: unnumbered links that borrow a
	// loopback's, or the same one in two VRFs.
	var x *bgpIface
	best := -1
	for i := range ifs {
		c := &ifs[i]
		if !c.has(own) {
			continue
		}
		rank := 0
		if c.master == vrf || vrf != "" && c.name == vrf {
			rank += 2
		}
		if !c.loop && direct(c.index) {
			rank++
		}
		if rank > best {
			x, best = c, rank
		}
	}
	if x == nil {
		return
	}
	a.ifindex = x.index
	if a.v4 = own; !own.Is4() {
		// 127.0.0.1 is on lo beside the real addresses and is no next hop
		a.v4 = x.pick(func(p netip.Addr) bool { return p.Is4() && !p.IsLoopback() })
	}
	if a.v6 = own; !own.Is6() || own.IsLinkLocalUnicast() {
		a.v6 = x.pick(func(p netip.Addr) bool { return p.Is6() && !p.IsLoopback() && !p.IsLinkLocalUnicast() })
	}
	if !x.loop && (x.onSubnet(peer) || direct(x.index) || oneHop && len(via) == 0) {
		a.ll = x.pick(func(p netip.Addr) bool { return p.Is6() && p.IsLinkLocalUnicast() })
	}
	return a
}

// onSubnet reports whether peer is a neighbor on one of the interface's networks.
func (x *bgpIface) onSubnet(peer netip.Addr) bool {
	return slices.ContainsFunc(x.addrs, func(p netip.Prefix) bool { return p.Addr() != peer && p.Contains(peer) })
}

// sameLink reports whether a link-local next hop learned from src means anything to s: both
// neighbors are on one link.
func (s *session) sameLink(src *session) bool {
	return src != nil && src.ifindex == s.ifindex && s.local6LL.IsValid()
}

// setAddrs finds our addresses on the interface of the session.
func (s *session) setAddrs() {
	p := s.peer
	if zone := s.localAddr.Zone(); zone != "" { // a link-local session: the neighbor is on the link
		s.local4, s.local6, s.ifindex = localAddrsOn(zone) // the same address may be on other links
		s.local6LL = s.localAddr.WithZone("")
	} else {
		var via []PathNH
		if p.bgp.mrib != nil {
			via, _ = p.bgp.mrib.Gateways(s.remoteAddr, ribKey{})
		}
		oneHop := !p.ibgp && p.cfg.EBGPMultihop <= 1 && p.cfg.TTLSecurity <= 1 && !p.cfg.DisableConnectedCheck
		a := sessionLink(bgpIfaces(s.localAddr), s.localAddr, s.remoteAddr, p.bgp.vrf, via, oneHop)
		s.local4, s.local6, s.local6LL, s.ifindex = a.v4, a.v6, a.ll, a.ifindex
	}
	if !s.local4.IsValid() && s.localAddr.Is4() {
		s.local4 = s.localAddr
	}
	if !s.local6.IsValid() && s.localAddr.Is6() && !s.localAddr.IsLinkLocalUnicast() {
		s.local6 = s.localAddr
	}
	if p.nh6.IsValid() {
		s.local6 = p.nh6
		if p.unnum == nil && len(bgpIfaces(p.nh6)) == 0 {
			s.local6LL = netip.Addr{} // the next hop is another router: our link-local address is not its
		}
	}
}
