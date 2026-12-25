package main

import (
	"net"
	"net/netip"
)

// teKernelLink reads an interface's state.
func teKernelLink(name string) teLinkState {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return teLinkState{}
	}
	s := teLinkState{Index: i.Index, Up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0, Mbps: linkSpeed(name), MTU: i.MTU}
	as, _ := i.Addrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !s.Prefix.IsValid() {
			ones, _ := n.Mask.Size()
			s.Prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte(n.IP.To4())), ones)
		}
	}
	return s
}

func teOwnAddrs() []netip.Addr {
	as, _ := net.InterfaceAddrs()
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, netip.AddrFrom4([4]byte(n.IP.To4())))
		}
	}
	return out
}
