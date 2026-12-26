package main

import (
	"net"
	"net/netip"
)

// lispKernelAddrs reads the addresses of the interfaces in a table; not ok: the kernel gave no
// list, which does not mean that there are none.
func lispKernelAddrs(vrf string) (_ map[string][]lispIfAddr, ok bool) {
	out := map[string][]lispIfAddr{}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	for _, i := range ifs {
		_, in := svcMasters.vrfOf(i.Index)
		if in != vrf {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if x, ok := netip.AddrFromSlice(n.IP); ok && lispUsableRLOC(x.Unmap()) {
					out[i.Name] = append(out[i.Name], lispIfAddr{x.Unmap(), i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0})
				}
			}
		}
	}
	return out, true
}
