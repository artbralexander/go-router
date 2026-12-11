package main

import "net/netip"

// mcastRPF returns the next hop of the best route to a in the IPv4 multicast
// address family (SAFI 2), the longest matching prefix winning. PIM consults it
// before the unicast table, so multicast can follow a different path.
func (b *BGP) mcastRPF(a netip.Addr) (netip.Addr, bool) {
	if !a.Is4() {
		return netip.Addr{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	best, bits := netip.Addr{}, -1
	for n, d := range b.dests {
		if n.Fam != famIPv4M || d.best == nil || !n.Prefix.Contains(a) || n.Prefix.Bits() <= bits {
			continue
		}
		nh := d.best.Attrs.NextHop
		if !nh.IsValid() {
			continue
		}
		best, bits = nh, n.Prefix.Bits()
	}
	return best, bits >= 0
}
