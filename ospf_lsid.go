package main

import (
	"net/netip"
	"slices"
)

// lsaIDs assigns the link state IDs of one LSA type to a set of prefixes (RFC 2328
// appendix E). The ID is the network address, but two prefixes can share it (10.0.0.0/8
// and 10.0.0.0/16): the longest mask keeps the address and the others set host bits. The
// result depends on the set only, never on the order in which prefixes appeared, so an
// unchanged set always gives the same LSAs. A prefix without a free ID is left out.
func lsaIDs(ps []netip.Prefix) map[netip.Prefix]uint32 {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return b.Bits() - a.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	ids := make(map[netip.Prefix]uint32, len(ps))
	used := make(map[uint32]bool, len(ps))
	for _, p := range ps {
		if _, dup := ids[p]; dup {
			continue
		}
		net := addrToU32(p.Addr())
		id, host := net, ^addrToU32(maskOf(p.Bits()))
		for n := uint32(0); used[id] && n < host && n < 1000; n++ {
			id = net | (host - n)
		}
		if used[id] {
			continue
		}
		used[id], ids[p] = true, id
	}
	return ids
}
