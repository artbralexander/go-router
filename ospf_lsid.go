package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// lsaIDs assigns the link state IDs of one LSA type to a set of prefixes (RFC 2328
// appendix E). The ID is the network address, but two prefixes can share it (10.0.0.0/8
// and 10.0.0.0/16): the longest mask keeps the address and the others set host bits. A
// prefix without a free ID is left out.
//
// live are the LSAs of that type this router has in the network now, by ID. A prefix keeps
// the ID it has, and a new one does not take an ID that still stands for another prefix,
// if it has a choice: a neighbor sees one LSA withdrawn and one announced, never an LSA
// whose mask changes. FRR (10.2.1) does not handle that: it keeps the route of the old
// mask until its next SPF.
func lsaIDs(ps []netip.Prefix, live map[uint32]netip.Prefix) map[netip.Prefix]uint32 {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return b.Bits() - a.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	ps = slices.Compact(ps)
	ids := make(map[netip.Prefix]uint32, len(ps))
	used := make(map[uint32]bool, len(ps))
	has := make(map[netip.Prefix]uint32, len(live))
	for id, p := range live {
		if old, dup := has[p]; !dup || id < old {
			has[p] = id
		}
	}
	for _, p := range ps {
		if id, ok := has[p]; ok {
			used[id], ids[p] = true, id
		}
	}
	for _, p := range ps {
		if _, done := ids[p]; done {
			continue
		}
		net, host := addrToU32(p.Addr()), ^addrToU32(maskOf(p.Bits()))
		free := func(taken func(id uint32) bool) bool {
			id := net
			for n := uint32(0); taken(id) && n < host && n < 1000; n++ {
				id = net | (host - n)
			}
			if taken(id) {
				return false
			}
			used[id], ids[p] = true, id
			return true
		}
		if !free(func(id uint32) bool { _, l := live[id]; return l || used[id] }) {
			free(func(id uint32) bool { return used[id] })
		}
	}
	return ids
}

// idsFor assigns the IDs of this router's LSAs of a type (3, 5 or 7) in an area.
// Caller holds o.mu.
func (o *OSPF) idsFor(typ uint8, area uint32, ps []netip.Prefix) map[netip.Prefix]uint32 {
	live := map[uint32]netip.Prefix{}
	for k, l := range o.lsdb {
		if k.Type != typ || k.Area != area || k.Adv != o.rid || l.Age() >= maxAge || len(l.body()) < 4 {
			continue
		}
		mask := binary.BigEndian.Uint32(l.body())
		live[k.ID] = netip.PrefixFrom(u32ToAddr(k.ID&mask), maskBits(u32ToAddr(mask)))
	}
	return lsaIDs(ps, live)
}
