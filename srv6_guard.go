package main

// The border of the SR domain (RFC 8754 section 5.1, RFC 8986 section 9).
//
// A packet to a SID does what the SID says, whoever sent it: one that reaches the SID of a
// VRF is inside the VRF. So SIDs work for packets that arrive on interfaces of the domain
// only, and that is ensured twice:
//
//   - The local SIDs are in a routing table of their own, which only packets from the
//     interfaces of the domain are looked up in (ip rules by input interface, srv6.go).
//     Nothing has to be right in a filter for that: for every other packet there is no SID.
//   - This table drops packets from other interfaces to any SID known to be in the domain,
//     of this router or of others, so that they do not cross it to a router that would
//     take them for traffic of the domain. The same for packets out of VRFs.
//
// Packets with a routing header addressed to this router are dropped by the kernel
// (net.ipv6.conf.*.seg6_enabled is 0 and stays so; seg6local needs it not).
//
// The tunnel device this router encapsulates with would also take packets in: the kernel
// decapsulates what arrives for it. Nothing may come in that way.

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	srv6GuardTable = "bgprouter_srv6"
	srv6GuardClear = "table inet " + srv6GuardTable + "\ndelete table inet " + srv6GuardTable + "\n"
)

// srv6Border is what the guard is made of.
type srv6Border struct {
	Domain   []string       // interfaces of the SR domain
	VRFPorts []string       // VRF devices and their interfaces: their addresses are their own
	SIDs     []netip.Prefix // where SIDs of the domain are
}

// coverPrefixes sorts prefixes and leaves out those inside another: nftables refuses
// overlapping elements.
func coverPrefixes(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
next:
	for _, p := range ps {
		p = p.Masked()
		for n := p.Bits(); n >= 0; n-- {
			if q, err := p.Addr().Prefix(n); err == nil && seen[q] {
				continue next
			}
		}
		seen[p] = true
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

func (g srv6Border) script() string {
	var b strings.Builder
	set := func(name, typ string, elems []string) {
		b.WriteString("  set " + name + " {\n    type " + typ + "\n")
		if typ == "ipv6_addr" {
			b.WriteString("    flags interval\n")
		}
		if len(elems) > 0 {
			b.WriteString("    elements = { " + strings.Join(elems, ", ") + " }\n")
		}
		b.WriteString("  }\n")
	}
	names := func(l []string) (out []string) {
		l = slices.Clone(l)
		slices.Sort(l)
		for _, n := range slices.Compact(l) {
			out = append(out, `"`+n+`"`)
		}
		return
	}
	var sids []string
	for _, p := range coverPrefixes(g.SIDs) {
		sids = append(sids, p.String())
	}
	b.WriteString(srv6GuardClear)
	b.WriteString("table inet " + srv6GuardTable + " {\n")
	set("sids", "ipv6_addr", sids)
	set("domain", "ifname", names(append([]string{"lo"}, g.Domain...)))
	set("other", "ifname", names(append(append([]string{"lo"}, g.Domain...), g.VRFPorts...)))
	b.WriteString(`  chain prerouting {
    type filter hook prerouting priority -310; policy accept;
    iifname "` + srv6Device + `" counter drop comment "into-tunnel"
    iifname != @other ip6 daddr @sids counter drop comment "from-outside"
  }
  chain forward {
    type filter hook forward priority -310; policy accept;
    iifname != @domain oifname @domain ip6 daddr @sids counter drop comment "through-the-border"
  }
  chain postrouting {
    type filter hook postrouting priority -310; policy accept;
    oifname != @other ip6 daddr @sids counter drop comment "to-outside"
  }
}
`)
	return b.String()
}
