package main

import (
	"net/netip"
	"time"
)

// OSPFv3 as the PE-CE protocol of a VPN (RFC 6565): what differs from OSPFv2 (ospf_pe.go).
// The DN bit is in the options of the prefix, and externals carry no VPN route tag.

// pfx6DN reports the DN bit of an inter-area-prefix, AS-external or NSSA LSA body: the
// prefix follows one 32-bit word in all three.
func pfx6DN(b []byte) bool { return len(b) > 5 && b[5]&ospf6OpDN != 0 }

func markDN6(b []byte, dn bool) []byte {
	if dn {
		b[5] |= ospf6OpDN
	}
	return b
}

// peExternals is the twin of OSPF.peExternals. Caller holds o.mu.
func (o *OSPF6) peExternals(ext map[netip.Prefix]igpExternal) {
	if o.pe.fromVPN(ext, false) {
		o.thr.wantSummaries(time.Now())
	}
}

// peSummaries adds the VPN routes of our domain to the inter-area-prefix LSAs of area t.
func (o *OSPF6) peSummaries(t *ospf6Area, tbl map[netip.Prefix]*route6, want map[lsa6Key][]byte, put func(netip.Prefix, uint32)) {
	if (t.stub || t.nssa) && t.noSummary {
		return
	}
	for p, m := range o.pe.inter {
		if r := tbl[p]; r != nil && r.kind <= r6Inter && r.area == t.id {
			continue
		}
		if _, set := want[lsa6Key{lsa6InterPfx, o.idFor(lsa6InterPfx, p), o.rid, t.id}]; !set {
			put(p, m)
		}
	}
}

// vpnType is the route type of a routing table entry in BGP. All intra-area prefixes are
// type 1: OSPFv3 says nothing of the kind of LSA behind them (RFC 6565 section 4.4).
func (r *route6) vpnType() uint8 {
	switch {
	case r.kind == r6Intra:
		return 1
	case r.kind == r6Inter:
		return 3
	case r.t7:
		return 7
	}
	return 5
}
