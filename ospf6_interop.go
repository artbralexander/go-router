package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// OSPFv3 details that matter with other implementations: LSA types this router does not
// know (RFC 5340 sections 2.10 and 4.5.2), router LSAs in several parts, the R and V6
// bits, forwarding addresses and route tags of externals.

const lsa6UBit = 0x8000 // unknown type: store and flood it as if understood

func lsa6Known(t uint16) bool {
	switch t {
	case lsa6Router, lsa6Network, lsa6InterPfx, lsa6InterRtr, lsa6External, lsa6NSSA, lsa6Link, lsa6IntraPfx, lsa6Grace:
		return true
	}
	return false
}

// lsa6FloodScope is the scope an LSA of type t floods in: the one its type names or, for
// an unknown type without the U-bit, the link.
func lsa6FloodScope(t uint16) uint16 {
	if t&lsa6UBit == 0 && !lsa6Known(t) {
		return lsa6ScopeLink
	}
	return lsa6Scope(t)
}

// accepts reports whether an LSA of this type may arrive on interface i. The reserved
// scope is discarded; stub areas and NSSAs carry nothing of AS scope, and type 7 LSAs
// exist only in an NSSA.
func (i *ospf6Iface) accepts(t uint16) bool {
	noExt := i.ar != nil && (i.ar.stub || i.ar.nssa)
	switch {
	case lsa6FloodScope(t) == lsa6ScopeMask, noExt && lsa6FloodScope(t) == lsa6ScopeAS:
		return false
	case t == lsa6NSSA:
		return i.ar != nil && i.ar.nssa
	}
	return true
}

// router6 is what all router LSAs of one router in an area say together.
type router6 struct {
	flags uint8
	opts  uint32
	links []router6Link
}

// transit reports whether paths may lead through the router (RFC 5340 4.8.1): with the
// R-bit clear it is a host that is only a destination.
func (r *router6) transit() bool { return r.opts&ospf6OptR != 0 }

// routers6 collects the router LSAs of an area. A router with many links may originate
// several; the flags and options are those of the lowest link state ID (RFC 5340 4.4.3.2).
func (o *OSPF6) routers6(a *ospf6Area) map[uint32]*router6 {
	parts := map[uint32][]*lsa6{}
	for k, l := range o.view() {
		if k.Type == lsa6Router && k.Scope == a.id && l.Age() != ospf6MaxLSAAge {
			parts[k.Adv] = append(parts[k.Adv], l)
		}
	}
	out := make(map[uint32]*router6, len(parts))
	for rid, ls := range parts {
		slices.SortFunc(ls, func(x, y *lsa6) int {
			if x.ID < y.ID {
				return -1
			}
			return 1
		})
		r := &router6{}
		for n, l := range ls {
			f, opts, links := decodeRouter6LSA(l.body())
			if n == 0 {
				r.flags, r.opts = f, opts
			}
			r.links = append(r.links, links...)
		}
		if o.v4 || r.opts&ospf6OptV6 != 0 { // a router without the V6-bit is not part of IPv6 routing
			out[rid] = r
		}
	}
	return out
}

// linksBack reports whether the router points back at router rid (id 0) or at the
// transit network rid/id.
func (r *router6) linksBack(rid, id uint32) bool {
	return slices.ContainsFunc(r.links, func(l router6Link) bool {
		if id == 0 {
			return (l.Type == link6P2P || l.Type == link6Virtual) && l.NbrRouterID == rid
		}
		return l.Type == link6Transit && l.NbrRouterID == rid && l.NbrIfaceID == id
	})
}

// viaForwarding turns r, computed toward the ASBR, into a route toward the external
// LSA's forwarding address, if it has one. It reports false when that address is
// unreachable or this router's own: the LSA is then not used (RFC 5340 4.8.5). nssa is
// the area of a type 7 LSA, whose forwarding address must be inside it.
func (o *OSPF6) viaForwarding(tbl map[netip.Prefix]*route6, r *route6, e external6, nssa *ospf6Area) bool {
	if !e.Fwd.IsValid() || e.Fwd.IsUnspecified() {
		return true
	}
	var rt *route6
	bits := -1
	for p, x := range tbl {
		if x.kind <= r6Inter && p.Bits() > bits && p.Contains(e.Fwd) {
			rt, bits = x, p.Bits()
		}
	}
	if rt == nil || nssa != nil && (rt.kind != r6Intra || rt.area != nssa.id) {
		return false
	}
	nhs := rt.nhs
	if rt.direct {
		nhs = nil
		for _, i := range o.ifaces {
			for _, a := range i.ifc.Addr6 {
				if a.Addr() == e.Fwd {
					return false
				}
				if !i.ifc.Loop && a.Contains(e.Fwd) {
					nhs = append(nhs, ospf6NH{e.Fwd, i})
				}
			}
		}
	}
	if len(nhs) == 0 {
		return false
	}
	r.nhs, r.cost, r.lfa = nhs, rt.cost, rt.lfa
	if !e.E2 {
		r.cost += e.Metric
	}
	return true
}

// fwd6 is the forwarding address of the type 7 LSAs this router originates into the area:
// a global address on one of its interfaces there, a loopback first. Other border routers
// translate a type 7 LSA only if it has one (RFC 3101 section 2.4).
func (a *ospf6Area) fwd6() netip.Addr {
	var fwd netip.Addr
	for _, i := range a.ifaces {
		if i.passive && !i.ifc.Loop {
			continue
		}
		for _, p := range i.ifc.Addr6 {
			if !p.Addr().IsLinkLocalUnicast() && (i.ifc.Loop || !fwd.IsValid()) {
				fwd = p.Addr()
				if i.ifc.Loop {
					return fwd
				}
			}
		}
	}
	return fwd
}

// external6 is the decoded body of an AS-external or type 7 LSA.
type external6 struct {
	Prefix netip.Prefix
	Metric uint32
	E2     bool
	Fwd    netip.Addr
	Tag    uint32
	DN     bool // some PE advertised it from the VPN (ospf6_pe.go)
}

func decodeExt6(b []byte) (e external6, ok bool) {
	defer recoverInput("ospfv3 external lsa", nil)
	e.Prefix, e.Metric, e.E2, e.Fwd, ok = decodeExternal6LSA(b)
	if !ok {
		return e, false
	}
	e.DN = pfx6DN(b)
	if b[0]&ext6T != 0 {
		off := 8 + (int(b[4])+31)/32*4
		if b[0]&ext6F != 0 {
			off += 16
		}
		if len(b) >= off+4 {
			e.Tag = binary.BigEndian.Uint32(b[off:])
		}
	}
	return e, true
}

// tagExternal6 adds the route tag to an external LSA body that has none.
func tagExternal6(b []byte, tag uint32) []byte {
	if tag == 0 {
		return b
	}
	b[0] |= ext6T
	return binary.BigEndian.AppendUint32(b, tag)
}
