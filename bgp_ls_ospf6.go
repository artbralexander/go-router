package main

// OSPFv3's database as BGP link state, for either address family (RFC 9552; the shared
// part is in bgp_ls_db.go). The topology has no addresses: links are named by their
// interface identifiers, and the prefixes come from LSAs of their own.

import (
	"slices"
)

type lsOSPF6DB struct {
	rid  uint32
	v4   bool // the IPv4 address family (RFC 5838)
	lsas []lsa6
	// extra are the LSAs with segment routing (bgp_ls_sr6.go): when a router runs the full
	// extended mode, lsas has them in the form of RFC 5340, without their SIDs.
	extra []lsa6
	sr    *lsOSPF6SR
}

// linkState copies the database. The lock is held for the copy only.
func (o *OSPF6) linkState() lsDB {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := &lsOSPF6DB{rid: o.rid, v4: o.v4, lsas: make([]lsa6, 0, len(o.view()))}
	for _, l := range o.view() {
		if l.Age() < ospf6MaxLSAAge && len(l.raw) >= 20 {
			d.lsas = append(d.lsas, *l) // an installed LSA never changes its bytes
		}
	}
	for k, l := range o.lsdb {
		if lsOSPF6Extra(k.Type) && l.Age() < ospf6MaxLSAAge && len(l.raw) >= 20 {
			d.extra = append(d.extra, *l)
		}
	}
	return d
}

func (d *lsOSPF6DB) size() int { return len(d.lsas) }

func (d *lsOSPF6DB) mark() uint64 {
	h := lsMix(uint64(d.rid))
	for _, ls := range [][]lsa6{d.lsas, d.extra} {
		for i := range ls {
			l := &ls[i]
			h += lsMix(uint64(l.Type)<<32|uint64(l.Scope), uint64(l.ID)<<32|uint64(l.Adv), uint64(uint32(l.Seq))<<16|uint64(l.Checksum))
		}
	}
	return h
}

// lsOSPF6Vertex is a router, or the network its designated router describes in the network
// LSA with the ID of its interface.
type lsOSPF6Vertex struct {
	rid uint32
	net bool
	ifc uint32
}

type lsOSPF6Router struct {
	flags uint8
	opts  uint32
	links []router6Link
}

type lsOSPF6Area struct {
	id      uint32
	routers map[uint32]*lsOSPF6Router
	nets    map[lsOSPF6Vertex][]uint32
	reach   map[lsOSPF6Vertex]bool
}

func (a *lsOSPF6Area) neighbors(v lsOSPF6Vertex) []lsOSPF6Vertex {
	var out []lsOSPF6Vertex
	if v.net {
		for _, r := range a.nets[v] {
			out = append(out, lsOSPF6Vertex{rid: r})
		}
		return out
	}
	r := a.routers[v.rid]
	if r == nil {
		return nil
	}
	for _, l := range r.links {
		switch l.Type {
		case link6P2P, link6Virtual:
			out = append(out, lsOSPF6Vertex{rid: l.NbrRouterID})
		case link6Transit:
			out = append(out, lsOSPF6Vertex{l.NbrRouterID, true, l.NbrIfaceID})
		}
	}
	return out
}

func (a *lsOSPF6Area) desc(v lsOSPF6Vertex, as uint32) *lsNodeDesc {
	d := &lsNodeDesc{AS: as, Area: a.id, HasArea: true, ID: lsRouterID(v.rid)}
	if v.net {
		d.ID = lsPseudonode(v.rid, v.ifc)
	}
	return d
}

func (d *lsOSPF6DB) areas() map[uint32]*lsOSPF6Area {
	areas := map[uint32]*lsOSPF6Area{}
	of := func(id uint32) *lsOSPF6Area {
		a := areas[id]
		if a == nil {
			a = &lsOSPF6Area{id: id, routers: map[uint32]*lsOSPF6Router{}, nets: map[lsOSPF6Vertex][]uint32{}}
			areas[id] = a
		}
		return a
	}
	type part struct{ id, adv, area uint32 }
	first := map[part]uint32{} // the lowest link state ID of a router's parts has its flags (RFC 5340 A.4.3)
	for i := range d.lsas {
		l := &d.lsas[i]
		switch l.Type {
		case lsa6Router:
			f, opts, links := decodeRouter6LSA(l.body())
			a := of(l.Scope)
			r := a.routers[l.Adv]
			k := part{0, l.Adv, l.Scope}
			if r == nil {
				r = &lsOSPF6Router{flags: f, opts: opts}
				a.routers[l.Adv], first[k] = r, l.ID
			} else if l.ID < first[k] {
				r.flags, r.opts, first[k] = f, opts, l.ID
			}
			r.links = append(r.links, links...)
		case lsa6Network:
			of(l.Scope).nets[lsOSPF6Vertex{l.Adv, true, l.ID}] = decodeNetwork6LSA(l.body())
		}
	}
	for _, a := range areas {
		if a.routers[d.rid] != nil {
			a.reach = lsReach(lsOSPF6Vertex{rid: d.rid}, a.neighbors)
		}
	}
	return areas
}

func (d *lsOSPF6DB) objects(o lsOrigin) map[nlri][]byte {
	c := newLSObjects(o)
	areas := d.areas()
	d.sr = d.segmentRouting()
	reachable := map[uint32]bool{}
	for _, a := range areas {
		for v := range a.reach {
			local := a.desc(v, o.AS)
			if v.net {
				c.node(local, []lsTLV{{lsTLVNodeFlags, []byte{0}}})
				for _, rid := range a.nets[v] {
					r := lsOSPF6Vertex{rid: rid}
					if !a.reach[r] {
						continue
					}
					for _, l := range a.routers[rid].links { // the interface ID, as with OSPFv2's address
						if l.Type == link6Transit && l.NbrRouterID == v.rid && l.NbrIfaceID == v.ifc {
							c.link(local, a.desc(r, o.AS), []lsTLV{lsIDs(v.ifc, l.IfaceID)}, 0, []lsTLV{lsMetric16(0)})
						}
					}
				}
				continue
			}
			reachable[v.rid] = true
			r := a.routers[v.rid]
			c.node(local, append(ospf6NodeTLVs(r), d.sr.nodes[ospfSRScope{area: a.id, adv: v.rid}]...))
			for _, l := range r.links {
				peer := lsOSPF6Vertex{rid: l.NbrRouterID}
				switch l.Type {
				case link6P2P:
					if back := a.routers[l.NbrRouterID]; back == nil || !back.back(v.rid, l) {
						continue
					}
				case link6Transit:
					peer.net, peer.ifc = true, l.NbrIfaceID
					if !slices.Contains(a.nets[peer], v.rid) {
						continue
					}
				default:
					continue
				}
				if a.reach[peer] {
					c.link(local, a.desc(peer, o.AS), []lsTLV{lsIDs(l.IfaceID, l.NbrIfaceID)}, uint32(l.Metric),
						append([]lsTLV{lsMetric16(uint32(l.Metric))}, d.sr.linkTLVs(a.id, v.rid, l)...))
				}
			}
		}
	}
	d.prefixes(c, areas, reachable)
	d.sr.objects(c, areas, reachable)
	return c.m
}

// back reports whether r has the other end of rid's point-to-point link l.
func (r *lsOSPF6Router) back(rid uint32, l router6Link) bool {
	return slices.ContainsFunc(r.links, func(x router6Link) bool {
		return x.Type == link6P2P && x.NbrRouterID == rid && x.IfaceID == l.NbrIfaceID && x.NbrIfaceID == l.IfaceID
	})
}

func ospf6NodeTLVs(r *lsOSPF6Router) []lsTLV {
	var f uint8
	for _, x := range []struct {
		on  bool
		bit uint8
	}{{r.flags&0x02 != 0, lsNodeExternal}, {r.flags&0x01 != 0, lsNodeABR}, {r.opts&ospf6OptR != 0, lsNodeRouter}, {r.opts&ospf6OptV6 != 0, lsNodeV6}} {
		if x.on {
			f |= x.bit
		}
	}
	return []lsTLV{{lsTLVNodeFlags, []byte{f}}}
}

func (d *lsOSPF6DB) prefixes(c *lsObjects, areas map[uint32]*lsOSPF6Area, reachable map[uint32]bool) {
	fam := d.sr.fam
	for i := range d.lsas {
		l := &d.lsas[i]
		if l.Type != lsa6InterRtr {
			continue
		}
		if m, rid, ok := decodeInterRtr6LSA(l.body()); ok && m < lsInfinity {
			if a := areas[l.Scope]; a != nil && a.reach[lsOSPF6Vertex{rid: l.Adv}] {
				reachable[rid] = true
			}
		}
	}
	for i := range d.lsas {
		l := &d.lsas[i]
		b := l.body()
		switch l.Type {
		case lsa6IntraPfx:
			ref, id, adv, ps := decodeIntraPfx6LSA(b)
			v := lsOSPF6Vertex{rid: adv}
			if ref == lsa6Network {
				v.net, v.ifc = true, id
			} else if ref != lsa6Router {
				continue
			}
			a := areas[l.Scope]
			if a == nil || !a.reach[v] || adv != l.Adv {
				continue
			}
			for _, p := range fam.familyPfxs(ps) {
				k := lsOSPF6Pfx{ospfSRScope{area: l.Scope, adv: l.Adv}, lsa6IntraPfx, v.net, v.ifc, p.Prefix}
				c.prefix(a.desc(v, c.o.AS), p.Prefix, ospfRouteType(lsRouteIntra), uint32(p.Metric), append(ospf6PrefixTLVs(uint32(p.Metric), p.Opts, 0), d.sr.pfx[k]...))
			}
		case lsa6InterPfx:
			a := areas[l.Scope]
			m, p, ok := decodeInterPfx6LSA(b)
			if ok {
				p, ok = fam.familyPfx(p)
			}
			if a == nil || !a.reach[lsOSPF6Vertex{rid: l.Adv}] || !ok || m >= lsInfinity {
				continue
			}
			c.prefix(a.desc(lsOSPF6Vertex{rid: l.Adv}, c.o.AS), p, ospfRouteType(lsRouteInter), m,
				append(ospf6PrefixTLVs(m, b[5], 0), d.sr.pfx[lsOSPF6Pfx{ospfSRScope: ospfSRScope{area: l.Scope, adv: l.Adv}, t: lsa6InterPfx, p: p}]...))
		case lsa6External, lsa6NSSA:
			e, ok := fam.decodeExt(b)
			if !ok || e.Metric >= lsInfinity {
				continue
			}
			typ, node := uint8(lsRouteExt1), &lsNodeDesc{AS: c.o.AS, ID: lsRouterID(l.Adv)}
			if l.Type == lsa6NSSA {
				a := areas[l.Scope]
				if a == nil || !a.reach[lsOSPF6Vertex{rid: l.Adv}] {
					continue
				}
				typ, node = lsRouteNSSA1, a.desc(lsOSPF6Vertex{rid: l.Adv}, c.o.AS)
			} else if !reachable[l.Adv] {
				continue
			}
			if e.E2 {
				typ++
			}
			attr := append(ospf6PrefixTLVs(e.Metric, b[5], e.Tag),
				d.sr.pfx[lsOSPF6Pfx{ospfSRScope: ospfSRScope{area: l.Scope, as: l.Type == lsa6External, adv: l.Adv}, t: l.Type, p: e.Prefix}]...)
			if e.Fwd.IsValid() && !e.Fwd.IsUnspecified() {
				attr = append(attr, lsAddrTLV(lsTLVForwardAddr, e.Fwd))
			}
			c.prefix(node, e.Prefix, ospfRouteType(typ), e.Metric, attr)
		}
	}
}

// ospf6PrefixTLVs: the prefix options NU, LA and P have a flag each.
func ospf6PrefixTLVs(metric uint32, opts uint8, tag uint32) []lsTLV {
	out := []lsTLV{lsU32(lsTLVPrefixMetric, metric)}
	var f uint8
	if opts&0x01 != 0 {
		f |= lsPfxNoUnicast
	}
	if opts&0x02 != 0 {
		f |= lsPfxLocal
	}
	if opts&pfxOptP != 0 {
		f |= lsPfxPropagate
	}
	if f != 0 {
		out = append(out, lsTLV{lsTLVPrefixFlags, []byte{f}})
	}
	if tag != 0 {
		out = append(out, lsU32(lsTLVRouteTag, tag))
	}
	return out
}
