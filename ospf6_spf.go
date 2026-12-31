package main

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// OSPFv3 LSA origination, SPF and status.

type vkey6 struct {
	net     bool
	rid, id uint32
}

type ospf6NH struct {
	addr netip.Addr // invalid: directly attached
	ifc  *ospf6Iface
}

type v6 struct {
	key  vkey6
	dist uint32
	nhs  []ospf6NH
	done bool
	root bool
}

type tree6 struct {
	v    map[vkey6]*v6
	rtrs map[uint32]*router6 // the area's router LSAs (ospf6_interop.go)
}

const (
	r6Intra = iota
	r6Inter
	r6Ext1
	r6Ext2
)

type route6 struct {
	kind   int
	cost   uint32
	e2     uint32
	area   uint32
	nhs    []ospf6NH
	direct bool
	asbr   bool
	tag    uint32  // external route tag
	t7     bool    // from an NSSA LSA
	lfa    lfaEnds // with fast-reroute (igp_lfa_proto.go)
}

func (c *route6) better(cur *route6) int {
	if c.kind != cur.kind {
		return cur.kind - c.kind
	}
	if c.kind == r6Ext2 && c.e2 != cur.e2 {
		if c.e2 < cur.e2 {
			return 1
		}
		return -1
	}
	switch {
	case c.cost < cur.cost:
		return 1
	case c.cost > cur.cost:
		return -1
	}
	return 0
}

func consider6(tbl map[netip.Prefix]*route6, p netip.Prefix, r *route6) {
	cur := tbl[p]
	r.nhs = slices.Clip(r.nhs) // it may be a vertex's slice: merging must not write into it
	if cur == nil {
		tbl[p] = r
		return
	}
	switch r.better(cur) {
	case 1:
		tbl[p] = r
	case 0:
		for _, n := range r.nhs {
			if len(cur.nhs) < ospfMaxPaths && !hasNH6(cur.nhs, n) {
				cur.nhs = append(cur.nhs, n)
			}
		}
		cur.lfa.join(r.lfa)
		cur.direct = cur.direct && r.direct
		cur.tag = min(cur.tag, r.tag)
	}
}

func hasNH6(l []ospf6NH, n ospf6NH) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

func (o *OSPF6) areaList() []*ospf6Area {
	var l []*ospf6Area
	for _, a := range o.areas {
		l = append(l, a)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].id < l[j].id })
	return l
}

// isABR: a PE always is one, between its areas and the VPN backbone (ospf6_pe.go).
func (o *OSPF6) isABR() bool { return o.pe.on && len(o.ifaces) > 0 || o.attachedABR() }

func (o *OSPF6) attachedABR() bool {
	n := 0
	for _, a := range o.areas {
		if len(a.ifaces) > 0 {
			n++
		}
	}
	return n > 1
}

func (o *OSPF6) idFor(typ uint16, p netip.Prefix) uint32 {
	if o.ids == nil {
		o.ids = map[idKey6]uint32{}
	}
	k := idKey6{typ, p}
	if id, ok := o.ids[k]; ok {
		return id
	}
	o.nextID++
	o.ids[k] = o.nextID
	return o.nextID
}

type idKey6 struct {
	typ uint16
	p   netip.Prefix
}

// ---------------------------------------------------------------- origination

// originateWire is originate for an LSA as it goes on the wire (ospf6_ext.go).
func (o *OSPF6) originateWire(k lsa6Key, body []byte) bool {
	cur, own := o.lsdb[k], o.own[k]
	if own != nil && cur == own && bytes.Equal(own.body(), body) && own.Age() < lsRefreshTime {
		return true
	}
	if t, ok := o.lastOrig[k]; ok && !o.thr.lsaAllowed(o.cfg.LSAThrottle, k, t, time.Now()) { // ospf_throttle.go
		return false
	}
	seq := o.seqs.next(k) // ospf_seq.go
	if cur != nil && cur.Seq >= seq {
		seq = cur.Seq + 1
	}
	if own != nil && own.Seq >= seq {
		seq = own.Seq + 1
	}
	l := buildLSA6(k, seq, body)
	o.own[k] = l
	o.lastOrig[k] = time.Now()
	o.thr.lsaOriginated(o.cfg.LSAThrottle, k, o.lastOrig[k])
	o.removeFromRxmt(k)
	o.install(l)
	o.flood(l, nil)
	return true
}

func (o *OSPF6) flushWire(k lsa6Key) {
	l := o.lsdb[k]
	if l == nil || l.Age() == ospf6MaxLSAAge {
		return
	}
	nl := &lsa6{lsa6Key: k, Seq: l.Seq, Checksum: l.Checksum, baseAge: ospf6MaxLSAAge, at: time.Now(), raw: l.raw}
	delete(o.own, k)
	o.removeFromRxmt(k)
	o.install(nl)
	o.flood(nl, nil)
}

func (i *ospf6Iface) fullNbrs() []*ospf6Nbr {
	var l []*ospf6Nbr
	for _, n := range i.nbrs {
		if n.full() {
			l = append(l, n)
		}
	}
	sort.Slice(l, func(a, b int) bool { return l[a].rid < l[b].rid })
	return l
}

// transit reports whether the broadcast interface is a transit link and the
// DR's interface id.
func (o *OSPF6) transit(i *ospf6Iface) (uint32, bool) {
	if i.noDR() || i.passive || i.dr == 0 {
		return 0, false
	}
	if i.dr == o.rid {
		return i.id, len(i.fullNbrs()) > 0
	}
	if n := i.nbrs[i.dr]; n != nil && n.full() {
		return n.ifID, true
	}
	return 0, false
}

func globalPrefixes(i *ospf6Iface) []netip.Prefix {
	var l []netip.Prefix
	for _, a := range i.ifc.Addr6 {
		if !a.Addr().IsLinkLocalUnicast() {
			l = append(l, a.Masked())
		}
	}
	return l
}

func (o *OSPF6) originateAll() {
	o.dirty = false
	gen := map[lsa6Key]bool{}
	put := func(k lsa6Key, body []byte) {
		gen[k] = true
		if !o.originate(k, body) {
			o.dirty = true
		}
	}
	abr, asbr := o.isABR(), len(o.redist) > 0 || o.xlatASBR
	for _, a := range o.areaList() {
		if len(a.ifaces) == 0 {
			continue
		}
		var links []router6Link
		var pfxs []pfx6
		addPfx := func(i *ospf6Iface) {
			if o.suppressed(i) { // prefix-suppression (ospf6_opts.go)
				return
			}
			if i.p2mp && !i.passive {
				pfxs = append(pfxs, o.hostPrefixes(i)...) // ospf6_ifopts.go
				return
			}
			for _, a := range i.ifc.Addr6 {
				if a.Addr().IsLinkLocalUnicast() {
					continue
				}
				p, m := a.Masked(), i.cost
				if i.ifc.Loop {
					p, m = netip.PrefixFrom(a.Addr(), a.Addr().BitLen()), 0
				}
				pfxs = append(pfxs, pfx6{Prefix: p, Metric: m})
			}
		}
		for _, i := range a.ifaces {
			if i.passive {
				addPfx(i)
				continue
			}
			if !i.virtual() { // a sham or virtual link has nothing to say there
				put(lsa6Key{lsa6Link, i.id, o.rid, i.id}, encodeLink6LSA(i.prio, o.areaOpts(a), o.linkAddr(i), o.linkPrefixes(i)))
			}
			if i.noDR() {
				for _, n := range i.fullNbrs() {
					typ := uint8(link6P2P)
					if i.virt != nil {
						typ = link6Virtual
					}
					links = append(links, router6Link{Type: typ, Metric: i.linkCost(n), IfaceID: i.id, NbrIfaceID: n.ifID, NbrRouterID: n.rid})
				}
				addPfx(i)
				continue
			}
			drIf, ok := o.transit(i)
			if !ok {
				addPfx(i)
				continue
			}
			for _, h := range i.ifc.Addr6 {
				if o.hostOnLink(i, h) && !o.suppressed(i) {
					pfxs = append(pfxs, pfx6{Prefix: h, Metric: i.cost})
				}
			}
			links = append(links, router6Link{Type: link6Transit, Metric: i.cost, IfaceID: i.id, NbrIfaceID: drIf, NbrRouterID: i.dr})
			if i.dr != o.rid {
				continue
			}
			rs := []uint32{o.rid}
			seen := map[netip.Prefix]bool{}
			var np []pfx6
			collect := func(adv, ifid uint32) {
				l := o.view()[lsa6Key{lsa6Link, ifid, adv, i.id}]
				if l == nil || l.Age() == ospf6MaxLSAAge {
					return
				}
				_, ps := decodeLink6LSA(l.body())
				for _, p := range o.familyPfxs(ps) {
					if p.Opts&(ospf6PfxNU|ospf6PfxLA) == 0 && !seen[p.Prefix] {
						seen[p.Prefix] = true
						np = append(np, pfx6{Prefix: p.Prefix})
					}
				}
			}
			collect(o.rid, i.id)
			for _, n := range i.fullNbrs() {
				rs = append(rs, n.rid)
				collect(n.rid, n.ifID)
			}
			sort.Slice(rs, func(x, y int) bool { return rs[x] < rs[y] })
			put(lsa6Key{lsa6Network, i.id, o.rid, a.id}, encodeNetwork6LSA(o.areaOpts(a), rs))
			sort.Slice(np, func(x, y int) bool { return np[x].Prefix.String() < np[y].Prefix.String() })
			if !o.suppressed(i) {
				put(lsa6Key{lsa6IntraPfx, i.id, o.rid, a.id}, encodeIntraPfx6LSA(lsa6Network, i.id, o.rid, np))
			}
		}
		sort.Slice(links, func(x, y int) bool {
			if links[x].IfaceID != links[y].IfaceID {
				return links[x].IfaceID < links[y].IfaceID
			}
			return links[x].NbrRouterID < links[y].NbrRouterID
		})
		if la := o.vlinkAddr(a); la.IsValid() { // where the far ends of virtual links send to
			pfxs = append(pfxs, pfx6{Prefix: netip.PrefixFrom(la, la.BitLen()), Opts: ospf6PfxLA})
		}
		pfxs = append(pfxs, o.srv6Prefixes()...) // srv6_ospf6.go
		var flags uint8
		if o.endOfVLink(a) {
			flags |= 0x04 // V
		}
		if abr {
			flags |= 0x01
		}
		if asbr {
			flags |= 0x02
		}
		if abr && a.opt.Translate == "always" {
			flags |= 0x10 // Nt: translates whatever its router ID (RFC 3101 3.1)
		}
		put(lsa6Key{lsa6Router, 0, o.rid, a.id}, encodeRouter6LSA(flags, o.areaOpts(a), o.maxMetricLinks(links)))
		if len(pfxs) > 0 {
			sort.Slice(pfxs, func(x, y int) bool { return pfxs[x].Prefix.String() < pfxs[y].Prefix.String() })
			put(lsa6Key{lsa6IntraPfx, 0, o.rid, a.id}, encodeIntraPfx6LSA(lsa6Router, 0, o.rid, uniquePfx(pfxs)))
		}
	}
	ps := make([]netip.Prefix, 0, len(o.redist))
	for p := range o.redist {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(x, y int) bool { return ps[x].String() < ps[y].String() })
	normal := false // an area that carries AS-external LSAs
	for _, a := range o.areaList() {
		if len(a.ifaces) > 0 && !a.nssa {
			normal = true
		}
	}
	for _, p := range ps {
		if normal {
			put(lsa6Key{lsa6External, o.idFor(lsa6External, p), o.rid, 0}, tagExternal6(markDN6(encodeExternal6LSA(p, o.redist[p].Metric, !o.redist[p].e1, netip.Addr{}), o.redist[p].dn), o.redist[p].Tag))
		}
		for _, a := range o.areaList() {
			if a.nssa && len(a.ifaces) > 0 && !(abr && a.opt.NoRedistribution) && !(o.qol.defOrig && p.Bits() == 0) {
				// an ABR that is also an ASBR clears the P-bit: it floods the type 5 itself
				put(lsa6Key{lsa6NSSA, o.idFor(lsa6NSSA, p), o.rid, a.id}, tagExternal6(markDN6(encodeNSSA6LSA(p, o.redist[p].Metric, !o.redist[p].e1, a.fwd6(), (!abr || o.pe.on && !normal) && a.fwd6().IsValid()), o.redist[p].dn), o.redist[p].Tag))
			}
		}
	}
	for _, a := range o.areaList() {
		if !a.nssa || len(a.ifaces) == 0 {
			continue
		}
		def := o.defaultPfx()
		cost, e2 := a.nssaDefault() // ospf6_opts.go
		if abr && !a.noSummary && !a.opt.NoDefault {
			put(lsa6Key{lsa6NSSA, o.idFor(lsa6NSSA, def), o.rid, a.id}, encodeNSSA6LSA(def, cost, e2, netip.Addr{}, false))
		} else if !abr && a.defOrig {
			put(lsa6Key{lsa6NSSA, o.idFor(lsa6NSSA, def), o.rid, a.id}, encodeNSSA6LSA(def, cost, e2, netip.Addr{}, false))
		}
	}
	for k, l := range o.lsdb {
		if k.Adv != o.rid || l.Age() == ospf6MaxLSAAge || o.srLSA(k) {
			continue
		}
		if v, ok := o.viewKey(k); ok && (gen[v] || o.xlat[v] || v.Type == lsa6InterPfx || v.Type == lsa6InterRtr) {
			continue
		}
		o.flushWire(k)
	}
	o.srs.dirty = true // sr_ospf6.go
}

// ---------------------------------------------------------------- SPF

func (o *OSPF6) areaLSA(a *ospf6Area, typ uint16, id, adv uint32) *lsa6 {
	l := o.view()[lsa6Key{typ, id, adv, a.id}]
	if l == nil || l.Age() == ospf6MaxLSAAge {
		return nil
	}
	return l
}

func (o *OSPF6) nhTo(i *ospf6Iface, rid uint32) (ospf6NH, bool) {
	if i == nil {
		return ospf6NH{}, false
	}
	n := i.nbrs[rid]
	if n == nil || !n.addr.IsValid() {
		return ospf6NH{}, false
	}
	return ospf6NH{o.nextHopOf(n), i}, true
}

func (o *OSPF6) spfArea(a *ospf6Area) *tree6 {
	rtrs := o.routers6(a)
	t := &tree6{v: map[vkey6]*v6{}, rtrs: rtrs}
	root := &v6{key: vkey6{rid: o.rid}, root: true}
	t.v[root.key] = root
	cand := []*v6{root}
	ifByID := map[uint32]*ospf6Iface{}
	for _, i := range a.ifaces {
		ifByID[i.id] = i
	}
	relax := func(w vkey6, dist uint32, nhs []ospf6NH) {
		if len(nhs) == 0 && !(w.net) {
			return
		}
		cur := t.v[w]
		if cur == nil {
			nv := &v6{key: w, dist: dist, nhs: slices.Clip(nhs)}
			t.v[w] = nv
			cand = append(cand, nv)
			return
		}
		if cur.done || dist > cur.dist {
			return
		}
		if dist < cur.dist {
			cur.dist, cur.nhs = dist, nil
		}
		for _, n := range nhs {
			if len(cur.nhs) < ospfMaxPaths && !hasNH6(cur.nhs, n) {
				cur.nhs = append(cur.nhs, n)
			}
		}
	}
	for len(cand) > 0 {
		bi := 0
		for j, c := range cand {
			// at equal distance networks come first (RFC 2328 16.1 step 3), so that every
			// equal-cost path to a router is found before the router is settled
			if c.dist < cand[bi].dist || c.dist == cand[bi].dist && c.key.net && !cand[bi].key.net {
				bi = j
			}
		}
		v := cand[bi]
		cand = append(cand[:bi], cand[bi+1:]...)
		v.done = true
		if !v.key.net {
			rl := rtrs[v.key.rid]
			if rl == nil || !v.root && !rl.transit() {
				continue
			}
			for _, l := range rl.links {
				switch l.Type {
				case link6P2P, link6Virtual:
					w := rtrs[l.NbrRouterID]
					if w == nil || !w.linksBack(v.key.rid, 0) {
						continue
					}
					var nhs []ospf6NH
					if v.root {
						if vi := ifByID[l.IfaceID]; vi != nil && vi.virt != nil {
							nhs = vi.virt.nhs // through the transit area
						} else if nh, ok := o.nhTo(vi, l.NbrRouterID); ok {
							nhs = []ospf6NH{nh}
						}
					} else {
						nhs = v.nhs
					}
					relax(vkey6{rid: l.NbrRouterID}, v.dist+uint32(l.Metric), nhs)
				case link6Transit:
					nl := o.areaLSA(a, lsa6Network, l.NbrIfaceID, l.NbrRouterID)
					if nl == nil {
						continue
					}
					back := false
					for _, r := range decodeNetwork6LSA(nl.body()) {
						if r == v.key.rid {
							back = true
						}
					}
					if !back {
						continue
					}
					nhs := v.nhs
					if v.root {
						nhs = []ospf6NH{{ifc: ifByID[l.IfaceID]}}
						if nhs[0].ifc == nil {
							continue
						}
					}
					relax(vkey6{net: true, rid: l.NbrRouterID, id: l.NbrIfaceID}, v.dist+uint32(l.Metric), nhs)
				}
			}
			continue
		}
		nl := o.areaLSA(a, lsa6Network, v.key.id, v.key.rid)
		if nl == nil {
			continue
		}
		for _, r := range decodeNetwork6LSA(nl.body()) {
			if r == o.rid {
				continue
			}
			w := rtrs[r]
			if w == nil || !w.linksBack(v.key.rid, v.key.id) {
				continue
			}
			var nhs []ospf6NH
			for _, nh := range v.nhs {
				if nh.addr.IsValid() {
					nhs = append(nhs, nh)
				} else if x, ok := o.nhTo(nh.ifc, r); ok {
					nhs = append(nhs, x)
				} else if x, ok := o.silentNextHop(nh.ifc, r); ok {
					nhs = append(nhs, x)
				}
			}
			relax(vkey6{rid: r}, v.dist, nhs)
		}
	}
	return t
}

func (o *OSPF6) spf() {
	if d := o.cfg.FastReroute.hold(); d > 0 || len(o.hold.left)+len(o.hold.ended) > 0 {
		o.hold.farEnd(d, o.mrib, o.farEnds(), time.Now()) // igp_microloop.go
	}
	tbl := map[netip.Prefix]*route6{}
	rtrs := map[uint32]*route6{}
	offerRtr := func(rid uint32, r *route6) {
		r.nhs = slices.Clip(r.nhs)
		cur := rtrs[rid]
		r.lfa.areas(cur != nil && (cur.lfa.multi || cur.area != r.area))
		if cur != nil {
			cur.lfa.areas(r.lfa.multi) // also when it stays the better one
		}
		if cur == nil || r.better(cur) > 0 {
			rtrs[rid] = r
		} else if r.better(cur) == 0 {
			for _, n := range r.nhs {
				if len(cur.nhs) < ospfMaxPaths && !hasNH6(cur.nhs, n) {
					cur.nhs = append(cur.nhs, n)
				}
			}
			cur.lfa.join(r.lfa)
			cur.asbr = cur.asbr || r.asbr
		}
	}
	areas := o.areaList()
	for _, a := range areas {
		if len(a.ifaces) == 0 {
			continue
		}
		a.tree = o.spfArea(a)
		for k, v := range a.tree.v {
			if k.net || v.root {
				continue
			}
			r := &route6{kind: r6Intra, cost: v.dist, area: a.id, nhs: v.nhs, lfa: endAt(v, 0)}
			if l := a.tree.rtrs[k.rid]; l != nil {
				r.asbr = l.flags&0x02 != 0
			}
			offerRtr(k.rid, r)
		}
		for _, l := range o.view() {
			if l.Type != lsa6IntraPfx || l.Scope != a.id || l.Age() == ospf6MaxLSAAge {
				continue
			}
			rt, rid, radv, ps := decodeIntraPfx6LSA(l.body())
			vk := vkey6{rid: radv}
			if rt == lsa6Network {
				vk = vkey6{net: true, rid: radv, id: rid}
			} else if rt != lsa6Router {
				continue
			}
			v := a.tree.v[vk]
			if v == nil || !v.done {
				continue
			}
			for _, p := range o.familyPfxs(ps) {
				if p.Opts&ospf6PfxNU != 0 { // FRR also installs LA-bit loopbacks, so we do
					continue
				}
				r := &route6{kind: r6Intra, cost: v.dist + uint32(p.Metric), area: a.id, nhs: v.nhs, lfa: endAt(v, uint32(p.Metric))}
				r.direct = v.root
				for _, n := range v.nhs {
					if !n.addr.IsValid() {
						r.direct = true
					}
				}
				consider6(tbl, p.Prefix, r)
			}
		}
	}
	abr := o.isABR()
	for _, a := range areas {
		if len(a.ifaces) == 0 || (abr && a.id != 0) {
			continue
		}
		for _, l := range o.view() {
			if l.Scope != a.id || l.Adv == o.rid || l.Age() == ospf6MaxLSAAge || (l.Type != lsa6InterPfx && l.Type != lsa6InterRtr) {
				continue
			}
			v := a.tree.v[vkey6{rid: l.Adv}]
			if v == nil || !v.done || len(v.nhs) == 0 {
				continue
			}
			if l.Type == lsa6InterPfx {
				m, p, ok := decodeInterPfx6LSA(l.body())
				if p, is := o.familyPfx(p); ok && is && !o.pe.looped(pfx6DN(l.body()), 0) {
					consider6(tbl, p, &route6{kind: r6Inter, cost: v.dist + m, area: a.id, nhs: v.nhs, lfa: endAt(v, m)})
				}
			} else if m, rid, ok := decodeInterRtr6LSA(l.body()); ok && rid != o.rid {
				r := &route6{kind: r6Inter, cost: v.dist + m, area: a.id, nhs: v.nhs, lfa: endAt(v, m), asbr: true}
				offerRtr(rid, r)
			}
		}
	}
	for _, l := range o.view() {
		if l.Type != lsa6External || l.Adv == o.rid || l.Age() == ospf6MaxLSAAge {
			continue
		}
		ar := rtrs[l.Adv]
		if ar == nil || len(ar.nhs) == 0 {
			continue
		}
		e, ok := o.decodeExt(l.body()) // ospf6_interop.go
		if !ok || e.Metric == 0xffffff || o.pe.looped(e.DN, 0) {
			continue
		}
		r := &route6{kind: r6Ext1, cost: ar.cost + e.Metric, area: ar.area, nhs: ar.nhs, tag: e.Tag, lfa: ar.lfa}
		if e.E2 {
			r.kind, r.cost, r.e2 = r6Ext2, ar.cost, e.Metric
		}
		if o.viaForwarding(tbl, r, e, nil) {
			if !e.E2 {
				r.lfa = r.lfa.shift(e.Metric)
			}
			consider6(tbl, e.Prefix, r)
		}
	}
	for _, a := range areas {
		if !a.nssa || a.tree == nil {
			continue
		}
		for _, l := range o.view() {
			if l.Type != lsa6NSSA || l.Scope != a.id || l.Adv == o.rid || l.Age() == ospf6MaxLSAAge {
				continue
			}
			v := a.tree.v[vkey6{rid: l.Adv}]
			if v == nil || !v.done || len(v.nhs) == 0 {
				continue
			}
			e, ok := o.decodeExt(l.body())
			if !ok || e.Metric == 0xffffff || o.pe.looped(e.DN, 0) {
				continue
			}
			r := &route6{kind: r6Ext1, cost: v.dist + e.Metric, area: a.id, nhs: v.nhs, tag: e.Tag, t7: true, lfa: endAt(v, 0)}
			if e.E2 {
				r.kind, r.cost, r.e2 = r6Ext2, v.dist, e.Metric
			}
			if o.viaForwarding(tbl, r, e, a) {
				if !e.E2 {
					r.lfa = r.lfa.shift(e.Metric)
				}
				consider6(tbl, e.Prefix, r)
			}
		}
	}
	o.srv6Routes(tbl, rtrs) // srv6_ospf6.go
	o.table, o.asbrs = tbl, rtrs
	o.flexUpdate() // flexalgo_ospf6.go
	routes := map[netip.Prefix]*Route{}
	attached, via := map[netip.Prefix]*Route{}, map[netip.Prefix]bool{} // ospf_sham.go
	for p, r := range tbl {
		info := o.pe.info(o.rid, r.vpnType(), r.area, r.kind == r6Ext2)
		if r.direct || len(r.nhs) == 0 {
			if r.direct && info != nil {
				attached[p] = &Route{Prefix: p, Proto: "ospf6", Metric: r.cost, ospf: info}
			}
			continue
		}
		if viaSham6(r.nhs) {
			via[p] = true
			continue
		}
		var ps []PathNH
		onlink := false
		for _, n := range r.nhs {
			if n.addr.IsValid() && n.ifc != nil {
				ps = append(ps, PathNH{Addr: n.addr, Ifindex: n.ifc.ifc.Index})
				onlink = onlink || o.onlink(n.ifc, n.addr)
			}
		}
		if len(ps) == 0 {
			continue
		}
		sortPaths(ps)
		ps = ps[:min(len(ps), o.cfg.maxPaths())] // maximum-paths (ospf_ifopts.go)
		metric := r.cost
		if r.kind == r6Ext2 {
			metric = r.e2
		}
		routes[p] = &Route{Prefix: p, NextHop: ps[0].Addr, Ifindex: ps[0].Ifindex, Alt: ps[1:], Onlink: onlink, Proto: "ospf6", Distance: o.cfg.routeDistance(r.kind == r6Intra, r.kind == r6Inter), Metric: metric, Tag: r.tag,
			ospf: info}
	}
	o.srs.flex.locRoutes(tbl, routes)                  // flexalgo_ospf6.go
	o.discardRoutes(tbl, routes)                       // ospf6_opts.go
	o.cfg.distributeIn(routes, o.qol.pol, o.ifaceName) // ospf_redistopts.go
	o.fastReroute(tbl, routes)                         // igp_lfa_proto.go
	o.hold.keep(o.cfg.FastReroute.hold(), o.mrib.failures(), o.routes, routes, func(p netip.Prefix, _ *Route) uint32 {
		if t := tbl[p]; t != nil {
			return t.cost
		}
		return ^uint32(0)
	}, time.Now()) // igp_microloop.go
	o.routes = routes
	moved := !maps.Equal(via, o.sham.via)
	o.sham.via = via // before the RIB moves (ospf_area.go)
	o.srPublish()    // before the RIB asks for labels (sr_ospf6.go)
	o.mrib.SetAttachedFamily("ospf6", o.v4, attached)
	o.mrib.ReplaceFamily("ospf6", o.v4, routes)
	if moved {
		o.updateRedist()
	}
	o.originateSummaries(areas, tbl, rtrs)
	o.translateNSSA(areas)
	o.refreshVLinks() // ospf6_vlink.go
}

// isTranslator reports whether this router translates the type 7 LSAs of NSSA a into
// AS-external LSAs: it is an ABR, and no other reachable ABR of the area has a higher
// router ID or says that it always translates (the Nt bit; RFC 3101 section 3.1).
func (o *OSPF6) isTranslator(a *ospf6Area) bool {
	if !a.nssa || len(a.ifaces) == 0 || !o.isABR() {
		return false
	}
	if a.tree == nil {
		return false // SPF has not run yet
	}
	if a.opt.Translate != "" { // area ID nssa translate type7 always|never
		return a.opt.Translate == "always"
	}
	for rid, r := range a.tree.rtrs {
		if v := a.tree.v[vkey6{rid: rid}]; rid == o.rid || v == nil || !v.done {
			continue
		}
		if r.flags&0x01 != 0 && (rid > o.rid || r.flags&0x10 != 0) {
			return false
		}
	}
	return true
}

// translateNSSA turns the P-bit type 7 LSAs of the NSSAs this router translates for into
// AS-external LSAs, and withdraws the ones whose source is gone.
func (o *OSPF6) translateNSSA(areas []*ospf6Area) {
	want := map[lsa6Key][]byte{}
	src := map[netip.Prefix]xlat6{}
	for _, a := range areas {
		if !o.isTranslator(a) || a.tree == nil {
			continue
		}
		for _, l := range o.view() {
			if l.Type != lsa6NSSA || l.Scope != a.id || l.Adv == o.rid || l.Age() == ospf6MaxLSAAge || !nssa6Propagate(l.body()) {
				continue
			}
			if v := a.tree.v[vkey6{rid: l.Adv}]; v == nil || !v.done {
				continue
			}
			e, ok := o.decodeExt(l.body())
			p := e.Prefix
			if !ok || p.Bits() == 0 || e.Metric == 0xffffff || o.pe.looped(e.DN, 0) {
				continue
			}
			if _, mine := o.redist[p]; mine {
				continue
			}
			if s, dup := src[p]; dup && s.adv < l.Adv {
				continue // two sources: the lower router id wins, deterministically
			}
			src[p] = xlat6{e, l.Adv, a}
		}
	}
	for p, e := range o.summariseXlat(src) { // ospf6_opts.go
		want[lsa6Key{lsa6External, o.idFor(lsa6External, p), o.rid, 0}] = tagExternal6(markDN6(encodeExternal6LSA(p, e.Metric, e.E2, e.Fwd), e.DN), e.Tag)
	}
	for k, body := range want {
		if !o.originate(k, body) {
			o.thr.summariesLimited(time.Now())
		}
	}
	for k := range o.xlat {
		if _, ok := want[k]; !ok {
			o.flush(k)
		}
	}
	o.xlat = map[lsa6Key]bool{}
	for k := range want {
		o.xlat[k] = true
	}
	if asbr := len(want) > 0; asbr != o.xlatASBR {
		o.xlatASBR, o.dirty = asbr, true // the router LSA must now say ASBR
	}
}

// originateSummaries makes the ABR's inter-area-prefix and inter-area-router LSAs.
func (o *OSPF6) originateSummaries(areas []*ospf6Area, tbl map[netip.Prefix]*route6, rtrs map[uint32]*route6) {
	want := map[lsa6Key][]byte{}
	o.thr.sumDue = time.Time{}
	if o.isABR() {
		// range aggregation per source area
		agg := map[uint32]map[netip.Prefix]uint32{}
		covered := map[netip.Prefix]bool{}
		for p, r := range tbl {
			if r.kind != r6Intra {
				continue
			}
			ra := o.areas[r.area]
			if ra == nil {
				continue
			}
			for _, rg := range ra.ranges {
				if rg.pfx.Bits() <= p.Bits() && rg.pfx.Contains(p.Addr()) {
					covered[p] = true
					if agg[r.area] == nil {
						agg[r.area] = map[netip.Prefix]uint32{}
					}
					if r.cost > agg[r.area][rg.pfx] || agg[r.area][rg.pfx] == 0 {
						agg[r.area][rg.pfx] = r.cost
					}
					break
				}
			}
		}
		for _, t := range areas {
			if len(t.ifaces) == 0 {
				continue
			}
			put := func(p netip.Prefix, cost uint32) {
				if cost > 0xffffff {
					cost = 0xffffff
				}
				want[lsa6Key{lsa6InterPfx, o.idFor(lsa6InterPfx, p), o.rid, t.id}] = markDN6(encodeInterPfx6LSA(cost, p), o.pe.on)
			}
			if t.stub || (t.nssa && t.noSummary) {
				def := t.defCost
				if def == 0 {
					def = 1
				}
				put(o.defaultPfx(), def)
			}
			for p, r := range tbl {
				if r.area == t.id || r.leadsInto(t.id) || covered[p] || o.srv6Announces(p) || ((t.stub || t.nssa) && t.noSummary) {
					continue
				}
				if (r.kind == r6Intra || (r.kind == r6Inter && r.area == 0 && t.id != 0)) && o.summaryAllowed(p, o.areas[r.area], t) {
					put(p, r.cost)
				}
			}
			for sa, m := range agg {
				if sa == t.id || ((t.stub || t.nssa) && t.noSummary) {
					continue
				}
				for _, rg := range o.areas[sa].ranges {
					if c, ok := m[rg.pfx]; ok && !rg.noAdv && o.summaryAllowed(rg.pfx, o.areas[sa], t) {
						if rg.cost > 0 {
							c = rg.cost
						}
						put(rg.pfx, c)
					}
				}
			}
			o.peSummaries(t, tbl, want, put) // ospf6_pe.go
			for rid, r := range rtrs {
				if r.asbr && r.area != t.id && rid != o.rid && (r.kind == r6Intra || r.area == 0) && !t.stub && !t.nssa {
					want[lsa6Key{lsa6InterRtr, rid, o.rid, t.id}] = encodeInterRtr6LSA(o.options(), min(r.cost, 0xffffff), rid)
				}
			}
		}
	}
	for k, body := range want {
		if !o.originate(k, body) {
			o.thr.summariesLimited(time.Now())
		}
	}
	for k, l := range o.view() {
		if k.Adv != o.rid || (k.Type != lsa6InterPfx && k.Type != lsa6InterRtr) || l.Age() == ospf6MaxLSAAge {
			continue
		}
		if _, ok := want[k]; !ok {
			o.flush(k)
		}
	}
}

// ---------------------------------------------------------------- status

type OSPF6LSAStatus struct {
	Type     string `json:"type"`
	Code     uint16 `json:"code"`
	ID       string `json:"id"`
	Adv      string `json:"adv_router"`
	Age      uint16 `json:"age"`
	Seq      string `json:"seq"`
	Checksum string `json:"checksum"`
	Self     bool   `json:"self"`
	Scope    string `json:"scope,omitempty"`
	OSPF6LSABody
	Text []string `json:"contents,omitempty"` // with contents=1 (cli_ospf6opts.go)
}

// OSPF6IfaceStatus and OSPF6NeighborStatus add what only OSPFv3 has.
type OSPF6IfaceStatus struct {
	OSPFIfaceStatus
	ID             uint32 `json:"interface_id"`
	Instance       int    `json:"instance"`
	Priority       uint8  `json:"router_priority"`
	Hello          int    `json:"hello_seconds"`
	Dead           int    `json:"dead_seconds"`
	Retransmit     int    `json:"retransmit_seconds"`
	TransmitDelay  int    `json:"transmit_delay_seconds"`
	Suppressed     bool   `json:"prefix_suppression,omitempty"`
	DatabaseFilter bool   `json:"database_filter,omitempty"`
}

type OSPF6NeighborStatus struct {
	OSPFNeighborStatus
	IfaceID uint32 `json:"interface_id"`
	NextHop string `json:"next_hop,omitempty"` // of routes through it
}

type OSPF6Status struct {
	RouterID      string                `json:"router_id"`
	Area          string                `json:"area"`
	Instance      int                   `json:"instance"`
	Family        string                `json:"address_family"`    // ipv6 or ipv4 (ospf6_af.go)
	Process       int                   `json:"process,omitempty"` // process ID, 0: 1
	ABR           bool                  `json:"abr,omitempty"`
	ASBR          bool                  `json:"asbr,omitempty"`
	Interfaces    []OSPF6IfaceStatus    `json:"interfaces"`
	Neighbors     []OSPF6NeighborStatus `json:"neighbors"`
	LSDB          []OSPF6LSAStatus      `json:"lsdb"`
	Areas         []OSPFAreaStatus      `json:"areas,omitempty"`
	Routes        []Route               `json:"routes"`
	BorderRouters []OSPFBorderRouter    `json:"border_routers,omitempty"` // cli_ospf6opts.go
	Summaries     []OSPFSummaryStatus   `json:"summaries,omitempty"`
	// protocols area: default-information originate is in effect
	DefaultOriginate bool              `json:"default_originate,omitempty"`
	SPF              *OSPFSPFStatus    `json:"spf,omitempty"`              // ospf_throttle.go
	PE               *OSPFPEStatus     `json:"pe_ce,omitempty"`            // ospf6_pe.go
	MaxMetric        bool              `json:"max_metric,omitempty"`       // ospf6_maxmetric.go
	GR               *IGPGRStatus      `json:"graceful_restart,omitempty"` // ospf6_gr.go
	ShamLinks        []OSPFShamStatus  `json:"sham_links,omitempty"`       // ospf6_sham.go
	ShamRoutes       *OSPFShamRoutes   `json:"sham_routes,omitempty"`
	VirtualLinks     []OSPFVLinkStatus `json:"virtual_links,omitempty"` // ospf6_vlink.go
}

func lsa6TypeName(t uint16) string {
	switch t {
	case lsa6Router:
		return "Router"
	case lsa6Network:
		return "Network"
	case lsa6InterPfx:
		return "Inter-Area-Prefix"
	case lsa6InterRtr:
		return "Inter-Area-Router"
	case lsa6External:
		return "AS-External"
	case lsa6NSSA:
		return "NSSA"
	case lsa6Link:
		return "Link"
	case lsa6IntraPfx:
		return "Intra-Area-Prefix"
	case lsa6RI, lsa6RIAS:
		return "Router-Information"
	case lsa6Locator, lsa6LocatorAS:
		return "SRv6-Locator"
	}
	if lsa6Extended(t) {
		return "E-" + lsa6TypeName(lsa6BaseType(t))
	}
	return fmt.Sprintf("0x%04x", t)
}

func (o *OSPF6) Status() OSPF6Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := OSPF6Status{RouterID: u32ToAddr(o.rid).String(), Area: u32ToAddr(o.area).String(), Instance: o.instance(), Family: o.familyName(), Process: o.cfg.Process, SPF: o.thr.status(&o.cfg.IGPOptions), MaxMetric: o.mm.on,
		ABR: o.isABR(), ASBR: len(o.redist) > 0, DefaultOriginate: o.qol.defOrig, GR: o.grStatus(), PE: o.pe.status(o.vrf, false)}
	o.shamStatus(&st)
	o.vlinkStatus(&st)
	for _, i := range o.ifaces {
		t := i.netTypeName() // ospf6_ifopts.go
		if i.sham != nil {
			t = "sham-link"
		} else if i.virt != nil {
			t = "virtual-link"
		}
		addr := ""
		if i.ifc.LL.IsValid() {
			addr = i.ifc.LL.String()
		}
		is := OSPF6IfaceStatus{OSPFIfaceStatus: OSPFIfaceStatus{Name: i.ifc.Name, Address: addr, State: i.state, Type: t, Cost: i.cost, Nbrs: len(i.nbrs), Area: u32ToAddr(i.area).String()}, Instance: int(i.inst), ID: i.id, Priority: i.prio,
			Hello: int(o.helloFor(i) / time.Second), Dead: int(o.deadFor(i) / time.Second),
			Retransmit: int(i.rxmt() / time.Second), TransmitDelay: i.txDelay(), Suppressed: o.suppressed(i), DatabaseFilter: i.cfg.DatabaseFilter}
		if i.dr != 0 {
			is.DR = u32ToAddr(i.dr).String()
		}
		if i.bdr != 0 {
			is.BDR = u32ToAddr(i.bdr).String()
		}
		st.Interfaces = append(st.Interfaces, is)
		for _, n := range i.nbrs {
			role := "DROther"
			if n.rid == i.dr {
				role = "DR"
			} else if n.rid == i.bdr {
				role = "Backup"
			}
			if i.noDR() {
				role = "-"
			}
			st.Neighbors = append(st.Neighbors, OSPF6NeighborStatus{IfaceID: n.ifID, NextHop: o.nextHopOf(n).String(), OSPFNeighborStatus: OSPFNeighborStatus{RouterID: u32ToAddr(n.rid).String(), Address: n.addr.String(),
				Interface: i.ifc.Name, Priority: n.prio, State: nbrStateNames[n.state], Role: role, Helper: n.helper,
				DeadIn: (o.deadFor(i) - time.Since(n.last)).Round(time.Second).String(), Rxmt: len(n.rxmt), Req: len(n.lsReq)}})
		}
	}
	st.Interfaces = append(st.Interfaces, o.downIfaces()...) // igp_linkdown.go
	for _, l := range o.lsdb {
		sc := lsa6ScopeText(l)
		st.LSDB = append(st.LSDB, OSPF6LSAStatus{Type: lsa6TypeName(l.Type), Code: l.Type, ID: fmt.Sprint(l.ID), Adv: u32ToAddr(l.Adv).String(),
			Age: l.Age(), Seq: fmt.Sprintf("%08x", uint32(l.Seq)), Checksum: fmt.Sprintf("%04x", l.Checksum), Self: l.Adv == o.rid, Scope: sc, OSPF6LSABody: o.lsaBody(l)})
	}
	sort.Slice(st.LSDB, func(a, b int) bool {
		x, y := st.LSDB[a], st.LSDB[b]
		if x.Code != y.Code {
			return x.Code < y.Code
		}
		if x.Scope != y.Scope {
			return x.Scope < y.Scope
		}
		if x.Adv != y.Adv {
			return x.Adv < y.Adv
		}
		return x.ID < y.ID
	})
	for _, a := range o.areaList() {
		if len(a.ifaces) > 0 {
			st.Areas = append(st.Areas, OSPFAreaStatus{ID: u32ToAddr(a.id).String(), Type: "normal", Interfaces: len(a.ifaces), Ranges: len(a.ranges)})
		}
	}
	o.moreStatus(&st) // cli_ospf6opts.go
	for _, r := range o.routes {
		st.Routes = append(st.Routes, *r)
	}
	sort.Slice(st.Routes, func(a, b int) bool { return st.Routes[a].Prefix.String() < st.Routes[b].Prefix.String() })
	return st
}
