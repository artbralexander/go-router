package main

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
)

// Segment routing in OSPFv3 (RFC 8666), for both address families. The SIDs are sub-TLVs
// of the extended LSAs (ospf6_ext.go): srSubs answers what belongs to an item of one of
// our LSAs, and srOriginate sends the extended LSAs of the sparse mode, the router
// information LSA and the mapping server's entries. The rest is as in sr_ospf.go.

// ospf6SR is the segment routing state of an OSPFv3 instance; its lock is OSPF6.mu.
type ospf6SR struct {
	dirty bool       // our SIDs may have to change
	adjs  []srOwnAdj // as last published
	read  *ospf6SRRead
	locs  map[netip.Prefix]bool // SRv6 locators of others that this router routes to
	fresh *ospf6SRRead          // read by the running SPF for flex, not used by srPublish yet
	flex  *ospf6Flex            // flexalgo_ospf6.go; nil: no flexible algorithms
}

// ospf6SRRead is what the extended LSAs of the others say.
type ospf6SRRead struct {
	info  map[uint32]*ospfSRInfo
	pfx   map[netip.Prefix][]ospf6SRAdvert
	links map[uint32][]ext6Link
	maps  map[ospfSRScope][]srMapping

	// flexalgo_ospf6.go: definitions, who takes part in what, SIDs and metrics
	defs      map[ospfSRScope][]flexDef
	algos     map[ospfSRScope][]uint8
	flex      map[ospfSRKey]*ospfExtPrefix
	propagate map[ospfSRKey]bool // the P-bit
	asbrs     map[ospf6ASBR]map[uint8]uint32
}

type ospf6SRAdvert struct {
	ospfSRScope
	t      uint16 // of the LSA
	metric uint32
	sid    srPrefixSID
}

// ext6Link is a Router-Link TLV with its adjacency SIDs.
type ext6Link struct {
	router6Link
	SIDs []srAdjSID
	SRv6 []isisSID  // srv6_ospf6.go
	ASLA []flexASLA // flexalgo_ospf6.go
	area uint32
}

const lsa6RangeID = 1 << 31 // link state IDs from here on: the mapping server's LSAs

func (o *OSPF6) srOn() *srParams {
	if o.cfg == nil || !o.cfg.SR.on() {
		return nil
	}
	return o.sr.current()
}

// srSays reports whether this router says anything about segment routing.
func (o *OSPF6) srSays() bool {
	return o.srOn() != nil || len(o.srv6Locators()) > 0 || o.flexOn() != nil
}

// srLSA reports whether srOriginate looks after our LSA with key k.
func (o *OSPF6) srLSA(k lsa6Key) bool {
	if !o.srSays() {
		return false
	}
	return k.Type == lsa6RI || k.Type == lsa6Locator || k.Type == lsa6LocatorAS || lsa6Extended(k.Type) && (!o.cfg.ExtendedOnly || k.Type == lsa6EIntraPfx && k.ID >= lsa6RangeID)
}

// ---------------------------------------------------------------- codec

func ospf6PrefixSID(s srPrefixSID) []byte {
	v := parsedTLV(ospfPrefixSID(s))
	v[1], v[3] = v[3], 0 // the algorithm comes right after the flags here
	return appendOTLV(nil, e6SubPrefixSID, v)
}

func parsedTLV(b []byte) []byte { return b[4 : 4+int(binary.BigEndian.Uint16(b[2:]))] }

func decodeOSPF6PrefixSID(v []byte) (srPrefixSID, bool) {
	if len(v) < 7 {
		return srPrefixSID{}, false
	}
	w := append([]byte{v[0], 0, 0, v[1]}, v[4:]...)
	return decodeOSPFPrefixSID(w)
}

func ospf6AdjSID(a srAdjSID) []byte {
	t, v := uint16(e6SubAdjSID), []byte{0x60, a.Weight, 0, 0} // V and L: a label of this router
	if a.LAN {
		t, v = e6SubLANAdjSID, binary.BigEndian.AppendUint32(v, a.NbrRID)
	}
	return appendOTLV(nil, t, append(v, srLabel3(a.Label)...))
}

func decodeOSPF6AdjSID(t uint16, v []byte) (srAdjSID, bool) {
	n := 4
	if t == e6SubLANAdjSID {
		n = 8
	}
	if t != e6SubAdjSID && t != e6SubLANAdjSID || len(v) != n+3 || v[0]&0x60 != 0x60 {
		return srAdjSID{}, false
	}
	a := srAdjSID{LAN: n == 8, Backup: v[0]&0x80 != 0, Weight: v[1], Label: srGet3(v[n:]) & mplsLabelMax}
	if a.LAN {
		a.NbrRID = binary.BigEndian.Uint32(v[4:])
	}
	return a, true
}

// ospf6Range is the Extended Prefix Range TLV of a mapping server's entry.
func ospf6Range(m srMapping) []byte {
	af := byte(1)
	if m.Prefix.Addr().Is4() {
		af = 0
	}
	v := []byte{byte(m.Prefix.Bits()), af}
	v = binary.BigEndian.AppendUint16(v, uint16(m.Range))
	v = append(v, 0, 0, 0, 0)
	a := m.Prefix.Addr().AsSlice()
	if af == 1 {
		a = a[:(m.Prefix.Bits()+31)/32*4]
	}
	v = append(append(v, a...), ospf6PrefixSID(srPrefixSID{Index: m.Index, Mapped: true})...)
	return appendOTLV(nil, e6PrefixRange, v)
}

func decodeOSPF6Range(v []byte) (m srMapping, ok bool) {
	defer recoverInput("ospfv3 prefix range", nil)
	if len(v) < 8 {
		return m, false
	}
	bits, size := int(v[0]), 4
	var a netip.Addr
	switch v[1] {
	case 0:
		if bits > 32 || len(v) < 12 {
			return m, false
		}
		a = netip.AddrFrom4([4]byte(v[8:12]))
	case 1:
		size = (bits + 31) / 32 * 4
		if bits > 128 || len(v) < 8+size {
			return m, false
		}
		var b [16]byte
		copy(b[:], v[8:8+size])
		a = netip.AddrFrom16(b)
	default:
		return m, false
	}
	m.Prefix, m.Range = netip.PrefixFrom(a, bits).Masked(), uint32(binary.BigEndian.Uint16(v[2:]))
	subs, valid := parseOTLVs(v[8+size:])
	if !valid || m.Range == 0 {
		return m, false
	}
	for _, s := range subs {
		if s.t == e6SubPrefixSID {
			if sid, is := decodeOSPF6PrefixSID(s.v); is && sid.Algo == 0 && !sid.Absolute {
				m.Index = sid.Index
				return m, true
			}
		}
	}
	return m, false
}

// ---------------------------------------------------------------- origination

// srOwn returns the prefixes of our interfaces and the SIDs configured for them.
func (o *OSPF6) srOwn(ps *srParams) map[netip.Prefix]ospfOwnSID {
	out := map[netip.Prefix]ospfOwnSID{}
	for _, i := range o.ifaces {
		if i.virtual() {
			continue
		}
		for _, a := range i.ifc.Addr6 {
			if a.Addr().IsLinkLocalUnicast() {
				continue
			}
			p := a.Masked()
			if i.ifc.Loop || i.p2mp && !i.passive {
				p = netip.PrefixFrom(a.Addr(), a.Addr().BitLen())
			}
			if _, dup := out[p]; !dup {
				sid, ok := srOwnSID(ps, p, !i.cfg.NoNodeSID)
				out[p] = ospfOwnSID{i.area, p, sid, ok}
			}
		}
	}
	return out
}

// srSubs returns what gives the items of our LSA with key k (of RFC 5340) their SIDs.
func (o *OSPF6) srSubs(k lsa6Key, body []byte) e6Subs {
	ps := o.srOn()
	if k.Type == lsa6Router {
		return e6Subs{link: func(l router6Link) (out []byte) {
			if ps != nil {
				out = o.srLinkSIDs(k.Scope, l)
			}
			out = append(out, o.srv6LinkSIDs(k.Scope, l)...)
			return append(out, o.flexLinkAttrs(k.Scope, l)...)
		}}
	}
	if k.Type == lsa6InterRtr {
		return e6Subs{rtr: o.flexASBRSubs(k.Scope)}
	}
	flex := o.flexPrefixSubs(ps, k, body) // flexalgo_ospf6.go
	if ps == nil && flex == nil {
		return e6Subs{}
	}
	var own map[netip.Prefix]ospfOwnSID
	if ps != nil {
		own = o.srOwn(ps)
	}
	// a border router passes on the SIDs of the prefixes it summarises; the penultimate
	// router must not pop them unless the prefix is its own (RFC 8666 section 6)
	passOn := func(p netip.Prefix) (srPrefixSID, bool) {
		if x, ok := own[p]; ok {
			return x.sid, x.ok
		}
		r := o.table[p]
		if r == nil {
			return srPrefixSID{}, false
		}
		a, ok := bestAdvert(o.srAdverts(p, r))
		if !ok {
			return srPrefixSID{}, false
		}
		sid := a.srPrefixSID
		sid.NoPHP, sid.ExplNull = true, false
		return sid, true
	}
	pick := func(p netip.Prefix) (srPrefixSID, bool) {
		if ps == nil {
			return srPrefixSID{}, false
		}
		switch k.Type {
		case lsa6IntraPfx:
			return own[p].sid, own[p].ok
		case lsa6InterPfx:
			return passOn(p)
		case lsa6External, lsa6NSSA:
			if c, mine := o.redist[p]; mine {
				if c.Proto == "connected" {
					return srOwnSID(ps, p, true)
				}
			} else if o.xlat[k] {
				return passOn(p)
			}
		}
		return srPrefixSID{}, false
	}
	return e6Subs{pfx: func(p netip.Prefix) (uint8, []byte) {
		var opts uint8
		var subs []byte
		sid, ok := pick(p)
		if ok {
			subs = ospf6PrefixSID(sid)
		}
		if flex != nil {
			more, node := flex(p)
			subs, sid.Node = append(subs, more...), sid.Node || node
		}
		if len(subs) == 0 {
			return 0, nil
		}
		if sid.Node && p.IsSingleIP() {
			opts |= ospf6PfxN
		}
		if _, mine := own[p]; mine && p.IsSingleIP() {
			opts |= ospf6PfxLA
		}
		return opts, subs
	}}
}

// srNbrs calls f for every neighbor that gets an adjacency SID, as OSPFv2's.
func (o *OSPF6) srNbrs(f func(i *ospf6Iface, n *ospf6Nbr)) {
	for _, i := range o.ifaces {
		if i.passive || i.virtual() {
			continue
		}
		for _, rid := range slices.Sorted(maps.Keys(i.nbrs)) {
			if n := i.nbrs[rid]; n.full() || !i.noDR() && n.state >= nbrTwoWay {
				f(i, n)
			}
		}
	}
}

func (o *OSPF6) srAdjKey(i *ospf6Iface, n *ospf6Nbr) srAdjKey {
	return srAdjKey{o.name(), i.ifc.Index, u32ToAddr(n.rid).String(), !o.v4}
}

// srLinkSIDs are the adjacency SIDs of a link in our router LSA.
func (o *OSPF6) srLinkSIDs(area uint32, l router6Link) (out []byte) {
	if l.Type != link6P2P && l.Type != link6Transit {
		return nil
	}
	o.srNbrs(func(i *ospf6Iface, n *ospf6Nbr) {
		if i.area != area || i.id != l.IfaceID || l.Type == link6P2P && n.rid != l.NbrRouterID {
			return
		}
		if label, ok := o.sr.adjLabel(o.srAdjKey(i, n)); ok {
			out = append(out, ospf6AdjSID(srAdjSID{Label: label, NbrRID: n.rid, LAN: n.rid != l.NbrRouterID})...)
		}
	})
	return out
}

// srOriginate brings the LSAs with our SIDs up to date, for both data planes.
func (o *OSPF6) srOriginate() {
	if !o.srSays() {
		return // originateAll flushes them
	}
	ps, flex := o.srOn(), o.srs.flex
	want := map[lsa6Key][]byte{}
	info := ospfSRInfo{}
	if ps != nil {
		info.SRGB = []SRBlock{ps.Global}
		if ps.HasLocal {
			info.SRLB = []SRBlock{ps.Local}
		}
	}
	if o.flexOn() != nil {
		info.Defs = o.cfg.definitions()
	}
	o.srv6LSAs(want) // srv6_ospf6.go
	var mapping []srMapping
	if ps != nil && o.cfg.SR.AdvertiseMap {
		for _, m := range ps.Mapping {
			if m.Prefix.Addr().Is4() == o.v4 {
				mapping = append(mapping, m)
			}
		}
	}
	if len(mapping) > 0 {
		pref := uint8(srDefaultPreference)
		info.Pref = &pref
	}
	for id, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		info.Algos = append([]uint8{0}, flex.area(id).active()...)
		if info.SRv6, info.MSD = len(o.srv6Announced(id)) > 0, nil; info.SRv6 {
			info.MSD = map[uint8]int{msdSRv6MaxSL: srv6MSD, msdSRv6MaxEndD: srv6MSD}
		}
		want[lsa6Key{lsa6RI, 0, o.rid, id}] = encodeOSPFRI(info)
		for n, m := range mapping {
			b := binary.BigEndian.AppendUint16([]byte{0, 0}, lsa6ERouter)
			b = binary.BigEndian.AppendUint32(append(b, 0, 0, 0, 0), o.rid)
			want[lsa6Key{lsa6EIntraPfx, lsa6RangeID + uint32(n), o.rid, id}] = append(b, ospf6Range(m)...)
		}
	}
	again := false
	for k, body := range maps.Clone(o.bases) {
		if o.cfg.ExtendedOnly {
			again = !o.originate(k, body) || again // changed only if a SID did
		} else if b, ok := extendLSA6(k.Type, body, o.v4, true, o.srSubs(k, body)); ok {
			k.Type = lsa6ExtType(k.Type)
			want[k] = b
		}
	}
	for k, body := range want {
		again = !o.originateWire(k, body) || again // rate limited: at the next tick
	}
	for k, l := range o.lsdb {
		if k.Adv == o.rid && l.Age() < ospf6MaxLSAAge && want[k] == nil && o.srLSA(k) {
			o.flushWire(k)
		}
	}
	o.srs.dirty = again
}

// srPending runs after origination and SPF: our SIDs depend on both.
func (o *OSPF6) srPending() {
	o.srv6Adjacencies() // srv6_ospf6.go
	if !o.srs.dirty {
		return
	}
	o.srs.dirty = false
	o.srOriginate()
	if o.srOn() == nil {
		return
	}
	if adjs, _ := o.srAdjs(); !slices.Equal(adjs, o.srs.adjs) && o.table != nil {
		dirty := o.srs.dirty
		o.srPublish() // a neighbor on a LAN that SPF does not see
		o.srs.dirty = dirty
	}
}

func (o *OSPF6) srAdjs() ([]srOwnAdj, map[srAdjKey]bool) {
	var out []srOwnAdj
	keys := map[srAdjKey]bool{}
	o.srNbrs(func(i *ospf6Iface, n *ospf6Nbr) {
		k := o.srAdjKey(i, n)
		if l, ok := o.sr.adjLabel(k); ok && !keys[k] {
			keys[k] = true
			out = append(out, srOwnAdj{Label: l, Node: k.Nbr, NextHop: o.nextHopOf(n), Ifindex: i.ifc.Index, Iface: i.ifc.Name})
		}
	})
	return out, keys
}

// ---------------------------------------------------------------- reading the LSDB

// srReadLSDB collects the SIDs of the others. In sparse mode the prefixes of an extended
// LSA are only read for their SIDs: whether they can be reached is said by the others.
func (o *OSPF6) srReadLSDB() *ospf6SRRead {
	rd := &ospf6SRRead{info: map[uint32]*ospfSRInfo{}, pfx: map[netip.Prefix][]ospf6SRAdvert{}, links: map[uint32][]ext6Link{},
		maps: map[ospfSRScope][]srMapping{}, defs: map[ospfSRScope][]flexDef{}, algos: map[ospfSRScope][]uint8{},
		flex: map[ospfSRKey]*ospfExtPrefix{}, propagate: map[ospfSRKey]bool{}, asbrs: map[ospf6ASBR]map[uint8]uint32{}}
	var keys []lsa6Key
	for k, l := range o.lsdb {
		if k.Adv != o.rid && l.Age() < ospf6MaxLSAAge && (k.Type == lsa6RI || k.Type == lsa6RIAS || lsa6Extended(k.Type)) {
			keys = append(keys, k)
		}
	}
	// of several LSAs for one thing the one with the lowest ID counts
	slices.SortFunc(keys, func(a, b lsa6Key) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Adv, b.Adv), cmp.Compare(a.ID, b.ID))
	})
	for _, k := range keys {
		sc := ospfSRScope{area: k.Scope, as: k.Type == lsa6EExternal || k.Type == lsa6RIAS, adv: k.Adv}
		b := o.lsdb[k].body()
		if k.Type == lsa6RI || k.Type == lsa6RIAS {
			i, err := decodeOSPFRI(b)
			if err != nil {
				continue
			}
			for _, d := range i.Defs { // the first one counts (RFC 9350 section 5.2)
				if !slices.ContainsFunc(rd.defs[sc], func(x flexDef) bool { return x.Algo == d.Algo }) {
					rd.defs[sc] = append(rd.defs[sc], d)
				}
			}
			if k.Type == lsa6RIAS { // the rest is for an area (RFC 8665 section 3)
				continue
			}
			if rd.algos[sc] == nil {
				rd.algos[sc] = i.Algos
			}
			if (i.Algos != nil || i.SRGB != nil) && rd.info[k.Adv] == nil {
				rd.info[k.Adv] = &i
			}
			continue
		}
		_, tlvs, ok := e6Body(k.Type, b)
		if !ok {
			continue
		}
		for _, t := range tlvs {
			switch {
			case k.Type == lsa6ERouter && t.t == e6RouterLink:
				if l, ok := decodeE6Link(t.v); ok {
					l.area = k.Scope
					rd.links[k.Adv] = append(rd.links[k.Adv], l)
				}
			case k.Type == lsa6EInterRtr && t.t == e6InterRtr:
				if rid, ms, ok := decodeE6ASBR(t.v); ok && rd.asbrs[ospf6ASBR{k.Scope, k.Adv, rid}] == nil {
					rd.asbrs[ospf6ASBR{k.Scope, k.Adv, rid}] = ms
				}
			case t.t == e6PrefixRange && k.Type != lsa6ERouter:
				if m, ok := decodeOSPF6Range(t.v); ok && m.Prefix.Addr().Is4() == o.v4 {
					rd.maps[sc] = append(rd.maps[sc], m)
				}
			case k.Type == lsa6EIntraPfx && t.t == e6IntraPfx, k.Type == lsa6EInterPfx && t.t == e6InterPfx,
				(k.Type == lsa6EExternal || k.Type == lsa6ENSSA) && t.t == e6External:
				e, ok := parseE6Prefix(t.v)
				p, fam := o.familyPfx(e.Prefix)
				if !ok || !fam {
					continue
				}
				rd.flexRead(sc, k.Type, p, &e)
				var sids []srPrefixSID
				for _, s := range e.Subs {
					if s.t == e6SubPrefixSID {
						if sid, ok := decodeOSPF6PrefixSID(s.v); ok && sid.Algo == 0 {
							sid.Node = e.Opts&ospf6PfxN != 0 && p.IsSingleIP()
							sids = append(sids, sid)
						}
					}
				}
				// several SIDs of one algorithm in one advertisement: none counts
				if len(sids) == 1 && !sids[0].Absolute && !slices.ContainsFunc(rd.pfx[p], func(x ospf6SRAdvert) bool { return x.ospfSRScope == sc && x.t == k.Type }) {
					rd.pfx[p] = append(rd.pfx[p], ospf6SRAdvert{sc, k.Type, e.Metric & 0xffffff, sids[0]})
				}
			}
		}
	}
	return rd
}

func decodeE6Link(v []byte) (l ext6Link, ok bool) {
	if len(v) < 16 {
		return l, false
	}
	_, _, ls := decodeRouter6LSA(append([]byte{0, 0, 0, 0}, v[:16]...))
	if len(ls) != 1 {
		return l, false
	}
	l.router6Link = ls[0]
	subs, ok := parseOTLVs(v[16:])
	for _, s := range subs {
		if a, is := decodeOSPF6AdjSID(s.t, s.v); is {
			l.SIDs = append(l.SIDs, a)
		}
		if x, is := decodeOSPF6EndX(s.t, s.v); is {
			if s.t == e6SubEndX {
				x.Neighbor = u32ToAddr(l.NbrRouterID).String()
			}
			l.SRv6 = append(l.SRv6, x)
		}
		if s.t == e6SubASLA {
			if a, is := decodeOSPFASLA(s.v); is { // the same in both versions
				l.ASLA = append(l.ASLA, a)
			}
		}
	}
	return l, ok
}

// srAdverts lists the SIDs reachable routers advertise for prefix p with route r, with
// the kind of LSA that belongs to the kind of route.
func (o *OSPF6) srAdverts(p netip.Prefix, r *route6) []srAdvert {
	if o.srs.read == nil {
		return nil
	}
	var out []srAdvert
	for _, q := range o.srs.read.pfx[p] {
		cost := q.metric
		if r.kind == r6Intra || r.kind == r6Inter || r.t7 {
			want := uint16(lsa6EIntraPfx)
			switch {
			case r.t7:
				want, cost = lsa6ENSSA, 0
			case r.kind == r6Inter:
				want = lsa6EInterPfx
			}
			a := o.areas[r.area]
			if q.t != want || q.area != r.area || a == nil || a.tree == nil || q.metric == 0xffffff {
				continue
			}
			v := a.tree.v[vkey6{rid: q.adv}]
			if v == nil || !v.done {
				continue
			}
			cost += v.dist
		} else {
			b := o.asbrs[q.adv]
			if q.t != lsa6EExternal || b == nil {
				continue
			}
			cost = b.cost
		}
		out = append(out, srAdvert{srPrefixSID: q.sid, Node: u32ToAddr(q.adv).String(), Cost: cost})
	}
	slices.SortFunc(out, func(a, b srAdvert) int { return cmp.Compare(a.Node, b.Node) })
	return out
}

// ---------------------------------------------------------------- the view

// srPublish hands the SR manager what this instance knows, before the routes go to the
// RIB.
func (o *OSPF6) srPublish() {
	if o.sr == nil {
		return
	}
	ps := o.srOn()
	if ps == nil {
		o.srs.read, o.srs.adjs = nil, nil
		o.sr.publish(o.name(), nil, nil)
		return
	}
	rd := o.srs.fresh
	if o.srs.fresh = nil; rd == nil {
		rd = o.srReadLSDB()
	}
	o.srs.read, o.srs.dirty = rd, true // what a border router passes on may change
	self := u32ToAddr(o.rid).String()
	v := &srView{Proto: "ospf6", Distance: o.cfg.routeDistance(true, false), Self: self, Nodes: map[string]*srNode{},
		NbrNode: map[netip.Addr]string{}, Prefixes: map[netip.Prefix]*srPrefix{}}
	reach := map[ospfSRScope]bool{}
	attached := map[netip.Prefix][]string{} // who has a prefix on an interface
	netName := o.netName
	for _, a := range o.areaList() {
		if len(a.ifaces) == 0 || a.tree == nil {
			continue
		}
		for k, x := range a.tree.v {
			if !x.done {
				continue
			}
			if k.net {
				n := &srNode{ID: netName(k), Pseudo: true, Cost: x.dist}
				if l := o.areaLSA(a, lsa6Network, k.id, k.rid); l != nil {
					for _, r := range decodeNetwork6LSA(l.body()) {
						n.Links = append(n.Links, srLink{To: u32ToAddr(r).String()})
					}
				}
				v.Nodes[n.ID] = n
				continue
			}
			reach[ospfSRScope{area: a.id, adv: k.rid}] = true
			name := u32ToAddr(k.rid).String()
			n := v.Nodes[name]
			if n == nil {
				n = &srNode{ID: name, RouterID: u32ToAddr(k.rid), Cost: x.dist}
				if i := rd.info[k.rid]; i != nil {
					n.SR, n.SRGB, n.SRLB, n.Algos = len(i.SRGB) > 0, i.SRGB, i.SRLB, i.Algos
				}
				if k.rid == o.rid {
					n.SR, n.SRGB, n.Algos = true, []SRBlock{ps.Global}, append([]uint8{0}, o.srs.flex.area(a.id).active()...)
					if ps.HasLocal {
						n.SRLB = []SRBlock{ps.Local}
					}
				}
				v.Nodes[name] = n
			}
			n.Cost = min(n.Cost, x.dist)
			rt := a.tree.rtrs[k.rid]
			if rt == nil {
				continue
			}
			for _, lk := range rt.links {
				l := srLink{Metric: uint32(lk.Metric)}
				switch lk.Type {
				case link6P2P:
					l.To = u32ToAddr(lk.NbrRouterID).String()
				case link6Transit:
					l.To = netName(vkey6{net: true, rid: lk.NbrRouterID, id: lk.NbrIfaceID})
				default:
					continue
				}
				for _, e := range rd.links[k.rid] {
					if e.Type == lk.Type && e.IfaceID == lk.IfaceID && e.NbrIfaceID == lk.NbrIfaceID && e.NbrRouterID == lk.NbrRouterID {
						for _, s := range e.SIDs {
							l.Labels = append(l.Labels, s.Label)
						}
					}
				}
				n.Links = append(n.Links, l)
			}
		}
		for _, l := range o.view() {
			if l.Type != lsa6IntraPfx || l.Scope != a.id || l.Age() == ospf6MaxLSAAge {
				continue
			}
			t, id, adv, ps := decodeIntraPfx6LSA(l.body())
			var who []string
			if t == lsa6Router {
				who = []string{u32ToAddr(adv).String()}
			} else if nl := o.areaLSA(a, lsa6Network, id, adv); t == lsa6Network && nl != nil {
				for _, r := range decodeNetwork6LSA(nl.body()) {
					who = append(who, u32ToAddr(r).String())
				}
			}
			for _, p := range o.familyPfxs(ps) {
				for _, w := range who {
					if !slices.Contains(attached[p.Prefix], w) {
						attached[p.Prefix] = append(attached[p.Prefix], w)
					}
				}
			}
		}
	}
	for sc, ms := range rd.maps {
		if o.cfg.SR.IgnoreMap || !(reach[sc] || sc.as && o.asbrs[sc.adv] != nil) {
			continue
		}
		pref := uint8(srDefaultPreference)
		if i := rd.info[sc.adv]; i != nil && i.Pref != nil {
			pref = *i.Pref
		}
		v.addMapping(u32ToAddr(sc.adv).String(), pref, ms)
	}
	if o.cfg.SR.AdvertiseMap {
		for _, m := range ps.Mapping {
			if m.Prefix.Addr().Is4() == o.v4 {
				v.addMapping(self, srDefaultPreference, []srMapping{m})
			}
		}
	}
	v.sortMapping()
	put := func(p netip.Prefix, pr *srPrefix) {
		if len(pr.Adverts) > 0 || len(v.Mapping) > 0 {
			v.Prefixes[p] = pr
		}
	}
	for p, r := range o.routes {
		t := o.table[p]
		if t == nil {
			continue // a discard route
		}
		pr := &srPrefix{Paths: r.paths(), Adverts: o.srAdverts(p, t)}
		pr.guard(r)
		if t.kind == r6Intra {
			pr.Owners = attached[p]
			slices.Sort(pr.Owners)
		}
		put(p, pr)
	}
	own := func(p netip.Prefix, sid srPrefixSID, ok bool) {
		pr := &srPrefix{Local: true}
		if ok {
			pr.Adverts = append(pr.Adverts, srAdvert{srPrefixSID: sid, Node: self})
		}
		if t := o.table[p]; t != nil {
			pr.Adverts = append(pr.Adverts, o.srAdverts(p, t)...) // an anycast address
		}
		put(p, pr)
	}
	for p, x := range o.redist {
		if x.Proto == "connected" {
			sid, ok := srOwnSID(ps, p, true)
			own(p, sid, ok)
		}
	}
	for p, x := range o.srOwn(ps) {
		own(p, x.sid, x.ok)
	}
	for _, i := range o.ifaces {
		if i.passive || i.virtual() {
			continue
		}
		v.Ifaces = append(v.Ifaces, i.ifc.Name)
		for _, n := range i.nbrs {
			if n.state >= nbrTwoWay {
				v.NbrNode[srNH(PathNH{Addr: o.nextHopOf(n), Ifindex: i.ifc.Index})] = u32ToAddr(n.rid).String()
			}
		}
	}
	adjs, keys := o.srAdjs()
	v.Adjs, o.srs.adjs = adjs, adjs
	o.flexView(v) // flexalgo_ospf6.go
	o.sr.publish(o.name(), v, keys)
}

// srAttach follows the configuration of the instance. Caller holds o.mu.
func (o *OSPF6) srAttach() {
	if o.cfg.SR.on() {
		o.sr.attach(o.name(), o.srChanged)
	} else {
		o.sr.detach(o.name())
	}
}

// srChanged is called by the SR manager when its parameters changed.
func (o *OSPF6) srChanged() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.dirty, o.spfDirty, o.srs.dirty = true, true, true
	o.throttleKick()
}
