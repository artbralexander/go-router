package main

// OSPFv2's database as BGP link state (RFC 9552; the shared part is in bgp_ls_db.go).

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

type lsOSPFDB struct {
	rid  uint32
	lsas []ospfLSA // current ones; the packet bytes are shared, an installed LSA never changes them
	sr   *lsOSPFSR
}

// linkState copies the database. The lock is held for the copy only.
func (o *OSPF) linkState() lsDB {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := &lsOSPFDB{rid: o.rid, lsas: make([]ospfLSA, 0, len(o.lsdb))}
	for _, l := range o.lsdb {
		if l.Age() < maxAge && len(l.raw) >= 20 {
			d.lsas = append(d.lsas, *l)
		}
	}
	return d
}

func (d *lsOSPFDB) size() int { return len(d.lsas) }

func (d *lsOSPFDB) mark() uint64 {
	h := lsMix(uint64(d.rid))
	for i := range d.lsas {
		l := &d.lsas[i]
		h += lsMix(uint64(l.Type)<<32|uint64(l.Area), uint64(l.ID)<<32|uint64(l.Adv), uint64(uint32(l.Seq))<<16|uint64(l.Checksum))
	}
	return h
}

// lsOSPFVertex is a router, or the network whose designated router has the address net.
type lsOSPFVertex struct{ rid, net uint32 }

type lsOSPFRouter struct {
	flags uint8
	links []routerLink
}

type lsOSPFNet struct {
	mask    uint32
	routers []uint32
}

// lsOSPFArea is one area's topology.
type lsOSPFArea struct {
	id      uint32
	routers map[uint32]*lsOSPFRouter
	nets    map[lsOSPFVertex]*lsOSPFNet
	drOf    map[uint32]lsOSPFVertex // the network with this address
	reach   map[lsOSPFVertex]bool
	te      map[uint32]*lsOSPFTE
}

// neighbors lists the vertices v is linked to, virtual links included: they connect the
// backbone, although they are not reported themselves (RFC 9552 section 5.7).
func (a *lsOSPFArea) neighbors(v lsOSPFVertex) []lsOSPFVertex {
	var out []lsOSPFVertex
	if v.net != 0 {
		if n := a.nets[v]; n != nil {
			for _, r := range n.routers {
				out = append(out, lsOSPFVertex{rid: r})
			}
		}
		return out
	}
	r := a.routers[v.rid]
	if r == nil {
		return nil
	}
	for _, l := range r.links {
		switch l.Type {
		case linkP2P, linkVirtual:
			out = append(out, lsOSPFVertex{rid: l.ID})
		case linkTransit:
			if n, ok := a.drOf[l.ID]; ok {
				out = append(out, n)
			}
		}
	}
	return out
}

func (a *lsOSPFArea) desc(v lsOSPFVertex, as uint32) *lsNodeDesc {
	d := &lsNodeDesc{AS: as, Area: a.id, HasArea: true, ID: lsRouterID(v.rid)}
	if v.net != 0 {
		d.ID = lsPseudonode(v.rid, v.net)
	}
	return d
}

func (d *lsOSPFDB) areas() map[uint32]*lsOSPFArea {
	areas := map[uint32]*lsOSPFArea{}
	of := func(id uint32) *lsOSPFArea {
		a := areas[id]
		if a == nil {
			a = &lsOSPFArea{id: id, routers: map[uint32]*lsOSPFRouter{}, nets: map[lsOSPFVertex]*lsOSPFNet{},
				drOf: map[uint32]lsOSPFVertex{}, te: map[uint32]*lsOSPFTE{}}
			areas[id] = a
		}
		return a
	}
	var opaqueAS []*ospfLSA
	for i := range d.lsas {
		l := &d.lsas[i]
		switch l.Type {
		case lsaRouter:
			if l.ID == l.Adv {
				f, links := decodeRouterLSA(l.body())
				of(l.Area).routers[l.Adv] = &lsOSPFRouter{f, links}
			}
		case lsaNetwork:
			m, rs := decodeNetworkLSA(l.body())
			of(l.Area).nets[lsOSPFVertex{l.Adv, l.ID}] = &lsOSPFNet{m, rs}
		case lsaOpaqueArea:
			ospfOpaqueInfo(of(l.Area).te, l)
		case lsaOpaqueAS:
			opaqueAS = append(opaqueAS, l)
		}
	}
	for _, a := range areas {
		for _, l := range opaqueAS {
			if a.routers[l.Adv] != nil {
				ospfOpaqueInfo(a.te, l)
			}
		}
		// After a change of designated router two routers may have a network LSA for the same
		// address: the one that has this address on the network is right.
		for v := range a.nets {
			old, ok := a.drOf[v.net]
			if !ok || !a.owns(old) && (a.owns(v) || v.rid < old.rid) {
				a.drOf[v.net] = v
			}
		}
		if a.routers[d.rid] != nil {
			a.reach = lsReach(lsOSPFVertex{rid: d.rid}, a.neighbors)
		}
	}
	return areas
}

// owns reports whether the router of network v has the network's address on it.
func (a *lsOSPFArea) owns(v lsOSPFVertex) bool {
	if r := a.routers[v.rid]; r != nil {
		for _, l := range r.links {
			if l.Type == linkTransit && l.ID == v.net && l.Data == v.net {
				return true
			}
		}
	}
	return false
}

func (d *lsOSPFDB) objects(o lsOrigin) map[nlri][]byte {
	c := newLSObjects(o)
	areas := d.areas()
	d.sr = d.segmentRouting()
	for _, a := range areas {
		for v := range a.reach {
			local := a.desc(v, o.AS)
			if v.net != 0 {
				d.network(c, a, v, local)
			} else {
				d.router(c, a, v, local)
			}
		}
	}
	d.prefixes(c, areas)
	return c.m
}

func (d *lsOSPFDB) router(c *lsObjects, a *lsOSPFArea, v lsOSPFVertex, local *lsNodeDesc) {
	r := a.routers[v.rid]
	c.node(local, append(ospfNodeTLVs(r.flags, a.te[v.rid]), d.sr.nodeTLVs(a.id, v.rid)...))
	for _, l := range r.links {
		metric := uint32(l.Metric)
		sids := d.sr.linkTLVs(a.id, v.rid, l)
		switch l.Type {
		case linkP2P:
			peer := lsOSPFVertex{rid: l.ID}
			back := ospfReverse(a.routers[l.ID], v.rid, l.Data)
			if back == nil || !a.reach[peer] {
				continue
			}
			var desc []lsTLV
			if ospfNumbered(l.Data) {
				from, to := l.Data, back.Data
				if ospfNumbered(back.Data) {
					from, to = p2pAddrs(r.links, a.routers[l.ID].links, from, to)
				}
				if ospfNumbered(from) {
					desc = append(desc, lsU32(lsTLVIf4, from))
				}
				if ospfNumbered(to) {
					desc = append(desc, lsU32(lsTLVNbr4, to))
				}
			} else {
				remote := back.Data
				if ospfNumbered(remote) {
					remote = 0
				}
				desc = append(desc, lsIDs(l.Data, remote))
			}
			c.link(local, a.desc(peer, c.o.AS), desc, metric, append(ospfLinkTLVs(a, v.rid, l, metric), sids...))
		case linkTransit:
			n, ok := a.drOf[l.ID]
			if ok && a.reach[n] && a.lists(n, v.rid) {
				c.link(local, a.desc(n, c.o.AS), []lsTLV{lsU32(lsTLVIf4, l.Data)}, metric, append(ospfLinkTLVs(a, v.rid, l, metric), sids...))
			}
		case linkStub:
			if p, ok := ospfPrefix(l.ID, l.Data); ok {
				c.prefix(local, p, ospfRouteType(lsRouteIntra), metric,
					append(ospfPrefixTLVs(metric, 0, 0, 0), d.sr.prefixTLVs(ospfSRScope{area: a.id, adv: v.rid}, ospfRTIntra, p)...))
			}
		}
	}
}

func (d *lsOSPFDB) network(c *lsObjects, a *lsOSPFArea, v lsOSPFVertex, local *lsNodeDesc) {
	n := a.nets[v]
	c.node(local, ospfNodeTLVs(0, nil))
	for _, rid := range n.routers {
		// the router must have a link to this network, not to an older one of its address
		r := lsOSPFVertex{rid: rid}
		if !a.reach[r] || a.drOf[v.net] != v {
			continue
		}
		attr := []lsTLV{lsMetric16(0)}
		if t := a.te[rid]; t != nil && t.addr != 0 {
			attr = append(attr, lsU32(lsTLVRemoteID4, t.addr))
		}
		// The network LSA has no addresses, but the router's has: with it two interfaces of a
		// router on one LAN stay two links. FRR 10.7 also resets the session over a link
		// without any descriptor.
		for _, l := range a.routers[rid].links {
			if l.Type == linkTransit && l.ID == v.net {
				c.link(local, a.desc(r, c.o.AS), []lsTLV{lsU32(lsTLVNbr4, l.Data)}, 0, attr)
			}
		}
	}
	if p, ok := ospfPrefix(v.net, n.mask); ok {
		c.prefix(local, p, ospfRouteType(lsRouteIntra), 0, ospfPrefixTLVs(0, 0, 0, 0))
	}
}

func (a *lsOSPFArea) lists(n lsOSPFVertex, rid uint32) bool {
	for _, r := range a.nets[n].routers {
		if r == rid {
			return true
		}
	}
	return false
}

// prefixes are the ones of other areas and the external ones. A type 4 LSA describes no
// object of its own (RFC 9552 section 5.8); it tells that a router outside the attached
// areas is reachable.
func (d *lsOSPFDB) prefixes(c *lsObjects, areas map[uint32]*lsOSPFArea) {
	reachable := map[uint32]bool{}
	for _, a := range areas {
		for v := range a.reach {
			if v.net == 0 {
				reachable[v.rid] = true
			}
		}
	}
	for i := range d.lsas {
		if l := &d.lsas[i]; l.Type == lsaASBRSum && len(l.body()) >= 8 && binary.BigEndian.Uint32(l.body()[4:])&0xffffff < lsInfinity {
			if a := areas[l.Area]; a != nil && a.reach[lsOSPFVertex{rid: l.Adv}] {
				reachable[l.ID] = true
			}
		}
	}
	for i := range d.lsas {
		l := &d.lsas[i]
		b := l.body()
		switch l.Type {
		case lsaSummary:
			a := areas[l.Area]
			if a == nil || !a.reach[lsOSPFVertex{rid: l.Adv}] || len(b) < 8 {
				continue
			}
			metric := binary.BigEndian.Uint32(b[4:]) & 0xffffff
			if p, ok := ospfPrefix(l.ID, binary.BigEndian.Uint32(b)); ok && metric < lsInfinity {
				c.prefix(a.desc(lsOSPFVertex{rid: l.Adv}, c.o.AS), p, ospfRouteType(lsRouteInter), metric,
					append(ospfPrefixTLVs(metric, 0, 0, 0), d.sr.prefixTLVs(ospfSRScope{area: a.id, adv: l.Adv}, ospfRTInter, p)...))
			}
		case lsaExternal, lsaNSSA:
			e, ok := decodeExternalLSA(b)
			if !ok || e.Metric >= lsInfinity {
				continue
			}
			p, ok := ospfPrefix(l.ID, e.Mask)
			if !ok {
				continue
			}
			typ, flags := uint8(lsRouteExt1), uint8(0)
			// flooded through the whole AS, so it belongs to no area (section 5.2.1.4)
			node := &lsNodeDesc{AS: c.o.AS, ID: lsRouterID(l.Adv)}
			sc, rt := ospfSRScope{as: true, adv: l.Adv}, uint8(ospfRTExt)
			if l.Type == lsaNSSA {
				a := areas[l.Area]
				if a == nil || !a.reach[lsOSPFVertex{rid: l.Adv}] {
					continue
				}
				typ, node = lsRouteNSSA1, a.desc(lsOSPFVertex{rid: l.Adv}, c.o.AS)
				sc, rt = ospfSRScope{area: l.Area, adv: l.Adv}, ospfRTNSSA
				if l.Options&optNP != 0 {
					flags = lsPfxPropagate
				}
			} else if !reachable[l.Adv] {
				continue
			}
			if e.E2 {
				typ++
			}
			c.prefix(node, p, ospfRouteType(typ), e.Metric, append(ospfPrefixTLVs(e.Metric, flags, e.Tag, e.FwdAddr), d.sr.prefixTLVs(sc, rt, p)...))
		}
	}
	d.sr.mappings(c, areas, reachable)
}

const lsInfinity = 0xffffff // LSInfinity: the prefix is not reachable

func ospfRouteType(t uint8) []lsTLV { return []lsTLV{{lsTLVRouteType, []byte{t}}} }

// ospfNumbered tells an address from the interface index an unnumbered link has instead.
func ospfNumbered(data uint32) bool { return data>>24 != 0 }

func ospfPrefix(id, mask uint32) (netip.Prefix, bool) {
	n := bits.OnesCount32(mask)
	if bits.LeadingZeros32(^mask) != n {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(u32ToAddr(id), n).Masked(), true
}

// ospfReverse finds the other end of a point-to-point link: r's link back to rid. Among
// parallel links it is the one whose address is closest to ours, which is the one in the
// same subnet.
func ospfReverse(r *lsOSPFRouter, rid, data uint32) *routerLink {
	if r == nil {
		return nil
	}
	var best *routerLink
	common, count := -1, 0
	for i := range r.links {
		l := &r.links[i]
		if l.Type != linkP2P || l.ID != rid {
			continue
		}
		count++
		n := 0
		if ospfNumbered(l.Data) == ospfNumbered(data) {
			n = 1
			if ospfNumbered(data) {
				n += bits.LeadingZeros32(l.Data ^ data)
			}
		}
		if n > common {
			best, common = l, n
		}
	}
	if count > 1 && !ospfNumbered(data) && best != nil {
		// several unnumbered links: nothing tells which one is ours (RFC 5307: 0 is unknown)
		return &routerLink{ID: best.ID, Type: best.Type, Metric: best.Metric}
	}
	return best
}

// ---- attributes

func ospfNodeTLVs(flags uint8, te *lsOSPFTE) []lsTLV {
	var f uint8
	if flags&0x02 != 0 {
		f |= lsNodeExternal
	}
	if flags&0x01 != 0 {
		f |= lsNodeABR
	}
	// always there, so that a consumer can tell "nothing to say" from an attribute that was
	// discarded on the way (section 8.2.2)
	out := []lsTLV{{lsTLVNodeFlags, []byte{f}}}
	if te != nil {
		if te.name != "" {
			out = append(out, lsTLV{lsTLVNodeName, []byte(te.name)})
		}
		if te.addr != 0 {
			out = append(out, lsU32(lsTLVLocalID4, te.addr))
		}
	}
	return out
}

func ospfLinkTLVs(a *lsOSPFArea, rid uint32, l routerLink, metric uint32) []lsTLV {
	out := []lsTLV{lsMetric16(metric)}
	if t := a.te[rid]; t != nil {
		if t.addr != 0 {
			out = append(out, lsU32(lsTLVLocalID4, t.addr))
		}
		for _, x := range t.links {
			if x.local == l.Data && ospfNumbered(l.Data) || !ospfNumbered(l.Data) && x.id == l.ID && x.localID == l.Data {
				out = append(out, x.attrs...)
				break
			}
		}
	}
	if t := a.te[l.ID]; t != nil && l.Type == linkP2P && t.addr != 0 {
		out = append(out, lsU32(lsTLVRemoteID4, t.addr))
	}
	return out
}

func ospfPrefixTLVs(metric uint32, flags uint8, tag, fwd uint32) []lsTLV {
	out := []lsTLV{lsU32(lsTLVPrefixMetric, metric)}
	if flags != 0 {
		out = append(out, lsTLV{lsTLVPrefixFlags, []byte{flags}})
	}
	if tag != 0 {
		out = append(out, lsU32(lsTLVRouteTag, tag))
	}
	if fwd != 0 {
		out = append(out, lsU32(lsTLVForwardAddr, fwd))
	}
	return out
}

// ---- opaque LSAs

// lsOSPFTE is what a router's opaque LSAs add: traffic engineering (RFC 3630, RFC 4203)
// and router information (RFC 7770).
type lsOSPFTE struct {
	name  string
	addr  uint32 // the router address TLV
	links []lsOSPFTELink
}

type lsOSPFTELink struct {
	id, local, localID uint32
	attrs              []lsTLV
}

func ospfOpaqueInfo(m map[uint32]*lsOSPFTE, l *ospfLSA) {
	defer recoverInput("ospf opaque lsa", nil)
	t := m[l.Adv]
	if t == nil {
		t = &lsOSPFTE{}
		m[l.Adv] = t
	}
	switch l.ID >> 24 {
	case 1: // traffic engineering
		for _, x := range ospfTLVs(l.body()) {
			switch {
			case x.T == 1 && len(x.V) == 4:
				t.addr = binary.BigEndian.Uint32(x.V)
			case x.T == 2:
				t.links = append(t.links, ospfTELink(x.V))
			}
		}
	case 4: // router information
		for _, x := range ospfTLVs(l.body()) {
			if x.T == 7 && len(x.V) > 0 && len(x.V) <= 255 { // dynamic hostname (RFC 5642)
				t.name = string(x.V)
			}
		}
	}
}

// ospfTELinkTLVs maps the sub-TLVs of a TE link to the attribute's TLVs of the same form.
var ospfTELinkTLVs = map[uint16]struct {
	to   uint16
	size int // 0: a multiple of four
}{
	5: {lsTLVTEMetric, 4}, 6: {lsTLVMaxBW, 4}, 7: {lsTLVMaxResvBW, 4}, 8: {lsTLVUnresvBW, 32}, 9: {lsTLVAdminGroup, 4},
	11: {lsTLVLinkIDs, 8}, 16: {lsTLVSRLG, 0},
}

func ospfTELink(b []byte) (out lsOSPFTELink) {
	for _, x := range ospfTLVs(b) {
		if m, ok := ospfTELinkTLVs[x.T]; ok && (m.size == len(x.V) || m.size == 0 && len(x.V) > 0 && len(x.V)%4 == 0) {
			out.attrs = append(out.attrs, lsTLV{m.to, x.V})
		}
		switch {
		case x.T == 2 && len(x.V) == 4:
			out.id = binary.BigEndian.Uint32(x.V)
		case x.T == 3 && len(x.V) >= 4:
			out.local = binary.BigEndian.Uint32(x.V)
		case x.T == 11 && len(x.V) == 8:
			out.localID = binary.BigEndian.Uint32(x.V)
		case x.T == 14 && len(x.V) >= 2:
			out.attrs = append(out.attrs, lsTLV{lsTLVProtection, x.V[:2]})
		}
	}
	return out
}

// ospfTLVs parses the TLVs of an opaque LSA, whose values are padded to four bytes. It
// takes what it can: a malformed LSA is its originator's problem.
func ospfTLVs(b []byte) []lsTLV {
	var out []lsTLV
	for len(b) >= 4 {
		l := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			break
		}
		out = append(out, lsTLV{binary.BigEndian.Uint16(b), b[4 : 4+l]})
		b = b[min(len(b), 4+(l+3)/4*4):]
	}
	return out
}
