package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// OSPFv2 areas (RFC 2328 section 3): per-area link state databases, area
// border router summaries, stub and not-so-stubby areas (RFC 3101).

// OSPFAreaConf is the configuration of one area other than a plain
// transit area.
type OSPFAreaConf struct {
	ID string `json:"id"`
	// Type is "" (normal), "stub" or "nssa".
	Type string `json:"type,omitempty"`
	// NoSummary makes a stub area totally stubby, or an NSSA totally NSSA: the
	// ABR sends only a default route instead of inter-area routes.
	NoSummary bool `json:"no_summary,omitempty"`
	// DefaultCost is the metric of the default route an ABR injects into a
	// stub or NSSA area (default 1).
	DefaultCost int `json:"default_cost,omitempty"`
	// Ranges summarize the area's intra-area routes toward other areas.
	Ranges []OSPFRange `json:"ranges,omitempty"`
	// DefaultOriginate makes an NSSA ABR/ASBR inject a type 7 default route.
	DefaultOriginate bool `json:"default_originate,omitempty"`
	// VirtualLinks are the router ids of the area border routers this router joins to
	// the backbone through this (transit) area (RFC 2328 section 15).
	VirtualLinks []string `json:"virtual_links,omitempty"`
	// FilterIn / FilterOut: "filter-list prefix NAME in|out" (protocols area, ospf_filter.go).
	FilterIn  string `json:"filter_list_in,omitempty"`
	FilterOut string `json:"filter_list_out,omitempty"`
}

// OSPFRange is an area range (area ABR route summarization).
type OSPFRange struct {
	Prefix       string `json:"prefix"`
	NotAdvertise bool   `json:"not_advertise,omitempty"`
	Cost         int    `json:"cost,omitempty"` // fixed metric; 0 = the highest component cost
}

func (c *OSPFConfig) validateAreas() error {
	seen := map[uint32]bool{}
	for _, a := range c.Areas {
		id, err := netip.ParseAddr(a.ID)
		if err != nil || !id.Is4() {
			return fmt.Errorf("ospf area %q: not a dotted-quad area id", a.ID)
		}
		if seen[addrToU32(id)] {
			return fmt.Errorf("ospf area %s: defined twice", a.ID)
		}
		seen[addrToU32(id)] = true
		switch a.Type {
		case "", "stub", "nssa":
		default:
			return fmt.Errorf("ospf area %s: type must be stub or nssa", a.ID)
		}
		if a.NoSummary && a.Type == "" {
			return fmt.Errorf("ospf area %s: no-summary needs a stub or nssa area", a.ID)
		}
		if a.DefaultOriginate && a.Type != "nssa" {
			return fmt.Errorf("ospf area %s: default-information-originate needs an nssa area", a.ID)
		}
		if addrToU32(id) == 0 && a.Type != "" {
			return fmt.Errorf("ospf area 0.0.0.0 (the backbone) cannot be stub or nssa")
		}
		if a.DefaultCost < 0 || a.DefaultCost > 0xffffff {
			return fmt.Errorf("ospf area %s: bad default-cost", a.ID)
		}
		if len(a.VirtualLinks) > 0 && (addrToU32(id) == 0 || a.Type != "") {
			return fmt.Errorf("ospf area %s: a virtual link needs a normal transit area other than the backbone", a.ID)
		}
		for j, v := range a.VirtualLinks {
			if p, err := netip.ParseAddr(v); err != nil || !p.Is4() {
				return fmt.Errorf("ospf area %s: bad virtual link router id %q", a.ID, v)
			}
			if slices.Contains(a.VirtualLinks[:j], v) {
				return fmt.Errorf("ospf area %s: virtual link to %s listed twice", a.ID, v)
			}
		}
		for _, r := range a.Ranges {
			p, err := netip.ParsePrefix(r.Prefix)
			if err != nil || !p.Addr().Is4() {
				return fmt.Errorf("ospf area %s: bad range %q", a.ID, r.Prefix)
			}
		}
	}
	return nil
}

// ospfArea is the run-time state of one area.
type ospfArea struct {
	id        uint32
	kind      string // "", "stub", "nssa"
	noSummary bool
	defCost   uint32
	ranges    []areaRange
	filter    ospfAreaFilters // filter-list prefix in/out (ospf_filter.go)
	defOrig   bool
	ifaces    []*ospfIface
	tree      *areaTree // last SPF result
}

type areaRange struct {
	pfx    netip.Prefix
	noAdv  bool
	cost   uint32
	active bool
}

func (a *ospfArea) external() bool { return a.kind == "" }

// options is the option byte hellos and LSAs of this area carry.
func (a *ospfArea) options() uint8 {
	switch a.kind {
	case "stub":
		return 0
	case "nssa":
		return optNP
	}
	return optE
}

// areaRoute is one entry of the OSPF routing table before it goes to the RIB.
type areaRoute struct {
	pfx  netip.Prefix
	cost uint32
	kind int // routeIntra, routeInter, routeExt1, routeExt2
	area uint32
	nhs  []ospfNH
	e2   uint32 // type 2 external metric (compared first)
}

const (
	routeIntra = iota
	routeInter
	routeExt1
	routeExt2
)

// areaTree is the shortest path tree of one area.
type areaTree struct {
	verts map[vkey]*spfVertex
}

type vkey struct {
	t  uint8
	id uint32
}

// routerVertex returns the reachable router vertex for rid.
func (t *areaTree) routerVertex(rid uint32) *spfVertex {
	if t == nil {
		return nil
	}
	if v := t.verts[vkey{lsaRouter, rid}]; v != nil && v.done {
		return v
	}
	return nil
}

func (o *OSPF) areaFor(id uint32) *ospfArea {
	if a := o.areas[id]; a != nil {
		return a
	}
	a := &ospfArea{id: id, defCost: 1}
	o.areas[id] = a
	return a
}

// initAreas builds the area table from the configuration.
func (o *OSPF) initAreas() error {
	for _, ac := range o.cfg.Areas {
		id, err := netip.ParseAddr(ac.ID)
		if err != nil {
			return err
		}
		a := o.areaFor(addrToU32(id))
		a.kind, a.noSummary, a.defOrig = ac.Type, ac.NoSummary, ac.DefaultOriginate
		if ac.DefaultCost > 0 {
			a.defCost = uint32(ac.DefaultCost)
		}
		for _, r := range ac.Ranges {
			p, _ := netip.ParsePrefix(r.Prefix)
			a.ranges = append(a.ranges, areaRange{pfx: p.Masked(), noAdv: r.NotAdvertise, cost: uint32(r.Cost)})
		}
		for _, v := range ac.VirtualLinks {
			p, _ := netip.ParseAddr(v)
			o.vlConf = append(o.vlConf, vlKey{transit: addrToU32(id), peer: addrToU32(p)})
		}
	}
	o.ospfApplyFilters(o.cfg) // ospf_filter.go
	return nil
}

// scopeOf is the flooding scope key: AS-wide LSAs live in area 0 of the key
// space, everything else in its area.
func scopeKey(typ uint8, area uint32) uint32 {
	if typ == lsaExternal {
		return 0
	}
	return area
}

// floodsInto reports whether an LSA of this key may be held by / flooded into
// the area of interface i.
func (i *ospfIface) floodsInto(k lsaKey) bool {
	if k.Type == lsaOpaqueLink {
		return i.virt == nil && k.Area == uint32(i.ifc.Index)
	}
	if k.Type == lsaExternal {
		return i.ar.external()
	}
	if k.Type == lsaASBRSum && !i.ar.external() {
		return false
	}
	return k.Area == i.area
}

// attach puts interface i into area aid.
func (o *OSPF) attach(i *ospfIface, aid uint32) {
	i.area, i.ar = aid, o.areaFor(aid)
	i.ar.ifaces = append(i.ar.ifaces, i)
	o.ifaces = append(o.ifaces, i)
}

// isABR reports whether this router attaches to the backbone and another area.
func (o *OSPF) isABR() bool {
	n, backbone := 0, len(o.vlConf) > 0 // a configured virtual link makes this router an ABR
	for id, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		n++
		backbone = backbone || id == 0
	}
	return n > 1 && backbone
}

// ---------------------------------------------------------------- summary LSAs

func encodeSummaryLSA(mask, metric uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, mask)
	return append(b, 0, byte(metric>>16), byte(metric>>8), byte(metric))
}

func decodeSummaryLSA(body []byte) (mask, metric uint32, ok bool) {
	defer recoverInput("ospf summary lsa", nil)
	if len(body) < 8 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(body), uint32(body[5])<<16 | uint32(body[6])<<8 | uint32(body[7]), true
}

// encodeExternalLSAFull is an AS-external (or NSSA) LSA with a forwarding address.
func encodeExternalLSAFull(mask, metric uint32, e2 bool, fwd uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, mask)
	e := byte(0)
	if e2 {
		e = 0x80
	}
	b = append(b, e, byte(metric>>16), byte(metric>>8), byte(metric))
	b = binary.BigEndian.AppendUint32(b, fwd)
	return binary.BigEndian.AppendUint32(b, 0)
}

// originateSummaries runs after SPF on an ABR: it computes the type 3 and 4
// LSAs for every attached area, and the NSSA translations, and (re)originates
// them. Callers hold o.mu.
func (o *OSPF) originateSummaries(tbl map[netip.Prefix]*areaRoute, asbrs map[uint32]*areaRoute) {
	want := map[lsaKey][]byte{}
	if o.isABR() {
		for _, t := range o.areas {
			if len(t.ifaces) == 0 {
				continue
			}
			o.summariesInto(t, tbl, asbrs, want)
		}
	}
	oldX := o.xlat
	o.xlat = map[lsaKey]bool{}
	o.translateNSSA(want)
	if len(oldX) != len(o.xlat) || (len(o.xlat) > 0) != (len(oldX) > 0) {
		o.dirty = true // the E bit of our router LSAs follows
	}
	o.flushStale(want, func(k lsaKey) bool {
		return k.Type == lsaSummary || k.Type == lsaASBRSum || k.Type == lsaExternal && oldX[k]
	})
	for k, body := range want {
		if !o.originateIn(k, body) {
			o.dirty = true
		}
	}
}

// summariesInto adds the summary LSAs advertised into area t to want.
func (o *OSPF) summariesInto(t *ospfArea, tbl map[netip.Prefix]*areaRoute, asbrs map[uint32]*areaRoute, want map[lsaKey][]byte) {
	defaultOnly := t.noSummary
	if t.kind != "" { // stub / nssa: the ABR advertises a default route
		if t.kind == "stub" || t.noSummary {
			want[lsaKey{lsaSummary, 0, o.rid, t.id}] = encodeSummaryLSA(0, t.defCost)
		}
	}
	if defaultOnly {
		return
	}
	// range summarization of every other area's intra-area routes
	covered := map[netip.Prefix]*areaRange{}
	type agg struct {
		r    *areaRange
		cost uint32
		src  *ospfArea
	}
	aggs := map[netip.Prefix]*agg{}
	for _, r := range tbl {
		if r.kind != routeIntra || r.area == t.id {
			continue
		}
		src := o.areas[r.area]
		for j := range src.ranges {
			rg := &src.ranges[j]
			if rg.pfx.Contains(r.pfx.Addr()) && rg.pfx.Bits() <= r.pfx.Bits() {
				covered[r.pfx] = rg
				a := aggs[rg.pfx]
				if a == nil {
					a = &agg{r: rg, src: src}
					aggs[rg.pfx] = a
				}
				a.cost = max(a.cost, r.cost)
				break
			}
		}
	}
	for p, a := range aggs {
		if a.r.noAdv || !o.ospfSummaryAllowed(p, a.src, t) { // ospf_filter.go
			continue
		}
		c := a.cost
		if a.r.cost > 0 {
			c = a.r.cost
		}
		want[lsaKey{lsaSummary, addrToU32(p.Addr()), o.rid, t.id}] = encodeSummaryLSA(addrToU32(maskOf(p.Bits())), c)
	}
	for p, r := range tbl {
		if r.kind != routeIntra && r.kind != routeInter {
			continue
		}
		if r.area == t.id || covered[p] != nil {
			continue
		}
		// inter-area routes are only re-advertised when learned over the backbone
		if r.kind == routeInter && r.area != 0 {
			continue
		}
		// split horizon: a route whose next hops all lie in the target area is not sent back
		if allIn(r.nhs, t) || !o.ospfSummaryAllowed(p, o.areas[r.area], t) { // ospf_filter.go
			continue
		}
		want[lsaKey{lsaSummary, addrToU32(p.Addr()), o.rid, t.id}] = encodeSummaryLSA(addrToU32(maskOf(p.Bits())), r.cost)
	}
	if t.external() {
		for rid, r := range asbrs {
			if r.area == t.id || rid == o.rid || allIn(r.nhs, t) {
				continue
			}
			if r.kind == routeInter && r.area != 0 {
				continue
			}
			want[lsaKey{lsaASBRSum, rid, o.rid, t.id}] = encodeSummaryLSA(0, r.cost)
		}
	}
}

func allIn(nhs []ospfNH, t *ospfArea) bool {
	if len(nhs) == 0 {
		return false
	}
	for _, n := range nhs {
		if n.ifc == nil || n.ifc.ar != t {
			return false
		}
	}
	return true
}

// translateNSSA adds the type 5 LSAs an NSSA border router originates from the
// type 7 LSAs of its NSSA areas (RFC 3101 section 3.1), and the default type 7
// an NSSA ABR injects.
func (o *OSPF) translateNSSA(want map[lsaKey][]byte) {
	for _, t := range o.areas {
		if t.kind != "nssa" || len(t.ifaces) == 0 || !o.isABR() {
			continue
		}
		if !o.isTranslator(t) {
			continue
		}
		for k, l := range o.lsdb {
			if k.Type != lsaNSSA || k.Area != t.id || l.Age() == maxAge || k.Adv == o.rid {
				continue
			}
			e, ok := decodeExternalLSA(l.body())
			if !ok || l.Options&optNP == 0 || e.Metric == 0xffffff {
				continue // the P-bit says whether the LSA may be translated
			}
			if k.ID == 0 && e.Mask == 0 {
				continue // never translate a default route
			}
			xk := lsaKey{lsaExternal, k.ID, o.rid, 0}
			want[xk] = encodeExternalLSAFull(e.Mask, e.Metric, e.E2, e.FwdAddr)
			o.xlat[xk] = true
		}
	}
}

// isTranslator is true when this router has the highest router id among the
// ABRs of NSSA area t.
func (o *OSPF) isTranslator(t *ospfArea) bool {
	for k, l := range o.lsdb {
		if k.Type != lsaRouter || k.Area != t.id || l.Age() == maxAge || k.Adv == o.rid {
			continue
		}
		if fl, _ := decodeRouterLSA(l.body()); fl&0x01 != 0 && k.Adv > o.rid {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- SPF

// spfArea runs Dijkstra over one area's LSAs and returns the tree.
func (o *OSPF) spfArea(a *ospfArea) *areaTree {
	t := &areaTree{verts: map[vkey]*spfVertex{}}
	rootLSA := o.findLSA(a.id, lsaRouter, o.rid)
	if rootLSA == nil {
		return t
	}
	root := &spfVertex{key: rootLSA.lsaKey, lsa: rootLSA, root: true}
	t.verts[vkey{lsaRouter, o.rid}] = root

	consider := func(v *spfVertex, typ uint8, id uint32, cost uint32, linkData uint32) {
		l := o.findLSA(a.id, typ, id)
		if l == nil {
			return
		}
		k := vkey{typ, id}
		w := t.verts[k]
		if w == nil {
			w = &spfVertex{key: l.lsaKey, lsa: l, dist: ^uint32(0)}
		}
		if w.done || !linksBack(w, v) {
			return
		}
		d := v.dist + cost
		if d > w.dist {
			return
		}
		var nhA netip.Addr
		var nhI *ospfIface
		var inherit []ospfNH
		switch {
		case v.root:
			nhI = o.ifaceInArea(a, linkData)
			if nhI == nil {
				return
			}
			if typ == lsaRouter { // point-to-point neighbor
				for _, n := range nhI.nbrs {
					if n.rid == id {
						nhA = n.addr
					}
				}
				if !nhA.IsValid() {
					return
				}
			}
		case v.key.Type == lsaNetwork && len(v.nhs) > 0 && v.nhs[0].ifc != nil && !v.nhs[0].addr.IsValid():
			nhI = v.nhs[0].ifc
			_, links := decodeRouterLSA(l.body())
			for _, lk := range links {
				if lk.Type == linkTransit && lk.ID == v.key.ID {
					nhA = u32ToAddr(lk.Data)
				}
			}
			if !nhA.IsValid() {
				return
			}
		default:
			inherit = v.nhs
		}
		nhs := inherit
		if inherit == nil {
			nhs = []ospfNH{{nhA, nhI}}
		}
		if d < w.dist {
			w.dist, w.nhs = d, append([]ospfNH(nil), nhs...)
		} else {
			for _, n := range nhs { // equal cost: ECMP
				if !slices.Contains(w.nhs, n) && len(w.nhs) < ospfMaxPaths {
					w.nhs = append(w.nhs, n)
				}
			}
		}
		t.verts[k] = w
	}

	for v := root; v != nil; {
		v.done = true
		if v.key.Type == lsaRouter {
			_, links := decodeRouterLSA(v.lsa.body())
			for _, lk := range links {
				switch lk.Type {
				case linkP2P, linkVirtual:
					consider(v, lsaRouter, lk.ID, uint32(lk.Metric), lk.Data)
				case linkTransit:
					consider(v, lsaNetwork, lk.ID, uint32(lk.Metric), lk.Data)
				}
			}
		} else {
			_, rs := decodeNetworkLSA(v.lsa.body())
			for _, r := range rs {
				consider(v, lsaRouter, r, 0, 0)
			}
		}
		v = nil
		for _, w := range t.verts {
			if !w.done && w.dist != ^uint32(0) && (v == nil || w.dist < v.dist) {
				v = w
			}
		}
	}
	return t
}

func (o *OSPF) ifaceInArea(a *ospfArea, addr uint32) *ospfIface {
	for _, i := range a.ifaces {
		if i.unnum && uint32(i.ifc.Index) == addr || !i.unnum && addrToU32(i.ifc.Addr) == addr {
			return i // an unnumbered link is named by its ifindex (RFC 2328 12.4.1.1)
		}
	}
	return nil
}

func nhPaths(nhs []ospfNH) []PathNH {
	var ps []PathNH
	for _, n := range nhs {
		if n.ifc != nil && n.ifc.virt != nil {
			// a route through a virtual link leaves through the transit area
			for _, m := range n.ifc.virt.nhs {
				if m.ifc != nil && m.addr.IsValid() {
					ps = append(ps, PathNH{Addr: m.addr, Ifindex: m.ifc.ifc.Index})
				}
			}
			continue
		}
		if n.ifc != nil && n.addr.IsValid() {
			ps = append(ps, PathNH{Addr: n.addr, Ifindex: n.ifc.ifc.Index})
		}
	}
	return ps
}

// better reports whether candidate c should replace the table entry cur.
func (c *areaRoute) better(cur *areaRoute) int {
	if c.kind != cur.kind {
		return cur.kind - c.kind // lower kind wins: intra > inter > ext1 > ext2
	}
	if c.kind == routeExt2 && c.e2 != cur.e2 {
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

// spf recomputes the whole routing table (RFC 2328 section 16).
func (o *OSPF) spf() {
	tbl := map[netip.Prefix]*areaRoute{}
	asbrs := map[uint32]*areaRoute{}
	offer := func(r *areaRoute) {
		cur := tbl[r.pfx]
		switch {
		case cur == nil || r.better(cur) > 0:
			tbl[r.pfx] = r
		case r.better(cur) == 0:
			for _, n := range r.nhs {
				if !slices.Contains(cur.nhs, n) && len(cur.nhs) < ospfMaxPaths {
					cur.nhs = append(cur.nhs, n)
				}
			}
		}
	}
	offerASBR := func(rid uint32, r *areaRoute) {
		cur := asbrs[rid]
		switch {
		case cur == nil || r.better(cur) > 0:
			asbrs[rid] = r
		case r.better(cur) == 0:
			for _, n := range r.nhs {
				if !slices.Contains(cur.nhs, n) && len(cur.nhs) < ospfMaxPaths {
					cur.nhs = append(cur.nhs, n)
				}
			}
		}
	}
	ids := make([]uint32, 0, len(o.areas))
	for id, a := range o.areas {
		if len(a.ifaces) > 0 {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	// intra-area routes (16.1) and reachable ASBRs
	for _, id := range ids {
		a := o.areas[id]
		a.tree = o.spfArea(a)
		for _, v := range a.tree.verts {
			if v.root { // our own attached networks: reachable directly, they feed the summaries
				_, links := decodeRouterLSA(v.lsa.body())
				for _, lk := range links {
					if lk.Type != linkStub {
						continue
					}
					p := netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data)))
					for _, i := range a.ifaces {
						if i.ifc.Prefix == p || slices.Contains(i.ifc.secondaryNets(), p) || (i.ifc.Loop || i.p2mp) && i.ifc.Addr == p.Addr() {
							offer(&areaRoute{pfx: p, cost: uint32(lk.Metric), kind: routeIntra, area: id, nhs: []ospfNH{{ifc: i}}})
							break
						}
					}
				}
				continue
			}
			if !v.done {
				continue
			}
			if v.key.Type == lsaNetwork {
				mask, _ := decodeNetworkLSA(v.lsa.body())
				p := netip.PrefixFrom(u32ToAddr(v.key.ID&mask), maskBits(u32ToAddr(mask)))
				offer(&areaRoute{pfx: p, cost: v.dist, kind: routeIntra, area: id, nhs: v.nhs})
				continue
			}
			fl, links := decodeRouterLSA(v.lsa.body())
			if fl&0x02 != 0 { // E: AS boundary router
				offerASBR(v.key.Adv, &areaRoute{cost: v.dist, kind: routeIntra, area: id, nhs: v.nhs})
			}
			for _, lk := range links {
				if lk.Type == linkStub {
					p := netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data)))
					offer(&areaRoute{pfx: p, cost: v.dist + uint32(lk.Metric), kind: routeIntra, area: id, nhs: v.nhs})
				}
			}
		}
	}
	intra := map[netip.Prefix]bool{}
	for p := range tbl {
		intra[p] = true
	}

	// inter-area routes (16.2): an ABR only looks at the backbone's summaries
	abr := o.isABR()
	for _, id := range ids {
		if abr && id != 0 {
			continue
		}
		a := o.areas[id]
		for k, l := range o.lsdb {
			if k.Area != id || l.Age() == maxAge || k.Adv == o.rid || (k.Type != lsaSummary && k.Type != lsaASBRSum) {
				continue
			}
			mask, metric, ok := decodeSummaryLSA(l.body())
			if !ok || metric == 0xffffff {
				continue
			}
			v := a.tree.routerVertex(k.Adv)
			if v == nil {
				continue
			}
			nhs := v.nhs
			if len(nhPaths(nhs)) == 0 {
				continue
			}
			if k.Type == lsaASBRSum {
				offerASBR(k.ID, &areaRoute{cost: v.dist + metric, kind: routeInter, area: id, nhs: nhs})
				continue
			}
			p := netip.PrefixFrom(u32ToAddr(k.ID&mask), maskBits(u32ToAddr(mask)))
			if intra[p] {
				continue
			}
			offer(&areaRoute{pfx: p, cost: v.dist + metric, kind: routeInter, area: id, nhs: nhs})
		}
	}

	// AS-external routes (16.4) from type 5 LSAs and the type 7 LSAs of our NSSAs
	for k, l := range o.lsdb {
		if (k.Type != lsaExternal && k.Type != lsaNSSA) || k.Adv == o.rid || l.Age() == maxAge {
			continue
		}
		e, ok := decodeExternalLSA(l.body())
		if !ok || e.Metric == 0xffffff {
			continue
		}
		p := netip.PrefixFrom(u32ToAddr(k.ID&e.Mask), maskBits(u32ToAddr(e.Mask)))
		if intra[p] {
			continue
		}
		var asbr *areaRoute
		if k.Type == lsaNSSA {
			a := o.areas[k.Area]
			if a == nil || a.kind != "nssa" {
				continue
			}
			if v := a.tree.routerVertex(k.Adv); v != nil {
				asbr = &areaRoute{cost: v.dist, nhs: v.nhs, area: a.id}
			}
		} else {
			asbr = asbrs[k.Adv]
		}
		if asbr == nil {
			continue
		}
		r := &areaRoute{pfx: p, kind: routeExt1, nhs: asbr.nhs, area: asbr.area}
		r.cost = e.Metric + asbr.cost
		if e.E2 {
			r.kind, r.cost, r.e2 = routeExt2, asbr.cost, e.Metric
		}
		if e.FwdAddr != 0 {
			fa := u32ToAddr(e.FwdAddr)
			if rt := o.lookupTable(tbl, fa); rt != nil && len(rt.nhs) > 0 {
				r.nhs = rt.nhs
				r.cost = rt.cost
				if !e.E2 {
					r.cost += e.Metric
				}
			}
		}
		if len(nhPaths(r.nhs)) == 0 {
			continue
		}
		offer(r)
	}

	routes := map[netip.Prefix]*Route{}
	for p, r := range tbl {
		ps := nhPaths(r.nhs)
		if len(ps) == 0 {
			continue
		}
		metric := r.cost
		if r.kind == routeExt2 {
			metric = r.e2
		}
		routes[p] = &Route{Prefix: p, NextHop: ps[0].Addr, Ifindex: ps[0].Ifindex, Alt: ps[1:], Proto: "ospf", Distance: o.cfg.routeDistance(r.kind == routeIntra, r.kind == routeInter), Metric: metric, Onlink: nhOnlink(r.nhs)}
	}
	o.routes = routes
	o.table, o.asbrs = tbl, asbrs
	o.mrib.Replace("ospf", routes)
	o.originateSummaries(tbl, asbrs)
	o.refreshVLinks()
}

// lookupTable finds the longest matching intra/inter-area route for an address.
func (o *OSPF) lookupTable(tbl map[netip.Prefix]*areaRoute, a netip.Addr) *areaRoute {
	var best *areaRoute
	for p, r := range tbl {
		if r.kind <= routeInter && p.Contains(a) && (best == nil || p.Bits() > best.pfx.Bits()) {
			best = r
		}
	}
	return best
}

// ---------------------------------------------------------------- LSDB helpers

func (o *OSPF) findLSA(area uint32, typ uint8, id uint32) *ospfLSA {
	if typ == lsaRouter {
		if l := o.lsdb[lsaKey{lsaRouter, id, id, area}]; l != nil && l.Age() < maxAge {
			return l
		}
		return nil
	}
	for k, l := range o.lsdb {
		if k.Type == typ && k.ID == id && k.Area == area && l.Age() < maxAge {
			return l
		}
	}
	return nil
}

// originateIn installs a new instance of one of our LSAs (key carries the
// area) if it changed. Returns false if it was rate limited.
func (o *OSPF) originateIn(k lsaKey, body []byte) bool {
	var opts uint8 = optE
	switch k.Type {
	case lsaNSSA:
		opts = optNP
	case lsaExternal:
	default:
		if a := o.areas[k.Area]; a != nil {
			opts = a.options()
		}
	}
	return o.originateOpts(k, opts, body)
}

// flushStale ages out our own LSAs matching sel that are no longer wanted.
func (o *OSPF) flushStale(want map[lsaKey][]byte, sel func(lsaKey) bool) {
	for k, l := range o.lsdb {
		if _, ok := want[k]; ok || !sel(k) || !o.isSelfOriginated(l) || l.Age() == maxAge {
			continue
		}
		f := buildLSA(k, l.Options, l.Seq, l.body())
		f.baseAge = maxAge
		binary.BigEndian.PutUint16(f.raw[0:], maxAge)
		o.lsdb[k] = f
		delete(o.own, k)
		o.spfDirty = true
		o.flood(f, nil)
	}
}

var _ = time.Second
