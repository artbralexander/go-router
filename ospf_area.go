package main

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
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
	// VirtualLinkOptions are their timers and authentication, by router id (ospf_areaopts.go).
	VirtualLinkOptions map[string]OSPFVLinkConf `json:"virtual_link_options,omitempty"`
	// ShamLinks join the area to another PE of the VPN (ospf_sham.go).
	ShamLinks []OSPFShamConf `json:"sham_links,omitempty"`
	// Authentication ("simple" or "md5") applies to the area's interfaces without their own.
	Authentication string `json:"authentication,omitempty"`
	// NSSA holds the options of an NSSA (ospf_areaopts.go).
	NSSA *OSPFNSSAConf `json:"nssa_options,omitempty"`
	// FilterIn / FilterOut: "filter-list prefix NAME in|out" (protocols area, ospf_filter.go).
	FilterIn  string `json:"filter_list_in,omitempty"`
	FilterOut string `json:"filter_list_out,omitempty"`
}

// OSPFRange is an area range (area ABR route summarization).
type OSPFRange struct {
	Prefix       string `json:"prefix"`
	NotAdvertise bool   `json:"not_advertise,omitempty"`
	Cost         int    `json:"cost,omitempty"`       // fixed metric; 0 = the highest component cost
	Substitute   string `json:"substitute,omitempty"` // announced in place of the range (OSPFv2)
}

func (c *OSPFConfig) validateAreas() error {
	seen, shams := map[uint32]bool{}, map[[2]string]bool{}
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
		if err := a.validateOptions(); err != nil { // ospf_areaopts.go
			return err
		}
		if err := validateShams("ospf area "+a.ID, a.ShamLinks, false, shams); err != nil { // ospf_sham.go
			return err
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

	auth *OSPFAuth // for interfaces without their own; it has no key (ospf_areaopts.go)
	// NSSA options
	translate                       string
	suppressFA, noRedist, noDefault bool
	nssaRanges                      []areaRange
	t7Cost                          uint32 // of the type 7 default route
	t7Type                          int
}

type areaRange struct {
	pfx   netip.Prefix
	noAdv bool
	cost  uint32
	tag   uint32       // summary-address
	sub   netip.Prefix // announced instead, if valid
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
	e2   uint32  // type 2 external metric (compared first)
	tag  uint32  // external route tag
	net  bool    // from a network LSA
	t7   bool    // from a type 7 LSA
	pref int     // of an external: the path to its ASBR or forwarding address (pathClass)
	lfa  lfaEnds // with fast-reroute (igp_lfa_proto.go)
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
	a := &ospfArea{id: id, defCost: 1, t7Cost: 1, t7Type: 1}
	o.areas[id] = a
	return a
}

// scopeOf is the flooding scope key: AS-wide LSAs live in area 0 of the key
// space, everything else in its area.
func scopeKey(typ uint8, area uint32) uint32 {
	if typ == lsaExternal || typ == lsaOpaqueAS {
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
	if k.Type == lsaExternal || k.Type == lsaOpaqueAS {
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

// isABR reports whether this router is an area border router: a PE always is, between its
// areas and the VPN backbone (ospf_pe.go).
func (o *OSPF) isABR() bool { return o.pe.on && len(o.ifaces) > 0 || o.attachedABR() }

// attachedABR reports whether this router attaches to the backbone and another area.
func (o *OSPF) attachedABR() bool {
	n, backbone := 0, len(o.vlConf) > 0 // a configured virtual link makes this router an ABR
	for id, a := range o.areas {
		if len(a.ifaces) == 0 {
			continue
		}
		n++
		backbone = backbone || id == 0
	}
	return o.abrByType(n, backbone) // ospf2_opts.go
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
	o.thr.sumDue = time.Time{}
	oldX := o.xlat
	o.xlat = map[lsaKey]bool{}
	o.translateNSSA(want)       // ospf_external.go
	ownExt := map[uint32]bool{} // IDs that are now our own externals' (originateAll)
	for p, id := range o.extIDs() {
		if _, own := o.redist[p]; own {
			ownExt[id] = true
		}
	}
	o.flushStale(want, func(k lsaKey) bool {
		return k.Type == lsaSummary || k.Type == lsaASBRSum || k.Type == lsaExternal && oldX[k] && !ownExt[k.ID]
	})
	limited := false
	for k, body := range want {
		limited = !o.originateIn(k, body) || limited
	}
	if limited {
		o.thr.summariesLimited(time.Now())
	}
}

// summariesInto adds the summary LSAs advertised into area t to want.
func (o *OSPF) summariesInto(t *ospfArea, tbl map[netip.Prefix]*areaRoute, asbrs map[uint32]*areaRoute, want map[lsaKey][]byte) {
	sums := map[netip.Prefix]uint32{} // prefix to metric
	defer func() {
		ids := o.idsFor(lsaSummary, t.id, slices.Collect(maps.Keys(sums)))
		for p, c := range sums {
			if id, ok := ids[p]; ok && c < 0xffffff { // LSInfinity: unreachable
				want[lsaKey{lsaSummary, id, o.rid, t.id}] = encodeSummaryLSA(addrToU32(maskOf(p.Bits())), o.maxed(c, maxSummary))
			}
		}
	}()
	dflt := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if t.kind == "stub" || t.kind != "" && t.noSummary { // the ABR advertises a default route
		sums[dflt] = t.defCost
	}
	if t.noSummary {
		return
	}
	// range summarization of every other area's intra-area routes
	covered := map[netip.Prefix]*areaRange{} // by component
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
		if rg := matchRange(src.ranges, r.pfx); rg != nil {
			covered[r.pfx] = rg
			a := aggs[rg.pfx]
			if a == nil {
				a = &agg{r: rg, src: src}
				aggs[rg.pfx] = a
			}
			a.cost = max(a.cost, r.cost)
		}
	}
	for p, a := range aggs {
		if a.r.sub.IsValid() {
			p = a.r.sub // announced in place of the range
		}
		if a.r.noAdv || !o.ospfSummaryAllowed(p, a.src, t) { // ospf_filter.go
			continue
		}
		c := a.cost
		if a.r.cost > 0 {
			c = a.r.cost
		}
		sums[p] = c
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
		if _, set := sums[p]; !set {
			sums[p] = r.cost
		}
	}
	o.peSummaries(t, tbl, sums) // ospf_pe.go
	if t.external() {
		for rid, r := range asbrs {
			if r.area == t.id || rid == o.rid || allIn(r.nhs, t) {
				continue
			}
			if r.kind == routeInter && r.area != 0 {
				continue
			}
			want[lsaKey{lsaASBRSum, rid, o.rid, t.id}] = encodeSummaryLSA(0, o.maxed(r.cost, maxSummary))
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

	consider := func(v *spfVertex, typ uint8, id uint32, cost uint32, lk routerLink) {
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
			nhI = o.ifaceInArea(a, lk)
			if nhI == nil {
				return
			}
			if typ == lsaRouter { // point-to-point neighbor
				var nb *ospfNbr // while its old address times out, it is there twice
				for _, n := range nhI.nbrs {
					if n.rid == id && (nb == nil || cmp.Or(cmp.Compare(n.state, nb.state), n.since.Compare(nb.since)) > 0) {
						nb = n
					}
				}
				if nb != nil {
					nhA = nb.addr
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
					consider(v, lsaRouter, lk.ID, uint32(lk.Metric), lk)
				case linkTransit:
					consider(v, lsaNetwork, lk.ID, uint32(lk.Metric), lk)
				}
			}
		} else {
			_, rs := decodeNetworkLSA(v.lsa.body())
			for _, r := range rs {
				consider(v, lsaRouter, r, 0, routerLink{})
			}
		}
		v = nil
		for _, w := range t.verts {
			// at equal distance networks come first (RFC 2328 16.1 step 3), so that every
			// equal-cost path to a router is found before the router is settled
			if !w.done && w.dist != ^uint32(0) && (v == nil || w.dist < v.dist ||
				w.dist == v.dist && w.key.Type == lsaNetwork && v.key.Type == lsaRouter) {
				v = w
			}
		}
	}
	return t
}

// ifaceInArea is the interface that a link of our own router LSA describes. A virtual link has
// the address of the interface it leaves through, which can be in the backbone too, and
// several virtual links can have the same.
func (o *OSPF) ifaceInArea(a *ospfArea, lk routerLink) *ospfIface {
	for _, i := range a.ifaces {
		if (i.virt != nil) != (lk.Type == linkVirtual) || i.virt != nil && i.virt.peer != lk.ID {
			continue
		}
		if i.names(lk.Data) {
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
		if n.ifc != nil && n.ifc.sham == nil && n.addr.IsValid() {
			ps = append(ps, PathNH{Addr: n.addr, Ifindex: n.ifc.ifc.Index})
		}
	}
	sortPaths(ps)
	return ps
}

// sortPaths puts equal-cost paths in a fixed order: SPF walks maps, and a route whose
// paths only changed places must not look like a new route.
func sortPaths(ps []PathNH) {
	slices.SortFunc(ps, func(a, b PathNH) int {
		return cmp.Or(a.Ifindex-b.Ifindex, a.Addr.Compare(b.Addr))
	})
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
	if c.pref != cur.pref {
		return cur.pref - c.pref // RFC 2328 16.4.1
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
	if d := o.cfg.FastReroute.hold(); d > 0 || len(o.hold.left)+len(o.hold.ended) > 0 {
		o.hold.farEnd(d, o.mrib, o.farEnds(), time.Now()) // igp_microloop.go
	}
	tbl := map[netip.Prefix]*areaRoute{}
	asbrs := map[uint32]*areaRoute{}
	offer := func(r *areaRoute) {
		cur := tbl[r.pfx]
		switch {
		case cur == nil || r.better(cur) > 0:
			r.nhs = slices.Clip(r.nhs) // it may be a vertex's slice: merging must not write into it
			tbl[r.pfx] = r
		case r.better(cur) == 0:
			cur.lfa.join(r.lfa)
			cur.tag = min(cur.tag, r.tag)
			for _, n := range r.nhs {
				if !slices.Contains(cur.nhs, n) && len(cur.nhs) < ospfMaxPaths {
					cur.nhs = append(cur.nhs, n)
				}
			}
		}
	}
	offerASBR := func(rid uint32, r *areaRoute) {
		cur := asbrs[rid]
		r.lfa.areas(cur != nil && (cur.lfa.multi || cur.area != r.area))
		if cur != nil {
			cur.lfa.areas(r.lfa.multi) // also when it stays the better one
		}
		switch {
		case cur == nil || o.betterASBR(r, cur) > 0: // ospf2_opts.go
			r.nhs = slices.Clip(r.nhs)
			asbrs[rid] = r
		case o.betterASBR(r, cur) == 0:
			cur.lfa.join(r.lfa)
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
				if mask == 0xffffffff {
					continue // its DR suppresses the prefix (RFC 6860 2.2.1)
				}
				p := netip.PrefixFrom(u32ToAddr(v.key.ID&mask), maskBits(u32ToAddr(mask)))
				offer(&areaRoute{pfx: p, cost: v.dist, kind: routeIntra, area: id, nhs: v.nhs, net: true, lfa: endAt(v, 0)})
				continue
			}
			fl, links := decodeRouterLSA(v.lsa.body())
			if fl&0x02 != 0 { // E: AS boundary router
				offerASBR(v.key.Adv, &areaRoute{cost: v.dist, kind: routeIntra, area: id, nhs: v.nhs, lfa: endAt(v, 0)})
			}
			for _, lk := range links {
				if lk.Type == linkStub {
					p := netip.PrefixFrom(u32ToAddr(lk.ID&lk.Data), maskBits(u32ToAddr(lk.Data)))
					offer(&areaRoute{pfx: p, cost: v.dist + uint32(lk.Metric), kind: routeIntra, area: id, nhs: v.nhs, lfa: endAt(v, uint32(lk.Metric))})
				}
			}
		}
	}
	intra := map[netip.Prefix]bool{}
	for p := range tbl {
		intra[p] = true
	}

	// inter-area routes (16.2): an ABR only looks at the backbone's summaries
	abr := o.backboneOnly() // ospf2_opts.go
	for _, id := range ids {
		if abr && id != 0 {
			continue
		}
		a := o.areas[id]
		for k, l := range o.lsdb {
			if k.Area != id || l.Age() == maxAge || k.Adv == o.rid || (k.Type != lsaSummary && k.Type != lsaASBRSum) {
				continue
			}
			if k.Type == lsaSummary && o.pe.looped(l.Options&optDN != 0, 0) {
				continue // a PE advertised it from the VPN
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
			if !usable(nhs) { // ospf_sham.go
				continue
			}
			if k.Type == lsaASBRSum {
				offerASBR(k.ID, &areaRoute{cost: v.dist + metric, kind: routeInter, area: id, nhs: nhs, lfa: endAt(v, metric)})
				continue
			}
			p := netip.PrefixFrom(u32ToAddr(k.ID&mask), maskBits(u32ToAddr(mask)))
			if intra[p] {
				continue
			}
			offer(&areaRoute{pfx: p, cost: v.dist + metric, kind: routeInter, area: id, nhs: nhs, lfa: endAt(v, metric)})
		}
	}

	// AS-external routes (16.4) from type 5 LSAs and the type 7 LSAs of our NSSAs
	for k, l := range o.lsdb {
		if (k.Type != lsaExternal && k.Type != lsaNSSA) || k.Adv == o.rid || l.Age() == maxAge {
			continue
		}
		e, ok := decodeExternalLSA(l.body())
		if !ok || e.Metric == 0xffffff || o.pe.looped(l.Options&optDN != 0, e.Tag) {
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
				asbr = &areaRoute{cost: v.dist, nhs: v.nhs, area: a.id, kind: routeIntra, lfa: endAt(v, 0)}
			}
		} else {
			asbr = asbrs[k.Adv]
		}
		if asbr == nil {
			continue
		}
		r := &areaRoute{pfx: p, kind: routeExt1, nhs: asbr.nhs, area: asbr.area, tag: e.Tag, t7: k.Type == lsaNSSA, lfa: asbr.lfa}
		r.cost, r.pref = e.Metric+asbr.cost, o.pathClass(asbr.kind, asbr.area)
		if e.E2 {
			r.kind, r.cost, r.e2 = routeExt2, asbr.cost, e.Metric
		}
		if !o.viaForwarding(tbl, r, k, e) || !usable(r.nhs) { // ospf_external.go
			continue
		}
		if !e.E2 {
			r.lfa = r.lfa.shift(e.Metric)
		}
		offer(r)
	}

	routes := map[netip.Prefix]*Route{}
	attached, via := map[netip.Prefix]*Route{}, map[netip.Prefix]bool{} // ospf_sham.go
	for p, r := range tbl {
		info := o.pe.info(o.rid, r.vpnType(r.t7), r.area, r.kind == routeExt2)
		if viaSham(r.nhs) {
			via[p] = true // the VPN's route forwards
			continue
		}
		ps := nhPaths(r.nhs)
		if len(ps) == 0 {
			if info != nil {
				attached[p] = &Route{Prefix: p, Proto: "ospf", Metric: r.cost, ospf: info}
			}
			continue
		}
		ps = ps[:min(len(ps), o.cfg.maxPaths())] // sorted, so always the same ones
		metric := r.cost
		if r.kind == routeExt2 {
			metric = r.e2
		}
		routes[p] = &Route{Prefix: p, NextHop: ps[0].Addr, Ifindex: ps[0].Ifindex, Alt: ps[1:], Proto: "ospf", Distance: o.cfg.routeDistance(r.kind == routeIntra, r.kind == routeInter), Metric: metric, Onlink: nhOnlink(r.nhs), Tag: r.tag,
			ospf: info}
	}
	o.discardRoutes(tbl, routes)                       // ospf_summary.go
	o.cfg.distributeIn(routes, o.qol.pol, o.ifaceName) // ospf_redistopts.go
	o.fastReroute(tbl, routes)                         // igp_lfa_proto.go
	o.hold.keep(o.cfg.FastReroute.hold(), o.mrib.failures(), o.routes, routes, func(p netip.Prefix, _ *Route) uint32 {
		if t := tbl[p]; t != nil {
			return t.cost
		}
		return ^uint32(0)
	}, time.Now()) // igp_microloop.go
	o.routes = routes
	o.table, o.asbrs = tbl, asbrs
	moved := !maps.Equal(via, o.sham.via)
	o.sham.via = via         // before the RIB moves: what BGP takes over does not come back as an external
	o.srPublish(tbl, routes) // before the RIB asks for labels (sr_ospf.go)
	o.mrib.SetAttached("ospf", attached)
	o.mrib.Replace("ospf", o.teAutoroute(tbl, routes)) // te_auto.go
	if moved {
		o.updateRedist()
	}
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
		if o.isABR() && (!o.pe.on || o.hasExternalArea()) || binary.BigEndian.Uint32(body[8:]) == 0 {
			// a border router announces its own externals itself, and only an LSA with a
			// forwarding address may be translated (RFC 3101 2.4)
			opts = 0
		}
	case lsaExternal:
	default:
		if a := o.areas[k.Area]; a != nil {
			opts = a.options()
		}
	}
	if o.dnFor(k, body) { // ospf_pe.go
		opts |= optDN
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
