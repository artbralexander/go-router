package main

import (
	"log/slog"
	"net/netip"
	"slices"
)

// Next hop resolution. A next hop that is not on a connected network is resolved
// through the selected route that covers it, whatever its protocol, and so on until
// the chain ends at a gateway on a known interface. The FIB gets those gateways, so
// neither the kernel nor VPP ever resolves anything.
//
// The rules that keep this free of loops and of oscillation:
//
//   - A route never resolves through itself, nor through a prefix that is already
//     in the chain. Such a prefix is passed over and the next less specific one is
//     tried, as FRR's zebra does (nexthop_active, "continue_up_tree").
//   - The chain is walked to its end every time, through the routes selected now: two
//     routes cannot keep each other alive after what both stood on has gone.
//   - It follows that replacing the route of a prefix by another usable one never
//     makes a third route unusable. If the new route's chain Q -> ... -> end meets
//     the third route's own way to Q at some Z, then Z reaches the end without Q.
//     So a selection that is repeated until nothing changes ends.
//     (TestResolveSettles tries it. It holds only for chains within maxResolveDepth,
//     hence the generous limit; maxFlips bounds the work beyond it.)
//
// What does not carry a next hop:
//
//   - a discard route (Null0, unreachable, prohibit) or a route into a VPN, EVPN or
//     WireGuard tunnel: the next hop is unreachable, and a less specific route is not
//     used in its place;
//   - a default route learned by BGP: it would make every next hop reachable. A
//     connected, static or IGP default route does count;
//   - the default route of a PPPoE session, unless another default stands behind it
//     (carrierOf in pppoe_route.go);
//   - any BGP route, when the address is on a connected network: it is a neighbor. For the
//     gateway of a type 5 route the EVPN route of the host does count (evpn_gwip.go);
//   - any BGP route, for a labelled packet (labeled unicast, VPN transport): the router
//     at the other end of a plain BGP route has not allocated the label. The LU route
//     itself does carry the next hops of plain routes, with its label.

const (
	maxResolveDepth = 32   // routes in one chain
	maxResolveSteps = 1024 // lookups in one resolution, over all the branches tried
	maxFlips        = 16   // selection changes of one prefix in one cascade
)

// ribKey names a prefix of a table: "" is the default one.
type ribKey struct {
	vrf string
	p   netip.Prefix
}

// resHop is one directly reachable gateway toward a next hop.
type resHop struct {
	PathNH              // without labels
	fec    netip.Prefix // whose LDP label leads to where the chain ends; invalid: none
	under  []uint32     // labels of the labeled unicast routes on the way, below that one
	onlink bool         // the gateway is on no connected network of this table
	bgp    bool         // a BGP route is part of the chain
	vni    uint32       // the gateway is a VTEP, reached over this L3VNI (evpn_gwip.go)
	segs   []uint32     // the segments of a TI-LFA repair for fec, which lead to PathNH.end
}

// resolved is the outcome of resolving one next hop.
type resolved struct {
	gen     uint64
	ok      bool
	direct  bool     // on a connected network: hops is empty
	ifindex int      // direct: the interface
	shared  bool     // direct: the kernel, asked for the network, might take another interface
	hops    []resHop // the gateways otherwise
	metric  uint32   // IGP cost to the next hop
	deep    bool     // not ok because the chain is too long
	used    []ribKey // the routes the result stands on, also those in other tables

	touched []netip.Prefix // every selected route looked at
	addrs   []netip.Addr   // every address looked up: a change that covers none of them does not matter
}

type resKey struct {
	a       netip.Addr
	igp     bool
	overlay bool
}

type resolver struct {
	m       *MainRIB
	overlay bool           // routes to other VTEPs carry the next hop too
	origin  ribKey         // a route in another table that asks: it must not be used
	visited []netip.Prefix // the chain so far
	// failed are prefixes that lead nowhere, or only back into the chain. They need
	// no second try while that chain stands, which keeps the walk linear.
	failed  []netip.Prefix
	touched []netip.Prefix
	addrs   []netip.Addr
	depth   int // routes in the chain, without the one that asks: whether that is selected must not matter
	steps   int
}

// better is the order of candidates for one prefix.
func (r *Route) better(o *Route) bool {
	if r.Distance != o.Distance {
		return r.Distance < o.Distance
	}
	if r.secondary() != o.secondary() {
		return o.secondary() // OSPFv3's IPv4 routes yield (ospf6_af.go)
	}
	if r.Metric != o.Metric {
		return r.Metric < o.Metric
	}
	return r.Proto < o.Proto
}

// excluded reports whether the entry of r's own prefix is off limits for r's next
// hop. It is not while a better candidate of another protocol is selected: r does not
// forward then, and BGP still wants to know whether the path is valid (a loopback in
// both the IGP and iBGP, whose next hop is itself). Caller holds mu.
func (m *MainRIB) excluded(r *Route) bool {
	e := m.table[r.Prefix]
	if e == nil || e.sel == nil || e.sel.Proto == protoPPPoE { // it would keep itself alive (carrierOf)
		return true
	}
	return e.sel.Proto != "connected" && (e.sel.Proto == r.Proto || !e.sel.better(r))
}

// resolve resolves next hop a, for the candidate r unless that is nil. With igp, BGP
// routes are not used. Caller holds mu.
func (m *MainRIB) resolve(a netip.Addr, r *Route, igp bool) *resolved {
	return m.resolveIn(a, r, igp, r != nil && r.overlay)
}

func (m *MainRIB) resolveIn(a netip.Addr, r *Route, igp, overlay bool) *resolved {
	k := resKey{a, igp, overlay}
	c := m.resCache[k]
	if c == nil || c.gen != m.resGen {
		c = (&resolver{m: m, overlay: overlay}).run(a, igp)
		if m.resCache == nil || len(m.resCache) > 4096 {
			m.resCache = map[resKey]*resolved{}
		}
		m.resCache[k] = c
	}
	if r == nil || !slices.Contains(c.touched, r.Prefix) || !m.excluded(r) {
		return c
	}
	return (&resolver{m: m, overlay: overlay, visited: []netip.Prefix{r.Prefix}}).run(a, igp)
}

// resolvePath resolves one path of r.
func (m *MainRIB) resolvePath(r *Route, h PathNH) *resolved {
	if onLink(h) { // a neighbor known by its interface (bgp_unnum.go)
		return &resolved{ok: true, direct: true, ifindex: h.Ifindex}
	}
	return m.resolve(h.Addr, r, r.lu || len(h.Labels) > 0)
}

func (x *resolver) run(a netip.Addr, igp bool) *resolved {
	out := x.hop(a, igp)
	out.gen, out.touched, out.addrs = x.m.resGen, x.touched, x.addrs
	return &out
}

// coverRoutes lists the selected routes that contain a, the longest first.
func (m *MainRIB) coverRoutes(a netip.Addr) []*Route {
	var out []*Route
	fam, maxBits := 0, 32
	if a.Is6() {
		fam, maxBits = 1, 128
	}
	for bits := maxBits; bits >= 0; bits-- {
		if m.nlen[fam][bits] == 0 {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if e := m.table[p]; e != nil && e.carrier != nil {
			out = append(out, e.carrier)
		}
	}
	return out
}

func (x *resolver) hop(a netip.Addr, igp bool) resolved {
	x.steps++
	if x.depth >= maxResolveDepth || x.steps > maxResolveSteps {
		return resolved{deep: true}
	}
	if !slices.Contains(x.addrs, a) {
		x.addrs = append(x.addrs, a)
		x.m.watchAddr(a)
	}
	var cover []*Route
	neighbor := -1 // the connected route, when it is the longest match but for BGP
	seen := false
	for _, r := range x.m.coverRoutes(a) {
		if r.Proto == "bgp" && (igp || r.Prefix.Bits() == 0) {
			continue
		}
		x.touched = append(x.touched, r.Prefix)
		if slices.Contains(x.visited, r.Prefix) || x.origin.p.IsValid() && slices.Contains(r.via, x.origin) {
			continue
		}
		if r.Proto != "bgp" && !seen {
			seen = true
			if r.Proto == "connected" {
				neighbor = len(cover)
			}
		}
		cover = append(cover, r)
	}
	if neighbor >= 0 {
		// a host of a connected subnet may be behind another VTEP: its own route says so
		if at := slices.IndexFunc(cover[:neighbor], func(r *Route) bool { return x.overlay && r.Encap == "vxlan" }); at >= 0 {
			neighbor = at
		}
		cover = cover[neighbor:]
	}
	for _, r := range cover {
		key := ribKey{x.m.name, r.Prefix}
		if r.Proto == "connected" {
			return resolved{ok: true, direct: true, ifindex: r.Ifindex, shared: r.shared, used: []ribKey{key}}
		}
		if r.Type != "" || r.Encap != "" && !(x.overlay && r.Encap == "vxlan") {
			return resolved{}
		}
		if slices.Contains(x.failed, r.Prefix) {
			continue
		}
		nfail := len(x.failed)
		out := resolved{used: append([]ribKey{key}, r.via...)}
		if r.Proto != "bgp" {
			out.metric = r.Metric
		}
		x.visited = append(x.visited, r.Prefix)
		x.depth++
		if igp {
			r = x.m.teLabelled(r) // te_rib.go
		}
		for _, pa := range r.paths() {
			x.path(&out, a, r, pa, igp)
		}
		x.visited = x.visited[:len(x.visited)-1]
		x.depth--
		if out.ok = len(out.hops) > 0; out.ok {
			x.failed = x.failed[:nfail] // what failed because of r may work beside it
			return out
		}
		if out.deep {
			return resolved{deep: true} // not the less specific route: that is another way
		}
		x.failed = append(x.failed, r.Prefix)
	}
	return resolved{}
}

// path adds the gateways of path pa of r, which covers a, to out.
func (x *resolver) path(out *resolved, a netip.Addr, r *Route, pa PathNH, igp bool) {
	bgp := r.Proto == "bgp"
	h := resHop{PathNH: PathNH{Addr: pa.Addr, Ifindex: pa.Ifindex}, fec: r.Prefix, under: pa.Labels, onlink: r.Onlink, bgp: bgp, vni: r.VNI}
	if pa.end != "" {
		h.end, h.segs, h.under = pa.end, pa.Labels, nil
	}
	if f, ok := x.m.teTunnel(pa.Ifindex); ok { // te_rib.go
		if !f.up() {
			return
		}
		h.Addr, h.onlink = f.Tail, false
		if a == f.Tail {
			h.fec = netip.PrefixFrom(a, 32)
		}
		out.hops = append(out.hops, h)
		return
	}
	switch {
	case !pa.Addr.IsValid():
		if pa.Ifindex == 0 {
			return
		}
		h.onlink = false
		if r.Proto == "static" || r.Proto == "leak" || r.Proto == protoPPPoE || r.Proto == protoIKEv2 || r.Proto == protoPPP {
			h.Addr = a // a destination routed to an interface is itself the neighbor there
		}
	case pa.Ifindex != 0 || pa.Addr.IsLinkLocalUnicast():
		if bgp || len(pa.Labels) > 0 && pa.end == "" {
			h.fec = netip.Prefix{} // the gateway is the BGP next hop, or the labels are complete
		}
	default:
		labelled := igp || r.lu || len(pa.Labels) > 0
		failed := x.failed
		if labelled != igp {
			x.failed = nil // by other rules
		}
		sub := x.hop(pa.Addr, labelled)
		if labelled != igp {
			x.failed = failed
		}
		if !sub.ok {
			out.deep = out.deep || sub.deep
			return
		}
		if ps := x.m.steered(r.Prefix, pa); len(ps) > 0 && r.VNI == 0 { // srte_rib.go: the labels are complete
			out.used = append(out.used, sub.used...)
			for _, s := range ps {
				out.hops = append(out.hops, resHop{PathNH: PathNH{Addr: s.Addr, Ifindex: s.Ifindex}, under: slices.Concat(s.Labels, pa.Labels), onlink: true, bgp: true})
			}
			return
		}
		if s, ok := x.m.steered6(r.Prefix, r, pa); ok && !igp && r.VNI == 0 {
			out.used = append(out.used, sub.used...)
			out.hops = append(out.hops, resHop{PathNH: s, bgp: true})
			return
		}
		if bgp && (len(out.hops) == 0 || sub.metric < out.metric) {
			out.metric = sub.metric // a BGP route's own metric is its MED
		}
		out.used = append(out.used, sub.used...)
		if sub.direct {
			h.Ifindex = sub.ifindex
			if bgp {
				h.fec = netip.Prefix{}
			}
			break
		}
		for _, s := range sub.hops {
			if !bgp && !s.bgp && s.end == "" {
				s.fec = r.Prefix
			}
			s.under = append(slices.Clone(s.under), pa.Labels...)
			s.bgp = s.bgp || bgp
			out.hops = append(out.hops, s)
		}
		return
	}
	out.hops = append(out.hops, h)
}

// labelHop returns the gateway with the labels to push toward the next hop: LDP's
// for the end of the chain, then those of the labeled unicast routes. It is false when
// the packet would need a transport label that no neighbor has given: without it, a
// router on the way would get a label it does not know.
func (m *MainRIB) labelHop(x resHop) (PathNH, bool) {
	hop := x.PathNH
	if f, ok := m.teTunnel(hop.Ifindex); ok { // te_rib.go
		l, ok := m.teLabel(x.fec, f)
		hop.Labels = append(slices.Clone(l), x.under...)
		return hop, ok || len(x.under) == 0
	}
	bound := false
	if hop.end != "" { // TI-LFA (igp_tilfa.go)
		hop.Labels = x.segs
		if hop, bound = m.repairLabels(x.fec, hop); !bound && len(x.under) > 0 {
			return hop, false
		}
	} else if m.labeler != nil && x.fec.IsValid() && hop.Addr.IsValid() {
		var v uint32
		if v, bound = m.labeler(x.fec, srNH(hop)); bound && v != ldpImplicitNull {
			hop.Labels = []uint32{v}
		}
		if !bound && len(x.under) > 0 {
			return hop, false
		}
	}
	if len(x.under) > 0 {
		hop.Labels = append(slices.Clone(hop.Labels), x.under...)
	}
	return hop, true
}

// repairWhole reports whether a repair is a label switched path to the next hop, so that a
// label may go under it.
func (m *MainRIB) repairWhole(x resHop) bool {
	_, ok := m.repairLabels(x.fec, PathNH{end: x.end})
	return ok
}

// resolveRoute returns the route to program for r: itself when its next hop
// is on a connected network, a copy through the gateways found otherwise, or nil
// while the next hop is unreachable. bgp tells that a BGP route is on the way.
func (m *MainRIB) resolveRoute(p netip.Prefix, r *Route) (want *Route, bgp bool) {
	hops := r.paths()
	var out []PathNH
	direct, onlink := true, false
	vni, first := uint32(0), true // of the first gateway
	// what each of out gets of the traffic, when the route has weights: a next hop
	// behind several gateways is split over them, and a gateway of several adds up
	var shares []float64
	weighted, mixed := slices.ContainsFunc(hops, func(h PathNH) bool { return h.Weight > 0 }), false
	policy := false // of a segment routing policy: several segment lists may start at one gateway
	add := func(h PathNH, share float64) {
		if i := slices.IndexFunc(out, func(x PathNH) bool {
			return x.Addr == h.Addr && x.Ifindex == h.Ifindex && x.pol == h.pol && (!policy || slices.Equal(x.Labels, h.Labels))
		}); i >= 0 {
			shares[i] += share
			mixed = true
			return
		}
		if len(out) < maxNextHops {
			out, shares = append(out, h), append(shares, share)
		}
	}
	for _, h := range hops {
		rs := m.resolvePath(r, h)
		if ps := m.steered(p, h); rs.ok && len(ps) > 0 && (first || vni == 0) { // srte_rib.go
			direct, onlink, first = false, true, false
			mixed, policy = mixed || len(ps) > 1, true
			total := 0.0
			for _, x := range ps {
				total += float64(max(x.Weight, 1))
			}
			for _, x := range ps {
				weighted = weighted || x.Weight > 0
				share := float64(max(h.Weight, 1)) * float64(max(x.Weight, 1)) / total
				add(PathNH{Addr: x.Addr, Ifindex: x.Ifindex, Labels: slices.Concat(x.Labels, h.Labels), Weight: h.Weight}, share)
			}
			policy = false
			continue
		}
		if s, ok := m.steered6(p, r, h); rs.ok && ok && (first || vni == 0) {
			direct, first = false, false
			s.Weight = h.Weight
			add(s, float64(max(h.Weight, 1)))
			continue
		}
		switch {
		case !rs.ok:
		case rs.direct:
			if p.Addr().Is6() && h.Addr.Is4() {
				h.Ifindex = rs.ifindex
				direct, onlink = false, true
			} else if rs.shared && h.Ifindex == 0 {
				h.Ifindex = rs.ifindex // else the kernel takes the interface that was there first
				direct = false
			}
			if !first && vni != 0 {
				continue
			}
			first = false
			add(h, float64(max(h.Weight, 1)))
		default:
			direct = false
			mixed = mixed || len(rs.hops) > 1
			for _, x := range rs.hops {
				via, ok := m.labelHop(x)
				if !ok || !first && x.vni != vni || m.grKeepsLU(p, r, x) {
					continue // a route goes to VTEPs or to hosts, not to both
				}
				vni, first = x.vni, false
				if x.end != "" && len(h.Labels) > 0 && !m.repairWhole(x) {
					continue
				}
				via.Weight = h.Weight
				// A BGP-LU service label sits below the transport label.
				if len(h.Labels) > 0 {
					via.Labels = append(slices.Clone(via.Labels), h.Labels...)
				}
				onlink = onlink || x.onlink || p.Addr().Is6() && via.Addr.Is4()
				bgp = bgp || x.bgp
				add(via, float64(max(h.Weight, 1))/float64(len(rs.hops)))
			}
		}
	}
	if len(out) == 0 {
		return nil, bgp
	}
	if direct && len(out) == len(hops) {
		return r, false
	}
	if weighted && mixed {
		for i, w := range bwWeights(shares) { // bgp_linkbw.go
			out[i].Weight = w
		}
	}
	cp := *r
	if vni != 0 {
		cp.Encap, cp.VNI = "vxlan", vni
	}
	if slices.ContainsFunc(out, func(h PathNH) bool { return h.pol != 0 }) { // srv6_policy.go
		cp.Encap = "srv6"
		for i, h := range out {
			if h.pol != 0 && len(out) > 1 && p.Addr().Is6() {
				out[i].Addr = srv6GW
			}
		}
	}
	if onlink {
		cp.Onlink = true
		for i, h := range out {
			if h.Ifindex == 0 { // an on-link gateway needs its interface
				out[i].Ifindex = m.resolve(h.Addr, nil, true).ifindex
			}
		}
	}
	cp.SID, cp.pol = out[0].SID, out[0].pol
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Weight, cp.Alt = out[0].Addr, out[0].Ifindex, out[0].Labels, out[0].Weight, nil
	if len(out) > 1 {
		cp.Alt = out[1:]
	}
	return &cp, bgp
}

// usable reports whether r can forward: a route that needs its next hop resolved
// is usable once one of its next hops is reachable. Caller holds mu.
func (m *MainRIB) usable(r *Route) bool {
	if !r.needsResolve() && m.teUsable(r) {
		return true
	}
	if r.Backup != nil && m.usable(r.Backup) {
		return true // rib_pic.go
	}
	if !r.needsResolve() {
		return false
	}
	for _, h := range r.paths() {
		if m.resolvePath(r, h).ok {
			return true
		}
	}
	return false
}

// Usable is usable for a route that may not be in the RIB yet: a static route must
// not be offered while only itself would reach its gateway.
func (m *MainRIB) Usable(r *Route) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usable(r)
}

// nhState is what the main RIB says about a next hop.
type nhState struct {
	ok     bool
	metric uint32 // IGP cost
	chain  []netip.Prefix
}

func (r *resolved) state() nhState { return nhState{r.ok, r.metric, r.touched} }

// NextHopState reports whether next hop a can be reached and at what IGP cost
// (0 on a connected network). BGP uses it to leave unreachable paths out of best path
// selection and to prefer the nearest exit. lu asks for a labeled unicast path.
func (m *MainRIB) NextHopState(a netip.Addr, lu bool) nhState {
	return m.nextHopState(nhKey{addr: a, lu: lu})
}

func (m *MainRIB) nextHopState(k nhKey) nhState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolveIn(k.addr, nil, k.lu, k.overlay).state()
}

// PathState is NextHopState for the next hop of r (all), and the same for r itself,
// which must not resolve through its own prefix (own).
func (m *MainRIB) PathState(r *Route) (all, own nhState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolveIn(r.NextHop, nil, r.lu, r.overlay).state(), m.resolve(r.NextHop, r, r.lu).state()
}

// Gateways returns the directly reachable gateways toward a, each with its output
// interface and labels, for a route in another table that leaves through this one, and
// the routes they stand on. It returns nothing when a is unreachable. origin is the
// asking route, which must not be among those (zero: do not check).
func (m *MainRIB) Gateways(a netip.Addr, origin ribKey) ([]PathNH, []ribKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a = a.Unmap()
	var rs *resolved
	if origin.p.IsValid() {
		rs = (&resolver{m: m, origin: origin}).run(a, false)
	} else {
		rs = m.resolve(a, nil, false)
	}
	if !rs.ok {
		return nil, nil
	}
	if rs.direct {
		return []PathNH{{Addr: a, Ifindex: rs.ifindex}}, rs.used
	}
	var out []PathNH
	for _, x := range rs.hops {
		p := x.PathNH
		if x.bgp || len(x.under) > 0 || x.end != "" {
			// the routers on the way need not know what BGP told this one
			var ok bool
			if p, ok = m.labelHop(x); !ok {
				continue
			}
		}
		if p.Ifindex == 0 && p.Addr.IsValid() {
			p.Ifindex = m.resolve(p.Addr, nil, true).ifindex
		}
		if p, ok := m.teExpand(p); ok && p.Ifindex != 0 {
			out = appendPath(out, p)
		}
	}
	return out, rs.used
}

// ---------------------------------------------------------------- dependencies

func (m *MainRIB) watchAddr(a netip.Addr) {
	if i, ok := slices.BinarySearchFunc(m.watch, a, netip.Addr.Compare); !ok {
		m.watch = slices.Insert(m.watch, i, a)
	}
}

// watched returns the addresses in p that a resolution has looked up.
func (m *MainRIB) watched(p netip.Prefix) []netip.Addr {
	i, _ := slices.BinarySearchFunc(m.watch, p.Masked().Addr(), netip.Addr.Compare)
	j := i
	for j < len(m.watch) && p.Contains(m.watch[j]) {
		j++
	}
	return m.watch[i:j]
}

// setDeps records which addresses the candidates of p were resolved through, at any
// depth. Caller holds mu.
func (m *MainRIB) setDeps(p netip.Prefix, e *ribEntry) {
	var next []netip.Addr
	shared := false // next belongs to the cache
	cands := e.cands
	for _, r := range e.cands {
		if r.Backup != nil {
			cands = append(slices.Clone(cands), r.Backup) // rib_pic.go
		}
	}
	for _, r := range cands {
		if !r.needsResolve() {
			continue
		}
		for _, h := range r.paths() {
			if !h.Addr.IsValid() {
				continue
			}
			addrs := m.resolvePath(r, h).addrs
			if next == nil {
				next, shared = addrs, true
				continue
			}
			for _, a := range addrs {
				if !slices.Contains(next, a) {
					if shared {
						next, shared = slices.Clone(next), false
					}
					next = append(next, a)
				}
			}
		}
	}
	if slices.Equal(e.deps, next) {
		return
	}
	for _, a := range e.deps {
		if !slices.Contains(next, a) {
			delete(m.deps[a], p)
			if len(m.deps[a]) == 0 {
				delete(m.deps, a)
			}
		}
	}
	if m.deps == nil {
		m.deps = map[netip.Addr]map[netip.Prefix]struct{}{}
	}
	for _, a := range next {
		if m.deps[a] == nil {
			m.deps[a] = map[netip.Prefix]struct{}{}
			m.watchAddr(a)
		}
		m.deps[a][p] = struct{}{}
	}
	e.deps = next
}

// reselect picks the best route for p, syncs the FIB, and does the same for every
// prefix that this changes something for, at any depth. Caller holds mu.
func (m *MainRIB) reselect(p netip.Prefix) bool {
	if len(m.watch) > 1024+2*len(m.deps) { // forget addresses nobody asks about any more
		m.resCache, m.watch = nil, m.watch[:0]
		for a := range m.deps {
			m.watch = append(m.watch, a)
		}
		slices.SortFunc(m.watch, netip.Addr.Compare)
	}
	if !m.selectOne(p) {
		return false
	}
	var flips map[netip.Prefix]int
	logged := false
	for queue := []netip.Prefix{p}; len(queue) > 0; queue = queue[1:] {
		for _, a := range slices.Clone(m.watched(queue[0])) {
			for q := range m.deps[a] {
				if !m.selectOne(q) {
					continue
				}
				if flips == nil {
					flips = map[netip.Prefix]int{}
				}
				if flips[q]++; flips[q] > maxFlips { // see the top of the file: not expected
					if !logged {
						slog.Error("route selection does not settle", "vrf", m.name, "prefix", q)
						logged = true
					}
					continue
				}
				queue = append(queue, q)
			}
		}
	}
	return true
}
