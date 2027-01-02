package main

// Local route leaking between VRFs (docs/vrf-vpn.md#local-route-leaking): a VRF
// imports the routes of every other VRF on this router whose export route targets
// it imports, as IOS and FRR do, without BGP or MPLS. The routes of the source
// VRF's table (connected, IGP, BGP from its CEs; static ones by vrfleak_static.go) are copied into the
// importing VRF's RIB as protocol "leak", distance 200 (like VPN routes), with the
// source's gateways and interfaces, so the kernel or VPP forwards them straight
// out of the other VRF's interface. Routes imported from elsewhere (VPN, EVPN,
// WireGuard, other leaks) are not passed on: a leaked route carries its source
// VRF (LeakFrom), the origin-VRF marker.
//
// The source's export map and the importer's import map filter the routes. They
// see the route's BGP attributes when it is in the source VRF's BGP table (else
// origin incomplete and the metric as MED), its protocol and tag, and the
// source's export route targets; "set metric" and "set tag" change the leaked RIB
// route, the BGP set clauses the path the importer's BGP gets (vrfleak_bgp.go).

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

const leakDistance = 200

// leakPair is one direction: dst imports src's routes.
type leakPair struct {
	Src, Dst             string
	ExportMap, ImportMap string
	RTs                  []string // the route targets they share
	Statics              bool     // static routes too that BGP does not have (vrfleak_static.go)
}

// leakPairs lists the local leaks the configuration asks for.
func leakPairs(c *Config) []leakPair {
	type rts struct{ imp, exp []uint64 }
	got := map[string]rts{}
	for _, v := range c.VRFs {
		imp, err1 := parseRTs(v.RouteTargets, v.ImportRT)
		exp, err2 := parseRTs(v.RouteTargets, v.ExportRT)
		if err1 != nil || err2 != nil {
			continue
		}
		got[v.Name] = rts{imp, exp}
	}
	var out []leakPair
	for _, src := range c.VRFs {
		for _, dst := range c.VRFs {
			if src.Name == dst.Name {
				continue
			}
			var shared []string
			for _, rt := range got[src.Name].exp {
				if slices.Contains(got[dst.Name].imp, rt) {
					shared = append(shared, fmtRT(rt))
				}
			}
			if len(shared) > 0 {
				out = append(out, leakPair{Src: src.Name, Dst: dst.Name, ExportMap: src.ExportMap, ImportMap: dst.ImportMap, RTs: shared,
					Statics: src.ExportStatic != nil && *src.ExportStatic})
			}
		}
	}
	return out
}

func fmtRT(rt uint64) string {
	s := rtStrings([]uint64{rt})
	if len(s) == 1 {
		return s[0]
	}
	return fmt.Sprint(rt)
}

// leakable reports whether a route of the source table may be passed on.
func leakable(r Route) bool {
	return r.Proto != "leak" && r.Proto != ownProto && r.Proto != protoPPPoE && r.LeakFrom == "" && r.Encap == "" && len(r.Labels) == 0 && r.VNI == 0 && !r.wgPeer.IsValid() && !r.overlay && !r.babelHeld()
}

// leakRoute builds the importer's route from a source route; nil when its next
// hops cannot be reached in the source table.
func leakRoute(src *MainRIB, r Route) *Route {
	out := &Route{Prefix: r.Prefix, Proto: "leak", Distance: leakDistance, Metric: r.Metric, Type: r.Type, Tag: r.Tag}
	if r.Type != "" {
		return out
	}
	if r.Proto == "connected" || !r.NextHop.IsValid() {
		if r.Ifindex == 0 {
			return nil
		}
		out.Ifindex = r.Ifindex
		return out
	}
	var paths []PathNH
	out.via = append([]ribKey{{src.name, r.Prefix}}, r.via...)
	for _, p := range r.paths() {
		if p.Ifindex != 0 {
			paths = append(paths, PathNH{Addr: p.Addr, Ifindex: p.Ifindex, Weight: p.Weight})
			continue
		}
		gws, via := src.Gateways(p.Addr, ribKey{})
		out.via = append(out.via, via...)
		for _, g := range gws {
			g.Weight = p.Weight
			paths = append(paths, g)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	paths = slices.CompactFunc(paths, func(a, b PathNH) bool { return a.Addr == b.Addr && a.Ifindex == b.Ifindex })
	// the gateway is on a subnet of the other table: onlink, as nexthop-vrf statics
	out.NextHop, out.Ifindex, out.Labels, out.Weight, out.Onlink = paths[0].Addr, paths[0].Ifindex, paths[0].Labels, paths[0].Weight, true
	out.Alt = paths[1:]
	if len(out.Alt) == 0 {
		out.Alt, out.Weight = nil, 0
	}
	return out
}

// leakFilter applies the export and import maps to the leaked route rt of the
// source route src; best is src's prefix in the source VRF's BGP table (nil when
// it is not there). It returns the attributes after the maps, or false to drop.
func leakFilter(pol *routePolicy, pr leakPair, src Route, rt *Route, best *pathAttrs, rts []uint64) (*pathAttrs, bool) {
	var a *pathAttrs
	if best != nil {
		a = best.clone()
	} else {
		a = &pathAttrs{Origin: originIncomplete, MED: rt.Metric, HasMED: true}
	}
	setRouteTargets(a, slices.Clone(rts))
	if pr.ExportMap == "" && pr.ImportMap == "" {
		return a, true
	}
	med, hasMED := a.MED, a.HasMED
	r := &polRoute{n: prefixNLRI(rt.Prefix), a: a, proto: src.Proto, tag: src.Tag}
	if !pol.Apply(pr.ExportMap, r) || !pol.Apply(pr.ImportMap, r) {
		return nil, false
	}
	if r.a.HasMED && (r.a.MED != med || !hasMED) {
		rt.Metric = r.a.MED
	}
	rt.Tag = r.tag
	return r.a, true
}

// vrfLeaker keeps the "leak" routes of every importing VRF in step with its sources.
type vrfLeaker struct {
	ribOf func(string) *MainRIB
	bgpOf func(string) *BGP // a VRF's BGP instance, or nil (vrfleak_bgp.go)
	log   *slog.Logger

	mu     sync.Mutex
	pairs  []leakPair
	rts    map[string][]uint64 // export route targets per source, for the maps
	pol    *routePolicy
	held   map[string]map[string]int // static routes not leaked, per importing VRF and source
	counts map[string]int            // leaked routes per importing VRF
	leaked map[string][]LeakedRoute  // per importing VRF
	bgpIn  map[string]*leakBGPIn     // paths imported into each VRF's BGP (vrfleak_bgp.go)
	dsts   map[string]*MainRIB
	kick   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
}

func newVRFLeaker(ribOf func(string) *MainRIB) *vrfLeaker {
	return &vrfLeaker{ribOf: ribOf, log: slog.With("proto", "vrf-leak"), kick: make(chan struct{}, 1),
		held: map[string]map[string]int{}, counts: map[string]int{}, dsts: map[string]*MainRIB{}, leaked: map[string][]LeakedRoute{}, bgpIn: map[string]*leakBGPIn{}}
}

func (l *vrfLeaker) configure(ctx context.Context, c *Config) {
	l.mu.Lock()
	l.pairs = leakPairs(c)
	l.pol = c.policy
	l.rts = map[string][]uint64{}
	for _, v := range c.VRFs {
		if exp, err := parseRTs(v.RouteTargets, v.ExportRT); err == nil {
			l.rts[v.Name] = exp
		}
	}
	l.mu.Unlock()
	l.sync()
	if l.cancel == nil && ctx != nil {
		ctx, l.cancel = context.WithCancel(ctx)
		l.done = make(chan struct{})
		go l.follow(ctx)
	}
}

func (l *vrfLeaker) poke() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// follow re-leaks when a source table changes (at most every 200 ms) and every
// 2 s, which also picks up VRF tables that were restarted.
func (l *vrfLeaker) follow(ctx context.Context) {
	defer close(l.done)
	subs := map[*MainRIB]<-chan struct{}{}
	merged := make(chan struct{}, 1)
	stops := map[*MainRIB]chan struct{}{}
	defer func() {
		for m, ch := range subs {
			close(stops[m])
			m.Unsubscribe(ch)
		}
	}()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		// follow every source table that exists now
		l.mu.Lock()
		want := map[*MainRIB]bool{}
		for _, p := range l.pairs {
			if m := l.ribOf(p.Src); m != nil {
				want[m] = true
			}
		}
		l.mu.Unlock()
		for m := range want {
			if _, ok := subs[m]; !ok {
				ch, stop := m.Subscribe(), make(chan struct{})
				subs[m], stops[m] = ch, stop
				go func() {
					for {
						select {
						case <-stop:
							return
						case _, ok := <-ch:
							if !ok {
								return
							}
							select {
							case merged <- struct{}{}:
							default:
							}
						}
					}
				}()
			}
		}
		for m, ch := range subs {
			if !want[m] {
				close(stops[m])
				m.Unsubscribe(ch)
				delete(subs, m)
				delete(stops, m)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.kick:
		case <-merged:
			time.Sleep(200 * time.Millisecond)
		}
		l.sync()
	}
}

// sync recomputes every importing VRF's leaked routes.
func (l *vrfLeaker) sync() {
	l.mu.Lock()
	defer l.mu.Unlock()
	byDst := map[string][]leakPair{}
	for _, p := range l.pairs {
		byDst[p.Dst] = append(byDst[p.Dst], p)
	}
	// importers that no longer import anything lose their routes
	for name, m := range l.dsts {
		if l.ribOf(name) != m {
			// the VRF was restarted: its old table is gone with its routes
			delete(l.dsts, name)
			delete(l.counts, name)
			delete(l.leaked, name)
		} else if _, ok := byDst[name]; !ok {
			m.Replace("leak", nil)
			delete(l.dsts, name)
			delete(l.counts, name)
			delete(l.leaked, name)
		}
	}
	for name := range l.bgpIn {
		if _, ok := byDst[name]; !ok {
			l.syncBGP(name, nil, nil)
		}
	}
	bests := map[string]map[netip.Prefix]*pathAttrs{} // per source VRF
	for _, dst := range sortedKeys(byDst) {
		dm := l.ribOf(dst)
		if dm == nil {
			continue
		}
		want := map[netip.Prefix]*Route{}
		bgpWant := map[netip.Prefix]leakBGPPath{}
		var list []LeakedRoute
		held := map[string]int{}
		pairs := byDst[dst]
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].Src < pairs[j].Src })
		for _, pr := range pairs {
			sm := l.ribOf(pr.Src)
			if sm == nil {
				continue
			}
			sb, ok := bests[pr.Src]
			if !ok {
				if l.bgpOf != nil {
					sb = bgpBests(l.bgpOf(pr.Src))
				}
				bests[pr.Src] = sb
			}
			for _, r := range sm.Selected() {
				if !leakable(r) || want[r.Prefix] != nil {
					continue // the first source (by name) wins a prefix several export
				}
				best := sb[r.Prefix]
				if r.Proto == "static" && best == nil && !pr.Statics {
					held[pr.Src]++
					continue
				}
				lr := leakRoute(sm, r)
				if lr == nil {
					continue
				}
				a, ok := leakFilter(l.pol, pr, r, lr, best, l.rts[pr.Src])
				if !ok {
					continue
				}
				lr.LeakFrom = pr.Src
				want[r.Prefix] = lr
				lv := LeakedRoute{Prefix: r.Prefix.String(), From: pr.Src, To: dst, Proto: r.Proto, Metric: lr.Metric, Tag: lr.Tag, Ifindex: lr.Ifindex}
				if lr.NextHop.IsValid() {
					lv.NextHop = lr.NextHop.String()
				}
				if best != nil {
					if lr.NextHop.IsValid() {
						a.NextHop = lr.NextHop
					}
					bgpWant[r.Prefix] = leakBGPPath{key: leakKey(pr.Src), src: pr.Src, attrs: a, fp: attrsFingerprint(a)}
					lv.BGP, lv.ASPath, lv.Communities, lv.LargeComm = true, a.asPathString(), communitiesString(a.Communities), largeCommsString(a.LargeCommunities)
					lv.ExtComm = extCommsText(a.ExtCommunities)
				}
				list = append(list, lv)
			}
		}
		dm.Replace("leak", want)
		l.dsts[dst] = dm
		l.counts[dst], l.held[dst] = len(want), held
		sort.Slice(list, func(i, j int) bool { return list[i].Prefix < list[j].Prefix })
		l.leaked[dst] = list
		var db *BGP
		if l.bgpOf != nil {
			db = l.bgpOf(dst)
		}
		l.syncBGP(dst, db, bgpWant)
	}
}

// LeakedRoute is one route leaked into a VRF ("show ip vrf leaks").
type LeakedRoute struct {
	Prefix      string `json:"prefix"`
	From        string `json:"from"`
	To          string `json:"to"`
	Proto       string `json:"proto"` // in the source VRF
	NextHop     string `json:"next_hop,omitempty"`
	Ifindex     int    `json:"ifindex,omitempty"`
	Iface       string `json:"interface,omitempty"`
	Metric      uint32 `json:"metric"`
	Tag         uint32 `json:"tag,omitempty"`
	BGP         bool   `json:"bgp"` // also imported into the importing VRF's BGP
	ASPath      string `json:"as_path,omitempty"`
	Communities string `json:"communities,omitempty"`
	ExtComm     string `json:"ext_communities,omitempty"`
	LargeComm   string `json:"large_communities,omitempty"`
}

// routes lists the leaked routes, of one importing VRF or ("") all.
func (l *vrfLeaker) routes(vrf string) []LeakedRoute {
	out := []LeakedRoute{}
	if l == nil {
		return out
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, dst := range sortedKeys(l.leaked) {
		if vrf == "" || vrf == dst {
			out = append(out, l.leaked[dst]...)
		}
	}
	return out
}

// stop removes every leaked route.
func (l *vrfLeaker) stop() {
	if l.cancel != nil {
		l.cancel()
		<-l.done
		l.cancel = nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, m := range l.dsts {
		m.Replace("leak", nil)
		delete(l.dsts, name)
	}
	l.dropBGP()
	l.pairs, l.counts, l.leaked = nil, map[string]int{}, map[string][]LeakedRoute{}
}

// LeakStatus is one direction of local leaking (/api/vrf-leak).
type LeakStatus struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	RTs       []string `json:"route_targets"`
	ExportMap string   `json:"export_map,omitempty"`
	ImportMap string   `json:"import_map,omitempty"`
	Routes    int      `json:"routes"` // leaked routes in the importing VRF (from all its sources)
	// static routes that stay in From: not in its BGP, and no "export static"
	StaticsHeld int `json:"statics_held,omitempty"`
}

func (l *vrfLeaker) status() []LeakStatus {
	out := []LeakStatus{}
	if l == nil {
		return out
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := maps.Clone(l.counts)
	for _, p := range l.pairs {
		out = append(out, LeakStatus{From: p.Src, To: p.Dst, RTs: p.RTs, ExportMap: p.ExportMap, ImportMap: p.ImportMap, Routes: counts[p.Dst], StaticsHeld: l.held[p.Dst][p.Src]})
	}
	return out
}

// vrfLeakUnit runs local leaking while any two VRFs share a route target.
func (r *Router) vrfLeakUnit(deps []string) *unit {
	return &unit{name: "vrf-leak", class: classResource, deps: deps, resync: true,
		spec: func(c *Config) any {
			pairs := leakPairs(c)
			if len(pairs) == 0 {
				return nil
			}
			// the route-maps the pairs use, so that changing one re-leaks
			used := map[string][]RouteMapEntry{}
			for _, p := range pairs {
				for _, n := range []string{p.ExportMap, p.ImportMap} {
					if n != "" && c.Policy != nil {
						used[n] = c.Policy.RouteMaps[n]
					}
				}
			}
			return struct {
				P []leakPair
				M map[string][]RouteMapEntry
			}{pairs, used}
		},
		start: func(c *Config) error {
			l := newVRFLeaker(r.ribOf)
			l.bgpOf = r.vrfBGPOf
			r.rtg.mu.Lock()
			r.rtg.leak = l
			r.rtg.mu.Unlock()
			if vs := r.vrfs; vs != nil {
				f := l.poke
				vs.localBest.Store(&f)
			}
			r.onStop("vrf-leak", func() {
				if vs := r.vrfs; vs != nil {
					vs.localBest.Store(nil)
				}
				l.stop()
				r.rtg.mu.Lock()
				r.rtg.leak = nil
				r.rtg.mu.Unlock()
			})
			l.configure(r.ctx, c)
			return nil
		},
		update: func(_, c *Config) error {
			r.rtg.mu.Lock()
			l := r.rtg.leak
			r.rtg.mu.Unlock()
			if l == nil {
				return fmt.Errorf("vrf leaking is not running")
			}
			l.configure(r.ctx, c)
			return nil
		}}
}

func (r *Router) leakStatus() []LeakStatus {
	r.rtg.mu.Lock()
	l := r.rtg.leak
	r.rtg.mu.Unlock()
	return l.status()
}

func (r *Router) leakRoutes(vrf string) []LeakedRoute {
	r.rtg.mu.Lock()
	l := r.rtg.leak
	r.rtg.mu.Unlock()
	out := l.routes(vrf)
	for i := range out {
		if out[i].Ifindex != 0 {
			out[i].Iface = ifNameOf(out[i].Ifindex)
		}
	}
	return out
}
