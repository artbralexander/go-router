package main

// Local route leaking between VRFs (docs/vrf-vpn.md#local-route-leaking): a VRF
// imports the routes of every other VRF on this router whose export route targets
// it imports, as IOS and FRR do, without BGP or MPLS. The routes of the source
// VRF's table (connected, static, IGP, BGP from its CEs) are copied into the
// importing VRF's RIB as protocol "leak", distance 200 (like VPN routes), with the
// source's gateways and interfaces, so the kernel or VPP forwards them straight
// out of the other VRF's interface. Routes imported from elsewhere (VPN, EVPN,
// WireGuard, other leaks) are not passed on.
//
// The source's export map and the importer's import map filter the routes; of
// their set clauses only "set metric" changes a leaked route.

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
				out = append(out, leakPair{Src: src.Name, Dst: dst.Name, ExportMap: src.ExportMap, ImportMap: dst.ImportMap, RTs: shared})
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
	return r.Proto != "leak" && r.Encap == "" && len(r.Labels) == 0 && r.VNI == 0 && !r.wgPeer.IsValid()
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
	for _, p := range r.paths() {
		if p.Ifindex != 0 {
			paths = append(paths, PathNH{Addr: p.Addr, Ifindex: p.Ifindex, Weight: p.Weight})
			continue
		}
		for _, g := range src.Gateways(p.Addr) {
			g.Weight = p.Weight
			paths = append(paths, g)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	paths = slices.CompactFunc(paths, func(a, b PathNH) bool { return a.Addr == b.Addr && a.Ifindex == b.Ifindex })
	// the gateway is on a subnet of the other table: onlink, as nexthop-vrf statics
	out.NextHop, out.Ifindex, out.Weight, out.Onlink = paths[0].Addr, paths[0].Ifindex, paths[0].Weight, true
	out.Alt = paths[1:]
	if len(out.Alt) == 0 {
		out.Alt, out.Weight = nil, 0
	}
	return out
}

// leakFilter applies the export and import maps; false drops the route.
func leakFilter(pol *routePolicy, pr leakPair, rt *Route, rts []uint64) bool {
	if pr.ExportMap == "" && pr.ImportMap == "" {
		return true
	}
	a := &pathAttrs{MED: rt.Metric, HasMED: true, ExtCommunities: slices.Clone(rts)}
	r := &polRoute{n: prefixNLRI(rt.Prefix), a: a}
	if !pol.Apply(pr.ExportMap, r) || !pol.Apply(pr.ImportMap, r) {
		return false
	}
	rt.Metric = r.a.MED
	return true
}

// vrfLeaker keeps the "leak" routes of every importing VRF in step with its sources.
type vrfLeaker struct {
	ribOf func(string) *MainRIB
	log   *slog.Logger

	mu     sync.Mutex
	pairs  []leakPair
	rts    map[string][]uint64 // export route targets per source, for the maps
	pol    *routePolicy
	bgpSrc map[string]leakBGPSrc // protocols area: what each VRF's BGP table holds (vrfleak_bgp.go)
	counts map[string]int        // leaked routes per importing VRF
	dsts   map[string]*MainRIB
	kick   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
}

func newVRFLeaker(ribOf func(string) *MainRIB) *vrfLeaker {
	return &vrfLeaker{ribOf: ribOf, log: slog.With("proto", "vrf-leak"), kick: make(chan struct{}, 1),
		counts: map[string]int{}, dsts: map[string]*MainRIB{}}
}

func (l *vrfLeaker) configure(ctx context.Context, c *Config) {
	l.mu.Lock()
	l.pairs = leakPairs(c)
	l.pol = c.policy
	l.bgpSrc = leakBGPSources(c)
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
		} else if _, ok := byDst[name]; !ok {
			m.Replace("leak", nil)
			delete(l.dsts, name)
			delete(l.counts, name)
		}
	}
	for _, dst := range sortedKeys(byDst) {
		dm := l.ribOf(dst)
		if dm == nil {
			continue
		}
		want := map[netip.Prefix]*Route{}
		pairs := byDst[dst]
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].Src < pairs[j].Src })
		for _, pr := range pairs {
			sm := l.ribOf(pr.Src)
			if sm == nil {
				continue
			}
			for _, r := range sm.Selected() {
				if !leakable(r) || want[r.Prefix] != nil {
					continue // the first source (by name) wins a prefix several export
				}
				lr := leakRoute(sm, r)
				if lr == nil || !leakFilter(l.pol, pr, lr, l.rts[pr.Src]) {
					continue
				}
				lr.LeakBGP = l.bgpSrc[pr.Src].has(r)
				want[r.Prefix] = lr
			}
		}
		dm.Replace("leak", want)
		l.dsts[dst] = dm
		l.counts[dst] = len(want)
	}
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
	l.pairs, l.counts = nil, map[string]int{}
}

// LeakStatus is one direction of local leaking (/api/vrf-leak).
type LeakStatus struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	RTs       []string `json:"route_targets"`
	ExportMap string   `json:"export_map,omitempty"`
	ImportMap string   `json:"import_map,omitempty"`
	Routes    int      `json:"routes"` // leaked routes in the importing VRF (from all its sources)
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
		out = append(out, LeakStatus{From: p.Src, To: p.Dst, RTs: p.RTs, ExportMap: p.ExportMap, ImportMap: p.ImportMap, Routes: counts[p.Dst]})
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
				B map[string]leakBGPSrc // protocols area (vrfleak_bgp.go)
			}{pairs, used, leakBGPSources(c)}
		},
		start: func(c *Config) error {
			l := newVRFLeaker(r.ribOf)
			r.rtg.mu.Lock()
			r.rtg.leak = l
			r.rtg.mu.Unlock()
			r.onStop("vrf-leak", func() {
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
