package main

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Administrative distances (lower wins), Cisco/FRR style.
const (
	distConnected = 0
	distStatic    = 1
	distEBGP      = 20
	distOSPF      = 110
	distISIS      = 115
	distIBGP      = 200
	distDHCP      = 254
)

// Route is a candidate route offered to the main RIB by a protocol.
type Route struct {
	Prefix   netip.Prefix `json:"prefix"`
	NextHop  netip.Addr   `json:"next_hop"`
	Ifindex  int          `json:"ifindex,omitempty"`
	Proto    string       `json:"proto"`
	Distance uint8        `json:"distance"`
	Metric   uint32       `json:"metric"`
	// VPN routes in a VRF: MPLS labels to push (BGP/MPLS VPN) or an on-link
	// next hop through the L3VNI bridge (EVPN type-5).
	Labels []uint32 `json:"labels,omitempty"`
	Encap  string   `json:"encap,omitempty"` // "", "mpls", "vxlan" or "wireguard"
	Onlink bool     `json:"onlink,omitempty"`
	VNI    uint32   `json:"vni,omitempty"`
	// Alt are extra equal-cost paths (ECMP); NextHop/Ifindex is the first path.
	Alt []PathNH `json:"alt,omitempty"`
	// Type is "" for a route that forwards, or "blackhole", "unreachable" or
	// "prohibit" for a static route that discards (static.go).
	Type string `json:"type,omitempty"`
	// Weight is the first path's share of an ECMP route (1-255, 0 means 1).
	Weight uint8 `json:"weight,omitempty"`
	// Tag and Name come from the static route's "tag" and "name".
	Tag  uint32 `json:"tag,omitempty"`
	Name string `json:"name,omitempty"`
	// LeakFrom is the VRF a "leak" route came from (vrfleak.go): the origin-VRF
	// marker that keeps it from being leaked again, shown by "show ip route vrf".
	LeakFrom string `json:"leak_from,omitempty"`

	wgPeer netip.Addr // signed site owning this prefix on the WireGuard device
	lu     bool       // a BGP labeled unicast route: a label switched path (label.go)
	since  time.Time  // when this candidate last changed (not part of same())
}

// PathNH is one path of an equal-cost multipath route.
type PathNH struct {
	Addr    netip.Addr `json:"addr"`
	Ifindex int        `json:"ifindex,omitempty"`
	Iface   string     `json:"interface,omitempty"` // filled in by the API
	Labels  []uint32   `json:"labels,omitempty"`    // MPLS labels pushed on this path
	Weight  uint8      `json:"weight,omitempty"`    // share of the traffic (1-255, 0 means 1)
}

// paths lists every path of the route, the primary first.
func (r *Route) paths() []PathNH {
	return append([]PathNH{{Addr: r.NextHop, Ifindex: r.Ifindex, Labels: r.Labels, Weight: r.Weight}}, r.Alt...)
}

// RIBEntry is one candidate route as shown by "show ip route": every
// protocol's route for a prefix, with the selected one and FIB state marked.
type RIBEntry struct {
	Route
	Selected bool `json:"selected"`
	FIB      bool `json:"fib"`
	// Unresolved: the next hop is not reachable through a connected, static or IGP
	// route, so the candidate cannot be selected.
	Unresolved bool      `json:"unresolved,omitempty"`
	Since      time.Time `json:"since"`
	Iface      string    `json:"interface,omitempty"`
}

func (r *Route) same(o *Route) bool {
	return o != nil && r.Prefix == o.Prefix && r.NextHop == o.NextHop && r.Ifindex == o.Ifindex &&
		r.Proto == o.Proto && r.Distance == o.Distance && r.Metric == o.Metric &&
		r.wgPeer == o.wgPeer && r.Encap == o.Encap && r.Onlink == o.Onlink && r.VNI == o.VNI && slices.Equal(r.Labels, o.Labels) &&
		r.Type == o.Type && r.Weight == o.Weight && r.Tag == o.Tag && r.Name == o.Name && r.LeakFrom == o.LeakFrom &&
		slices.EqualFunc(r.Alt, o.Alt, func(a, b PathNH) bool {
			return a.Addr == b.Addr && a.Ifindex == b.Ifindex && slices.Equal(a.Labels, b.Labels) && a.Weight == b.Weight
		})
}

// errFIBSkipped is returned by a FIB that deliberately does not program a
// route (for example MPLS routes without kernel MPLS support).
var errFIBSkipped = errors.New("not programmed")

// FIB programs the kernel forwarding table.
type FIB interface {
	Replace(r *Route) error
	Delete(r *Route) error
}

// MainRIB holds routes from every protocol, selects one per prefix by
// administrative distance and metric, and pushes the winners to the FIB.
//
// It is built for Internet-sized tables: one map entry per prefix (candidates,
// selection and installed route together), a per-protocol index so replacing
// or redistributing one protocol does not scan the others, and longest-prefix
// lookup by probing at most 129 masks.
type MainRIB struct {
	wgIndex   int
	wgAllowed map[netip.Prefix]netip.Addr
	mu        sync.Mutex
	scan      sync.Mutex
	fib       FIB
	table     map[netip.Prefix]*ribEntry
	byProto   map[string]map[netip.Prefix]*Route // candidates per protocol
	selSet    map[string]map[netip.Prefix]*Route // selected routes per protocol
	nsel      int
	nlen      [2][129]int // selected routes per prefix length (IPv4, IPv6): bounds Lookup probes
	subs      []chan struct{}
	// connected decides which interfaces' subnets belong to this RIB (VRFs
	// split them); nil means every interface.
	connected func(ifname string) bool
	name      string // "" for the default VRF

	// Recursive next hops (iBGP loopbacks, static routes through a remote
	// gateway): the FIB gets the IGP route's gateway and interface. A candidate
	// whose next hop does not resolve is not selected: the next best one is. deps
	// maps a next hop to the prefixes with a candidate that resolves through it,
	// so they are selected again when the route to it changes; resCache memoizes
	// lookups per generation.
	deps     map[netip.Addr]map[netip.Prefix]struct{}
	resGen   uint64
	resCache map[netip.Addr]resolved
	resDepth int // nesting of resyncDeps: a change may make other prefixes change

	// failed holds the prefixes whose selected route the kernel refused; they are
	// tried again by RetryFailed (see fibwatch.go). quietFIB mutes the log there.
	failed   map[netip.Prefix]struct{}
	quietFIB bool

	// labeler is LDP's answer to "which label does the neighbor at nexthop want
	// for fec" (see label.go). It is called with mu held, so it must not lock.
	labeler func(fec netip.Prefix, nexthop netip.Addr) (uint32, bool)
}

// resolved is the outcome of resolving one next hop.
type resolved struct {
	gen     uint64
	paths   []PathNH // nil with ok: the next hop is directly connected
	ok      bool
	direct  bool
	ifindex int          // output device of a connected gateway
	fec     netip.Prefix // the IGP route the next hop resolved through
	metric  uint32       // that route's metric: the IGP cost to the next hop
}

// ribEntry is everything known about one prefix. Routes are immutable once
// stored, so the selected and installed routes are shared pointers.
type ribEntry struct {
	cands []*Route // one per protocol
	sel   *Route
	inst  *Route
}

func newMainRIB(fib FIB) *MainRIB {
	return &MainRIB{
		fib:     fib,
		table:   map[netip.Prefix]*ribEntry{},
		byProto: map[string]map[netip.Prefix]*Route{},
		selSet:  map[string]map[netip.Prefix]*Route{},
	}
}

// Subscribe returns a channel signalled (coalesced) whenever the selected set changes.
func (m *MainRIB) Subscribe() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := make(chan struct{}, 1)
	m.subs = append(m.subs, ch)
	return ch
}

func (e *ribEntry) cand(proto string) (int, *Route) {
	for i, r := range e.cands {
		if r.Proto == proto {
			return i, r
		}
	}
	return -1, nil
}

// put stores r as the candidate of its protocol; it reports whether anything changed.
func (m *MainRIB) put(r *Route) bool {
	e := m.table[r.Prefix]
	if e == nil {
		e = &ribEntry{}
		m.table[r.Prefix] = e
	}
	i, old := e.cand(r.Proto)
	if r.same(old) {
		return false
	}
	cp := *r
	cp.since = time.Now()
	if i >= 0 {
		e.cands[i] = &cp
	} else {
		e.cands = append(e.cands, &cp)
	}
	if cp.needsResolve() {
		for _, h := range cp.paths() {
			m.depend(h.Addr, r.Prefix)
		}
	}
	if r.Proto != "bgp" { // BGP never uses Replace; skip the index for the big table
		pm := m.byProto[r.Proto]
		if pm == nil {
			pm = map[netip.Prefix]*Route{}
			m.byProto[r.Proto] = pm
		}
		pm[r.Prefix] = &cp
	}
	return true
}

// remove drops the candidate of proto; it reports whether there was one.
func (m *MainRIB) remove(proto string, p netip.Prefix) bool {
	e := m.table[p]
	if e == nil {
		return false
	}
	i, _ := e.cand(proto)
	if i < 0 {
		return false
	}
	e.cands = append(e.cands[:i:i], e.cands[i+1:]...)
	delete(m.byProto[proto], p)
	return true
}

// Set adds or replaces the route of r.Proto for r.Prefix.
func (m *MainRIB) Set(r *Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.put(r) && m.reselect(r.Prefix) {
		m.notify()
	}
}

// Reassert writes the installed static interface route of p again: the kernel
// drops such routes when the link goes down, without a notification we read.
func (m *MainRIB) Reassert(p netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.table[p]; e != nil && e.inst != nil && e.inst.Proto == "static" && e.inst.Ifindex != 0 && m.fib != nil {
		if err := m.fib.Replace(e.inst); err != nil {
			m.logFIB(p, e.inst, err)
			e.inst = nil
		}
	}
}

// Delete removes the route of proto for prefix.
func (m *MainRIB) Delete(proto string, p netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.remove(proto, p) && m.reselect(p) {
		m.notify()
	}
}

// Replace sets the full route set of proto, removing anything not present.
func (m *MainRIB) Replace(proto string, routes map[netip.Prefix]*Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	var gone []netip.Prefix
	for p := range m.byProto[proto] {
		if routes[p] == nil {
			gone = append(gone, p)
		}
	}
	for _, p := range gone {
		m.remove(proto, p)
		changed = m.reselect(p) || changed
	}
	for p, r := range routes {
		rr := *r
		rr.Proto = proto
		if m.put(&rr) {
			changed = m.reselect(p) || changed
		}
	}
	if changed {
		m.notify()
	}
}

func (m *MainRIB) notify() {
	for _, ch := range m.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// setSelected records the selection of p and keeps the indexes in step.
func (m *MainRIB) setSelected(e *ribEntry, p netip.Prefix, best *Route) {
	fam := 0
	if p.Addr().Is6() {
		fam = 1
	}
	if old := e.sel; old != nil {
		delete(m.selSet[old.Proto], p)
		m.nsel--
		m.nlen[fam][p.Bits()]--
	}
	e.sel = best
	if best != nil {
		sm := m.selSet[best.Proto]
		if sm == nil {
			sm = map[netip.Prefix]*Route{}
			m.selSet[best.Proto] = sm
		}
		sm[p] = best
		m.nsel++
		m.nlen[fam][p.Bits()]++
	}
}

// reselect picks the best route for p and syncs the FIB. Caller holds mu.
func (m *MainRIB) reselect(p netip.Prefix) bool {
	e := m.table[p]
	if e == nil {
		return false
	}
	var best *Route
	for _, r := range e.cands {
		if !m.usable(r) {
			continue // its next hop is unreachable: the next candidate takes over
		}
		if best == nil || r.Distance < best.Distance ||
			(r.Distance == best.Distance && r.Metric < best.Metric) ||
			(r.Distance == best.Distance && r.Metric == best.Metric && r.Proto < best.Proto) {
			best = r
		}
	}
	old := e.sel
	m.setSelected(e, p, best)
	changed := !(best == nil && old == nil) && (best == nil || !best.same(old))
	m.syncFIB(e, p, best)
	if len(e.cands) == 0 && e.inst == nil {
		delete(m.table, p)
	}
	if changed && ((old != nil && old.Proto != "bgp") || (best != nil && best.Proto != "bgp")) {
		m.resGen++
		m.resyncDeps(p)
	}
	return changed
}

// connectedFIB is a FIB that also wants the subnets of interfaces, which the
// kernel installs itself (the VPP dataplane hands those of tunnels and
// loopbacks to the kernel).
type connectedFIB interface {
	connected(r *Route, on bool)
}

func (m *MainRIB) syncFIB(e *ribEntry, p netip.Prefix, best *Route) {
	if cf, ok := m.fib.(connectedFIB); ok {
		if best != nil && best.Proto == "connected" {
			cf.connected(best, true)
		} else {
			cf.connected(&Route{Prefix: p}, false)
		}
	}
	inst := e.inst
	want := best
	if want != nil && want.Encap == "wireguard" {
		if want.Ifindex == 0 || m.wgIndex != want.Ifindex || !want.wgPeer.IsValid() || m.wgAllowed[p] != want.wgPeer {
			want = nil
		}
	} else if want != nil && (want.Proto == "connected" || !want.NextHop.IsValid() && !((want.Proto == "static" || want.Proto == "leak") && (want.Ifindex != 0 || want.Type != ""))) {
		want = nil
	}
	if want != nil && want.needsResolve() {
		want = m.resolveRoute(p, want)
	}
	if want != nil && m.labeler != nil {
		want = m.labelRoute(p, want)
	}
	if want != nil && inst != nil && want.same(inst) {
		return
	}
	if m.fib == nil {
		return
	}
	if want == nil {
		delete(m.failed, p)
		if inst != nil {
			if err := m.fib.Delete(inst); errors.Is(err, syscall.ESRCH) {
				// the kernel had dropped it already, with its interface
				slog.Debug("fib delete: route already gone", "prefix", p)
			} else if err != nil {
				slog.Warn("fib delete failed", "prefix", p, "err", err)
			}
			e.inst = nil
		}
		return
	}
	// The kernel keys a route by table, prefix and metric, not by protocol: the replace
	// swaps a route of another protocol in place, with no moment without a route.
	if err := m.fib.Replace(want); err != nil {
		if inst != nil && inst.Proto != want.Proto {
			// the kernel still has the route of the protocol the RIB has left
			_ = m.fib.Delete(inst)
		}
		if !m.quietFIB {
			m.logFIB(p, want, err)
		}
		e.inst = nil
		if !errors.Is(err, errFIBSkipped) {
			m.failInstall(p) // an interface that is not ready, say: tried again later
		}
		return
	}
	delete(m.failed, p)
	e.inst = want
}

func (m *MainRIB) logFIB(p netip.Prefix, r *Route, err error) {
	if errors.Is(err, errFIBSkipped) {
		slog.Debug("fib install skipped", "vrf", m.name, "prefix", p, "err", err)
	} else {
		slog.Warn("fib install failed", "vrf", m.name, "prefix", p, "nexthop", r.NextHop, "err", err)
	}
}

// Selected returns a snapshot of the selected routes.
func (m *MainRIB) Selected() []Route {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Route, 0, m.nsel)
	for _, e := range m.table {
		if e.sel != nil {
			out = append(out, *e.sel)
		}
	}
	sort.Slice(out, func(i, j int) bool { return prefixLess(out[i].Prefix, out[j].Prefix) })
	return out
}

// All returns every candidate route, selected first within each prefix.
func (m *MainRIB) All() []RIBEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []RIBEntry
	for _, e := range m.table {
		for _, r := range e.cands {
			re := RIBEntry{Route: *r, Since: r.since, Selected: e.sel != nil && e.sel.Proto == r.Proto}
			// connected routes are owned by the kernel; others count once programmed
			re.FIB = re.Selected && (r.Proto == "connected" || (e.inst != nil && e.inst.Proto == r.Proto))
			re.Unresolved = !m.usable(r)
			if re.FIB && r.Encap == "" && e.inst != nil {
				re.Labels, re.Alt = pushedLabels(r, e.inst)
			}
			out = append(out, re)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Prefix != out[j].Prefix {
			return prefixLess(out[i].Prefix, out[j].Prefix)
		}
		if out[i].Selected != out[j].Selected {
			return out[i].Selected
		}
		if out[i].Distance != out[j].Distance {
			return out[i].Distance < out[j].Distance
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// RedistSet returns selected routes whose protocol is in protos (excluding self).
func (m *MainRIB) RedistSet(self string, protos []string) map[netip.Prefix]Route {
	out := map[netip.Prefix]Route{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, proto := range protos {
		if proto == self {
			continue
		}
		for p, r := range m.selSet[proto] {
			out[p] = *r
		}
	}
	return out
}

// Lookup returns the selected route that best matches a (longest prefix).
func (m *MainRIB) Lookup(a netip.Addr) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a = a.Unmap()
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
		if e := m.table[p]; e != nil && e.sel != nil {
			return *e.sel, true
		}
	}
	return Route{}, false
}

// Installed reports whether the prefix is currently programmed in the kernel.
func (m *MainRIB) Installed(p netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p]
	return e != nil && e.inst != nil
}

// runConnected keeps "connected" routes in sync with interface addresses.
func (m *MainRIB) runConnected(stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		m.scanConnected()
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// scanConnected takes up the subnets attached to this RIB's interfaces now.
func (m *MainRIB) scanConnected() {
	m.scan.Lock() // two scans must not finish out of order
	defer m.scan.Unlock()
	m.mu.Lock()
	keep := m.connected
	m.mu.Unlock()
	set := map[netip.Prefix]*Route{}
	for p, idx := range connectedPrefixes(keep) {
		set[p] = &Route{Prefix: p, Proto: "connected", Ifindex: idx, Distance: distConnected}
	}
	m.Replace("connected", set)
	m.mu.Lock()
	if f, ok := m.fib.(interface{ refreshMapped() }); ok {
		f.refreshMapped()
	}
	m.mu.Unlock()
}

// Close removes everything we installed in the kernel.
func (m *MainRIB) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fib == nil {
		return
	}
	for _, e := range m.table {
		if e.inst != nil {
			_ = m.fib.Delete(e.inst)
			e.inst = nil
		}
	}
	// The FIB may own a netlink socket (every VRF has its own), so let go of it, and
	// stop using it: the descriptor number may be given out again.
	if c, ok := m.fib.(io.Closer); ok {
		_ = c.Close()
	}
	m.fib = nil
}

func prefixLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

// needsResolve reports whether the next hop may be several hops away.
func (r *Route) needsResolve() bool {
	if (r.Proto != "bgp" && r.Proto != "static") || r.Onlink || r.Encap != "" {
		return false
	}
	if r.Proto == "bgp" && onLink(PathNH{Addr: r.NextHop, Ifindex: r.Ifindex}) {
		// multipath over interface neighbors and neighbors with addresses
		return slices.ContainsFunc(r.Alt, func(h PathNH) bool { return h.Ifindex == 0 && h.Addr.IsValid() && !h.Addr.IsLinkLocalUnicast() })
	}
	return r.Ifindex == 0 && r.NextHop.IsValid() && !r.NextHop.IsLinkLocalUnicast()
}

// onLink reports a link-local next hop with its interface: directly connected by
// definition, and in no route.
func onLink(h PathNH) bool { return h.Ifindex != 0 && h.Addr.IsLinkLocalUnicast() }

// lookupIGP is a longest-prefix lookup that ignores BGP routes (a BGP route
// must not resolve through another BGP route). Caller holds mu.
func (m *MainRIB) lookupIGP(a netip.Addr) (*Route, bool) {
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
		if e := m.table[p]; e != nil && e.sel != nil && e.sel.Proto != "bgp" {
			return e.sel, true
		}
	}
	return nil, false
}

// resolveHop resolves one next hop to directly reachable gateways.
func (m *MainRIB) resolveHop(a netip.Addr, depth int) resolved {
	if c, ok := m.resCache[a]; ok && c.gen == m.resGen && depth == 0 {
		return c
	}
	out := resolved{gen: m.resGen}
	if depth < 4 {
		if r, ok := m.lookupIGP(a); ok {
			switch {
			case r.Proto == "connected":
				out.ok, out.direct, out.fec, out.ifindex = true, true, r.Prefix, r.Ifindex
			default:
				out.fec, out.metric = r.Prefix, r.Metric
				for _, pa := range r.paths() {
					if r.Proto == "static" && !pa.Addr.IsValid() && pa.Ifindex != 0 {
						// a destination routed to an interface is itself the neighbor there
						out.paths = append(out.paths, PathNH{Addr: a, Ifindex: pa.Ifindex})
					} else if pa.Addr.IsValid() && pa.Ifindex == 0 && !pa.Addr.IsLinkLocalUnicast() {
						sub := m.resolveHop(pa.Addr, depth+1)
						if !sub.ok {
							continue
						}
						if sub.direct {
							out.paths = append(out.paths, pa)
						} else {
							out.paths = append(out.paths, sub.paths...)
						}
					} else if pa.Addr.IsValid() || pa.Ifindex != 0 {
						out.paths = append(out.paths, pa)
					}
				}
				out.ok = len(out.paths) > 0
			}
		}
	}
	if depth == 0 {
		if m.resCache == nil || len(m.resCache) > 4096 {
			m.resCache = map[netip.Addr]resolved{}
		}
		m.resCache[a] = out
	}
	return out
}

// resolveRoute returns the route to program for r: itself when its next hop
// is on a connected network, a copy through the IGP gateway otherwise, or nil
// while the next hop is unreachable. The dependency is recorded either way.
func (m *MainRIB) resolveRoute(p netip.Prefix, r *Route) *Route {
	hops := r.paths()
	var out []PathNH
	direct := true
	for _, h := range hops {
		if onLink(h) {
			out = appendPath(out, h)
			continue
		}
		m.depend(h.Addr, p)
		rs := m.resolveHop(h.Addr, 0)
		switch {
		case !rs.ok:
		case rs.direct:
			if p.Addr().Is6() && h.Addr.Is4() && r.Proto == "bgp" {
				h.Ifindex = rs.ifindex
				direct = false
			}
			out = appendPath(out, h)
		default:
			direct = false
			for _, x := range rs.paths {
				via := m.push(rs.fec, x)
				via.Weight = h.Weight
				// A BGP-LU service label sits below the transport label.
				if len(h.Labels) > 0 {
					via.Labels = append(slices.Clone(via.Labels), h.Labels...)
				}
				out = appendPath(out, via)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	if direct && len(out) == len(hops) {
		return r
	}
	cp := *r
	if p.Addr().Is6() && r.Proto == "bgp" {
		for i, h := range out {
			if !h.Addr.Is4() {
				continue
			}
			cp.Onlink = true
			if h.Ifindex == 0 {
				// Recursive resolution through a static gateway may have
				// left device selection to the kernel.
				out[i].Ifindex = m.resolveHop(h.Addr, 0).ifindex
			}
		}
	}
	cp.NextHop, cp.Ifindex, cp.Labels, cp.Weight, cp.Alt = out[0].Addr, out[0].Ifindex, out[0].Labels, out[0].Weight, nil
	if len(out) > 1 {
		cp.Alt = out[1:]
	}
	return &cp
}

func appendPath(l []PathNH, p PathNH) []PathNH {
	for _, x := range l {
		if x.Addr == p.Addr && x.Ifindex == p.Ifindex {
			return l
		}
	}
	if len(l) >= 8 {
		return l
	}
	return append(l, p)
}

// push returns the hop with the label it wants for fec, if LDP has a binding.
func (m *MainRIB) push(fec netip.Prefix, hop PathNH) PathNH {
	if m.labeler == nil || !hop.Addr.IsValid() {
		return hop
	}
	if v, ok := m.labeler(fec, hop.Addr.Unmap()); ok {
		hop.Labels = nil
		if v != ldpImplicitNull {
			hop.Labels = []uint32{v}
		}
	}
	return hop
}

// depend records that a candidate for p resolves through next hop nh. Caller holds mu.
func (m *MainRIB) depend(nh netip.Addr, p netip.Prefix) {
	if !nh.IsValid() {
		return
	}
	if m.deps == nil {
		m.deps = map[netip.Addr]map[netip.Prefix]struct{}{}
	}
	if m.deps[nh] == nil {
		m.deps[nh] = map[netip.Prefix]struct{}{}
	}
	m.deps[nh][p] = struct{}{}
}

// usable reports whether r can forward: a route that needs its next hop resolved
// is usable once one of its next hops is reachable. Caller holds mu.
func (m *MainRIB) usable(r *Route) bool {
	if !r.needsResolve() {
		return true
	}
	for _, h := range r.paths() {
		if onLink(h) || m.resolveHop(h.Addr, 0).ok {
			return true
		}
	}
	return false
}

// NextHopState reports whether a route through next hop a could be installed, and
// the metric of the route a resolves through (0 on a connected network). BGP uses it
// to leave unreachable paths out of best path selection and to prefer the nearest
// exit. BGP routes are never used to reach a next hop.
func (m *MainRIB) NextHopState(a netip.Addr) (ok bool, metric uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := m.resolveHop(a, 0)
	return rs.ok, rs.metric
}

// resyncDeps selects again, and reprograms, the prefixes with a candidate whose next
// hop is covered by the changed prefix p: one that was unreachable may be usable now,
// and the other way round.
func (m *MainRIB) resyncDeps(p netip.Prefix) {
	// A prefix selected here can be what a third one resolves through. Routes that
	// resolve through each other could go round for ever, so the chain is cut; such
	// routes are not usable either way.
	if m.resDepth >= 8 {
		return
	}
	m.resDepth++
	defer func() { m.resDepth-- }()
	for nh, set := range m.deps {
		if !p.Contains(nh) {
			continue
		}
		for q := range set {
			e := m.table[q]
			if e == nil || !slices.ContainsFunc(e.cands, (*Route).needsResolve) {
				delete(set, q)
				continue
			}
			m.reselect(q)
		}
		if len(set) == 0 {
			delete(m.deps, nh)
		}
	}
}

// Unsubscribe stops signalling a channel Subscribe returned.
func (m *MainRIB) Unsubscribe(ch <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs = slices.DeleteFunc(m.subs, func(s chan struct{}) bool { return s == ch })
}

// Flush removes every route of one protocol: its instance has stopped.
func (m *MainRIB) Flush(proto string) {
	m.mu.Lock()
	var ps []netip.Prefix
	for p, e := range m.table {
		if _, r := e.cand(proto); r != nil {
			ps = append(ps, p)
		}
	}
	m.mu.Unlock()
	for _, p := range ps {
		m.Delete(proto, p)
	}
}

// Reinstall programs matching installed routes again. The kernel drops the routes
// through a device or address that goes away, without the RIB hearing of it.
func (m *MainRIB) Reinstall(match func(*Route) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fib == nil {
		return
	}
	cf, _ := m.fib.(connectedFIB)
	for p, e := range m.table {
		// subnets the kernel holds itself: a FIB that started later (VPP) has
		// not seen them
		if cf != nil && e.sel != nil && e.sel.Proto == "connected" && match(e.sel) {
			cf.connected(e.sel, true)
		}
		if e.inst != nil && match(e.inst) {
			if err := m.fib.Replace(e.inst); err != nil && !errors.Is(err, errFIBSkipped) {
				slog.Warn("fib reinstall failed", "prefix", p, "err", err)
			}
		}
	}
}

// SetConnected changes which interfaces' subnets belong to this RIB; the next scan of
// the interfaces applies it.
func (m *MainRIB) SetConnected(f func(ifname string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connected = f
}
