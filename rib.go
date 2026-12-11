package main

import (
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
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
	Encap  string   `json:"encap,omitempty"` // "", "mpls" or "vxlan"
	Onlink bool     `json:"onlink,omitempty"`
	VNI    uint32   `json:"vni,omitempty"`
	// Alt are extra equal-cost paths (ECMP); NextHop/Ifindex is the first path.
	Alt []PathNH `json:"alt,omitempty"`

	since time.Time // when this candidate last changed (not part of same())
}

// PathNH is one path of an equal-cost multipath route.
type PathNH struct {
	Addr    netip.Addr `json:"addr"`
	Ifindex int        `json:"ifindex,omitempty"`
	Iface   string     `json:"interface,omitempty"` // filled in by the API
}

// paths lists every path of the route, the primary first.
func (r *Route) paths() []PathNH {
	return append([]PathNH{{Addr: r.NextHop, Ifindex: r.Ifindex}}, r.Alt...)
}

// RIBEntry is one candidate route as shown by "show ip route": every
// protocol's route for a prefix, with the selected one and FIB state marked.
type RIBEntry struct {
	Route
	Selected bool      `json:"selected"`
	FIB      bool      `json:"fib"`
	Since    time.Time `json:"since"`
	Iface    string    `json:"interface,omitempty"`
}

func (r *Route) same(o *Route) bool {
	return o != nil && r.Prefix == o.Prefix && r.NextHop == o.NextHop && r.Ifindex == o.Ifindex &&
		r.Proto == o.Proto && r.Distance == o.Distance && r.Metric == o.Metric &&
		r.Encap == o.Encap && r.Onlink == o.Onlink && r.VNI == o.VNI && slices.Equal(r.Labels, o.Labels) &&
		slices.EqualFunc(r.Alt, o.Alt, func(a, b PathNH) bool { return a.Addr == b.Addr && a.Ifindex == b.Ifindex })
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
	mu      sync.Mutex
	fib     FIB
	table   map[netip.Prefix]*ribEntry
	byProto map[string]map[netip.Prefix]*Route // candidates per protocol
	selSet  map[string]map[netip.Prefix]*Route // selected routes per protocol
	nsel    int
	nlen    [2][129]int // selected routes per prefix length (IPv4, IPv6): bounds Lookup probes
	subs    []chan struct{}
	// connected decides which interfaces' subnets belong to this RIB (VRFs
	// split them); nil means every interface.
	connected func(ifname string) bool
	name      string // "" for the default VRF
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
	return changed
}

func (m *MainRIB) syncFIB(e *ribEntry, p netip.Prefix, best *Route) {
	inst := e.inst
	want := best
	if want != nil && (want.Proto == "connected" || !want.NextHop.IsValid()) {
		want = nil
	}
	if want != nil && inst != nil && want.same(inst) {
		return
	}
	if m.fib == nil {
		return
	}
	if want == nil {
		if inst != nil {
			if err := m.fib.Delete(inst); err != nil {
				slog.Warn("fib delete failed", "prefix", p, "err", err)
			}
			e.inst = nil
		}
		return
	}
	// Replacing a route installed with a different protocol id needs a delete first.
	if inst != nil && inst.Proto != want.Proto {
		_ = m.fib.Delete(inst)
	}
	if err := m.fib.Replace(want); err != nil {
		if errors.Is(err, errFIBSkipped) {
			slog.Debug("fib install skipped", "vrf", m.name, "prefix", p, "err", err)
		} else {
			slog.Warn("fib install failed", "vrf", m.name, "prefix", p, "nexthop", want.NextHop, "err", err)
		}
		e.inst = nil
		return
	}
	e.inst = want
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
		set := map[netip.Prefix]*Route{}
		for p, idx := range connectedPrefixes(m.connected) {
			set[p] = &Route{Prefix: p, Proto: "connected", Ifindex: idx, Distance: distConnected}
		}
		m.Replace("connected", set)
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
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
}

func prefixLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}
