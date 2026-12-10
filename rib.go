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

	since time.Time // when this candidate last changed (not part of same())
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
		r.Encap == o.Encap && r.Onlink == o.Onlink && r.VNI == o.VNI && slices.Equal(r.Labels, o.Labels)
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
type MainRIB struct {
	mu        sync.Mutex
	fib       FIB
	table     map[netip.Prefix]map[string]*Route
	selected  map[netip.Prefix]*Route
	installed map[netip.Prefix]*Route
	subs      []chan struct{}
	// connected decides which interfaces' subnets belong to this RIB (VRFs
	// split them); nil means every interface.
	connected func(ifname string) bool
	name      string // "" for the default VRF
}

func newMainRIB(fib FIB) *MainRIB {
	return &MainRIB{
		fib:       fib,
		table:     map[netip.Prefix]map[string]*Route{},
		selected:  map[netip.Prefix]*Route{},
		installed: map[netip.Prefix]*Route{},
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

// Set adds or replaces the route of r.Proto for r.Prefix.
func (m *MainRIB) Set(r *Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pm := m.table[r.Prefix]
	if pm == nil {
		pm = map[string]*Route{}
		m.table[r.Prefix] = pm
	}
	if r.same(pm[r.Proto]) {
		return
	}
	cp := *r
	cp.since = time.Now()
	pm[r.Proto] = &cp
	if m.reselect(r.Prefix) {
		m.notify()
	}
}

// Delete removes the route of proto for prefix.
func (m *MainRIB) Delete(proto string, p netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pm := m.table[p]
	if pm == nil || pm[proto] == nil {
		return
	}
	delete(pm, proto)
	if m.reselect(p) {
		m.notify()
	}
}

// Replace sets the full route set of proto, removing anything not present.
func (m *MainRIB) Replace(proto string, routes map[netip.Prefix]*Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for p, pm := range m.table {
		if pm[proto] != nil && routes[p] == nil {
			delete(pm, proto)
			changed = m.reselect(p) || changed
		}
	}
	for p, r := range routes {
		pm := m.table[p]
		if pm == nil {
			pm = map[string]*Route{}
			m.table[p] = pm
		}
		if r.same(pm[proto]) {
			continue
		}
		cp := *r
		cp.Proto = proto
		cp.since = time.Now()
		pm[proto] = &cp
		changed = m.reselect(p) || changed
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

// reselect picks the best route for p and syncs the FIB. Caller holds mu.
func (m *MainRIB) reselect(p netip.Prefix) bool {
	var best *Route
	for _, r := range m.table[p] {
		if best == nil || r.Distance < best.Distance ||
			(r.Distance == best.Distance && r.Metric < best.Metric) ||
			(r.Distance == best.Distance && r.Metric == best.Metric && r.Proto < best.Proto) {
			best = r
		}
	}
	if len(m.table[p]) == 0 {
		delete(m.table, p)
	}
	old := m.selected[p]
	if best == nil {
		delete(m.selected, p)
	} else {
		m.selected[p] = best
	}
	changed := !(best == nil && old == nil) && (best == nil || !best.same(old))
	m.syncFIB(p, best)
	return changed
}

func (m *MainRIB) syncFIB(p netip.Prefix, best *Route) {
	inst := m.installed[p]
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
			delete(m.installed, p)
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
		delete(m.installed, p)
		return
	}
	cp := *want
	m.installed[p] = &cp
}

// Selected returns a snapshot of the selected routes.
func (m *MainRIB) Selected() []Route {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Route, 0, len(m.selected))
	for _, r := range m.selected {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return prefixLess(out[i].Prefix, out[j].Prefix) })
	return out
}

// All returns every candidate route, selected first within each prefix.
func (m *MainRIB) All() []RIBEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []RIBEntry
	for p, pm := range m.table {
		sel := m.selected[p]
		inst := m.installed[p]
		for _, r := range pm {
			e := RIBEntry{Route: *r, Since: r.since, Selected: sel != nil && sel.Proto == r.Proto}
			// connected routes are owned by the kernel; others count once programmed
			e.FIB = e.Selected && (r.Proto == "connected" || (inst != nil && inst.Proto == r.Proto))
			out = append(out, e)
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
	if len(protos) == 0 {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, r := range m.selected {
		if r.Proto != self && contains(protos, r.Proto) {
			out[p] = *r
		}
	}
	return out
}

// Lookup returns the selected route that best matches a (longest prefix).
func (m *MainRIB) Lookup(a netip.Addr) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *Route
	for p, r := range m.selected {
		if p.Contains(a) && (best == nil || p.Bits() > best.Prefix.Bits()) {
			best = r
		}
	}
	if best == nil {
		return Route{}, false
	}
	return *best, true
}

// Installed reports whether the prefix is currently programmed in the kernel.
func (m *MainRIB) Installed(p netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.installed[p] != nil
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
	for p, r := range m.installed {
		_ = m.fib.Delete(r)
		delete(m.installed, p)
	}
}

func prefixLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}
