package main

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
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
	distRIP       = 120
	distEIGRP     = 90
	distEIGRPExt  = 170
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
	// SID is the SRv6 segment the packets are sent to (Encap "srv6", srv6_vrf.go); SIDSrc
	// the outer source address, set when the route is programmed.
	SID    netip.Addr `json:"sid,omitzero"`
	SIDSrc netip.Addr `json:"-"`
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
	// Color is the first path's colour: it takes the segment routing policy of that colour
	// to its next hop, while there is one (srte_rib.go).
	Color uint32 `json:"color,omitempty"`
	// Backup is the route used while this one cannot forward (rib_pic.go). from is the
	// neighbor that sent the route, set with "bgp additional-paths install" only.
	Backup *Route `json:"backup,omitempty"`
	from   *Peer
	end    string // see PathNH.end
	pol    uint32 // see PathNH.pol
	repair bool   // an IGP route under fast-reroute: paths over a failed link or neighbor are left out (igp_lfa.go)

	via     []ribKey       // a route through another table: what it stands on there (rib_resolve.go)
	wgPeer  netip.Addr     // signed site owning this prefix on the WireGuard device
	overlay bool           // the next hop is a gateway in this VRF, which may be at another VTEP (evpn_gwip.go)
	shared  bool           // connected: other interfaces have the subnet too (iface.go)
	lu      bool           // a BGP labeled unicast route: a label switched path (label.go)
	since   time.Time      // when this candidate last changed (not part of same())
	ospf    *ospfRouteInfo // of an OSPF route of a PE, or a VPN route that was one (ospf_pe.go); never changed in place
}

// PathNH is one path of an equal-cost multipath route.
type PathNH struct {
	Addr    netip.Addr `json:"addr"`
	Ifindex int        `json:"ifindex,omitempty"`
	Iface   string     `json:"interface,omitempty"` // filled in by the API
	Labels  []uint32   `json:"labels,omitempty"`    // MPLS labels pushed on this path
	Weight  uint8      `json:"weight,omitempty"`    // share of the traffic (1-255, 0 means 1)
	Color   uint32     `json:"color,omitempty"`     // see Route.Color
	SID     netip.Addr `json:"sid,omitzero"`        // see Route.SID
	from    *Peer      // see Route.from
	// end: Labels are the segments of a TI-LFA repair, which lead to this router. The
	// label it expects for the prefix goes under them when the path is used (repairLabels).
	end string
	// pol is the SRv6 policy the packets take, as its device knows it (srv6PolKey): the path
	// is over that device, and SID, if there is one, comes last in the segment list.
	pol uint32
}

// paths lists every path of the route, the primary first.
func (r *Route) paths() []PathNH {
	return append([]PathNH{{Addr: r.NextHop, Ifindex: r.Ifindex, Labels: r.Labels, Weight: r.Weight, SID: r.SID, Color: r.Color, from: r.from, end: r.end, pol: r.pol}}, r.Alt...)
}

// RIBEntry is one candidate route as shown by "show ip route": every
// protocol's route for a prefix, with the selected one and FIB state marked.
type RIBEntry struct {
	Route
	Selected bool `json:"selected"`
	FIB      bool `json:"fib"`
	// Unresolved: the next hop is not reachable (rib_resolve.go), so the candidate
	// cannot be selected.
	Unresolved bool      `json:"unresolved,omitempty"`
	Since      time.Time `json:"since"`
	Iface      string    `json:"interface,omitempty"`
	// BackupActive: packets take the backup, the route itself has failed (rib_pic.go).
	BackupActive bool   `json:"backup_active,omitempty"`
	BackupIface  string `json:"backup_interface,omitempty"`
}

func (r *Route) same(o *Route) bool {
	return o != nil && r.Prefix == o.Prefix && r.NextHop == o.NextHop && r.Ifindex == o.Ifindex &&
		r.Proto == o.Proto && r.Distance == o.Distance && r.Metric == o.Metric &&
		r.wgPeer == o.wgPeer && r.Encap == o.Encap && r.Onlink == o.Onlink && r.VNI == o.VNI && slices.Equal(r.Labels, o.Labels) &&
		r.Type == o.Type && r.Weight == o.Weight && r.Tag == o.Tag && r.Name == o.Name && r.LeakFrom == o.LeakFrom && r.Color == o.Color &&
		r.lu == o.lu && r.shared == o.shared && r.overlay == o.overlay && r.SID == o.SID && r.pol == o.pol && r.SIDSrc == o.SIDSrc && sameOSPFInfo(r.ospf, o.ospf) && slices.Equal(r.via, o.via) &&
		r.from == o.from && r.end == o.end && r.repair == o.repair && (r.Backup == nil) == (o.Backup == nil) && (r.Backup == nil || r.Backup.same(o.Backup)) &&
		slices.EqualFunc(r.Alt, o.Alt, func(a, b PathNH) bool {
			return a.Addr == b.Addr && a.Ifindex == b.Ifindex && slices.Equal(a.Labels, b.Labels) && a.Weight == b.Weight && a.SID == b.SID && a.Color == b.Color && a.from == b.from && a.end == b.end && a.pol == b.pol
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
	// gateway), see rib_resolve.go. A candidate whose next hop does not resolve is
	// not selected: the next best one is. deps maps every address looked up on the
	// way to the prefixes with a candidate that needed it, so they are selected
	// again when the route to it changes; resCache memoizes resolutions per
	// generation; watch is the sorted set of the addresses in either.
	deps map[netip.Addr]map[netip.Prefix]struct{}
	// policies6 finds the segment routing policy over SRv6 for a route to p (srte_rib.go)
	policies6 func(p netip.Prefix, color uint32, end netip.Addr) (PathNH, bool)
	resGen    uint64
	resCache  map[resKey]*resolved
	watch     []netip.Addr

	// failed holds the prefixes whose selected route the kernel refused; they are
	// tried again by RetryFailed (see fibwatch.go). quietFIB mutes the log there.
	failed   map[netip.Prefix]struct{}
	quietFIB bool

	attached map[string]map[netip.Prefix]*Route // SetAttached (ospf_sham.go)

	// labeler is LDP's answer to "which label does the neighbor at nexthop want
	// for fec" (see label.go). It is called with mu held, so it must not lock.
	labeler  func(fec netip.Prefix, nexthop netip.Addr) (uint32, bool)
	srEnd    func(p netip.Prefix, end string) (uint32, bool) // the label the router at the end of a repair wants for p
	policies func(color uint32, end netip.Addr) []PathNH     // segment routing policies (srte_rib.go)
	tunnels  func() map[int]teForward                        // traffic engineering tunnels by ifindex (te_rib.go)
	srl      srLabelers                                      // LDP's and segment routing's, which labeler combines (sr_rib.go)

	// backup next hops (rib_pic.go): links known to be down, how many selected routes
	// have a backup, and, in a VRF, whether the default table reaches a remote PE (it
	// is called with mu held and locks that table)
	deadIf   map[int]bool
	npic     int
	deadNb   map[PathKey]bool // IGP neighbors BFD reported gone (FailNeighbor)
	gone     atomic.Pointer[failedPaths]
	onFail   func()
	reach    func(pe netip.Addr, mpls bool) bool
	reachSID func(h PathNH) bool // srv6_vrf.go

	replaced  map[netip.Prefix][]*Route // see noteReplaced (fib_late.go)
	nreplaced atomic.Int32              // its length, to be read without mu

	fibTrack // bgp_fibpending.go

	lived liveHeldRoutes // live_redist.go
}

// ribEntry is everything known about one prefix. Routes are immutable once
// stored, so the selected and installed routes are shared pointers.
type ribEntry struct {
	cands []*Route // one per protocol
	sel   *Route
	inst  *Route
	deps  []netip.Addr // keys of MainRIB.deps this prefix is under
	// carrier is sel as far as next hops and tracked routes are concerned (carrierOf)
	carrier *Route
	// act is what forwards for sel: sel itself but for a failed route with a backup
	// (rib_pic.go)
	act *Route
	lab *Route // act for packets with a label: another way around a tunnel (teLabelled)
}

func newMainRIB(fib FIB) *MainRIB {
	m := &MainRIB{
		fib:     fib,
		table:   map[netip.Prefix]*ribEntry{},
		byProto: map[string]map[netip.Prefix]*Route{},
		selSet:  map[string]map[netip.Prefix]*Route{},

		fibTrack: fibTrack{fibSig: make(chan struct{}, 1)},
	}
	if f, ok := fib.(lateTeller); ok {
		f.onEnded(m.fibEnded) // fib_late.go
	}
	return m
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

// Reassert writes the installed static interface route of p again: the kernel
// drops such routes when the link goes down, without a notification we read.
func (m *MainRIB) Reassert(p netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.table[p]; e != nil && e.inst != nil && e.inst.Proto == "static" && e.inst.Ifindex != 0 && m.fib != nil {
		if err := m.program(e, e.inst, m.fib.Replace); err != nil {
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
	m.replace(proto, routes, func(netip.Prefix) bool { return true })
}

// replace is Replace among the prefixes mine accepts.
func (m *MainRIB) replace(proto string, routes map[netip.Prefix]*Route, mine func(netip.Prefix) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	var gone []netip.Prefix
	for p := range m.byProto[proto] {
		if routes[p] == nil && mine(p) {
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
		if old.guarded() {
			m.npic--
		}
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
		if best.guarded() {
			m.npic++
		}
		m.nlen[fam][p.Bits()]++
	}
}

// bestOf returns the best usable candidate that is not of protocol except. Caller
// holds mu.
func (m *MainRIB) bestOf(e *ribEntry, except string) *Route {
	var best *Route
	for _, r := range e.cands {
		if r.Proto == except || !m.usable(r) {
			continue // its next hop is unreachable: the next candidate takes over
		}
		if best == nil || r.better(best) {
			best = r
		}
	}
	return best
}

// selectOne picks the best route for p and syncs the FIB. It reports whether the
// selection changed, for forwarding or for the next hops that resolve through it;
// reselect then takes care of the prefixes that depend on p. Caller holds mu.
func (m *MainRIB) selectOne(p netip.Prefix) bool {
	e := m.table[p]
	if e == nil {
		return false
	}
	best := m.bestOf(e, "")
	carrier := m.carrierOf(e, best) // pppoe_route.go
	act, lab := best, (*Route)(nil)
	if best != nil && best.guarded() {
		act = m.livePaths(m.active(best)) // rib_pic.go
		if carrier == best {
			carrier = act
		}
		lab = m.teLabelled(act)
	}
	old := e.sel
	m.setSelected(e, p, best)
	changed := !(best == nil && old == nil) && (best == nil || !best.same(old)) || (carrier == nil) != (e.carrier == nil) ||
		best != nil && best.guarded() && (!act.same(e.act) || !lab.same(e.lab))
	e.carrier, e.act, e.lab = carrier, act, lab
	if changed && len(m.watched(p)) > 0 {
		m.resGen++ // some resolution may come out differently now
	}
	m.syncFIB(e, p, best)
	m.setDeps(p, e)
	if len(e.cands) == 0 && e.inst == nil {
		delete(m.table, p)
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
	defer m.noteFIB(p) // bgp_fibpending.go
	inst := e.inst
	if best != nil && best.guarded() {
		best = m.livePaths(m.active(best)) // rib_pic.go
	}
	want := best
	if want != nil && want.Encap == "wireguard" {
		if want.Ifindex == 0 || m.wgIndex != want.Ifindex || !want.wgPeer.IsValid() || m.wgAllowed[p] != want.wgPeer {
			want = nil
		}
	} else if want != nil && (want.Proto == "connected" || !want.NextHop.IsValid() && want.Type == "" && !((want.Proto == "static" || want.Proto == "leak" || want.Proto == "wan" || want.Proto == protoPPPoE || want.Proto == protoIKEv2 || want.Proto == protoPPP || want.Proto == protoAccess || want.Proto == protoLISP || want.Proto == ownProto) && want.Ifindex != 0)) {
		want = nil
	}
	if want != nil {
		want = m.teTails(want) // te_rib.go
	}
	overBGP := false
	if want != nil && want.needsResolve() {
		want, overBGP = m.resolveRoute(p, want)
	}
	// over a BGP route the labels are those toward its next hop
	if want != nil && m.labeler != nil && !overBGP {
		want = m.labelRoute(p, want)
	}
	want = m.teRoute(want).fibRoute().plainColor()
	if want != nil && inst != nil && want.same(inst) {
		return
	}
	if m.fib == nil {
		return
	}
	if want == nil {
		delete(m.failed, p)
		m.fibAnswer(p, false)
		if err := m.deleteAll(p, inst); inst != nil { // fib_late.go
			if errors.Is(err, syscall.ESRCH) {
				// the kernel had dropped it already, with its interface
				slog.Debug("fib delete: route already gone", "prefix", p)
			} else if err != nil {
				slog.Warn("fib delete failed", "prefix", p, "err", err)
			}
			e.inst = nil
			if best != nil && best.Proto == "connected" {
				m.connectedBack(p) // connected.go
			}
		}
		return
	}
	// The kernel keys a route by table, prefix and metric, not by protocol: the replace
	// swaps a route of another protocol in place, with no moment without a route.
	if err := m.program(e, want, m.fib.Replace); err != nil {
		if inst != nil && inst.Proto == want.Proto {
			inst = nil
		}
		_ = m.deleteAll(p, inst) // the kernel still has the route of the protocol the RIB has left
		if !m.quietFIB {
			m.logFIB(p, want, err)
		}
		e.inst = nil
		m.fibAnswer(p, errors.Is(err, errFIBPending)) // bgp_fibpending.go
		if !errors.Is(err, errFIBSkipped) {
			m.failInstall(p) // an interface that is not ready, say: tried again later
		}
		return
	}
	delete(m.failed, p)
	m.fibAnswer(p, false)
	m.noteReplaced(p, inst, want) // fib_late.go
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
	for p, e := range m.table {
		for _, r := range e.cands {
			re := RIBEntry{Route: *r, Since: r.since, Selected: e.sel != nil && e.sel.Proto == r.Proto}
			// connected routes are owned by the kernel; others count once programmed
			re.FIB = re.Selected && (r.Proto == "connected" || (m.inKernel(p, e) && e.inst.Proto == r.Proto))
			re.Unresolved = !m.usable(r)
			re.BackupActive = re.Selected && r.Backup != nil && m.active(r) != r
			if re.FIB && r.Encap == "" && e.inst != nil && !re.BackupActive {
				re.Labels, re.Alt = pushedLabels(r, e.inst)
			}
			if r.Backup != nil && r.Backup.end != "" { // show the whole stack
				b := *r.Backup
				h, _ := m.repairLabels(p, b.paths()[0])
				b.Labels, re.Backup = h.Labels, &b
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
			if !r.babelHeld() {
				out[p] = *r
			}
		}
		m.heldInto(out, self, proto) // live_redist.go
		if proto == "static" {       // a RADIUS server's Framed-Route is a static route, as on IOS
			for p, r := range m.selSet[protoPPP] {
				x := *r
				x.Proto = "static"
				out[p] = x
			}
		}
	}
	if self == "bgp" {
		m.addAttached(out, protos) // ospf_sham.go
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
	conn, shared := connectedShared(keep)
	for p, idx := range conn {
		set[p] = &Route{Prefix: p, Proto: "connected", Ifindex: idx, Distance: distConnected, shared: shared[p]}
	}
	m.Replace("connected", set)
	if table, _, ok := m.kernelTable(); ok && table != 0 && !grExiting.Load() {
		orderConnected(execRunner, table, shared) // connected.go
	}
	m.mu.Lock()
	if f, ok := m.fib.(interface{ refreshMapped() }); ok {
		f.refreshMapped()
	}
	m.mu.Unlock()
}

// Close removes everything we installed in the kernel.
func (m *MainRIB) Close() {
	m.mu.Lock()
	fib := m.fib
	if fib == nil {
		m.mu.Unlock()
		return
	}
	for p, e := range m.table {
		if e.inst != nil {
			_ = m.deleteAll(p, e.inst)
			e.inst = nil
		}
	}
	// The FIB may own a netlink socket (every VRF has its own), so let go of it, and
	// stop using it: the descriptor number may be given out again. Closing waits for the
	// writes still under way, whose end takes the lock (fib_late.go).
	m.fib = nil
	m.mu.Unlock()
	if c, ok := fib.(io.Closer); ok {
		_ = c.Close()
	}
}

func prefixLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

// needsResolve reports whether the next hop may be several hops away.
func (r *Route) needsResolve() bool {
	if (r.Proto != "bgp" && r.Proto != "static" && r.Proto != protoIKEv2) || r.Onlink || r.Encap != "" {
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

// lookupIGP is a longest-prefix lookup that ignores BGP routes. Caller holds mu.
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
		if e := m.table[p]; e != nil {
			if r := e.carrier; r != nil && r.Proto != "bgp" {
				return r, true
			}
		}
	}
	return nil, false
}

// maxNextHops is how many gateways one route gets at most.
const maxNextHops = 8

func appendPath(l []PathNH, p PathNH) []PathNH {
	for _, x := range l {
		if x.Addr == p.Addr && x.Ifindex == p.Ifindex {
			return l
		}
	}
	if len(l) >= maxNextHops {
		return l
	}
	return append(l, p)
}

// Unsubscribe stops signalling a channel Subscribe returned.
func (m *MainRIB) Unsubscribe(ch <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs = slices.DeleteFunc(m.subs, func(s chan struct{}) bool { return s == ch })
}

// Flush removes every route of one protocol: its instance has stopped.
func (m *MainRIB) Flush(proto string) {
	m.SetAttached(proto, nil)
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
