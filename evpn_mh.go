package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// EVPN multihoming (RFC 7432 section 8, RFC 8365 section 8): a port-channel shared with
// other VTEPs is an Ethernet segment. This file keeps the segments:
//
//   - what this VTEP says about its own: the Ethernet segment route (type 4), one
//     Ethernet A-D route per segment and one per segment and VNI (type 1). They exist
//     only while the port-channel is up, so losing it withdraws the segment in one
//     message, whatever the number of MACs behind it;
//   - what the others say about theirs: the VTEPs behind each segment and VNI. MACs of
//     a segment point at a next hop group (evpn_mac.go), so that their traffic is
//     balanced and one change to the group moves all of them;
//   - the election of the designated forwarder (evpn_mh_config.go), and the filter on
//     the port-channel (evpn_mh_bpf.go) that keeps broadcasts from arriving twice or
//     returning to the segment they came from;
//   - the member links, held down while this VTEP cannot forward.
//
// Everything runs under EVPN.mu. The dataplane is an interface so that tests, and VPP
// (which has no segments of its own but reaches those of others), can do without.

// mhDataplane is what segments need of the dataplane.
type mhDataplane interface {
	// StartMH removes what an earlier run left behind, also on the access ports.
	StartMH(ports []string) error
	StopMH()
	LocalFDB(v *evpnVNI) ([]localMAC, error)
	AddSegmentMAC(v *evpnVNI, port string, mac net.HardwareAddr) error
	DelSegmentMAC(v *evpnVNI, port string, mac net.HardwareAddr) error
	SetGroup(id uint32, vteps []netip.Addr) error
	DelGroup(id uint32) error
	AddGroupMAC(v *evpnVNI, mac net.HardwareAddr, id uint32) error
	DelGroupMAC(v *evpnVNI, mac net.HardwareAddr) error
	// SetLearning turns learning from decapsulated frames on or off.
	SetLearning(v *evpnVNI, on bool) error
	SetFilter(ports []mhFilterPort, peers map[netip.Addr]uint32) error
	SetKnown(port string, mac net.HardwareAddr, known bool) error
	FilterDrops(port string) (notDF, horizon uint64)
	SetLinks(names []string, up bool) error
	// SetBlocked makes the blocked ports those given (evpn_single.go). The first call also
	// removes what an earlier run left behind.
	SetBlocked(ports []mhBlock) error
	// SetLease moves the time until which this router forwards what only the designated
	// forwarder may (evpn_lease.go).
	SetLease(until time.Time) error
	// AnnounceMACs sends a frame from each MAC out of a port.
	AnnounceMACs(port string, macs []net.HardwareAddr) error
}

// mhFilterPort is the filter of one access port of a segment.
type mhFilterPort struct {
	Port, VXLAN string
	DF          bool
	Peers       []uint32  // marks of the VTEPs that share the segment
	Mute        time.Time // no groups from this VTEP's own hosts before
}

type mhKey struct {
	esi esiID
	vni uint32
}

// mhRoute is a received type 1 or type 4 route.
type mhRoute struct {
	typ    uint8
	esi    esiID
	vtep   netip.Addr
	vni    uint32 // type 1 per VNI; 0 for the one per segment
	df     dfCandidate
	single bool // single-active
	// MPLS: the VNIs that import a route per VNI, and its label. In a route per segment
	// the label is the one that keeps broadcasts of the segment off it (split horizon)
	vnis  []uint32
	label uint32
	role  uint16 // type 1 per VNI: what the VTEP (evpnMH.role) or gateway (evpn_multisite.go) says that it is
}

// uses are the VNIs a route per VNI is for.
func (r *mhRoute) uses() []uint32 {
	if r.vnis != nil {
		return r.vnis
	}
	return []uint32{r.vni}
}

// mhGroup is the VTEPs behind a segment, for one VNI.
type mhGroup struct {
	id     uint32
	vteps  []netip.Addr
	labels []uint32 // MPLS: of each VTEP's route per VNI
	single bool
	set    bool // in the dataplane
}

type mhSeg struct {
	mhSegPlan
	up      bool
	since   time.Time
	carrier time.Time // since when the port has one
	fresh   bool      // the LACP state is of this carrier, not of the one before
	waitEnd time.Time // no election before
	mute    time.Time // no groups from this VTEP's hosts before (evpnMH.muted)
	quiet   bool      // it was not up with others there
	sent    map[nlri]string
	df      map[uint32]mhDF
	// the election (evpn_df.go, evpn_single.go)
	stood    bool // it has announced itself, at stoodAt
	stoodAt  time.Time
	inUse    bool // non-revertive: with usePref instead of the configured preference
	usePref  uint16
	met      map[netip.Addr]bool      // single-active: the VTEPs that count
	newcomer time.Time                // since when there is one that does not
	doubt    mhDoubt                  // the daemon has stood still (evpn_lease.go)
	with     []netip.Addr             // the other VTEPs at the last look
	gone     map[netip.Addr]time.Time // those that left, and when (sharers)
}

type mhDF struct {
	DF     bool
	Winner netip.Addr
	Why    string
	gain   time.Time // single-active: when it becomes DF
}

type evpnMH struct {
	e    *EVPN
	dp   mhDataplane
	plan mhPlan

	segs   []*mhSeg
	byESI  map[esiID]*mhSeg
	routes map[nlri]mhRoute
	index  map[esiID]map[nlri]bool
	macs   map[mhKey]map[netip.Addr]int // type 2 routes per VTEP
	groups map[mhKey]*mhGroup
	nextID uint32
	dirty  map[esiID]bool
	marks  map[netip.Addr]uint32

	started  bool
	noGroups bool            // the kernel has no FDB next hop groups
	learnOff map[uint32]bool // per VNI
	uplinks  map[string]bool
	lost     bool // every uplink is down
	filter   string
	filterEr string
	hold     string // why the member links are down
	blocked  bool   // ports are blocked, or may be
	blockErr string
	// the lease (evpn_lease.go): watch says when the neighbors may give this router up
	watch    func(time.Time) leaseEnd
	speaks   func(since time.Time) bool // the routes of the others are here, and ours can be there
	starting bool                       // made while the router starts: nothing is known yet
	leaseEnd atomic.Pointer[leaseEnd]
	leaseBad bool
	hasSegs  atomic.Bool
	still    mhDoubt // as long as it lasts, the links of all-active segments are down
	lapseAt  time.Time
	timer    *time.Timer
	wake     chan struct{}

	member *mhLinkState // &mhLinks; the VTEPs of a test have their own
	linkUp func(name string) bool
	lacpUp func(members []string) bool
}

const (
	mhLACPWait  = 2 * time.Second
	mhGroupBase = 0x5e000000
	mhMarkBase  = 0x5e00 // packet marks 0x5e01-0x5eff: the VTEP a VXLAN packet came from
	mhMaxPeers  = 255
	mhRTsPerAD  = 200 // route targets in one Ethernet A-D per ES route
)

func newEVPNMH(e *EVPN) *evpnMH {
	m := &evpnMH{e: e, byESI: map[esiID]*mhSeg{}, routes: map[nlri]mhRoute{}, index: map[esiID]map[nlri]bool{},
		macs: map[mhKey]map[netip.Addr]int{}, groups: map[mhKey]*mhGroup{}, nextID: mhGroupBase,
		dirty: map[esiID]bool{}, marks: map[netip.Addr]uint32{}, uplinks: map[string]bool{}, learnOff: map[uint32]bool{},
		wake: make(chan struct{}, 1), member: &mhLinks, linkUp: sysLinkUp, lacpUp: sysLACPUp}
	m.dp, _ = e.dp.(mhDataplane)
	m.speaks = func(time.Time) bool { return e.bgp.speaksEVPN() }
	m.plan = mhPlan{Delay: mhDelayDefault, Hold: mhHoldDefault, Aging: 300}
	return m
}

// SetMH gives a running instance the segments of a changed configuration.
func (e *EVPN) SetMH(p mhPlan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mh.setPlan(p)
	if e.mh.started {
		e.mh.run()
	}
}

func (m *evpnMH) setPlan(p mhPlan) {
	m.plan = p
	keep := map[esiID]*mhSeg{}
	var segs []*mhSeg
	for _, sp := range p.Segs {
		s := m.byESI[sp.ESI]
		if s == nil || s.Port != sp.Port {
			s = &mhSeg{sent: map[nlri]string{}, df: map[uint32]mhDF{}}
		}
		s.mhSegPlan = sp
		keep[sp.ESI] = s
		segs = append(segs, s)
		m.dirty[sp.ESI] = true
	}
	for esi, s := range m.byESI {
		if keep[esi] != s {
			m.down(s, "removed")
			m.dirty[esi] = true
		}
	}
	m.byESI, m.segs = keep, segs
	m.hasSegs.Store(len(segs) > 0)
}

// start is called once the VNIs' devices exist.
func (m *evpnMH) start() {
	m.started = true
	if m.dp != nil {
		var ports []string
		for _, v := range m.e.sortedVNIs() {
			ports = append(ports, v.ports...)
		}
		m.e.warn("evpn multihoming", m.dp.StartMH(ports))
		clear(m.learnOff) // not known: set it
		m.blocked = true  // left behind, perhaps
		m.syncBlocks()
		m.syncFilter()
	}
	m.run()
}

// stopAdverts withdraws the segments; the links of a router that stops go down first,
// so that no frame is sent to it any more.
func (m *evpnMH) stopAdverts() {
	if m.timer != nil {
		m.timer.Stop()
	}
	for _, s := range m.segs {
		m.withdraw(s)
	}
}

func (m *evpnMH) stop() {
	for k, g := range m.groups {
		if m.e.mpls != nil {
			m.e.mpls.delGroup(g.id)
		} else if g.set {
			m.e.warn("next hop group", m.dp.DelGroup(g.id))
		}
		delete(m.groups, k)
	}
	if m.dp != nil {
		m.dp.StopMH()
	}
	m.started = false
}

// linkEvent hears of every link change, from the link monitor. It must not block.
func (m *evpnMH) linkEvent(string, bool) { m.poke() }

func (m *evpnMH) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// ---------------------------------------------------------------- questions of evpn_mac.go

// onPort is the segment an access port of a VNI belongs to.
func (m *evpnMH) onPort(vni uint32, port string) *mhSeg {
	if port == "" {
		return nil
	}
	for _, s := range m.segs {
		if s.Access[vni] == port {
			return s
		}
	}
	return nil
}

// portOf is this VTEP's working port of a segment in a VNI ("": none).
func (m *evpnMH) portOf(esi esiID, vni uint32) string {
	if s := m.byESI[esi]; s != nil && s.up && m.dp != nil && s.forwards(vni) {
		return s.Access[vni]
	}
	return ""
}

// usable: a MAC route leads somewhere. One with a segment needs the Ethernet A-D routes
// of that segment (RFC 7432 section 9.2.2): their withdrawal takes all its MACs away.
func (m *evpnMH) usable(v *evpnVNI, r *evpnProg) bool {
	if r.esi.isZero() || m.portOf(r.esi, v.vni) != "" {
		return true
	}
	g := m.groups[mhKey{r.esi, v.vni}]
	// single-active: the VTEP that has the MAC, or the only other one (RFC 7432 section 14.1.1)
	return g != nil && len(g.vteps) > 0 && (!g.single || slices.Contains(g.vteps, r.vtep) || len(g.vteps) == 1)
}

// remoteFDB is the entry of a MAC that a route has.
func (m *evpnMH) remoteFDB(v *evpnVNI, mac string, r *evpnProg) evpnFDB {
	switch {
	case r.esi.isZero():
		return evpnFDB{kind: fdbVTEP, vtep: r.vtep, label: r.label}
	case m.portOf(r.esi, v.vni) != "":
		return evpnFDB{}
	}
	return m.segmentFDB(v, mac, r)
}

// segmentFDB is the entry of a MAC behind a segment of other VTEPs.
func (m *evpnMH) segmentFDB(v *evpnVNI, mac string, r *evpnProg) evpnFDB {
	g := m.groups[mhKey{r.esi, v.vni}]
	switch {
	case g.single && slices.Contains(g.vteps, r.vtep):
		return evpnFDB{kind: fdbVTEP, vtep: r.vtep, label: r.label} // only the active VTEP forwards
	case g.single:
		f := evpnFDB{kind: fdbVTEP, vtep: g.vteps[0]}
		if len(g.labels) > 0 {
			f.label = g.labels[0]
		}
		return f
	case !g.set:
		return evpnFDB{kind: fdbVTEP, vtep: pickVTEP(mac, g.vteps)}
	}
	return evpnFDB{kind: fdbGroup, esi: r.esi}
}

func (m *evpnMH) macVTEP(vni uint32, r *evpnProg, d int) {
	if r.esi.isZero() {
		return
	}
	k := mhKey{r.esi, vni}
	c := m.macs[k]
	if c == nil {
		c = map[netip.Addr]int{}
		m.macs[k] = c
	}
	was := c[r.vtep] > 0
	if c[r.vtep] += d; c[r.vtep] <= 0 {
		delete(c, r.vtep)
	}
	if len(c) == 0 {
		delete(m.macs, k)
	}
	if was != (c[r.vtep] > 0) {
		m.dirty[r.esi] = true
	}
}

// known tells the filter of a port which MACs are behind it: a frame to another one
// was flooded.
func (m *evpnMH) known(port string, mac net.HardwareAddr, on bool) {
	if m.dp != nil {
		m.e.warn("evpn multihoming filter", m.dp.SetKnown(port, mac, on))
	}
}

// ---------------------------------------------------------------- received routes

func (m *evpnMH) route(n nlri, best *bgpPath) {
	old, had := m.routes[n]
	if had {
		delete(m.routes, n)
		delete(m.index[old.esi], n)
		if len(m.index[old.esi]) == 0 {
			delete(m.index, old.esi)
		}
		m.dirty[old.esi] = true
	}
	if best == nil {
		return
	}
	r, ok := m.e.resolveES(n, best)
	if !ok {
		return
	}
	m.routes[n] = r
	if m.index[r.esi] == nil {
		m.index[r.esi] = map[nlri]bool{}
	}
	m.index[r.esi][n] = true
	m.dirty[r.esi] = true
}

// resolveES reads a type 1 or 4 route, if it concerns this VTEP.
func (e *EVPN) resolveES(n nlri, best *bgpPath) (mhRoute, bool) {
	r, err := evpnFromKey(n.EVPN, best.extra)
	a := best.Attrs
	if err != nil || esiID(r.ESI).isZero() || !a.NextHop.IsValid() {
		return mhRoute{}, false
	}
	vtep := a.NextHop.Unmap()
	if r.Type == evpnES {
		vtep = r.IP
	}
	if vtep == e.vtep {
		return mhRoute{}, false
	}
	if e.mpls == nil && otherVTEP(e.vtep, vtep) { // logged with its other routes
		return mhRoute{}, false
	}
	out := mhRoute{typ: r.Type, esi: r.ESI, vtep: vtep}
	out.role, _, _ = l2AttrFromEC(a.ExtCommunities)
	imports := func(v *evpnVNI) bool {
		return slices.ContainsFunc(a.ExtCommunities, func(c uint64) bool { return isRouteTarget(c) && v.importRT[c] })
	}
	switch {
	case r.Type == evpnES:
		out.df = dfFromEC(a.ExtCommunities)
		out.df.Addr = r.IP
		return out, slices.Contains(a.ExtCommunities, esImportRT(r.ESI))
	case r.EthTag == ethTagES:
		for _, c := range a.ExtCommunities {
			if uint16(c>>48) == ecESILabel {
				out.single = c&esiSingleAct != 0
			}
		}
		if e.mpls != nil {
			out.label = esiLabelFromEC(a.ExtCommunities)
		}
		for _, v := range e.vnis {
			if imports(v) {
				return out, true
			}
		}
		if e.mpls != nil && e.mpls.wireImports(a.ExtCommunities) {
			return out, true
		}
	case e.mpls != nil && r.EthTag != 0: // a point-to-point service (evpn_vpws.go)
	case e.mpls != nil:
		out.vnis, out.label = e.mpls.importers(a.ExtCommunities), fieldLabel(r.label())
		if len(out.vnis) > 0 && mplsEncap(a.ExtCommunities) {
			out.vni = out.vnis[0]
			return out, true
		}
	default:
		if best.src != nil && e.otherSide(best) && !(e.home != nil && r.ESI == e.ms.esi) {
			return mhRoute{}, false
		}
		if v := e.vniOfAD(r, a.ExtCommunities, imports); v != nil && imports(v) && (v.gw == nil || !mplsEncap(a.ExtCommunities)) {
			out.vni = v.vni
			return out, true
		}
	}
	return mhRoute{}, false
}

// vniOfAD is the VNI a type 1 route is about: the one in its label field. FRR before 10.3 as
// route reflector clears that field; then it is the VNI that imports the route targets, and
// of several the one whose number is in the route distinguisher.
func (e *EVPN) vniOfAD(r *evpnRoute, ecs []uint64, imports func(*evpnVNI) bool) (found *evpnVNI) {
	if l := r.label(); l != 0 || mplsEncap(ecs) {
		return e.vnis[l]
	}
	many := false
	for _, v := range e.sortedVNIs() {
		if !imports(v) {
			continue
		}
		if binary.BigEndian.Uint16(r.RD[6:]) == uint16(v.vni) {
			return v
		}
		many, found = found != nil, v
	}
	if many {
		return nil
	}
	return found
}

// ---------------------------------------------------------------- the state machine

// run brings everything in line with the links, the routes and the clock.
func (m *evpnMH) run() {
	if !m.started {
		return
	}
	// The other goroutines wake up as early as the one that renews: before they elect, announce or
	// tell the other gateways anything, this router has to know that it stood still.
	if old, now := m.leaseEnd.Load(), m.e.now(); old != nil && now.After(old.t) {
		m.lapsed(now, old)
	}
	next := m.links()
	changed := len(m.dirty) > 0
	for esi := range m.dirty {
		m.settle(esi)
	}
	clear(m.dirty)
	elected, flips, soon := m.elect()
	for _, d := range []time.Duration{soon, m.e.runGateways()} {
		if d > 0 && (next == 0 || d < next) {
			next = d
		}
	}
	m.syncBlocks() // before the MACs move, and before a gained role is announced
	m.flipped(flips)
	if muted := m.muted(); elected || changed || muted {
		m.syncFilter()
	}
	for _, s := range m.segs {
		if s.up {
			m.advertise(s)
		}
	}
	if m.e.mpls != nil {
		m.e.mpls.syncWires()
	} else {
		m.e.mcast.setSegs(m.mcSegs())
	}
	if next > 0 {
		if m.timer == nil {
			m.timer = time.AfterFunc(next, m.poke)
		} else {
			m.timer.Reset(next)
		}
	}
}

// links follows the port-channels and the uplinks, and returns when to look again.
func (m *evpnMH) links() (next time.Duration) {
	now := m.e.now()
	at := func(t time.Time) {
		if d := t.Sub(now); d > 0 && (next == 0 || d < next) {
			next = d
		}
	}
	lost := len(m.plan.Uplinks) > 0
	for _, u := range m.plan.Uplinks {
		m.uplinks[u] = m.linkUp(u)
		lost = lost && !m.uplinks[u]
	}
	delay := time.Duration(m.plan.Delay) * time.Second
	m.member.Lock()
	join := m.starting
	if !m.member.set {
		m.member.set = true
		if m.member.until.IsZero() {
			m.member.until = mhProcStart.Add(delay)
			join = join || now.Before(m.member.until)
		}
	}
	if m.starting = false; join && delay > 0 {
		// also after a start so slow that the delay is over: BGP has only just begun
		m.joinAfterBGP(maxTime(m.member.until, now))
	}
	if m.lost && !lost {
		m.member.until = now.Add(delay)
		if delay > 0 {
			m.joinAfterBGP(m.member.until)
		}
	}
	until := m.member.until
	m.member.Unlock()
	if lim := now.Add(delay); until.After(lim) { // the delay was shortened
		until = lim
	}
	m.lost = lost
	why, still := "", m.still.waits(m, m.segs, now, at)
	switch {
	case len(m.segs) == 0:
	case lost:
		why = "all uplinks are down: " + strings.Join(m.plan.Uplinks, ", ")
	case now.Before(until):
		why = "start-up delay"
		at(until)
	case still:
		why = "waiting until BGP with EVPN routes and the IGP have been up for the wait time"
	}
	m.holdLinks(why)
	for _, s := range m.segs {
		up := m.hold == "" && m.linkUp(s.Port)
		if !up {
			s.carrier, s.fresh = time.Time{}, false
		} else if s.carrier.IsZero() {
			s.carrier = now
		}
		if up && s.LACP {
			// The kernel does not tell of LACP changes. After the return of a link it shows
			// the old state for some 100 ms, and a negotiation takes 2 s: believe "ready"
			// only after "not ready", or after that time.
			ready := m.lacpUp(s.Members)
			s.fresh = s.fresh || !ready || now.Sub(s.carrier) >= mhLACPWait
			if up = ready && s.fresh; !up {
				at(now.Add(50 * time.Millisecond))
			}
		}
		switch {
		case up && !s.up:
			s.up, s.since = true, now
			s.waitEnd = now.Add(time.Duration(s.Wait) * time.Second)
			if s.Single && !m.reaches(s) { // the link of another kind of segment is up only after m.still
				s.doubt = mhDoubt{max(s.Wait, 1), now, now, now.Add(doubtMax)}
			}
			m.e.log.Info("ethernet segment up", "segment", s.ID, "esi", s.ESI, "port", s.Port)
			m.dirty[s.ESI] = true
		case !up && s.up:
			m.down(s, orStr(m.hold, "port-channel down"))
		}
		if s.up {
			at(s.waitEnd)
		} else if !s.Single {
			at(now.Add(mhMuteFor / 2)) // muted
		}
	}
	return next
}

// The broadcasts and multicasts of this VTEP's own hosts go straight to an all-active
// segment, and the other VTEPs of the segment drop their copies of them, as they know that
// this one serves it. While the segment is not up here they do not: they serve it in this
// one's place, and its port must stay quiet, also in the moment between the return of the
// link and the arrival of the routes that say so. The time is short and moved while it is
// needed, so a daemon that dies leaves no port muted.
const (
	mhMuteFor   = 10 * time.Second
	mhMuteGrace = 250 * time.Millisecond // from the announcement until the others act on it
)

// muted sets until when each port is quiet, and reports whether the filter must be told.
func (m *evpnMH) muted() (changed bool) {
	now := m.e.now()
	for _, s := range m.segs {
		was := s.mute
		_, others := m.peersOf(s.ESI)
		switch {
		case s.Single || len(others) == 0:
			s.mute = time.Time{}
		case !s.up:
			if s.mute.Sub(now) <= mhMuteFor/2 {
				s.mute = now.Add(mhMuteFor)
			}
			s.quiet = true
		case s.quiet:
			s.mute = now.Add(mhMuteGrace)
		}
		if s.up {
			s.quiet = false
		}
		changed = changed || !s.mute.Equal(was)
	}
	return changed
}

// holdLinks takes the member links down (why not "") or gives them back.
func (m *evpnMH) holdLinks(why string) {
	held := map[string]bool{}
	var down, up []string
	if why != "" {
		for _, s := range m.segs {
			for _, l := range s.Members {
				held[l] = true
			}
		}
	}
	m.member.Lock()
	was := m.member.held
	m.member.held = held
	m.member.Unlock()
	shut := map[string]bool{}
	for _, s := range m.segs {
		for _, l := range s.Shut {
			shut[l] = true
		}
		for _, l := range s.Members {
			// the first run also gives back links the layer 2 unit left down
			if (was == nil || was[l]) && !held[l] && !shut[l] {
				up = append(up, l)
			}
		}
	}
	for l := range held {
		if !was[l] || m.linkUp(l) {
			down = append(down, l)
		}
	}
	if why != m.hold {
		if why != "" {
			m.e.log.Info("ethernet segments: member links held down", "reason", why)
		} else {
			m.e.log.Info("ethernet segments: member links released")
		}
		m.hold = why
	}
	slices.Sort(down)
	if m.dp == nil {
		return
	}
	if len(down) > 0 {
		m.e.warn("ethernet segment links", m.dp.SetLinks(down, false))
	}
	if len(up) > 0 {
		m.e.warn("ethernet segment links", m.dp.SetLinks(up, true))
	}
}

// releaseLinks gives back links held down, when EVPN is no longer configured.
func (m *evpnMH) releaseLinks() {
	m.member.Lock()
	held := m.member.held
	m.member.set, m.member.held = false, nil
	m.member.Unlock()
	var up []string
	for _, s := range m.plan.Segs {
		for _, l := range s.Members {
			if held[l] && !slices.Contains(s.Shut, l) {
				up = append(up, l)
			}
		}
	}
	if m.dp != nil {
		m.e.warn("single-active ethernet segments", m.dp.SetBlocked(nil))
	}
	if m.dp != nil && len(up) > 0 {
		m.e.warn("ethernet segment links", m.dp.SetLinks(up, true))
	}
}

// leaveSegments hands the segments, and the vPCs, to the other routers when the router stops. It comes
// before BGP closes its sessions: with them go the routes that say who else can serve a
// segment, and then the links would stay up, and with them the kernel's LACP, so that the
// server goes on sending part of its frames to a router that forwards nothing.
func (r *Router) leaveSegments() {
	for _, e := range []*EVPN{r.evpn, r.evpnMPLS} {
		if e != nil {
			e.mh.leave()
		}
	}
	if x := vpcRT.Load(); x != nil {
		x.leave() // likewise the vPCs (mlag_run.go)
	}
}

// leave takes the segments' links down before the router stops, if another VTEP can
// take over: a VTEP without a control plane would swallow what the server sends it.
func (m *evpnMH) leave() {
	m.e.mu.Lock()
	defer m.e.mu.Unlock()
	for _, s := range m.segs {
		if _, others := m.peersOf(s.ESI); len(others) > 0 && m.dp != nil && s.up {
			m.e.log.Info("ethernet segment left to the other vteps", "segment", s.ID, "port", s.Port)
			m.e.warn("ethernet segment links", m.dp.SetLinks(s.Members, false))
		}
	}
}

// down is the failure of a segment here: one route withdrawn tells every VTEP to leave
// this one out, and the MACs behind it are reached through the others.
func (m *evpnMH) down(s *mhSeg, why string) {
	if !s.up {
		return
	}
	s.up, s.since = false, m.e.now()
	m.e.log.Info("ethernet segment down", "segment", s.ID, "esi", s.ESI, "port", s.Port, "reason", why)
	m.withdraw(s)
	m.settle(s.ESI)
	for vni := range s.Access {
		v := m.e.vnis[vni]
		if v == nil {
			continue
		}
		for mac, l := range v.local {
			if l.esi == s.ESI {
				m.e.dropLocal(v, mac)
				m.e.selectMAC(v, mac)
			}
		}
	}
}

// settle works out the VTEPs behind a segment again, in every VNI.
func (m *evpnMH) settle(esi esiID) {
	perES, perVNI := map[netip.Addr]bool{}, map[mhKey]map[netip.Addr]bool{}
	single := false
	for n := range m.index[esi] {
		switch r := m.routes[n]; {
		case r.typ == evpnES:
		case r.vni == 0:
			perES[r.vtep] = true
			single = single || r.single
		default:
			for _, vni := range r.uses() {
				k := mhKey{esi, vni}
				if perVNI[k] == nil {
					perVNI[k] = map[netip.Addr]bool{}
				}
				perVNI[k][r.vtep] = true
			}
		}
	}
	for _, v := range m.e.sortedVNIs() {
		k := mhKey{esi, v.vni}
		var vteps []netip.Addr
		for a := range perES {
			// a VTEP that sends no route per VNI is known by its MAC routes
			if perVNI[k][a] || m.macs[k][a] > 0 || single && v.floods[a] > 0 { // evpn_single.go
				vteps = append(vteps, a)
			}
		}
		slices.SortFunc(vteps, netip.Addr.Compare)
		m.setGroup(v, k, vteps, single)
	}
}

func (m *evpnMH) setGroup(v *evpnVNI, k mhKey, vteps []netip.Addr, single bool) {
	g := m.groups[k]
	if g == nil {
		if len(vteps) == 0 {
			return
		}
		m.nextID++
		g = &mhGroup{id: m.nextID}
		m.groups[k] = g
	}
	var labels []uint32
	if m.e.mpls != nil {
		labels = m.e.mpls.aliasLabels(v, k, vteps)
	}
	if !slices.Equal(g.vteps, vteps) || g.single != single || !slices.Equal(g.labels, labels) {
		if !slices.Equal(g.vteps, vteps) {
			m.e.log.Info("vteps of an ethernet segment", "vni", k.vni, "esi", k.esi, "vteps", vteps)
		}
		g.vteps, g.single, g.labels = vteps, single, labels
		if m.e.mpls != nil {
			m.e.mpls.setGroup(g.id, v, vteps, labels)
			g.set = true
		} else if len(vteps) > 0 && m.dp != nil && !m.noGroups && v.dev == 0 {
			err := m.dp.SetGroup(g.id, vteps)
			if err != nil && !g.set {
				m.noGroups = true
				m.e.log.Warn("no next hop groups in the kernel: each MAC of an ethernet segment uses one VTEP", "err", err)
			} else {
				m.e.warn("next hop group", err)
				g.set = true
			}
		}
	}
	for mac, rs := range v.routes {
		for _, r := range rs {
			if r.esi == k.esi {
				m.e.selectMAC(v, mac)
				break
			}
		}
	}
	if len(vteps) == 0 { // no MAC uses it any more
		if m.e.mpls != nil {
			m.e.mpls.delGroup(g.id)
		} else if g.set {
			m.e.warn("next hop group", m.dp.DelGroup(g.id))
		}
		delete(m.groups, k)
	}
}

// peersOf are the other VTEPs of a segment.
func (m *evpnMH) peersOf(esi esiID) (cands []dfCandidate, all []netip.Addr) {
	seen := map[netip.Addr]bool{}
	for n := range m.index[esi] {
		r := m.routes[n]
		if r.typ == evpnES && !slices.ContainsFunc(cands, func(c dfCandidate) bool { return c.Addr == r.df.Addr }) {
			cands = append(cands, r.df)
		}
		if (r.typ == evpnES || r.vni == 0) && !seen[r.vtep] {
			seen[r.vtep] = true
			all = append(all, r.vtep)
		}
	}
	slices.SortFunc(cands, func(a, b dfCandidate) int { return a.Addr.Compare(b.Addr) })
	slices.SortFunc(all, netip.Addr.Compare)
	return cands, all
}

// setLearning turns learning from the tunnels off where it would be wrong. A frame of a
// host on a segment also arrives through the tunnel, flooded by another VTEP: learning
// from it would move the host away from the port here. And the frames of an anycast
// gateway come from the other VTEPs with this router's own address.
func (m *evpnMH) setLearning(v *evpnVNI) {
	off := len(m.segs) > 0 || m.e.irb.vni(v).Gateway
	if was, known := m.learnOff[v.vni]; m.dp == nil || known && was == off || v.gw != nil {
		return
	}
	m.learnOff[v.vni] = off
	m.e.warn("learning", m.dp.SetLearning(v, !off))
}

// syncFilter gives the dataplane the filters and the VTEPs to tell apart.
func (m *evpnMH) syncFilter() {
	if m.dp == nil {
		return
	}
	if m.e.mpls != nil {
		m.e.mpls.syncFilter()
		return
	}
	for _, v := range m.e.sortedVNIs() {
		m.setLearning(v)
	}
	peers := map[netip.Addr]uint32{}
	var ports []mhFilterPort
	for _, s := range m.segs {
		if s.Single {
			continue // the ports are blocked or open, and no other VTEP sends to the segment
		}
		var marks []uint32
		for _, a := range m.sharers(s) {
			if mk := m.mark(a); mk != 0 {
				peers[a] = mk
				marks = append(marks, mk)
			}
		}
		for vni, port := range s.Access {
			if v := m.e.vnis[vni]; v != nil {
				ports = append(ports, mhFilterPort{port, v.vxlan, s.df[vni].DF, marks, s.mute})
			}
		}
	}
	slices.SortFunc(ports, func(a, b mhFilterPort) int { return strings.Compare(a.Port, b.Port) })
	for a := range m.marks {
		if peers[a] == 0 {
			delete(m.marks, a)
		}
	}
	if s := fmt.Sprint(ports, peers); s != m.filter || m.filterEr != "" {
		m.filter, m.filterEr = s, ""
		if err := m.dp.SetFilter(ports, peers); err != nil {
			m.filterEr = err.Error()
			m.e.log.Error("ethernet segment filter not in place: broadcasts can arrive twice or loop", "err", err)
		}
	}
}

func (m *evpnMH) mark(a netip.Addr) uint32 {
	if mk := m.marks[a]; mk != 0 {
		return mk
	}
	used := map[uint32]bool{}
	for _, mk := range m.marks {
		used[mk] = true
	}
	for i := uint32(1); i <= mhMaxPeers; i++ {
		if !used[mhMarkBase|i] {
			m.marks[a] = mhMarkBase | i
			return mhMarkBase | i
		}
	}
	m.e.log.Warn("more than 255 VTEPs share segments with this one: broadcasts of the others can return to a segment", "vtep", a)
	return 0
}

// ---------------------------------------------------------------- originated routes

type mhAdvert struct {
	n     nlri
	extra []byte
	attrs *pathAttrs
}

func (m *evpnMH) adverts(s *mhSeg) (out []mhAdvert) {
	e := m.e
	add := func(r *evpnRoute, ecs []uint64) {
		n, extra := r.nlri()
		out = append(out, mhAdvert{n, extra, &pathAttrs{Origin: originIGP, NextHop: e.vtep, ExtCommunities: append(ecs, e.encapEC()...)}})
	}
	var rts []uint64
	for _, v := range e.sortedVNIs() {
		if s.Access[v.vni] == "" {
			continue
		}
		if s.forwards(v.vni) || e.mpls != nil || s.AC { // evpn_single.go
			flags := m.role(s, v.vni)
			if v.mpls != nil && v.mpls.plan.CW {
				flags |= l2AttrC
			}
			add(&evpnRoute{Type: evpnEthAD, RD: v.rd, ESI: s.ESI, Labels: []uint32{v.labelField()}}, append(slices.Clone(v.exportRT), l2AttrEC(flags, 0)))
		}
		all := v.exportRT
		if p := e.irb.vni(v); p.L3VNI|p.L3Label != 0 {
			// for routers that have the VRF but not the VNI (evpn_massmove.go)
			all = append(slices.Clone(all), p.L3RT...)
		}
		for _, rt := range all {
			if !slices.Contains(rts, rt) {
				rts = append(rts, rt)
			}
		}
	}
	if e.mpls != nil {
		for _, w := range e.mpls.sortedWires() {
			if s.Access[w.plan.ID] != "" && w.label != 0 {
				out = append(out, e.mpls.wireAdvert(w, s))
				for _, rt := range w.plan.Exp {
					if !slices.Contains(rts, rt) {
						rts = append(rts, rt)
					}
				}
			}
		}
	}
	for i := uint16(1); len(rts) > 0; i++ {
		c := rts[:min(len(rts), mhRTsPerAD)]
		rts = rts[len(c):]
		add(&evpnRoute{Type: evpnEthAD, RD: rdIP(e.id, i), ESI: s.ESI, EthTag: ethTagES}, append(slices.Clone(c), esiLabelEC(s.Single)|m.e.esiLabel(s.ESI)))
	}
	if !s.stood {
		return out // it waits to hear which preference to announce (evpn_df.go)
	}
	ecs := []uint64{esImportRT(s.ESI)}
	if s.Alg != dfAlgModulo || s.AC {
		ecs = append(ecs, dfElectionEC(m.self(s)))
	}
	add(&evpnRoute{Type: evpnES, RD: rdIP(e.id, 1), ESI: s.ESI, IP: e.vtep}, ecs)
	return out
}

func (m *evpnMH) advertise(s *mhSeg) {
	want := map[nlri]bool{}
	for _, a := range m.adverts(s) {
		want[a.n] = true
		if sig := fmt.Sprint(a.attrs.ExtCommunities, a.extra); s.sent[a.n] != sig {
			s.sent[a.n] = sig
			m.e.announce(a.n, a.attrs, a.extra)
		}
	}
	for n := range s.sent {
		if !want[n] {
			delete(s.sent, n)
			m.e.retract(n)
		}
	}
}

// withdraw takes the segment's routes back, the one per segment first.
func (m *evpnMH) withdraw(s *mhSeg) {
	for _, first := range []bool{true, false} {
		for n := range s.sent {
			r, _ := evpnFromKey(n.EVPN, nil)
			if (r != nil && r.Type == evpnEthAD && r.EthTag == ethTagES) == first {
				delete(s.sent, n)
				m.e.retract(n)
			}
		}
	}
}

// ---------------------------------------------------------------- link state

func sysLinkUp(name string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/sys/class/net/" + name + "/carrier") // an error while it is shut
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// sysLACPUp: at least one member link carries traffic in both directions. The kernel
// reports a bundle up as soon as a member has a carrier, but the partner ignores what
// arrives before the negotiation is done.
func sysLACPUp(members []string) bool {
	const ready = 0x08 | 0x10 | 0x20 // in sync, collecting, distributing
	for _, l := range members {
		ok := true
		for _, f := range []string{"ad_actor_oper_port_state", "ad_partner_oper_port_state"} {
			b, err := os.ReadFile("/sys/class/net/" + l + "/bonding_slave/" + f)
			v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			ok = ok && err == nil && v&ready == ready
		}
		if ok {
			return true
		}
	}
	return false
}

// evpnBase is what the EVPN unit restarts for; the segments are not in it.
type evpnBase struct {
	VTEP string
	VNIs []EVPNVNIConf
	ASN  uint32
	ID   netip.Addr
	VPP  bool
	Devs []uint32 // evpn_sites_config.go
}

func evpnBaseOf(c *Config) evpnBase {
	inVPP, _ := vppEVPN(c)
	vnis := c.evpnVNIs()
	for i := range vnis { // these change in place (evpn_irb.go)
		vnis[i].StaticMACs = nil // evpn_mobility.go
		vnis[i].Multicast = nil  // evpn_mcast.go
		vnis[i].LocalLearning, vnis[i].SuppressARP, vnis[i].AdvertiseSVI, vnis[i].DefaultGateway = "", false, false, false
	}
	return evpnBase{c.EVPN.VTEP, vnis, c.BGP.ASN, c.routerID, inVPP, stitchDevs(vnis)}
}

// ---------------------------------------------------------------- status

type MHVTEPStatus struct {
	Address string `json:"address"`
	Self    bool   `json:"self,omitempty"`
	ES      bool   `json:"es_route"`  // sent an Ethernet segment route: takes part in the election
	AD      bool   `json:"ead_route"` // sent an Ethernet A-D per ES route: forwards for the segment
	Alg     string `json:"df_algorithm,omitempty"`
	Pref    int    `json:"df_preference,omitempty"`
	DP      bool   `json:"df_non_revertive,omitempty"`
	AC      bool   `json:"df_access_driven,omitempty"`
	Single  bool   `json:"single_active,omitempty"`
}

type MHVNIStatus struct {
	VNI     uint32   `json:"vni"`
	Service string   `json:"service,omitempty"` // MPLS: a point-to-point service of the instance
	Port    string   `json:"port,omitempty"`
	DF      bool     `json:"df"`
	Winner  string   `json:"df_address,omitempty"`
	Why     string   `json:"reason,omitempty"`
	VTEPs   []string `json:"vteps,omitempty"` // other VTEPs forwarding for the segment
	MACs    int      `json:"macs"`
	Blocked bool     `json:"blocked,omitempty"` // single-active, and not the designated forwarder
	// frames from the tunnels the filter kept off the segment
	DropNotDF   uint64 `json:"dropped_not_df"`
	DropHorizon uint64 `json:"dropped_split_horizon"`
}

type MHSegmentStatus struct {
	ID       int            `json:"id,omitempty"`
	ESI      string         `json:"esi"`
	Port     string         `json:"port,omitempty"`
	Local    bool           `json:"local"`
	Up       bool           `json:"up"`
	Since    time.Time      `json:"since,omitzero"`
	Why      string         `json:"reason,omitempty"` // why it is not up
	Members  []string       `json:"members,omitempty"`
	LACPMAC  string         `json:"lacp_system_mac,omitempty"`
	WaitLeft int            `json:"df_wait_left,omitempty"`
	Single   bool           `json:"single_active,omitempty"`
	ConfPref *int           `json:"df_preference_configured,omitempty"` // while another one is announced
	Warning  string         `json:"warning,omitempty"`
	VTEPs    []MHVTEPStatus `json:"vteps"`
	VNIs     []MHVNIStatus  `json:"vnis"`
}

type MHGroupStatus struct {
	ID    uint32   `json:"id"`
	ESI   string   `json:"esi"`
	VNI   uint32   `json:"vni"`
	VTEPs []string `json:"vteps"`
	MACs  int      `json:"macs"`
	// Kernel: a next hop group; otherwise each MAC uses one VTEP
	Kernel bool `json:"kernel"`
}

type MHStatus struct {
	Segments []MHSegmentStatus `json:"segments"`
	Groups   []MHGroupStatus   `json:"next_hop_groups"`
	Idle     []mhIdle          `json:"idle,omitempty"`
	Uplinks  map[string]bool   `json:"uplinks,omitempty"`
	Hold     string            `json:"links_held,omitempty"`
	Delay    int               `json:"delay_restore"`
	MACHold  int               `json:"mac_holdtime"`
	Error    string            `json:"error,omitempty"`
	// if the daemon stood still from now on, its ports would close after this time
	Lease    int    `json:"lease_ms,omitempty"`
	LeaseWhy string `json:"lease_reason,omitempty"`
}

func addrStrings(as []netip.Addr) (out []string) {
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func (x *MHVTEPStatus) describe(c dfCandidate) {
	x.ES, x.Alg, x.Pref, x.DP, x.AC = true, dfAlgName(c.Alg), 0, c.DP, c.AC
	if c.prefers() {
		x.Pref = int(c.Pref)
	}
}

// MHStatus is /api/evpn/es.
func (e *EVPN) MHStatus() MHStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.mh
	st := MHStatus{Segments: []MHSegmentStatus{}, Groups: []MHGroupStatus{}, Idle: m.plan.Idle, Uplinks: map[string]bool{},
		Hold: m.hold, Delay: m.plan.Delay, MACHold: m.plan.Hold, Error: orStr(m.blockErr, m.filterEr)}
	if l := m.leaseEnd.Load(); l != nil {
		st.Lease, st.LeaseWhy = int(max(time.Until(l.t), 1)/time.Millisecond), l.why
	}
	if m.dp == nil && len(m.segs) > 0 {
		st.Error = "this dataplane does not support ethernet segments"
	}
	for _, u := range m.plan.Uplinks {
		st.Uplinks[u] = m.uplinks[u]
	}
	macs := map[mhKey]int{}
	for _, v := range e.vnis {
		for mac := range v.routes {
			if f := v.fdb[mac]; f.kind == fdbGroup {
				macs[mhKey{f.esi, v.vni}]++
			} else if r := e.bestRoute(v, mac); f.kind == fdbVTEP && r != nil && !r.esi.isZero() {
				macs[mhKey{r.esi, v.vni}]++
			}
		}
		for _, l := range v.local {
			if !l.esi.isZero() {
				macs[mhKey{l.esi, v.vni}]++
			}
		}
	}
	vteps := func(esi esiID) []MHVTEPStatus {
		by := map[netip.Addr]*MHVTEPStatus{}
		for n := range m.index[esi] {
			r := m.routes[n]
			x := by[r.vtep]
			if x == nil {
				x = &MHVTEPStatus{Address: r.vtep.String()}
				by[r.vtep] = x
			}
			switch {
			case r.typ == evpnES:
				x.describe(r.df)
			case r.vni == 0:
				x.AD, x.Single = true, r.single
			}
		}
		out := []MHVTEPStatus{}
		for _, x := range by {
			out = append(out, *x)
		}
		slices.SortFunc(out, func(a, b MHVTEPStatus) int { return strings.Compare(a.Address, b.Address) })
		return out
	}
	group := func(k mhKey) []string {
		if g := m.groups[k]; g != nil {
			return addrStrings(g.vteps)
		}
		return nil
	}
	for _, s := range m.segs {
		x := MHSegmentStatus{ID: s.ID, ESI: s.ESI.String(), Port: s.Port, Local: true, Up: s.up, Since: s.since,
			Members: s.Members, LACPMAC: s.LACPMAC, VNIs: []MHVNIStatus{}}
		if !s.up {
			x.Why = orStr(m.hold, "port-channel "+s.Port+" is down or has no LACP partner")
		} else if d := s.waitEnd.Sub(e.now()); d > 0 {
			x.WaitLeft = int(d.Seconds()) + 1
		}
		self := MHVTEPStatus{Address: e.vtep.String(), Self: true, AD: s.up && len(s.Access) > 0, Single: s.Single}
		self.describe(m.self(s))
		self.ES = s.up && s.stood
		x.Single = s.Single
		if s.inUse {
			p := int(s.Pref)
			x.ConfPref = &p
		}
		x.VTEPs = append([]MHVTEPStatus{self}, vteps(s.ESI)...)
		for _, o := range x.VTEPs[1:] {
			if o.AD && o.Single != s.Single {
				x.Warning = "redundancy differs: " + o.Address + " is " + map[bool]string{true: "single-active", false: "all-active"}[o.Single]
			}
		}
		for vni, port := range s.Access {
			d := s.df[vni]
			vs := MHVNIStatus{VNI: vni, Port: port, DF: d.DF, Why: d.Why, VTEPs: group(mhKey{s.ESI, vni}), MACs: macs[mhKey{s.ESI, vni}],
				Blocked: s.Single && !d.DF && e.vnis[vni] != nil}
			if e.mpls != nil && e.mpls.wires[vni] != nil {
				w := e.mpls.wires[vni]
				vs.VNI, vs.Service = w.plan.EVI, w.plan.Name
			}
			if d.Winner.IsValid() {
				vs.Winner = d.Winner.String()
			}
			if m.dp != nil {
				vs.DropNotDF, vs.DropHorizon = m.dp.FilterDrops(port)
			}
			x.VNIs = append(x.VNIs, vs)
		}
		slices.SortFunc(x.VNIs, func(a, b MHVNIStatus) int { return int(a.VNI) - int(b.VNI) })
		st.Segments = append(st.Segments, x)
	}
	var remote []MHSegmentStatus
	for esi := range m.index {
		if m.byESI[esi] != nil {
			continue
		}
		x := MHSegmentStatus{ESI: esi.String(), Up: true, VTEPs: vteps(esi), VNIs: []MHVNIStatus{}}
		for _, v := range e.sortedVNIs() {
			if g := group(mhKey{esi, v.vni}); g != nil {
				x.VNIs = append(x.VNIs, MHVNIStatus{VNI: v.vni, VTEPs: g, MACs: macs[mhKey{esi, v.vni}]})
			}
		}
		remote = append(remote, x)
	}
	slices.SortFunc(remote, func(a, b MHSegmentStatus) int { return strings.Compare(a.ESI, b.ESI) })
	st.Segments = append(st.Segments, remote...)
	for k, g := range m.groups {
		st.Groups = append(st.Groups, MHGroupStatus{ID: g.id, ESI: k.esi.String(), VNI: k.vni, VTEPs: addrStrings(g.vteps), MACs: macs[k], Kernel: g.set})
	}
	slices.SortFunc(st.Groups, func(a, b MHGroupStatus) int { return int(a.ID) - int(b.ID) })
	return st
}
