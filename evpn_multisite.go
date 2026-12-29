package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Gateways between EVPN over VXLAN and MPLS at layer 2 (RFC 9014, RFC 8560): a bridge
// domain with a VNI and an EVPN instance over MPLS, or a VNI and pseudowires. Two VXLAN
// fabrics are joined by the same code: evpn_sites.go says what "MPLS" means there.
//
// The two instances of EVPN stay what they are; a VNI in a bridge domain has an evpnGW that
// ties it to the other side. The kernel's bridge keeps the split horizon: the VXLAN device
// is one port, and everything toward PEs is in one group of isolated ports.
//
// With both sides open, one decision says where a MAC address is (evpn_multisite_mac.go) and
// each side hears of the other's addresses as if they were here: with this router as next
// hop, its own VNI or label, the side's route targets and the same mobility number.
//
// Two gateways that join the same two sides at once are a loop. "evpn multisite
// border-gateway" makes them agree on one of them, for each bridge domain:
//
//   - they are on one Ethernet segment (the interconnect segment, whose identifier is made
//     of the site number) and announce it with a type 4 route. BGP has one table of EVPN
//     routes, so it is seen over every session, whichever side that is of;
//   - each announces with an Ethernet A-D route of the VNI whether it forwards and whether
//     it could (gwFwd, gwReady, in the community that RFC 8214 has for this). One that
//     starts, or has been without any session, waits for the others' routes before it says
//     anything but that it starts. Of two that start together, the one that will be
//     elected goes first;
//   - the election is the modulo of RFC 7432 among those that could. A gateway that lost
//     all VTEPs or all PEs is not one, unless that is true for all;
//   - the one that is not elected any more stops first and says so; the elected one starts
//     when nobody says that it forwards, and nobody's probes arrive;
//   - a forwarding gateway sends a probe to every VTEP and PE. One that forwards and gets the
//     probe of another with a lower address stops, whatever the routes say;
//   - the kernel of a gateway whose daemon is gone or stands still would go on joining the
//     sides beside the one that takes over. So the VXLAN device passes frames only while the
//     daemon lives and its lease runs (Fence, evpn_lease.go). What is left is a router with
//     one side.
//
// The other gateway is a plain PE of the instance, without the VNI, or (with pseudowires)
// a plain VTEP whose pseudowires are blocked.
//
// Everything runs under EVPN.mu, which the two instances share.

const (
	gwWait       = 3 * time.Second // for the routes of the others, once BGP has sent all
	gwProbeEvery = 300 * time.Millisecond
	gwProbeHold  = time.Second
	gwLostAfter  = 3 * time.Second // a side without VTEPs or PEs counts as lost
	gwBackAfter  = 10 * time.Second
	gwWhole      = time.Minute // after a start, for paths to all PEs, while another gateway forwards
	gwStill      = time.Second // without a beat, which comes four times a second: the daemon stood still
	gwBlockMin   = 10 * time.Second
	gwBlockMax   = 300 * time.Second

	// the flags of the A-D route
	gwReady   = 1      // does not forward, and could
	gwFwd     = 2      // forwards
	gwFwdLost = 3      // forwards although a side is lost
	gwStarts  = 0x8000 // listens before it takes part in the election; a reserved bit of the community
)

// gwDataplane is what the gateways need of the kernel besides evpnDataplane.
type gwDataplane interface {
	// JoinBridge makes the VNI's VXLAN device, down, a port of the bridge domain's bridge.
	// It is repeated, and says when a device is another one than before.
	JoinBridge(v *evpnVNI, vtep netip.Addr) (fresh bool, err error)
	OpenVNI(v *evpnVNI, up bool) error
	// Fence makes the VNI's device drop everything when this process has ended, or the time
	// of SetLease is over.
	Fence(v *evpnVNI, on bool) error
	// SendProbe sends frame(side) out of every port toward VTEPs and PEs.
	SendProbe(v *evpnVNI, frame func(side uint8) []byte)
	ListenProbes(heard func(bridge string, side uint8, frame []byte)) (stop func())
	SideMTU(v *evpnVNI) (vxlan, mpls int)
}

// evpnGW is a VNI in a bridge domain.
type evpnGW struct {
	x    *EVPN
	xv   *evpnVNI
	m    *EVPN
	mv   *evpnVNI // nil: no instance over MPLS, or it does not run yet
	plan gwPlan
	esi  esiID

	open   bool // elected, or alone
	xon    bool // the VNI takes part in EVPN
	joined bool
	fenced bool // the device closes without the daemon
	lapsed bool // stood still: apart until its pseudowires are blocked
	err    string
	why    string
	winner netip.Addr
	since  time.Time
	born   time.Time // it waits gwWait from here, too

	xside, mside gwSide
	heard        map[netip.Addr]*gwHeard // probes, by router
	blockUntil   time.Time
	block        time.Duration // of the last time
	blockedBy    netip.Addr
	fwds         map[netip.Addr]bool // the others that forwarded when the election looked last
	lostAt       time.Time           // one of them was gone, without a word
	warning      string

	side map[string]uint8 // where a MAC was, for equal numbers
	held map[string]bool  // stays where it is, because it moves too often
}

// gwSide follows whether a side has anyone on it, without flapping.
type gwSide struct {
	known, ok bool
	since     time.Time
}

type gwHeard struct {
	gwProbe
	at [2]time.Time // by the side it was received on
}

func (h *gwHeard) last() time.Time {
	if h.at[0].After(h.at[1]) {
		return h.at[0]
	}
	return h.at[1]
}

func (s *gwSide) see(alive bool, now time.Time, soon func(time.Time) bool) bool {
	if !s.known {
		*s = gwSide{known: true, ok: alive}
	}
	if alive == s.ok {
		s.since = time.Time{}
		return s.ok
	}
	if s.since.IsZero() {
		s.since = now
	}
	wait := gwLostAfter
	if alive {
		wait = gwBackAfter
	}
	if soon(s.since.Add(wait)) {
		s.ok, s.since = alive, time.Time{}
	}
	return s.ok
}

type msSideFrame struct {
	bridge string
	side   uint8
	gwProbe
}

// evpnMS is the gateways of the instance over VXLAN.
type evpnMS struct {
	e        *EVPN
	dp       gwDataplane
	site     uint64
	esi      esiID
	sessions func() (up, synced bool)
	started  bool
	ready    bool // BGP has sent its routes since it has a session
	readyAt  time.Time
	peers    map[netip.Addr]bool // the other gateways of the site
	sent     map[nlri]string
	probed   time.Time
	srcErr   string // evpn_sites.go
	quit     func()
	doubt    mhDoubt     // after a start, and after the daemon stood still
	leased   atomic.Bool // there are gateways that others can replace
	beat     atomic.Pointer[time.Time]

	hmu   sync.Mutex
	queue []msSideFrame
}

func newEVPNMS(e *EVPN) *evpnMS {
	s := &evpnMS{e: e, peers: map[netip.Addr]bool{}, sent: map[nlri]string{}, sessions: e.bgp.evpnSessions}
	s.dp, _ = e.dp.(gwDataplane)
	return s
}

// evpnSessions says whether there is a session with the EVPN family, and whether every such
// peer has sent all its routes (End-of-RIB, or it is up for long enough).
func (b *BGP) evpnSessions() (up, synced bool) {
	if b == nil {
		return false, false
	}
	eor := map[*session]bool{}
	b.mu.Lock()
	for s := range b.sessions {
		if s.families[famEVPN] {
			eor[s] = s.eorIn[famEVPN]
		}
	}
	b.mu.Unlock()
	synced = true
	for s, end := range eor {
		s.peer.mu.Lock()
		on, since := s.peer.est == s, s.peer.upSince
		s.peer.mu.Unlock()
		if on {
			up = true
			synced = synced && (end || time.Since(since) > 30*time.Second)
		}
	}
	return up, up && synced
}

func (e *EVPN) gateways() (out []*evpnGW) {
	if e.mpls != nil {
		return nil
	}
	for _, v := range e.sortedVNIs() {
		if v.gw != nil && v.gw.xv == v {
			out = append(out, v.gw)
		}
	}
	return out
}

// roles are the gateways that share a role with others. One between two fabrics has it on the
// side of the other fabric.
func (s *evpnMS) roles() []*evpnGW {
	return slices.DeleteFunc(s.e.gateways(), func(g *evpnGW) bool { return g.plan.Far != 0 })
}

// runGateways is the gateways' part of evpnMH.run.
func (e *EVPN) runGateways() time.Duration {
	if e.far != nil {
		e.far.mh.poke() // they depend on the VTEPs of this side
	}
	if e.mpls == nil {
		return e.ms.run()
	}
	if e.twin != nil && len(e.twin.gateways()) > 0 {
		e.twin.mh.poke() // they depend on the PEs of this side
	}
	return 0
}

// SetGateways gives a running instance the bridge domains of a changed configuration.
func (e *EVPN) SetGateways(plans []gwPlan, site uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gates.watch(e.mh.poke)
	e.ms.setPlan(plans, site)
	e.mh.run()
	e.pairFar(plans, site)
}

func (s *evpnMS) setPlan(plans []gwPlan, site uint64) {
	if site != s.site {
		s.withdraw()
		s.site, s.esi = site, multisiteESI(site)
		if s.e.home != nil {
			s.esi = farESI(site)
		}
		s.ready = false
		for _, g := range s.e.gateways() {
			g.esi, g.born = s.esi, s.e.now()
			g.blockUntil, g.block = time.Time{}, 0
			clear(g.heard)
		}
	}
	for _, p := range plans {
		v := s.e.vnis[p.VNI]
		if v == nil {
			continue
		}
		g := v.gw
		if g == nil {
			g = &evpnGW{x: s.e, xv: v, esi: s.esi, heard: map[netip.Addr]*gwHeard{}, side: map[string]uint8{}, held: map[string]bool{}, since: s.e.now(), born: s.e.now()}
			v.gw = g
		} else if g.plan.EVI != p.EVI {
			g.unpair()
			g.joined = false // another manager makes the bridge
		}
		g.plan = p
		v.ports = p.ACs
		if p.EVI == 0 {
			s.e.gates.set(p.BD, p.PWs && !g.open)
		} else {
			s.e.gates.set(p.BD, false)
		}
	}
	s.leased.Store(site != 0 && len(s.roles()) > 0)
}

// pairGateways ties the VNIs in bridge domains to the instances over MPLS there. Both are
// locked by the same mutex.
func pairGateways(x, m *EVPN) {
	if x == nil {
		return
	}
	if m != nil {
		x.twin, m.twin = m, x
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, g := range x.gateways() {
		var mv *evpnVNI
		if m != nil && g.plan.EVI != 0 {
			mv = m.vnis[g.plan.EVI]
		}
		if g.mv == mv {
			continue
		}
		g.unpair()
		if mv != nil {
			g.m, g.mv, mv.gw = m, mv, g
			g.shareMoves()
			g.sync()
		}
	}
	x.mh.run()
}

// shareMoves makes one count of moves for the bridge domain.
func (g *evpnGW) shareMoves() {
	for a, n := range g.mv.moves {
		if g.xv.moves[a] == nil {
			g.xv.moves[a] = n
		}
	}
	g.mv.moves = g.xv.moves
	g.born = g.x.now() // another gateway may start at the same moment
}

// leaveGateways: the instance over MPLS stops.
func (e *EVPN) leaveGateways() {
	for _, v := range e.sortedVNIs() {
		if v.gw != nil {
			v.gw.unpair()
		}
	}
	if e.twin != nil {
		e.twin.twin, e.twin = nil, nil
	}
}

// unpair ends what the gateway does in the instance over MPLS.
func (g *evpnGW) unpair() {
	if g.mv == nil {
		return
	}
	m, mv := g.m, g.mv
	for mac := range mv.mirror {
		m.unmirror(mv, mac)
	}
	if !g.stitched() { // there they stay with the VNI of our fabric
		for mac := range g.xv.statics {
			g.x.dropStatic(g.xv, mac)
		}
	}
	mv.moves = map[string]*evpnMoves{}
	for a, n := range g.xv.moves {
		mv.moves[a] = &evpnMoves{slices.Clone(n.at), n.frozen}
	}
	if g.stitched() {
		mv.far = nil
	} else {
		mv.gw = nil
	}
	g.m, g.mv = nil, nil
	g.sync()
	for _, mac := range g.macs(mv) {
		m.selectMAC(mv, mac)
	}
}

// ---------------------------------------------------------------- state

// quiet: the VNI takes no part in EVPN, because another gateway joins the sides.
func (g *evpnGW) quiet() bool {
	switch {
	case g.x.ms.dp != nil && !g.joined:
		return true
	case g.stitched():
		return !g.open || g.mv == nil || g.mv.gw == nil || !g.mv.gw.xon || g.x.ms.srcErr != ""
	case g.plan.EVI != 0:
		return !g.open || g.mv == nil
	case g.plan.PWs:
		// at the start the pseudowires are blocked before the VTEPs hear of this one, and
		// before the fence opens again
		return (!g.xon || g.lapsed) && !g.open && !g.x.gates.confirmed(g.plan.BD)
	}
	return false
}

// joint: the MAC addresses of both sides are one table.
func (g *evpnGW) joint() bool { return g.mv != nil && g.xon }

// forwards: frames can still pass between the sides.
func (g *evpnGW) forwards() bool {
	return g.open || g.xon && g.plan.EVI == 0 && g.plan.PWs && !g.x.gates.confirmed(g.plan.BD)
}

// skips: the bridge's table is read by the other instance, or is not this side's yet.
func (g *evpnGW) skips(v *evpnVNI) bool {
	return v == g.xv && (g.plan.EVI != 0 || g.stitched() || !g.xon)
}

func (g *evpnGW) bridge() string { return l2BridgeName(g.plan.BD) }

// hasDevice: the VXLAN device is in its bridge.
func (g *evpnGW) hasDevice() bool { return g.joined || g.x.ms.dp == nil }

// tick puts the VXLAN device into the bridge, which others make and may make again.
func (g *evpnGW) tick() {
	dp := g.x.ms.dp
	if dp == nil {
		return
	}
	fresh, err := dp.JoinBridge(g.xv, g.x.vtep)
	if fence := g.x.ms.site != 0 && g.plan.Far == 0; err == nil && (fresh || !g.joined || g.fenced != fence) {
		if err = dp.Fence(g.xv, fence); err == nil {
			g.fenced = fence
		}
	}
	if err != nil {
		if err.Error() != g.err {
			g.x.log.Info("vni waits for its bridge domain", "vni", g.xv.vni, "bridge-domain", g.plan.BD, "err", err)
		}
		g.err, g.joined = err.Error(), false
		g.sync()
		return
	}
	g.err = ""
	if fresh || !g.joined {
		g.joined = true
		for mac := range g.xv.fdb {
			g.x.forgetFDB(g.xv, mac)
		}
		for a := range g.xv.floods {
			if g.floodsTo(a) {
				g.x.warn("flood add", g.x.dp.AddFlood(g.xv, a))
			}
		}
		g.x.warn("vni", dp.OpenVNI(g.xv, g.xon))
		for _, mac := range g.macs(g.xv) {
			g.x.selectMAC(g.xv, mac)
		}
	}
	g.sync()
}

// sync starts or ends the VNI's part in EVPN.
func (g *evpnGW) sync() {
	on := !g.quiet()
	g.lapsed = g.lapsed && !on
	if on == g.xon {
		return
	}
	x, v := g.x, g.xv
	g.xon = on
	if v.far != nil { // first the gateway to the other fabric leaves, or joins last
		if !on {
			v.far.sync()
		} else {
			defer v.far.sync()
		}
	}
	if !on {
		// the dataplane first
		if x.ms.dp != nil {
			x.warn("vni", x.ms.dp.OpenVNI(v, false))
		}
		for _, mac := range g.macs(v) {
			x.dropLocal(v, mac)
			x.unmirror(v, mac)
			x.setFDB(v, mac, evpnFDB{})
		}
		x.bgp.RemoveLocal(x.imetNLRI(v))
		clear(g.side)
		clear(g.held)
		if g.mv != nil {
			for mac := range g.mv.mirror {
				g.m.unmirror(g.mv, mac)
			}
			for _, mac := range g.macs(g.mv) {
				g.m.selectMAC(g.mv, mac)
			}
		}
		x.log.Info("vni leaves its bridge domain", "vni", v.vni, "bridge-domain", g.plan.BD, "reason", g.why)
		return
	}
	if x.ms.dp != nil {
		x.warn("vni", x.ms.dp.OpenVNI(v, true))
	}
	for _, mac := range g.allMACs() {
		x.selectMAC(v, mac)
	}
	x.bgp.SetLocal(x.imetNLRI(v), x.attrs(v, true), nil)
	x.log.Info("vni joins its bridge domain", "vni", v.vni, "bridge-domain", g.plan.BD, "evpn-instance", g.plan.EVI)
}

// macs are the addresses one side knows of.
func (g *evpnGW) macs(v *evpnVNI) (out []string) {
	all := map[string]bool{}
	for mac := range v.routes {
		all[mac] = true
	}
	for mac := range v.local {
		all[mac] = true
	}
	for mac := range v.fdb {
		all[mac] = true
	}
	for mac := range v.mirror {
		all[mac] = true
	}
	for mac := range all {
		out = append(out, mac)
	}
	slices.Sort(out)
	return out
}

func (g *evpnGW) allMACs() []string {
	out := g.macs(g.xv)
	if g.mv != nil {
		out = append(out, g.macs(g.mv)...)
		slices.Sort(out)
		out = slices.Compact(out)
	}
	return out
}

// ---------------------------------------------------------------- which gateway

func (s *evpnMS) start() {
	s.started = true
	if now := s.e.now(); s.site != 0 {
		s.doubt = mhDoubt{1, now, now, now.Add(doubtMax)} // the sessions may be older than the IGP's routes
	}
	if s.dp != nil && len(s.roles()) > 0 {
		s.listen()
	}
}

// lapse: the daemon stood still for longer than the neighbors wait, and the fences closed.
// They open again after this, so every bridge domain is left first. As after a start, the
// gateway then has to hear what the others do.
func (s *evpnMS) lapse(now time.Time, old *leaseEnd, warn bool) {
	if !s.leased.Load() {
		return
	}
	if warn {
		s.e.log.Warn("evpn multisite: this router stood still, it stopped joining the sides of its bridge domains", "expected", old.why,
			"late", now.Sub(old.t).Round(time.Millisecond))
	}
	s.doubt = mhDoubt{1, now, now, now.Add(doubtMax)}
	for _, g := range s.roles() {
		g.lapsed, g.born = true, now
		if g.open {
			g.why = "this router stood still"
			s.set(g, false, now)
		}
		g.sync()
	}
}

// stood looks for a pause that was too short to lose the role. The time a gateway listens
// before it takes a role has not passed in it: what the others said meanwhile is still unread.
func (s *evpnMS) stood(now time.Time) {
	if b := s.beat.Load(); b == nil || now.Sub(*b) < gwStill {
		return
	}
	s.beat.Store(&now)
	for _, g := range s.roles() {
		if !g.open {
			g.born = now
		}
	}
}

func (s *evpnMS) listen() {
	if s.quit == nil && s.dp != nil {
		s.quit = s.dp.ListenProbes(s.hear)
	}
}

// stop leaves every bridge domain. The devices may stay for the next instance, which has to
// find out again whether it may forward.
func (s *evpnMS) stop() {
	s.started = false
	gws := s.e.gateways()
	for _, g := range gws {
		if s.dp != nil {
			s.e.warn("vni", s.dp.OpenVNI(g.xv, false))
			if g.open && s.site != 0 {
				s.dp.SendProbe(g.xv, s.frame(true))
			}
		}
		g.open = false
		g.unpair()
		g.xon = false
	}
	s.withdraw()
	for _, g := range gws {
		for mac := range g.xv.mirror {
			s.e.unmirror(g.xv, mac)
		}
		g.xv.gw = nil
		s.e.gates.set(g.plan.BD, false)
	}
	if dp, ok := s.dp.(farSourceDataplane); ok && s.e.home != nil {
		s.e.warn("evpn multisite", dp.SetSources(nil, false))
	}
	if s.quit != nil {
		s.quit()
		s.quit = nil
	}
}

// hear takes a frame from the listening socket.
func (s *evpnMS) hear(bridge string, side uint8, frame []byte) {
	p, ok := parseProbe(frame)
	if !ok {
		return
	}
	s.hmu.Lock()
	if len(s.queue) < 4096 {
		s.queue = append(s.queue, msSideFrame{bridge, side, p})
	}
	s.hmu.Unlock()
	s.e.mh.poke()
}

func (s *evpnMS) takeHeard(gws []*evpnGW, now time.Time) {
	s.hmu.Lock()
	q := s.queue
	s.queue = nil
	s.hmu.Unlock()
	for _, f := range q {
		for _, g := range gws {
			if g.bridge() != f.bridge || f.Router == s.e.id || f.VTEP == s.e.vtep {
				continue
			}
			h := g.heard[f.Router]
			if h == nil {
				if f.Bye || len(g.heard) >= 64 {
					continue
				}
				h = &gwHeard{}
				g.heard[f.Router] = h
			}
			if h.gwProbe = f.gwProbe; s.e.home != nil { // the device does not tell: both are VXLAN
				f.side = f.Side
			}
			h.at[f.side&1] = now
			if f.Bye {
				delete(g.heard, f.Router)
			}
		}
	}
	for _, g := range gws {
		for r, h := range g.heard {
			if now.Sub(h.last()) > 4*gwProbeHold {
				delete(g.heard, r)
			}
		}
	}
}

func (s *evpnMS) frame(bye bool) func(side uint8) []byte {
	return func(side uint8) []byte {
		return (&gwProbe{Site: s.site, Router: s.e.id, VTEP: s.e.vtep, Side: side, Bye: bye}).frame()
	}
}

// peer is what another gateway says about itself in a VNI.
func (s *evpnMS) peer(a netip.Addr, vni uint32) (flags uint16, ok bool) {
	m := s.e.mh
	for n := range m.index[s.esi] {
		if r := m.routes[n]; r.typ == evpnEthAD && r.vni == vni && r.vtep == a {
			return r.role & (3 | gwStarts), true
		}
	}
	return 0, false
}

// run is a pass of the state machine, part of evpnMH.run. It returns when to look again.
func (s *evpnMS) run() (next time.Duration) {
	gws := s.roles()
	if !s.started || len(gws) == 0 {
		if len(s.sent) > 0 {
			s.withdraw()
		}
		return 0
	}
	s.listen()
	now := s.e.now()
	s.stood(now)
	soon := func(t time.Time) bool {
		d := t.Sub(now)
		if d > 0 && (next == 0 || d < next) {
			next = d
		}
		return d <= 0
	}
	s.takeHeard(gws, now)
	up, synced := s.sessions()
	switch {
	case !up && s.ready && !slices.ContainsFunc(gws, func(g *evpnGW) bool { return g.someone() }):
		// routes that a graceful restart keeps still count
		s.ready = false
		s.e.log.Info("evpn multisite: no BGP session, the gateway stands by")
	case synced && !s.ready:
		s.ready, s.readyAt = true, now
	}
	synced = s.ready && soon(s.readyAt.Add(gwWait))
	doubt := s.doubt.waits(s.e.mh, nil, now, func(t time.Time) { soon(t) })
	cands, _ := s.e.mh.peersOf(s.esi)
	s.meet(cands)
	s.sources(gws)
	type change struct {
		g    *evpnGW
		open bool
	}
	var opens []change
	flags := map[*evpnGW]int{}
	for _, g := range gws {
		waiting := !synced || doubt || !soon(g.born.Add(gwWait))
		want, why := true, "no site number: this gateway always joins the sides"
		able := true
		if s.site != 0 {
			want, able, why = s.elect(g, cands, waiting, now, soon)
		}
		if g.plan.EVI != 0 && g.mv == nil {
			want, able, why = false, false, fmt.Sprintf("evpn-instance %d does not run", g.plan.EVI)
		}
		if s.srcErr != "" {
			want, able, why = false, false, s.srcErr
		}
		s.watch(g, now)
		if g.why != why {
			g.why = why
		}
		if want && !g.open {
			opens = append(opens, change{g, true})
		} else if !want && g.open {
			s.set(g, false, now)
		}
		g.sync() // the pseudowires are blocked by now, perhaps
		switch fwd := want || g.forwards(); {
		case !s.ready && !fwd:
			flags[g] = -1
		case waiting && !fwd:
			flags[g] = gwStarts
		case fwd && able:
			flags[g] = gwFwd
		case fwd:
			flags[g] = gwFwdLost
		case able:
			flags[g] = gwReady
		}
	}
	// a gateway that stops has stopped when it says so, one that starts says so before
	s.advertise(gws, flags, synced)
	for _, c := range opens {
		s.set(c.g, true, now)
		s.probed = time.Time{} // the others hear of it at once
	}
	if soon(s.probed.Add(gwProbeEvery)) {
		s.probed = now
		sent := false
		for _, g := range gws {
			if g.open && s.dp != nil {
				s.dp.SendProbe(g.xv, s.frame(false))
				sent = true
			}
		}
		if sent {
			soon(now.Add(gwProbeEvery))
		}
	}
	return next
}

// meet follows who the other gateways are: what they say about addresses comes from the other
// side.
func (s *evpnMS) meet(cands []dfCandidate) {
	was := s.peers
	s.peers = map[netip.Addr]bool{}
	for _, c := range cands {
		s.peers[c.Addr] = true
	}
	if maps.Equal(was, s.peers) {
		return
	}
	for _, v := range s.e.sortedVNIs() {
		if v.gw != nil && v.gw.stitched() && v.gw.hasDevice() {
			for a := range v.floods {
				switch {
				case s.peers[a] && !was[a]:
					s.e.warn("flood del", s.e.dp.DelFlood(v, a))
				case was[a] && !s.peers[a]:
					s.e.warn("flood add", s.e.dp.AddFlood(v, a))
				}
			}
		}
		if v.gw == nil || !v.gw.joint() {
			continue
		}
		for _, mac := range v.gw.macs(v) {
			if slices.ContainsFunc(slices.Collect(maps.Values(v.routes[mac])), func(r *evpnProg) bool { return was[r.vtep] != s.peers[r.vtep] }) {
				v.gw.selectMAC(mac)
			}
		}
	}
}

func (s *evpnMS) set(g *evpnGW, open bool, now time.Time) {
	g.open, g.since = open, now
	if g.plan.EVI == 0 && g.plan.PWs {
		s.e.gates.set(g.plan.BD, !open)
	}
	if s.site != 0 {
		s.e.log.Info("evpn multisite: role of this gateway", "bridge-domain", g.plan.BD, "vni", g.plan.VNI, "forwards", open, "reason", g.why)
	}
	if !open && s.dp != nil && s.site != 0 {
		defer s.dp.SendProbe(g.xv, s.frame(true))
	}
	g.sync()
}

// someone: a side still has routes of others.
func (g *evpnGW) someone() bool {
	return len(g.xv.floods) > 0 || g.mv != nil && len(g.mv.floods) > 0 || g.mv != nil && g.mv.mpls != nil && len(g.mv.mpls.tx) > 0
}

// vxlanAlive: there is a VTEP. Another gateway is none: it has a route for the VNI just
// because it took the role, and says nothing about the fabric.
func (g *evpnGW) vxlanAlive() bool {
	for a := range g.xv.floods {
		if !g.x.ms.peers[a] {
			return true
		}
	}
	return false
}

// isGateway: a PE that is another gateway of the site.
func (s *evpnMS) isGateway(m *EVPN, pe netip.Addr) bool {
	for n := range m.mh.index[s.esi] {
		if r := m.mh.routes[n]; r.typ == evpnEthAD && r.vtep == pe {
			return true
		}
	}
	return false
}

// mplsAlive: there is a PE, not a gateway, behind a working path or pseudowire.
func (g *evpnGW) mplsAlive() bool {
	if g.stitched() {
		return g.mv != nil && g.siteVTEPs(g.mv) > 0
	}
	if g.plan.EVI == 0 && !g.plan.PWs {
		return true
	}
	if g.plan.PWs {
		for pe, up := range g.x.gates.peers(g.plan.BD) {
			if up && !g.x.ms.peers[pe] {
				return true
			}
		}
	}
	if g.mv != nil {
		for pe, t := range g.mv.mpls.tx {
			if t.up && !(g.x.ms.site != 0 && g.x.ms.isGateway(g.m, pe)) {
				return true
			}
		}
	}
	return false
}

// missing is a PE that cannot be reached yet: its path or pseudowire comes later than others.
func (g *evpnGW) missing() (first netip.Addr) {
	add := func(pe netip.Addr, up, gateway bool) {
		if !up && !gateway && (!first.IsValid() || pe.Less(first)) {
			first = pe
		}
	}
	if g.plan.PWs {
		for pe, up := range g.x.gates.peers(g.plan.BD) {
			add(pe, up, g.x.ms.peers[pe])
		}
	}
	if g.mv != nil && g.mv.mpls != nil {
		for pe, t := range g.mv.mpls.tx {
			add(pe, t.up, g.x.ms.isGateway(g.m, pe))
		}
	}
	return first
}

// elect says whether this gateway should forward for a bridge domain, and whether it could.
func (s *evpnMS) elect(g *evpnGW, cands []dfCandidate, waiting bool, now time.Time, soon func(time.Time) bool) (want, able bool, why string) {
	me := s.e.vtep
	g.winner = netip.Addr{}
	if waiting {
		g.xside.known, g.mside.known = false, false
		if !s.ready {
			return false, false, "waiting for a BGP session and its routes"
		}
		return false, false, "waiting to hear of the other gateways"
	}
	lost, noX, noM := "", "no other VTEP", "no PE"
	if g.stitched() {
		noX, noM = "no VTEP in the other fabric", "no other VTEP in this fabric"
	}
	if !g.xside.see(g.vxlanAlive(), now, soon) {
		lost = noX
	}
	if !g.mside.see(g.mplsAlive(), now, soon) {
		lost = orStr(lost, noM)
	}
	if g.block > 0 && now.Sub(g.blockUntil) > gwBlockMax {
		g.block = 0
	}
	if !soon(g.blockUntil) {
		return false, false, fmt.Sprintf("blocked: frames of gateway %s, which forwards too, arrived here", g.blockedBy)
	}
	var all []dfCandidate
	var others []netip.Addr // that say they forward
	var start []dfCandidate // the election as it will be, with those that start
	for _, c := range cands {
		fl, ok := s.peer(c.Addr, g.xv.vni)
		if !ok {
			continue
		}
		starts := c
		starts.NoAC = fl == 0 || fl == gwFwdLost
		start = append(start, starts)
		c.NoAC = starts.NoAC || fl == gwStarts
		all = append(all, c)
		if fl == gwFwd || fl == gwFwdLost {
			others = append(others, c.Addr)
		}
	}
	for a := range g.fwds {
		if _, ok := s.peer(a, g.xv.vni); !ok || !slices.ContainsFunc(cands, func(c dfCandidate) bool { return c.Addr == a }) {
			g.lostAt = now
		}
	}
	g.fwds = map[netip.Addr]bool{}
	for _, a := range others {
		g.fwds[a] = true
	}
	// one that forwards goes on until this one is as good
	if lost == "" && !g.open && len(others) > 0 && !soon(g.born.Add(gwWhole)) {
		if pe := g.missing(); pe.IsValid() {
			lost = fmt.Sprintf("PE %s cannot be reached yet", pe)
		}
	}
	mine := dfCandidate{Addr: me, AC: true, NoAC: lost != ""}
	all, start = append(all, mine), append(start, mine)
	w, rule := electDF(all, s.esi, g.xv.vni)
	g.winner = w.Addr
	if want, able, why = w.Addr == me, lost == "", rule; lost != "" {
		why += "; here " + lost
	}
	// others whose probes arrive, unless they say that they have stopped
	var near *gwHeard
	for _, h := range g.heard {
		if fl, ok := s.peer(h.VTEP, g.xv.vni); ok && fl != gwFwd && fl != gwFwdLost && fl != gwStarts || h.Site != s.site || now.Sub(h.last()) >= gwProbeHold {
			continue
		}
		if near == nil || h.VTEP.Less(near.VTEP) {
			near = h
		}
	}
	switch {
	case !want:
	case !g.open && len(others) > 0:
		return false, able, fmt.Sprintf("taking over from %s, which still forwards", others[0])
	case !g.open && !soon(g.lostAt.Add(mhLostMargin)):
		return false, able, "the gateway that forwarded is gone: its kernel needs a moment to stop"
	case !g.open && near != nil:
		soon(near.last().Add(gwProbeHold))
		return false, able, fmt.Sprintf("gateway %s still forwards: its frames arrive, its routes do not", near.VTEP)
	case !g.open:
		// two that start together: the one that will be elected goes first
		if w, _ := electDF(start, s.esi, g.xv.vni); w.Addr != me {
			if fl, _ := s.peer(w.Addr, g.xv.vni); fl == gwStarts {
				return false, able, fmt.Sprintf("gateway %s starts and will be elected", w.Addr)
			}
		}
	case len(others) > 0 && others[0].Less(me):
		s.e.log.Warn("evpn multisite: two gateways forward for a bridge domain, this one stops", "bridge-domain", g.plan.BD, "other", others[0])
		return false, able, fmt.Sprintf("gateway %s forwards too", others[0])
	case near != nil && near.VTEP.Less(me):
		g.block = min(max(2*g.block, gwBlockMin), gwBlockMax)
		g.blockUntil, g.blockedBy = now.Add(g.block), near.VTEP
		soon(g.blockUntil)
		s.e.log.Error("evpn multisite: another gateway forwards for a bridge domain and BGP does not say so: this one stops, or frames would loop",
			"bridge-domain", g.plan.BD, "other", near.VTEP, "for", g.block)
		return false, false, fmt.Sprintf("blocked: frames of gateway %s, which forwards too, arrived here", near.VTEP)
	}
	return want, able, why
}

// watch warns of a router that joins the same two sides and is no gateway of this site.
func (s *evpnMS) watch(g *evpnGW, now time.Time) {
	var both []string
	for r, h := range g.heard {
		if (s.site == 0 || h.Site != s.site) && now.Sub(h.at[gwSideX]) < 2*gwProbeHold && now.Sub(h.at[gwSideM]) < 2*gwProbeHold {
			both = append(both, r.String())
		}
	}
	slices.Sort(both)
	w := ""
	if len(both) > 0 {
		w = "router " + strings.Join(both, ", ") + " joins the same two sides, frames loop: set \"evpn multisite border-gateway\" with the same site number on both"
	}
	if w != g.warning {
		if g.warning = w; w != "" {
			s.e.log.Error("evpn multisite: two gateways without a common site number join the same sides: frames loop", "bridge-domain", g.plan.BD, "routers", both)
		}
	}
}

// ---------------------------------------------------------------- routes

func (s *evpnMS) withdraw() {
	for n := range s.sent {
		delete(s.sent, n)
		s.e.bgp.RemoveLocal(n)
	}
}

func (s *evpnMS) advertise(gws []*evpnGW, flags map[*evpnGW]int, ready bool) {
	want := map[nlri]bool{}
	add := func(r *evpnRoute, nh netip.Addr, ecs []uint64) {
		n, extra := r.nlri()
		want[n] = true
		if sig := fmt.Sprint(ecs, extra); s.sent[n] != sig {
			s.sent[n] = sig
			a := &pathAttrs{Origin: originIGP, NextHop: nh, ExtCommunities: ecs}
			if s.e.home != nil {
				a.site = siteBoth
			}
			s.e.bgp.SetLocal(n, a, extra)
		}
	}
	if s.site != 0 {
		e := s.e
		add(&evpnRoute{Type: evpnES, RD: rdIP(e.id, 1), ESI: s.esi, IP: e.vtep}, e.vtep,
			[]uint64{esImportRT(s.esi), dfElectionEC(dfCandidate{AC: true}), encapVXLAN()})
		var m *EVPN
		var rts []uint64
		for _, g := range gws {
			if fl := flags[g]; fl >= 0 {
				add(&evpnRoute{Type: evpnEthAD, RD: g.xv.rd, ESI: s.esi, Labels: []uint32{g.xv.vni}}, e.vtep,
					append(slices.Clone(g.xv.exportRT), l2AttrEC(uint16(fl), 0), encapVXLAN()))
			}
			if g.mv == nil || !ready || g.stitched() {
				continue
			}
			// toward the PEs an ordinary single-active segment (RFC 9014 section 4.4)
			m = g.m
			add(&evpnRoute{Type: evpnEthAD, RD: g.mv.rd, ESI: s.esi, Labels: []uint32{g.mv.labelField()}}, m.vtep, slices.Clone(g.mv.exportRT))
			for _, rt := range g.mv.exportRT {
				if !slices.Contains(rts, rt) {
					rts = append(rts, rt)
				}
			}
		}
		for i := uint16(1); m != nil && len(rts) > 0; i++ {
			c := rts[:min(len(rts), mhRTsPerAD)]
			rts = rts[len(c):]
			add(&evpnRoute{Type: evpnEthAD, RD: rdIP(m.id, i), ESI: s.esi, EthTag: ethTagES}, m.vtep, append(slices.Clone(c), esiLabelEC(true)))
		}
	}
	for n := range s.sent {
		if !want[n] {
			delete(s.sent, n)
			s.e.bgp.RemoveLocal(n)
		}
	}
}
