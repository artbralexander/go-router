package main

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Graceful restart, restarting side (RFC 4724 section 4.1, RFC 8538).
//
// With "bgp graceful-restart", a planned stop (SIGTERM, or the full restart a few
// settings need) leaves the BGP routes in the kernel and closes the sessions without
// a NOTIFICATION, so the helpers keep our routes as stale. The process writes a
// marker file next to its API socket. The next process finds the marker and the
// kernel's BGP routes (protocol bgp in the main table and the VRF tables), sets the
// Restart State bit and the forwarding bits in its OPENs, keeps its End-of-RIB
// markers back until every neighbor has sent its own or select-defer-time passes,
// and then deletes the kernel routes it did not write again (the sweep), except those that
// only wait for the way to their next hop (bgp_grhold.go). Routes it writes in the meantime
// replace the old ones in place, so forwarding never stops.
//
// The same sweep runs after a crash (kill -9 leaves the routes too), and without
// graceful restart configured, so that a route the new process no longer learns does
// not stay in the kernel for ever.

// grKey names a kernel route: its table and prefix (bgprouter writes one route per
// prefix and table, at priority 0).
type grKey struct {
	Table  uint32
	Prefix netip.Prefix
}

// grExiting is set during a graceful stop: the FIB then leaves BGP routes in the
// kernel and writes nothing (fibs are torn down in an order that would otherwise
// replace a BGP route by a fallback first).
var grExiting atomic.Bool

// grNote is the restart in progress, which kernel FIBs tell about every route they
// write or delete, so the sweep leaves those alone.
var grNote atomic.Pointer[grRestart]

// grRestart is the router's restart state, shared by the BGP instances.
type grRestart struct {
	mu        sync.Mutex
	restarted bool           // the process came back from a stop or crash: R bit, deferral
	preserved bool           // forwarding state survived: F bit before convergence
	stale     map[grKey]bool // kernel routes from before, not written again yet
	waiting   map[*BGP]bool  // instances still waiting for their neighbors' End-of-RIB
	sealed    bool           // every instance of the startup has joined
	done      bool           // converged: the sweep ran (or there was nothing to do)
	expired   bool           // select-defer-time passed
	timer     *time.Timer    // select-defer-time
	selDefer  time.Duration  // select-defer-time
	del       func(grKey) error
	onDone    func() // releases what del uses
	started   time.Time
	finished  time.Time
	reason    string // how the deferral ended
	swept     int    // stale kernel routes deleted
	failed    int    // deletions the kernel refused
	log       *slog.Logger

	// routes that wait for a path after that (bgp_grhold.go)
	vrfs      atomic.Pointer[VRFs] // what BGP gives them takes a moment to get there
	old       map[grKey]*grOld     // what the kept routes lead to; not changed after the start
	finishing bool
	over      chan struct{} // closed when no route waits any more; nil while none does
	holding   atomic.Bool   // over is set
	kick      chan struct{} // look at touched, or whether any route is left
	tmu       sync.Mutex    // for insts and touched; no other lock is taken under it
	insts     []grInst
	touched   map[grKey]bool
}

// grMarkerPath is the file a graceful stop leaves for the next process.
func grMarkerPath(api string) string { return api + ".gr" }

// grFullStopPath, when present at SIGTERM, makes the stop a full one (routes
// removed, Cease sent): the init script creates it for "stop" but not "restart".
func grFullStopPath(api string) string { return api + ".full-stop" }

// grConfigured reports whether the default instance advertises graceful restart.
func grConfigured(c *Config) bool { return c.BGP != nil && c.BGP.GracefulRestart }

// grTables are the kernel tables bgprouter writes BGP routes to.
func grTables(c *Config) []uint32 {
	t := []uint32{rtTableMain}
	for i := range c.VRFs {
		t = append(t, c.VRFs[i].tableID())
	}
	return t
}

// grSelectDefer is how long a restarted router waits for its neighbors' End-of-RIB.
func grSelectDefer(b *BGPConfig) time.Duration {
	return time.Duration(orInt(b.SelectDeferTime, orInt(b.RestartTime, 120))) * time.Second
}

// newGRRestart sets up the restart state of a starting router. marker tells whether
// the previous process stopped gracefully; kernel lists the BGP routes it left.
func newGRRestart(c *Config, marker bool, kernel []grKey, del func(grKey) error) *grRestart {
	if c.BGP == nil {
		return nil
	}
	g := &grRestart{restarted: marker || len(kernel) > 0, stale: map[grKey]bool{}, waiting: map[*BGP]bool{},
		del: del, kick: make(chan struct{}, 1), started: time.Now(), selDefer: grSelectDefer(c.BGP), log: slog.With("proto", "bgp")}
	for _, k := range kernel {
		g.stale[k] = true
	}
	// VPP is restarted with the router: its FIB does not survive
	g.preserved = len(kernel) > 0 && c.VPP == nil
	if g.restarted {
		g.log.Info("graceful restart: restarting", "kernel_routes_kept", len(kernel), "select_defer_time", g.selDefer,
			"forwarding_preserved", g.preserved, "planned", marker)
	}
	g.timer = time.AfterFunc(g.selDefer, g.expire)
	return g
}

// join makes b wait for its neighbors before the restart is over.
func (g *grRestart) join(b *BGP) {
	if g == nil {
		return
	}
	g.note(b)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.done {
		return
	}
	g.waiting[b] = true
	b.gr, b.grWait, b.grDefer = g, true, g.restarted && (b.cfg.GracefulRestart || liveBGP.Load() != nil)
}

// seal says every instance of the startup has joined.
func (g *grRestart) seal() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.sealed = true
	bs := make([]*BGP, 0, len(g.waiting))
	for b := range g.waiting {
		bs = append(bs, b)
	}
	g.mu.Unlock()
	for _, b := range bs {
		b.mu.Lock()
		if b.grNobodyLocked() {
			b.grEndLocked()
		}
		b.mu.Unlock()
	}
	g.mu.Lock()
	ready := len(g.waiting) == 0 && !g.done
	g.mu.Unlock()
	if ready {
		g.finish("no neighbors to wait for")
	}
}

// leave reports that b has every neighbor's End-of-RIB.
func (g *grRestart) leave(b *BGP) {
	g.mu.Lock()
	delete(g.waiting, b)
	ready := g.sealed && len(g.waiting) == 0 && !g.done
	reason := "End-of-RIB from every neighbor"
	if g.expired {
		reason = "select-defer-time expired"
	}
	g.mu.Unlock()
	if ready {
		g.finish(reason)
	}
}

// waits reports whether an instance still waits for its neighbors' routes.
func (g *grRestart) waits() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.waiting) > 0
}

// expire ends the deferral: select-defer-time has passed.
func (g *grRestart) expire() {
	g.mu.Lock()
	g.expired = true
	if g.over != nil {
		g.endHold("select-defer-time expired")
	}
	bs := make([]*BGP, 0, len(g.waiting))
	for b := range g.waiting {
		bs = append(bs, b)
	}
	g.mu.Unlock()
	for _, b := range bs {
		b.mu.Lock()
		b.grEndLocked()
		b.mu.Unlock()
	}
	g.finish("select-defer-time expired")
}

// stop ends the restart of a router that stops. full: for good, so the routes of the
// previous process that are still there go too; otherwise the next process finds them.
func (g *grRestart) stop(full bool) {
	if g == nil {
		return
	}
	g.timer.Stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.done {
		g.done, g.reason = true, "stopped"
	}
	if full {
		g.drop(grSorted(g.stale))
	}
	g.release()
}

// finish deletes the kernel routes of the previous process that this one did not
// write again, but for those that only wait for a path.
func (g *grRestart) finish(reason string) {
	if igpGRDefer(func() { g.finish(reason) }) {
		return // an IGP is still restarting: its routes are not in the RIB yet (igp_gr.go)
	}
	g.mu.Lock()
	if g.done || g.finishing {
		g.mu.Unlock()
		return
	}
	g.finishing = true
	g.mu.Unlock()
	if m := g.vrfs.Load(); m != nil {
		m.settle()
	}
	gone := slices.DeleteFunc(g.staleKeys(), g.wanted)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.done { // stopped
		return
	}
	g.done, g.reason, g.finished = true, reason, time.Now()
	if g.expired {
		gone = grSorted(g.stale)
		defer g.relabel()
	}
	g.drop(gone)
	if g.restarted {
		g.log.Info("graceful restart: converged", "reason", reason, "after", g.finished.Sub(g.started).Round(time.Millisecond),
			"stale_routes_deleted", g.swept, "waiting_for_a_path", len(g.stale))
	}
	if len(g.stale) == 0 {
		g.release()
		return
	}
	// until select-defer-time: the timer still runs
	g.over = make(chan struct{})
	g.holding.Store(true)
	go g.hold(g.over)
	g.recheck() // what changed since wanted looked
}

func grSorted(m map[grKey]bool) []grKey {
	keys := make([]grKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b grKey) int {
		if a.Table != b.Table {
			return int(a.Table) - int(b.Table)
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	})
	return keys
}

// drop deletes those of keys that have not been written in the meantime. Caller holds mu,
// so a route is not written between the question and the deletion.
func (g *grRestart) drop(keys []grKey) {
	for _, k := range keys {
		if !g.stale[k] {
			continue
		}
		delete(g.stale, k)
		if g.del != nil {
			if err := g.del(k); err != nil {
				g.failed++
				g.log.Debug("graceful restart: stale route not deleted", "table", k.Table, "prefix", k.Prefix, "err", err)
				continue
			}
		}
		g.swept++
	}
}

// release ends the restart: no route of the previous process is followed any more. Caller
// holds mu.
func (g *grRestart) release() {
	g.timer.Stop()
	g.stale = nil
	g.holding.Store(false)
	if g.over != nil {
		close(g.over)
		g.over = nil
	}
	grNote.CompareAndSwap(g, nil)
	if g.onDone != nil {
		g.onDone()
		g.onDone = nil
	}
}

// written records that this process wrote (or deleted) the kernel route k itself.
func (g *grRestart) written(k grKey) {
	g.mu.Lock()
	if g.stale != nil {
		delete(g.stale, k)
		if g.over != nil && len(g.stale) == 0 {
			g.signal()
		}
	}
	g.mu.Unlock()
}

// noteKernelWrite is what a kernel FIB calls for every route it changes.
func noteKernelWrite(table uint32, p netip.Prefix) {
	if g := grNote.Load(); g != nil {
		g.written(grKey{table, p})
	}
	igpNoteWrite(table, p) // igp_gr.go
}

// forwarding reports whether OPENs carry the forwarding bits: the routes survived
// the restart, or the router has converged since it started.
func (g *grRestart) forwarding() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.preserved || g.done
}

// grStatus is the router-wide part of "show bgp neighbors" and "show bgp graceful-restart".
type grStatus struct {
	Restarted          bool   `json:"restarted"`
	Converged          bool   `json:"converged"`
	ForwardingKept     bool   `json:"forwarding_preserved"`
	SelectDeferSeconds int    `json:"select_defer_time"`
	Waiting            int    `json:"instances_waiting"`
	StaleKernelRoutes  int    `json:"stale_kernel_routes"`
	WaitingForPath     int    `json:"routes_waiting_for_path,omitempty"` // of these, after the restart (bgp_grhold.go)
	Swept              int    `json:"stale_routes_deleted"`
	SweepFailed        int    `json:"stale_routes_not_deleted,omitempty"`
	Reason             string `json:"reason,omitempty"`
	ConvergedAfter     string `json:"converged_after,omitempty"`
}

func (g *grRestart) status() *grStatus {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := &grStatus{Restarted: g.restarted, Converged: g.done, ForwardingKept: g.preserved,
		SelectDeferSeconds: int(g.selDefer / time.Second), Waiting: len(g.waiting), StaleKernelRoutes: len(g.stale),
		Swept: g.swept, SweepFailed: g.failed, Reason: g.reason}
	if g.over != nil {
		st.WaitingForPath = len(g.stale)
	}
	if g.done {
		st.ConvergedAfter = g.finished.Sub(g.started).Round(time.Millisecond).String()
	}
	return st
}

// grFwdFamily: the families whose forwarding state lives in kernel routes that a
// graceful stop keeps.
func grFwdFamily(f afiSafi) bool {
	return f == famIPv4 || f == famIPv6 || f == famVPNv4 || f == famVPNv6
}

// grDies: routes whose forwarding ends with the daemon, whatever the kernel keeps: the
// VXLAN devices of layer 2 VNIs, the devices of EVPN instances over MPLS, point-to-point
// services and VPLS pseudowires are removed at every stop. The IP prefixes of a VRF
// (type 5) go on: its table and the devices of its L3VNI stay.
func grDies(n nlri) bool {
	return n.Fam == famVPLS || isMVPN(n.Fam) || n.Fam == famEVPN && len(n.EVPN) > 0 && n.EVPN[0] != evpnIPPrefix
}

// grFlushMax bounds the wait for the last UPDATEs of a graceful stop.
const grFlushMax = time.Second

// grWithdrawDead withdraws this router's own routes that stop forwarding now. A session
// that ends gracefully leaves them with the helpers as stale, and they would send to a
// router that drops the frames until it is back. est are the sessions about to close.
func (b *BGP) grWithdrawDead(est map[*session]bool) {
	b.mu.Lock()
	var dead []nlri
	for n, d := range b.dests {
		if grDies(n) && slices.ContainsFunc(d.paths, (*bgpPath).isLocal) {
			dead = append(dead, n)
		}
	}
	for _, n := range dead {
		b.removePath(n, nil)
	}
	b.mu.Unlock()
	if len(dead) == 0 {
		return
	}
	b.log.Info("graceful stop: layer 2 routes withdrawn, their forwarding ends", "routes", len(dead))
	for end := time.Now().Add(grFlushMax); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		busy := false
		for s := range est {
			busy = busy || s.queued() > 0
		}
		if !busy {
			return
		}
	}
	b.log.Warn("graceful stop: a neighbor did not take the withdrawals in time", "waited", grFlushMax)
}

// --- per instance (methods on BGP; callers hold b.mu where noted) ---

// grNobodyLocked: b has no neighbor that could send routes, and none can appear
// without a configuration change (listen ranges, the WireGuard mesh, discovery).
// Caller holds b.mu.
func (b *BGP) grNobodyLocked() bool {
	if b.mesh != nil || len(b.cfg.ListenRanges) > 0 {
		return false
	}
	for _, p := range b.peerMap() {
		if !p.cfg.Shutdown && !p.removed.Load() {
			return false
		}
	}
	return true
}

// grCheckLocked ends b's wait once every neighbor it waits for has sent End-of-RIB
// for each family. Neighbors that are shut down, dynamic or mesh neighbors are not
// waited for; one that is down is, until select-defer-time. A dynamic neighbor whose session
// a live upgrade handed over is there, so it is waited for. Caller holds b.mu.
func (b *BGP) grCheckLocked() {
	if !b.grWait {
		return
	}
	est := map[*Peer]*session{}
	for s := range b.sessions {
		est[s.peer] = s
	}
	for _, p := range b.peerMap() {
		if p.cfg.Shutdown || p.dynamic != "" && !p.live.Load() || p.cfg.overlay() || p.cfg.discovery() || p.removed.Load() {
			continue
		}
		s := est[p]
		if s == nil {
			return
		}
		if !s.grPeer && s.liveOut == nil {
			continue // no graceful restart: nothing to wait for (RFC 4724 4.1)
		}
		for f := range s.families {
			if !s.eorIn[f] {
				return
			}
		}
	}
	b.grEndLocked()
}

// grEndLocked ends b's deferral: the End-of-RIB markers it kept back go out.
// Caller holds b.mu.
func (b *BGP) grEndLocked() {
	if !b.grWait {
		return
	}
	b.grWait, b.grDefer = false, false
	for s := range b.sessions {
		if s.eorOwed {
			s.eorOwed = false
			b.sendEOR(s)
		}
	}
	if g := b.gr; g != nil {
		go g.leave(b)
	}
}

// sendEOR queues the End-of-RIB markers of every family of s. Caller holds b.mu.
func (b *BGP) sendEOR(s *session) {
	fams := make([]afiSafi, 0, len(s.families))
	for f := range s.families {
		fams = append(fams, f)
	}
	slices.Sort(fams)
	for _, f := range fams {
		if s.orf.wait[f] || s.peer.cfg.discovers(f) {
			continue // follows its routes (bgp_orf.go; the mesh's exchange)
		}
		if f == famIPv4 {
			s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
		} else {
			s.enqueue(encodeMPUpdate(f, nil, nil, nil, s.as4, nil))
		}
	}
}

// grOpen fills in the graceful restart capability of an OPEN to s.
func (b *BGP) grOpen(o *bgpOpenMsg, fams []afiSafi) {
	b.mu.Lock()
	restarting := b.grDefer
	g := b.gr
	b.mu.Unlock()
	o.GRTime = uint16(orInt(b.cfg.RestartTime, 120))
	o.GRRestarted = restarting
	o.GRNotify = true
	if g.forwarding() {
		o.GRFams = map[afiSafi]bool{}
		for _, f := range fams {
			if grFwdFamily(f) {
				o.GRFams[f] = true
			}
		}
	}
}

// grRetain reports whether a helper keeps the routes of a session that ended: not
// after a NOTIFICATION (RFC 4724), unless both sides set the N bit and it was not a
// Hard Reset (RFC 8538).
func (s *session) grRetain() bool {
	n := s.endNotif.Load()
	if n == nil {
		return true
	}
	return s.nBit && !(n.Code == 6 && n.Subcode == 9)
}

// hardReset wraps a Cease that must end graceful restart into a Hard Reset (RFC 8538
// section 3) when the N bit was negotiated: maximum prefixes, administrative shutdown
// or reset, neighbor deconfigured. Its data is the whole inner NOTIFICATION: error
// code, subcode and data (FRR 10.2's bgpd aborts on a Hard Reset shorter than that).
func (s *session) hardReset(n *notifyError) *notifyError {
	if !s.nBit || n.Code != 6 {
		return n
	}
	switch n.Subcode {
	case 1, 2, 3, 4:
		return notif(6, 9, append([]byte{n.Code, n.Subcode}, n.Data...)...)
	}
	return n
}

// --- marker file ---

func grWriteMarker(api string) error {
	return os.WriteFile(grMarkerPath(api), []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0o600)
}

// grTakeMarker reports whether the previous process left a marker, and removes it.
func grTakeMarker(api string) bool {
	b, err := os.ReadFile(grMarkerPath(api))
	if err != nil {
		return false
	}
	_ = os.Remove(grMarkerPath(api))
	_, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return err == nil
}

// grFullStop reports (and clears) a request for a full stop.
func grFullStop(api string) bool {
	if _, err := os.Stat(grFullStopPath(api)); err != nil {
		return false
	}
	_ = os.Remove(grFullStopPath(api))
	return true
}

// --- netlink (portable encoders) ---

// parseGRRoute reads a route of a RTM_NEWROUTE dump: bgprouter's BGP routes only
// (protocol bgp, unicast families, not cloned), in one of tables.
func parseGRRoute(d []byte, tables []uint32) (grKey, bool) {
	const rtmFCloned = 0x200
	if len(d) < 12 || (d[0] != afINET && d[0] != afINET6) || d[5] != rtprotBGPNum {
		return grKey{}, false
	}
	if binary.NativeEndian.Uint32(d[8:12])&rtmFCloned != 0 {
		return grKey{}, false
	}
	table := uint32(d[4])
	attrs := parseAttrs(d[12:])
	if v := attrs[rtaTable]; len(v) == 4 {
		table = binary.NativeEndian.Uint32(v)
	}
	if !slices.Contains(tables, table) {
		return grKey{}, false
	}
	addr := netip.IPv4Unspecified()
	if d[0] == afINET6 {
		addr = netip.IPv6Unspecified()
	}
	if v := attrs[rtaDst]; len(v) > 0 {
		a, ok := netip.AddrFromSlice(v)
		if !ok {
			return grKey{}, false
		}
		addr = a
	}
	p, err := addr.Prefix(int(d[1]))
	if err != nil {
		return grKey{}, false
	}
	return grKey{table, p}, true
}

// grDeleteMsg deletes the BGP route k, whatever its type, and only if it is still
// protocol bgp.
func grDeleteMsg(k grKey) []byte {
	m := routeMsg(rtmDelRoute, &Route{Prefix: k.Prefix, Proto: "bgp"}, k.Table)
	m[7] = 0 // RTN_UNSPEC: a blackhole route too
	return m
}

const rtprotBGPNum = 186

// grEOR records an End-of-RIB from s. Caller holds b.mu.
func (b *BGP) grEOR(s *session, f afiSafi) {
	if s.eorIn == nil {
		s.eorIn = map[afiSafi]bool{}
	}
	s.eorIn[f] = true
	if f == famEVPN {
		s.heard.eor.Store(true)
	}
	b.grCheckLocked()
}

// grReopened applies the new OPEN of a peer whose routes we keep as stale (helper
// side, RFC 4724 4.2): a family it no longer advertises with the forwarding bit
// lost its forwarding state, so its stale routes go at once. Caller holds b.mu.
func (b *BGP) grReopened(s *session) {
	st := b.stale[s.peer]
	if st == nil {
		return
	}
	drop := map[afiSafi]bool{}
	fwd := map[afiSafi]bool{}
	if s.grRecv != nil {
		fwd = s.grRecv.GRFams
	}
	for f := range st.fams {
		if !fwd[s.wireFamily(f)] && !b.llgrKeepsOnReopen(s, st, f) { // bgp_llgr.go
			drop[f] = true
		}
	}
	if len(drop) > 0 {
		b.log.Info("graceful restart: the peer did not keep its forwarding state, flushing stale routes", "peer", s.peer.name())
		b.purgeStale(s.peer, drop)
	}
}

// BGPNeighborGR is the graceful restart part of a neighbor's status.
type BGPNeighborGR struct {
	Advertised      bool      `json:"advertised"`                    // we send the capability
	RestartTime     int       `json:"restart_time,omitempty"`        // ours
	RestartBitSent  bool      `json:"restart_bit_sent,omitempty"`    // our last OPEN said we restarted
	ForwardingSent  []string  `json:"forwarding_sent,omitempty"`     // families we said we kept forwarding
	Received        bool      `json:"received"`                      // the neighbor sent the capability
	PeerRestartTime int       `json:"peer_restart_time,omitempty"`   // its restart time
	PeerRestarted   bool      `json:"peer_restart_bit,omitempty"`    // its last OPEN said it restarted
	PeerForwarding  []string  `json:"peer_forwarding,omitempty"`     // families it keeps forwarding
	Notification    bool      `json:"notification,omitempty"`        // N bit on both sides (RFC 8538)
	EORReceived     []string  `json:"end_of_rib_received,omitempty"` // families
	EORDeferred     bool      `json:"end_of_rib_deferred,omitempty"` // ours, kept back by a restart
	StaleRoutes     int       `json:"stale_routes,omitempty"`        // helper: its routes kept as stale
	StaleFamilies   []string  `json:"stale_families,omitempty"`
	Router          *grStatus `json:"router,omitempty"` // this router's own restart
	// long-lived graceful restart (bgp_llgr.go)
	LLGRAdvertised    bool     `json:"llgr_advertised,omitempty"`
	LLGRStaleTime     int      `json:"llgr_stale_time,omitempty"`
	LLGRReceived      bool     `json:"llgr_received,omitempty"`
	PeerLLGRStaleTime int      `json:"peer_llgr_stale_time,omitempty"`
	LLGRFamilies      []string `json:"llgr_families,omitempty"` // in the long-lived phase
	LLGRRoutes        int      `json:"llgr_routes,omitempty"`
	LLGRExpiresIn     string   `json:"llgr_expires_in,omitempty"`
}

func famNames(m map[afiSafi]bool) []string {
	var out []string
	for f, ok := range m {
		if ok {
			out = append(out, f.String())
		}
	}
	slices.Sort(out)
	return out
}

// grNeighbors builds the graceful restart status of each neighbor with a session
// or stale routes. Caller holds b.mu.
func (b *BGP) grNeighbors() map[*Peer]*BGPNeighborGR {
	out := map[*Peer]*BGPNeighborGR{}
	rs := b.gr.status()
	for s := range b.sessions {
		g := &BGPNeighborGR{Router: rs}
		if o := s.grSent; o != nil && o.GRTime > 0 {
			g.Advertised, g.RestartTime, g.RestartBitSent = true, int(o.GRTime), o.GRRestarted
			g.ForwardingSent = famNames(o.GRFams)
		}
		if o := s.grRecv; o != nil && o.GRSeen {
			g.Received, g.PeerRestartTime, g.PeerRestarted = true, int(o.GRTime), o.GRRestarted
			g.PeerForwarding = famNames(o.GRFams)
		}
		g.Notification = s.nBit
		g.EORReceived, g.EORDeferred = famNames(s.eorIn), s.eorOwed
		b.llgrNeighborStatus(s, g) // bgp_llgr.go
		if !g.Advertised && !g.Received && rs == nil {
			continue
		}
		out[s.peer] = g
	}
	for p, st := range b.stale {
		g := out[p]
		if g == nil {
			g = &BGPNeighborGR{Router: rs}
			out[p] = g
		}
		g.StaleFamilies = famNames(st.fams)
	}
	if len(b.stale) > 0 {
		for _, d := range b.dests {
			for _, x := range d.paths {
				if x.stale && x.src != nil && out[x.src.peer] != nil {
					out[x.src.peer].StaleRoutes++
				}
			}
		}
	}
	b.llgrStaleStatus(out) // bgp_llgr.go
	return out
}
