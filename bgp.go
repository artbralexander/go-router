package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"weak"
)

// ============================================================================
// BGP speaker: peers and sessions (FSM). The RIB lives in bgp_rib.go.
// ============================================================================

type BGP struct {
	bmp         *bmpStream
	flowChanged chan struct{}
	roas        roaTable
	aspas       aspaTable // ASPA records in use (aspa.go); guarded by mu like roas
	rpki        *rpkiMgr  // caches (bgp_rpki_multi.go); set by Run
	mdns        atomic.Pointer[mdnsRelay]
	lis         bgpListener // this instance's listening socket (bgp_listen.go)
	stopping    atomic.Bool // set by Shutdown: no session comes up any more

	redistKick chan struct{}
	mesh       *wgMesh
	runCtx     context.Context // set by Run; automatic mesh peers start under it
	bfd        *BFD            // set by main before Run when BFD is configured
	cfg        *BGPConfig
	routerID   netip.Addr
	mrib       *MainRIB
	peers      map[netip.Addr]*Peer
	aggs       []*aggState
	condTimer  *time.Timer  // pending conditional-advertisement evaluation; guarded by mu
	pmu        sync.RWMutex // guards peers once dynamic neighbors can be added
	log        *slog.Logger

	mu        sync.Mutex // guards everything below (the BGP RIB)
	dests     map[nlri]*bgpDest
	damp      *dampStatus // route flap dampening, nil when off
	pidSeq    uint32      // ADD-PATH identifier allocator
	sessions  map[*session]struct{}
	networks  map[netip.Prefix]bool
	mnetworks map[netip.Prefix]bool // multicast-family networks
	redist    map[netip.Prefix]Route
	// onEVPN is called (with mu held) whenever the best path of an EVPN route changes.
	onEVPN func(n nlri, best *bgpPath)
	// onEVPNMPLS is the same for the instance over MPLS (evpn_mpls.go).
	onEVPNMPLS func(n nlri, best *bgpPath)
	// onVPLS is called (with mu held) whenever the best path of a VPLS route changes.
	onVPLS func(n nlri, best *bgpPath)
	// pol is the compiled routing policy (route-maps, prefix-lists, community lists).
	pol   *routePolicy
	netRM map[netip.Prefix]string
	// Next hop tracking (bgp_nexthop.go): nhTrack turns it on, nh is what the main
	// RIB last said about each next hop a path resolves through, nhDirty the ones
	// a path has seen in another state since.
	nhTrack bool
	nh      map[nhKey]nhState
	nhDirty map[nhKey]bool
	nhKept  int // size of nh after unused next hops were last dropped
	// origFwd is, per unicast route this router originates, whether the main RIB
	// forwarded its prefix elsewhere when last asked (bgp_labels.go)
	origFwd map[nlri]bool

	// VRF instances: vrf names the VRF device sessions are bound to. listenVia is the
	// default instance: they listen on its address, in their VRF, once it does.
	vrf string
	// onBest is called (with mu held) when an IPv4/IPv6 best path changes
	// (VRF instances: export to VPN); onVPN when a VPNv4/VPNv6 or EVPN type-5
	// best path changes (default instance: import into VRFs).
	onBest    func(n nlri, best *bgpPath)
	onVPN     func(n nlri, best *bgpPath)
	listenVia *BGP
	// acceptVRF finds the neighbor (nil: none) of a connection the default instance
	// accepted on a socket bound to device; ok reports whether that is in a VRF.
	acceptVRF func(device string, remote netip.Addr) (p *Peer, ok bool)
	// socks is, in the default instance, every open listener (bgp_listen.go)
	socks openSockets

	// interface neighbors (bgp_unnum.go): the kernel's side (nil: the real one) and whether
	// an interface has its own router advertisements.
	nd       ndBackend
	raServed func(ifname string) bool

	rtcRefs  map[uint64]int
	rtcPeers int
	// BGP's label bindings and the route-target filter (bgp_labels.go): rtKeepAll
	// keeps every received VPN route (filter off, or VPN route reflection)
	lbl       *bgpLabels
	rtKeepAll bool
	stale     map[*Peer]*staleState // graceful restart: peers whose routes are stale
	linkDown  map[int]bool          // links of interface neighbors that are down, by ifindex (bgp_unnum.go)
	// restarting side of graceful restart (bgp_grrestart.go): gr is the router's
	// restart, grWait that this instance still waits for its neighbors' End-of-RIB,
	// grDefer that it keeps its own End-of-RIB back meanwhile. Guarded by mu.
	gr      *grRestart
	grWait  bool
	grDefer bool

	// attrIntern shares identical attribute sets between paths: a full table has
	// one set per few prefixes. Entries are weak so unused sets are freed.
	attrIntern map[string]weak.Pointer[pathAttrs]
	internAdds int

	slowKick chan struct{} // a session's output queue has drained (bgp_slowpeer.go)
	// vrfRIBs lists the VRFs' RIBs for the default instance; ownRD tells a VRF instance
	// its route distinguishers; onVPNBackup is onVPN for backup paths (bgp_pic.go,
	// bgp_bestext.go)
	vrfRIBs     atomic.Pointer[func() []*MainRIB]
	ownRD       func(routeDist) bool
	onVPNBackup func(n nlri, backup *bgpPath)
}

func newBGP(cfg *BGPConfig, routerID netip.Addr, mrib *MainRIB) (*BGP, error) {
	b := &BGP{
		cfg: cfg, routerID: routerID, mrib: mrib,
		peers:       map[netip.Addr]*Peer{},
		log:         slog.With("proto", "bgp"),
		flowChanged: make(chan struct{}, 1), dests: map[nlri]*bgpDest{},
		sessions:   map[*session]struct{}{},
		networks:   map[netip.Prefix]bool{},
		redist:     map[netip.Prefix]Route{},
		redistKick: make(chan struct{}, 1),
		slowKick:   make(chan struct{}, 1),
		netRM:      map[netip.Prefix]string{},
		nhTrack:    mrib != nil,
	}
	for _, n := range cfg.Neighbors {
		p, err := b.buildPeer(cfg.effective(n))
		if err != nil {
			return nil, err
		}
		b.peers[p.addr] = p
	}
	b.initAggregates()
	if cfg.Dampening != nil {
		if err := cfg.Dampening.validate(); err != nil {
			return nil, err
		}
		b.damp = newDamp(cfg.Dampening)
	}
	b.mnetworks = map[netip.Prefix]bool{}
	for _, s := range cfg.MulticastNetworks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("bad multicast network %q", s)
		}
		b.mnetworks[p.Masked()] = true
	}
	for _, s := range cfg.Networks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("bad network %q", s)
		}
		b.networks[p.Masked()] = true
		if rm := cfg.NetworkRouteMap[s]; rm != "" {
			b.netRM[p.Masked()] = rm
		}
	}
	b.updateRTFilter() // bgp_labels.go
	return b, nil
}

// buildPeer makes the neighbor an effective (peer group applied) configuration describes.
func (b *BGP) buildPeer(n NeighborConfig) (*Peer, error) {
	a, err := n.key()
	if err != nil {
		return nil, err
	}
	if !n.hasRemoteAS() {
		return nil, fmt.Errorf("neighbor %s: remote_as required", n.Address)
	}
	if n.Interface {
		n = unnumberedSettings(n)
	}
	if n.Port == 0 {
		n.Port = 179
	}
	p := &Peer{bgp: b, cfg: n, addr: a, state: "Idle", kick: make(chan struct{}, 1)}
	if n.Interface {
		p.unnum = newIfNeighbor(n.Address, b.nd)
	}
	p.setKind()
	fams := n.Families
	if len(fams) == 0 && b.cfg.legacyActivation() {
		fams = []string{"ipv4", "ipv6"} // a configuration from before activation states (bgp_af.go)
	}
	for _, f := range fams {
		fam, err := parseFamily(f)
		if err != nil {
			return nil, fmt.Errorf("neighbor %s: %w", n.Address, err)
		}
		p.families = append(p.families, n.wireFamily(fam))
	}
	p.noFamily = len(p.families) == 0
	if n.NextHopIPv6 != "" {
		if p.nh6, err = netip.ParseAddr(n.NextHopIPv6); err != nil || !p.nh6.Is6() {
			return nil, fmt.Errorf("neighbor %s: bad next_hop_ipv6", n.Address)
		}
	}
	return p, nil
}

// startPeer runs a neighbor until the speaker stops or the neighbor is removed.
func (b *BGP) startPeer(ctx context.Context, p *Peer) {
	ctx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	p.cancel = cancel
	p.mu.Unlock()
	go p.run(ctx)
}

func (b *BGP) Run(ctx context.Context) error {
	b.pmu.Lock()
	b.runCtx = ctx
	b.pmu.Unlock()
	if addr := b.cfg.BMPCollector; addr != "" {
		stop := newSupervisor(false).start(ctx, "bmp", func(c context.Context) error { return b.runBMP(c, addr) })
		defer stop()
	}
	if iface := b.cfg.FlowInterface; iface != "" {
		stop := newSupervisor(false).start(ctx, "flowspec", func(c context.Context) error { return b.runFlows(c, iface) })
		defer stop()
	}
	b.pmu.Lock()
	b.rpki = &rpkiMgr{caches: map[string]*rpkiCacheRun{}}
	b.pmu.Unlock()
	b.syncRPKI(ctx, b.cfg) // bgp_rpki_multi.go; the sessions end with ctx
	if b.damp != nil {
		go b.dampLoop(ctx, 5*time.Second)
	}
	b.mu.Lock()
	for _, text := range b.cfg.FlowRules {
		if n, e := localFlow(text); e == nil {
			b.setLocal(n, &pathAttrs{Origin: originIGP, ExtCommunities: []uint64{flowDiscard}}, nil)
		}
	}
	for p := range b.mnetworks {
		b.originate(mcastNLRI(p), &pathAttrs{Origin: originIGP}, "")
	}
	for p := range b.networks {
		b.originate(prefixNLRI(p), &pathAttrs{Origin: originIGP}, b.netRM[p])
	}
	b.mu.Unlock()

	if b.vrf != "" {
		b.log.Info("vrf instance started", "vrf", b.vrf, "asn", b.cfg.ASN)
		for _, p := range b.peerMap() {
			b.startPeer(ctx, p)
		}
		go b.redistLoop(ctx)
		go b.nextHopLoop(ctx)
		go b.slowLoop(ctx) // bgp_slowpeer.go
		go b.fibLoop(ctx)  // bgp_fibpending.go
		if b.listenVia != nil {
			go b.retryKeys(ctx)
			b.listenVRF(ctx)
		}
		<-ctx.Done()
		return nil
	}
	// the keys are on the socket before it listens
	b.lis.mu.Lock()
	err := b.lis.open(ctx, &b.socks, b.cfg.Listen, "", 0, b.wantKeys(), b.log)
	ln := b.lis.ln
	b.lis.mu.Unlock()
	if err != nil {
		return fmt.Errorf("bgp listen: %w", err)
	}
	b.log.Info("listening", "addr", b.cfg.Listen, "asn", b.cfg.ASN, "router_id", b.routerID)
	go func() {
		<-ctx.Done()
		b.lis.close("")
	}()
	b.syncKeys() // neighbors added since wantKeys
	for _, p := range b.peerMap() {
		b.startPeer(ctx, p)
	}
	go b.redistLoop(ctx)
	go b.nextHopLoop(ctx)
	go b.slowLoop(ctx) // bgp_slowpeer.go
	go b.fibLoop(ctx)  // bgp_fibpending.go
	go b.retryKeys(ctx)
	b.serve(ctx, &b.lis, ln, b.findPeer)
	return nil
}

func (b *BGP) peerMap() map[netip.Addr]*Peer {
	b.pmu.RLock()
	defer b.pmu.RUnlock()
	m := make(map[netip.Addr]*Peer, len(b.peers))
	for a, p := range b.peers {
		m[a] = p
	}
	return m
}

func (b *BGP) peerAt(a netip.Addr) *Peer {
	b.pmu.RLock()
	defer b.pmu.RUnlock()
	return b.peers[a]
}

// dynamicPeer creates a passive neighbor for a connection from inside a
// listen range (FRR "bgp listen range"), or returns nil.
func (b *BGP) dynamicPeer(ctx context.Context, ra netip.Addr) *Peer {
	if len(b.cfg.ListenRanges) == 0 {
		return nil
	}
	b.pmu.Lock()
	defer b.pmu.Unlock()
	if p := b.peers[ra]; p != nil {
		return p
	}
	cfg, ok := b.cfg.dynamicNeighbor(ra, func(lr ListenRange) int {
		n := 0
		for _, p := range b.peers {
			if p.dynamic == lr.Prefix {
				n++
			}
		}
		return n
	})
	if !ok {
		return nil
	}
	if cfg.Port == 0 {
		cfg.Port = 179
	}
	p := &Peer{bgp: b, cfg: cfg, addr: ra, state: "Idle", kick: make(chan struct{}, 1)}
	p.setKind()
	lr, _ := b.cfg.listenRangeFor(ra)
	p.dynamic = lr.Prefix
	fams := cfg.Families
	if len(fams) == 0 && b.cfg.legacyActivation() {
		fams = []string{"ipv4", "ipv6"}
	}
	for _, f := range fams {
		if fam, err := parseFamily(f); err == nil {
			p.families = append(p.families, cfg.wireFamily(fam))
		}
	}
	p.noFamily = len(p.families) == 0
	b.peers[ra] = p
	b.log.Info("dynamic neighbor", "addr", ra, "range", p.dynamic, "group", cfg.PeerGroup)
	return p
}

// Shutdown sends Cease to every established peer, and lets no new session come up: the
// rest of the router takes a moment to stop, and a session made in it would announce the
// routes again and end without a NOTIFICATION, so that the neighbor keeps them as stale.
func (b *BGP) Shutdown() {
	b.stopping.Store(true)
	est := map[*session]bool{}
	b.mu.Lock()
	for s := range b.sessions {
		est[s] = true
	}
	b.mu.Unlock()
	for _, p := range b.peerMap() {
		p.mu.Lock()
		if p.est != nil {
			est[p.est] = true
		}
		for s := range p.sessions {
			if s != p.est {
				s.close() // run() lets it become established no more
			}
		}
		p.mu.Unlock()
	}
	graceful := grExiting.Load() && b.cfg.GracefulRestart
	for s := range est {
		if graceful && s.grPeer {
			s.close() // no NOTIFICATION: the helper keeps our routes (RFC 4724)
			continue
		}
		s.abort(notif(6, 2))
	}
}

func (b *BGP) redistLoop(ctx context.Context) {
	ch := b.mrib.Subscribe()
	defer b.mrib.Unsubscribe(ch)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		b.mu.Lock()
		protos := b.cfg.Redistribute
		b.mu.Unlock()
		set := b.mrib.RedistSet("bgp", protos)
		b.mu.Lock()
		for p := range b.redist {
			if _, ok := set[p]; !ok {
				delete(b.redist, p)
				if !b.networks[p] {
					b.removePath(prefixNLRI(p), nil)
				}
			}
		}
		for p, r := range set {
			if old, ok := b.redist[p]; ok && old.same(&r) {
				continue
			}
			b.redist[p] = r
			if !b.networks[p] {
				b.originateRedist(r)
			}
		}
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ch:
		case <-b.redistKick:
		case <-tick.C:
		}
	}
}

// ---------------------------------------------------------------- peers

type Peer struct {
	bgp      *BGP
	cfg      NeighborConfig
	addr     netip.Addr  // identifies the neighbor; for an interface neighbor not its address
	unnum    *ifNeighbor // an interface neighbor (bgp_unnum.go), nil for one with an address
	ibgp     bool
	confed   bool   // confederation eBGP (RFC 5065)
	localAS  uint32 // "local-as" in effect for this neighbor, 0 for none (bgp_localas.go)
	families []afiSafi
	noFamily bool // active in no address family: never connects (bgp_af.go)
	nh6      netip.Addr
	kick     chan struct{}

	mu         sync.Mutex
	bfdKeys    []bfdKey
	state      string
	sessions   map[*session]struct{}
	est        *session
	upSince    time.Time
	dynamic    string // listen range this neighbor was created from
	quietUntil time.Time
	flaps      int // consecutive short-lived sessions, for oscillation damping
	lastError  string
	removed    atomic.Bool // de-configured: keep nothing of it
	dead       atomic.Bool // BFD says it is gone: its routes do not forward (bgp_pic.go)
	msgIn      atomic.Uint64
	msgOut     atomic.Uint64
	malformed  atomic.Uint64      // UPDATEs whose routes were treated as withdrawn (RFC 7606)
	discarded  atomic.Uint64      // malformed attributes dropped from UPDATEs that were kept
	oversize   atomic.Uint64      // routes not sent: their attributes do not fit in a message
	lsBad      atomic.Uint64      // malformed link-state NLRI that were ignored (bgp_ls.go)
	cancel     context.CancelFunc // automatic mesh peers: stops run
	learnedAS  atomic.Uint32      // the AS of a "remote-as external" neighbor, from its OPEN
}

// openASOK checks the AS in a neighbor's OPEN against the configured one; 0
// ("remote-as external") accepts any AS that is neither ours nor a member of our
// confederation.
func openASOK(cfg *BGPConfig, want, got uint32) bool {
	if want != 0 {
		return got == want
	}
	return got != 0 && got != cfg.ASN && got != cfg.ConfedID && !isConfedPeer(cfg, got)
}

// remoteAS is the neighbor's AS: configured, or learned from the OPEN for
// "remote-as external" (0 before the first OPEN).
func (p *Peer) remoteAS() uint32 {
	if p.cfg.RemoteAS != 0 {
		return p.cfg.RemoteAS
	}
	return p.learnedAS.Load()
}

// bfdReset is told of the neighbor's BFD state; Down resets the session.
func (p *Peer) bfdReset(up bool) {
	p.peerDead(!up) // bgp_pic.go
	if up {
		return
	}
	p.mu.Lock()
	s := p.est
	if s != nil {
		s.bfdFailed.Store(true)
	}
	p.mu.Unlock()
	if s != nil {
		p.bgp.log.Warn("bfd down, resetting session", "peer", p.name())
		// Do not block BFD receive while writing the Cease.
		if s.done == nil {
			s.conn.Close()
			return
		}
		go s.abort(notif(6, 10))
		time.AfterFunc(50*time.Millisecond, s.close)
	}
}

// bfdWant lists the BFD sessions the neighbor needs now. They are in the neighbor's
// VRF: a session with no interface names the VRF device (bfd_vrf.go).
func (p *Peer) bfdWant() []bfdKey {
	b := p.bgp.bfd
	vrf := p.bgp.vrf
	local, _ := sourceAddr(p.cfg.LocalAddress, p.addr)
	// FRR uses multihop BFD with GTSM, even on a directly attached link.
	multi := p.ibgp || p.cfg.EBGPMultihop > 1 || p.cfg.TTLSecurity > 0
	if p.cfg.BFDMode != "" {
		multi = p.cfg.BFDMode == "multi-hop"
	}
	if multi && !local.IsValid() && b.srcFor != nil {
		local = b.srcFor(p.addr, vrf)
	}
	keys := []bfdKey{{p.addr, local, vrf, multi}}
	if p.cfg.BFDMode != "" || p.ibgp || p.cfg.EBGPMultihop > 1 || p.cfg.TTLSecurity != 1 {
		return keys
	}
	// IOS XE uses single-hop BFD for directly connected eBGP even with
	// TTL security. Use the same key as OSPF so both clients share the
	// discriminator. Only a session that reached Up can trigger a reset.
	if !local.IsValid() && b.srcFor != nil {
		local = b.srcFor(p.addr, vrf)
	}
	name := vrf
	if local.IsValid() {
		if n := interfaceOwning(local, vrf); n != "" {
			name = n
		}
	}
	return append(keys, bfdKey{p.addr, local, name, false})
}

// watchBFD registers the neighbor with BFD; a Down report resets the session.
func (p *Peer) watchBFD() func() {
	b := p.bgp.bfd
	if b == nil || !p.cfg.BFD || p.unnum != nil { // an interface neighbor's: unnumBFD
		return nil
	}
	keys := p.bfdWant()
	if local, _ := sourceAddr(p.cfg.LocalAddress, p.addr); keys[0].multi && !local.IsValid() {
		p.bgp.log.Warn("bfd multihop needs local-address; session uses the route's source", "peer", p.name())
	}
	return p.watchBFDKeys(b, keys)
}

// followBFD moves the BFD sessions of a neighbor that is not connected when its source
// address or interface changed, for example because the interface returned with another
// address. It returns what stops them, stop when nothing changed.
func (p *Peer) followBFD(stop func()) func() {
	b := p.bgp.bfd
	if b == nil || !p.cfg.BFD || p.unnum != nil {
		return stop
	}
	keys := p.bfdWant()
	p.mu.Lock()
	same := slices.Equal(keys, p.bfdKeys)
	p.mu.Unlock()
	if same || !keys[0].local.IsValid() && stop != nil {
		return stop // an address that is missing for a while is no reason to move
	}
	next := p.watchBFDKeys(b, keys)
	if stop != nil {
		stop()
	}
	return next
}

func (p *Peer) watchBFDKeys(b *BFD, keys []bfdKey) func() {
	var cancels []func()
	for _, k := range keys {
		cancels = append(cancels, b.Watch(k.peer, k.local, k.iface, k.multi, p.cfg.BFDProfile, p.bfdReset))
	}
	p.mu.Lock()
	p.bfdKeys = keys
	p.mu.Unlock()
	return func() {
		for _, c := range cancels {
			c()
		}
	}
}

// Called with p.mu held. Query actual state, including sessions already
// Up when BGP joined an existing BFD watcher.
func (p *Peer) bfdReady() bool {
	if !p.cfg.BFDStrict {
		return true
	}
	for _, k := range p.bfdKeys {
		if p.bgp.bfd.IsUp(k.peer, k.local, k.iface, k.multi) {
			return true
		}
	}
	return false
}

// Local strict mode also covers peers that predate capability 74.
// Allow both speakers to exchange OPEN before waiting for BFD.
func (s *session) waitBFD() error {
	p := s.peer
	if !p.cfg.BFDStrict {
		return nil
	}
	wait := s.hold
	if wait == 0 || wait > 30*time.Second {
		wait = 30 * time.Second
	}
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		p.mu.Lock()
		ready := p.bfdReady()
		p.mu.Unlock()
		if ready {
			return nil
		}
		select {
		case <-s.done:
			return net.ErrClosed
		case <-timeout.C:
			return s.fail(notif(6, 10))
		case <-tick.C:
		}
	}
}

func (p *Peer) run(ctx context.Context) {
	stopBFD := p.watchBFD()
	defer func() {
		if stopBFD != nil {
			stopBFD()
		}
	}()
	if p.unnum != nil {
		go p.discover(ctx)
	}
	var bfd unnumBFD
	defer bfd.stop()
	p.bgp.pmu.RLock() // a live change may be writing the timers
	retry := time.Duration(p.bgp.cfg.ConnectRetry) * time.Second
	p.bgp.pmu.RUnlock()
	if !p.cfg.overlay() && otherFamily(p.cfg.LocalAddress, p.addr) {
		p.bgp.log.Warn("update-source is an address of the other family: ignored, the default source is used",
			"peer", p.addr, "source", p.cfg.LocalAddress, "group", p.cfg.PeerGroup)
	}
	for {
		p.mu.Lock()
		idle := len(p.sessions) == 0
		if idle {
			p.state = "Active"
		}
		p.mu.Unlock()
		if idle {
			stopBFD = p.followBFD(stopBFD)
		}
		target, device := p.addr, p.bgp.vrf
		if p.unnum != nil {
			var found bool
			if target, device, found = p.unnumTarget(&bfd, idle); !found {
				idle = false // nobody to call yet; discovery kicks
			}
		}
		if idle && !p.cfg.Passive && !p.quiet() && (!p.cfg.overlay() || p.bgp.mesh.canDial(p.addr, 0)) {
			p.setState("Connect")
			d := net.Dialer{Timeout: 5 * time.Second}
			// resolved on every attempt: the interface's address may change
			var la netip.Addr
			var sourceErr error
			if !p.cfg.overlay() {
				la, sourceErr = sourceAddr(p.cfg.LocalAddress, p.addr)
			}
			if la.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: la.AsSlice(), Zone: la.Zone()}
			}
			ttl, minTTL := bgpTTLs(&p.cfg)
			if p.cfg.overlay() {
				device = "wg-ctl"
				d.LocalAddr = &net.TCPAddr{IP: p.bgp.mesh.id.AsSlice()}
			}
			d.SetMultipathTCP(false)
			d.Control = bgpDialControl(device, target, p.cfg.Password, ttl, minTTL, p.cfg.TCPAO)
			var conn net.Conn
			err := sourceErr // never fall back to another source address
			if err == nil {
				conn, err = d.DialContext(ctx, "tcp", netip.AddrPortFrom(target, uint16(p.cfg.Port)).String())
			}
			if err == nil {
				go p.handleConn(conn, true)
			} else {
				p.mu.Lock()
				p.lastError = keepShutdownText(p.lastError, err.Error()) // bgp_shutdown_msg.go
				if len(p.sessions) == 0 {
					p.state = "Active"
				}
				p.mu.Unlock()
			}
		}
		jitter := time.Duration(rand.Int63n(int64(retry) / 4))
		select {
		case <-ctx.Done():
			return
		case <-p.kick:
		case <-time.After(retry - jitter):
		}
	}
}

// Peer oscillation damping (RFC 4271 section 8.1.1, DampPeerOscillations). A
// session that ends in an error before it has been up for flapStable is a flap:
// the peer is then held idle, connections refused both ways, for flapIdleBase,
// doubled at each further flap up to flapIdleMax. Without it a peer that resets
// the session on every UPDATE (or whose UPDATEs we reject) reconnects at once and
// flaps many times a second.
var (
	flapStable   = 60 * time.Second
	flapIdleBase = time.Second
	flapIdleMax  = 2 * time.Minute
)

// dampOscillation records how an established session ended and returns how long
// the peer is held idle (0: reconnect now).
func (p *Peer) dampOscillation(err error) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil || time.Since(p.upSince) >= flapStable || isCease(err) {
		p.flaps = 0
		return 0
	}
	p.flaps++
	d := flapIdleBase << min(p.flaps-1, 10)
	if d > flapIdleMax || d <= 0 {
		d = flapIdleMax
	}
	if until := time.Now().Add(d); until.After(p.quietUntil) {
		p.quietUntil = until
	}
	return d
}

func (p *Peer) flapCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.flaps
}

// isCease reports a Cease NOTIFICATION, sent or received: an administrative end
// (shutdown, reset, configuration change), not a flap.
func isCease(err error) bool {
	var sent *notifyError
	var got *receivedNotification
	switch {
	case errors.As(err, &sent):
		return sent.Code == 6
	case errors.As(err, &got):
		return got.n.Code == 6
	}
	return false
}

// holdOff keeps the peer from reconnecting for d (maximum-prefix restart).
func (p *Peer) holdOff(d time.Duration) {
	p.mu.Lock()
	p.quietUntil = time.Now().Add(d)
	p.mu.Unlock()
}

// quiet reports whether connections must be refused or not attempted: the
// router stops, the neighbor is shut down, maximum-prefix is holding it off, or it is active in no
// address family (an OPEN without multiprotocol capabilities would mean IPv4 unicast).
func (p *Peer) quiet() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.Shutdown || p.bgp != nil && p.bgp.stopping.Load() || time.Now().Before(p.quietUntil) || p.noFamily
}

// holdTime is the hold time proposed to this neighbor, in seconds.
func (p *Peer) holdTime() int {
	if p.cfg.HoldTime > 0 {
		return p.cfg.HoldTime
	}
	p.bgp.pmu.RLock()
	defer p.bgp.pmu.RUnlock()
	return p.bgp.cfg.HoldTime
}

func (p *Peer) setState(s string) {
	p.bgp.log.Debug("neighbor state", "peer", p.name(), "state", s) // "debug ip bgp"
	p.mu.Lock()
	p.state = s
	p.mu.Unlock()
}

func (p *Peer) handleConn(conn net.Conn, outbound bool) {
	if k := p.cfg.TCPAO; k != nil {
		if err := checkAOConn(conn, k); err != nil {
			conn.Close()
			p.bgp.log.Warn("TCP-AO verification failed", "peer", p.name(), "error", err)
			return
		}
	}
	s := &session{
		peer: p, conn: conn, outbound: outbound,
		done: make(chan struct{}), qsig: make(chan struct{}, 1),
		adjOut:   map[nlri]struct{}{},
		families: map[afiSafi]bool{},
		adjIn:    adjInFor(p.cfg),
	}
	s.localAddr = conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	s.remoteAddr = conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	s.offSource = !outbound && p.otherSource(s.localAddr)
	if zone := s.localAddr.Zone(); zone != "" {
		s.local4, s.local6, s.ifindex = localAddrsOn(zone) // the same address may be on other links
		s.local6LL = s.localAddr.WithZone("")
	} else {
		s.local4, s.local6, s.local6LL, s.ifindex = localAddrsFor(s.localAddr)
	}
	if !s.local4.IsValid() && s.localAddr.Is4() {
		s.local4 = s.localAddr
	}
	if !s.local6.IsValid() && s.localAddr.Is6() && !s.localAddr.IsLinkLocalUnicast() {
		s.local6 = s.localAddr
	}
	if p.nh6.IsValid() {
		s.local6 = p.nh6
	}
	p.mu.Lock()
	if p.sessions == nil {
		p.sessions = map[*session]struct{}{}
	}
	p.sessions[s] = struct{}{}
	p.mu.Unlock()
	if p.removed.Load() || p.bgp.stopping.Load() {
		s.close() // removed, or the router stopping, while this connection was being made
	}

	err := s.run()
	if rn, ok := err.(*receivedNotification); ok {
		s.endNotif.CompareAndSwap(nil, rn.n)
	}

	s.close()
	p.mu.Lock()
	delete(p.sessions, s)
	wasEst := p.est == s
	if wasEst {
		p.est = nil
	}
	if err != nil {
		p.lastError = keepShutdownText(p.lastError, err.Error()) // bgp_shutdown_msg.go
	}
	if p.est != nil {
		p.state = "Established"
	} else if len(p.sessions) == 0 {
		p.state = "Idle"
	}
	p.mu.Unlock()
	if wasEst {
		p.bgp.log.Warn("session down", "peer", p.name(), "err", err)
		if s.bmp != nil {
			switch e := err.(type) {
			case *receivedNotification:
				s.bmp.down = append([]byte{3}, encodeNotification(e.n)...)
			case *notifyError:
				s.bmp.down = append([]byte{1}, encodeNotification(e)...)
			}
		}
		p.bgp.sessionDown(s)
	} else if err != nil && !errors.Is(err, errCollision) {
		p.bgp.log.Debug("connection closed", "peer", p.name(), "err", err)
	}
	p.mu.Lock()
	s.gone = true
	p.mu.Unlock()
	if s.replaced.Load() {
		return // no flap: its successor is waiting
	}
	// Reconnect at once only after losing an established session: a peer that
	// keeps rejecting our OPEN must be retried at the connect-retry interval.
	if !wasEst {
		return
	}
	if d := p.dampOscillation(err); d > 0 {
		p.bgp.log.Warn("session flapping, holding off", "peer", p.name(), "for", d, "flaps", p.flapCount())
		return
	}
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// otherSource reports that a is not the address the neighbor's update-source gives. Such a
// connection is accepted all the same: the neighbor may know this router only by that
// address. But a neighbor that calls two of our addresses, and a VRF that takes a
// connection to an address of the default table, must not end up with the wrong one.
func (p *Peer) otherSource(a netip.Addr) bool {
	if p.unnum != nil || p.cfg.overlay() {
		return false
	}
	want, err := sourceAddr(p.cfg.LocalAddress, p.addr)
	return err == nil && want.IsValid() && want.WithZone("") != a.WithZone("")
}

var errCollision = errors.New("connection collision")

// resolveCollision implements RFC 4271 6.8 when s has received an OPEN. A connection the
// neighbor made to another of our addresses than its update-source gives way to one with
// the right addresses, whichever came first (offSource).
func (p *Peer) resolveCollision(s *session) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if o := p.est; o != nil && o.offSource && !s.offSource {
		o.replaced.Store(true)
		p.mu.Unlock()
		p.bgp.log.Info("session replaced by one with the update-source address", "peer", p.name(),
			"old", o.localAddr, "new", s.localAddr)
		o.abort(notif(6, 7))
		p.mu.Lock()
		// Its routes go first: the new session must not find, or lose, any of them.
		for end := time.Now().Add(10 * time.Second); !o.gone && time.Now().Before(end); {
			p.mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			p.mu.Lock()
		}
	}
	for o := range p.sessions {
		if o == s {
			continue
		}
		if o.state == "OpenConfirm" && o.offSource != s.offSource {
			if s.offSource {
				return errCollision
			}
			go o.abort(notif(6, 7))
			continue
		}
		switch o.state {
		case "Established":
			return errCollision
		case "OpenConfirm":
			// keep the connection opened by the side with the higher BGP identifier, or
			// with equal identifiers the higher AS number (RFC 6286 section 2.3)
			keepOutbound := p.bgp.routerID.Compare(s.remoteID) > 0
			if p.bgp.routerID == s.remoteID {
				keepOutbound = p.bgp.openAS(p) > p.remoteAS()
			}
			if s.outbound != keepOutbound {
				return errCollision
			}
			go o.abort(notif(6, 7))
		}
	}
	s.state = "OpenConfirm"
	p.state = "OpenConfirm"
	return nil
}

// ---------------------------------------------------------------- session

// bgpMaxQueue bounds the updates waiting for one neighbor. A full Internet table is
// some tens of megabytes on the wire, so only a neighbor that stopped reading reaches it.
var bgpMaxQueue = 256 << 20

type session struct {
	bmp                  *bmpPeer
	rovIn                map[rovKey]rovRoute
	leaks                map[pathKey]adjInRoute // refused as route leaks by the OTC attribute (bgp_role.go)
	leakLog              time.Time
	bfdFailed            atomic.Bool
	extNH                bool // IPv4 routes may carry IPv6 next hops (RFC 8950)
	extNHVPN, noExtNHVPN bool // the same for VPNv4 routes; it was logged that they cannot (srv6_bgp.go)
	mdns                 bool
	wgRefresh            bool
	wgIn                 map[netip.Addr]*wgLearned
	wgOut                map[netip.Addr][]byte
	peer                 *Peer
	conn                 net.Conn
	outbound             bool
	localAddr            netip.Addr
	remoteAddr           netip.Addr // with its zone when link-local
	offSource            bool       // the neighbor called another address than its update-source
	replaced             atomic.Bool
	gone                 bool       // its routes are withdrawn; guarded by peer.mu
	local4               netip.Addr // our IPv4 address on the interface toward the peer
	local6               netip.Addr // our global IPv6 address on that interface
	local6LL             netip.Addr // our link-local IPv6 address on that interface
	ifindex              int
	state                string // guarded by peer.mu
	remoteID             netip.Addr
	as4                  bool
	hold                 time.Duration
	refresh              bool
	rtDropped            int // VPN routes the route-target filter dropped since the last refresh (bgp_labels.go)
	rtc                  rtcFilter
	families             map[afiSafi]bool // negotiated
	grFams               map[afiSafi]bool // families whose routes the peer asks us to keep across a restart
	grTime               time.Duration
	grPeer               bool                        // the peer advertised graceful restart (we wait for its End-of-RIB)
	grSent, grRecv       *bgpOpenMsg                 // the OPENs exchanged, for the graceful restart status
	nBit                 bool                        // both sides set the N bit (RFC 8538)
	eorIn                map[afiSafi]bool            // End-of-RIB received, by wire family; guarded by BGP.mu
	eorOwed              bool                        // End-of-RIB kept back while the restart defers; guarded by BGP.mu
	endNotif             atomic.Pointer[notifyError] // the NOTIFICATION that ended the session, sent or received

	writeMu sync.Mutex
	qmu     sync.Mutex
	queue   [][]byte
	qbytes  int  // bytes in queue; guarded by qmu
	qfull   bool // the queue overflowed and the session is being reset; guarded by qmu
	// when each message of queue was put in, and what the writer has taken but not yet
	// written (bgp_slowpeer.go); guarded by qmu
	qat               []time.Time
	qwAt              time.Time
	qwriting, qwbytes int
	slow              slowState // guarded by BGP.mu
	orf               orfState  // bgp_orf.go; guarded by BGP.mu
	speed             uint32    // of the link, read once (bgp_linkbw.go); guarded by BGP.mu
	speedRead         bool
	qsig              chan struct{}
	done              chan struct{}
	closeOnce         sync.Once

	nrecv  int  // paths received from the peer, for maximum-prefix; guarded by BGP.mu
	maxHit bool // maximum-prefix already tripped
	// malformedLog is when a malformed UPDATE of this session was last logged: a peer
	// that keeps sending one must not fill the log. Guarded by BGP.mu.
	malformedLog time.Time
	oversizeLog  time.Time // the same for routes too big to send; guarded by BGP.mu
	// lsOff: the peer's link-state routes are ignored for the rest of the session
	// (bgp_ls.go); lsLog: when malformed ones were last logged. Guarded by BGP.mu.
	lsOff  bool
	lsLog  time.Time
	adjOut map[nlri]struct{} // guarded by BGP.mu
	// ADD-PATH (RFC 7911): families where we receive / send path identifiers, and
	// the identifiers advertised per prefix. Guarded by BGP.mu.
	addRX, addTX map[afiSafi]bool
	addOut       map[nlri]map[uint32]struct{}
	// adjIn is the pre-policy Adj-RIB-In, kept only with soft-reconfiguration
	// inbound (nil otherwise). Guarded by BGP.mu.
	adjIn map[pathKey]adjInRoute
	// condHold: conditional advertisement currently withholds the routes that match
	// the neighbor's advertise-map. Guarded by BGP.mu.
	condHold bool
}

type adjInRoute struct {
	attrs *pathAttrs
	extra []byte
	id    uint32 // ADD-PATH identifier (only the latest per prefix is kept)
}

func (s *session) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.Close()
	})
}

func (s *session) write(b []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.conn.Write(b)
	if err == nil {
		s.peer.msgOut.Add(1)
	}
	return err
}

// abort sends a NOTIFICATION and tears the connection down.
func (s *session) abort(n *notifyError) {
	select {
	case <-s.done:
		return
	default:
	}
	n = s.hardReset(n)
	s.endNotif.CompareAndSwap(nil, n)
	_ = s.write(encodeNotification(n))
	s.close()
}

func (s *session) enqueue(b []byte) {
	s.qmu.Lock()
	if s.qfull {
		s.qmu.Unlock()
		return
	}
	if s.qbytes+len(b) > bgpMaxQueue {
		// The neighbor reads slower than we produce updates, for longer than any table
		// takes to send: drop the session rather than the router's memory. The reset is
		// asynchronous because callers hold the BGP lock and a write can block.
		s.qfull, s.queue, s.qbytes = true, nil, 0
		s.qmu.Unlock()
		s.peer.bgp.log.Warn("output queue full: the neighbor does not read its updates, session reset",
			"peer", s.peer.name(), "limit_bytes", bgpMaxQueue)
		go s.abort(notif(6, 8)) // Cease, Out of Resources
		return
	}
	if len(s.queue) == 0 {
		s.qat = nil
	}
	s.queue, s.qat = append(s.queue, b), append(s.qat, time.Now())
	s.qbytes += len(b)
	s.qmu.Unlock()
	select {
	case s.qsig <- struct{}{}:
	default:
	}
}

func (s *session) setState(st string) {
	s.peer.mu.Lock()
	s.state = st
	s.peer.state = st
	s.peer.mu.Unlock()
}

// receivedNotification wraps a NOTIFICATION sent by the peer (never echoed back).
type receivedNotification struct{ n *notifyError }

func (r *receivedNotification) Error() string { return "received NOTIFICATION: " + r.n.Error() }

func (s *session) read(timeout time.Duration) (uint8, []byte, error) {
	if timeout > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = s.conn.SetReadDeadline(time.Time{})
	}
	typ, body, err := readBGPMessage(s.conn)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return 0, nil, notif(4, 0)
		}
		return 0, nil, err
	}
	s.peer.msgIn.Add(1)
	if typ == bgpNotification {
		return 0, nil, &receivedNotification{decodeNotification(body)}
	}
	return typ, body, nil
}

// fail reports err to the peer if it is a protocol error.
func (s *session) fail(err error) error {
	if ne, ok := err.(*notifyError); ok {
		ne = s.hardReset(ne)
		s.endNotif.CompareAndSwap(nil, ne)
		_ = s.write(encodeNotification(ne))
		return ne
	}
	return err
}

func (s *session) run() error {
	b := s.peer.bgp
	s.setState("OpenSent")
	open := &bgpOpenMsg{BFDStrict: s.peer.cfg.BFDStrict, ASN: b.openAS(s.peer), HoldTime: uint16(s.peer.holdTime()), RouterID: b.routerID, Families: s.peer.families, AddPath: s.peer.addPathCaps()}
	open.MDNS = b.mdns.Load().enabled(s.peer)
	open.ExtNextHop = s.peer.cfg.ExtendedNextHop
	open.ExtNextHopVPN = s.peer.cfg.srv6VPN(famVPNv4) // srv6_bgp.go
	meshCode := uint8(0)
	if s.peer.cfg.WGDirect {
		if meshCode = b.mesh.cfg.WGMesh.DirectPeering.capCode(); meshCode != 0 {
			if meshCode == mdnsCap {
				open.MDNS = false
			}
			open.MeshCode, open.MeshFams = meshCode, s.peer.families
		}
	}
	if b.cfg.GracefulRestart && !s.peer.cfg.GracefulRestartDisable {
		b.grOpen(open, s.peer.families)
		b.llgrOpen(open, s.peer.families) // bgp_llgr.go
	}
	open.Roles = roleCapability(s.peer.role()) // bgp_role.go
	open.ORF = s.peer.orfCaps()                // bgp_orf.go
	sentOpen := encodeOpen(open)
	if err := s.write(sentOpen); err != nil {
		return err
	}
	typ, body, err := s.read(4 * time.Minute)
	if err != nil {
		return s.fail(err)
	}
	if typ != bgpOpen {
		return s.fail(notif(5, 1))
	}
	o, err := decodeOpen(body)
	if err != nil {
		return s.fail(err)
	}
	s.mdns = open.MDNS && string(o.Caps[mdnsCap]) == mdnsVersion
	if s.peer.cfg.overlay() && (!b.mesh.canDial(s.peer.addr, o.ASN) || s.localAddr != b.mesh.id) {
		return s.fail(notif(2, 2))
	}
	var meshFams []afiSafi
	if s.peer.cfg.WGDirect {
		// A direct session must be a mesh session on both ends: the other side has to say so.
		var ok bool
		if meshFams, ok = parseMeshCap(o.Caps[meshCode]); !ok || len(meshFams) == 0 {
			b.log.Warn("direct mesh session refused: no mesh-member capability", "peer", s.peer.name())
			return s.fail(notif(2, 7)) // Unsupported Capability
		}
	}
	if !openASOK(b.cfg, s.peer.cfg.RemoteAS, o.ASN) || s.peer.localAS != 0 && o.ASN == s.peer.localAS {
		return s.fail(notif(2, 2)) // Bad Peer AS
	}
	if err := s.checkRole(o); err != nil { // bgp_role.go
		return s.fail(err)
	}
	if s.peer.cfg.RemoteAS == 0 {
		s.peer.learnedAS.Store(o.ASN)
	}
	if o.HoldTime == 1 || o.HoldTime == 2 {
		return s.fail(notif(2, 6))
	}
	// RFC 6286 section 2.2: an identifier equal to ours is an error only inside the AS
	// (and the confederation); an external neighbor may have the same one.
	if !o.RouterID.IsValid() || o.RouterID.IsUnspecified() || (o.RouterID == b.routerID && (s.peer.ibgp || s.peer.confed)) {
		return s.fail(notif(2, 3))
	}
	s.remoteID = o.RouterID
	if b.cfg.BMPCollector != "" && !s.peer.cfg.meshPeer() {
		s.bmp = &bmpPeer{sent: sentOpen, received: bgpMessage(bgpOpen, body), routes: map[bmpKey]adjInRoute{}}
	}
	s.as4 = o.FourByteAS
	s.refresh = o.RouteRefresh
	if o.GRSeen && !s.peer.cfg.GracefulRestartDisable {
		// retained across its restart: every family it lists (RFC 4724 4.2); the
		// forwarding bits of its next OPEN decide what stays (grReopened)
		s.grFams, s.grTime = o.GRListed, time.Duration(o.GRTime)*time.Second
		s.grPeer = true
		s.nBit = open.GRNotify && o.GRNotify
	}
	s.grSent, s.grRecv = open, o
	s.hold = time.Duration(min(o.HoldTime, uint16(s.peer.holdTime()))) * time.Second
	for _, f := range o.Families {
		for _, mine := range s.peer.families {
			if f == mine && (meshFams == nil || slices.Contains(meshFams, f)) {
				s.families[f] = true
			}
		}
	}
	if s.peer.cfg.WGDirect && len(s.families) == 0 {
		return s.fail(notif(2, 7))
	}
	s.negotiateAddPath(open.AddPath, o.AddPath)
	s.negotiateORF(open.ORF, decodeORFCap(o.Caps[capORF]))
	s.extNH = open.ExtNextHop && offersExtNextHop(o.Caps[capExtNextHop])
	s.extNHVPN = open.ExtNextHopVPN && offersExtNextHopVPN(o.Caps[capExtNextHop])
	if s.peer.unnum != nil && !s.extNH && s.families[famIPv4] && !s.local4.IsValid() {
		b.log.Warn("the neighbor does not offer extended next hops (RFC 8950) and the link has no IPv4 address: no IPv4 routes are sent to it", "peer", s.peer.name())
	}
	if err := s.waitBFD(); err != nil {
		return err
	}
	if err := s.peer.resolveCollision(s); err != nil {
		_ = s.write(encodeNotification(notif(6, 7)))
		return err
	}
	if err := s.write(encodeKeepalive()); err != nil {
		return err
	}
	wait := s.hold
	if wait == 0 {
		wait = 4 * time.Minute
	}
	typ, _, err = s.read(wait)
	if err != nil {
		return s.fail(err)
	}
	if typ != bgpKeepalive {
		return s.fail(notif(5, 2))
	}

	p := s.peer
	p.mu.Lock()
	if p.est != nil {
		p.mu.Unlock()
		_ = s.write(encodeNotification(notif(6, 7)))
		return errCollision
	}
	if p.bgp.stopping.Load() {
		p.mu.Unlock()
		return s.fail(notif(6, 2))
	}
	if !p.bfdReady() {
		p.mu.Unlock()
		return s.fail(notif(6, 10))
	}
	s.state = "Established"
	p.state = "Established"
	p.est = s
	p.upSince = time.Now()
	p.lastError = ""
	p.mu.Unlock()
	var fams []string
	for f := range s.families {
		fams = append(fams, f.String())
	}
	sort.Strings(fams)
	b.log.Info("session established", "peer", p.name(), "remote_as", o.ASN, "router_id", o.RouterID,
		"hold", s.hold, "as4", s.as4, "families", fams)

	go s.writer()
	p.peerDead(false)
	b.sessionUp(s)
	if b.stopping.Load() { // Shutdown may not have seen this session
		return s.fail(notif(6, 2))
	}

	for {
		typ, body, err := s.read(s.hold)
		if err != nil {
			return s.fail(err)
		}
		switch typ {
		case bgpKeepalive:
		case bgpUpdate:
			u, err := decodeUpdateOpts(body, updateOpts{as4: s.as4, addPath: func(f afiSafi) bool { return s.addRX[f] },
				external: !s.peer.ibgp && !s.peer.confed, lsDisable: len(s.families) > 1})
			if err != nil {
				return s.fail(err)
			}
			b.bmpUpdate(s, u, body)
			b.handleUpdate(s, u)
		case mdnsType:
			if !s.mdns {
				return s.fail(notif(1, 3, typ))
			}
			b.mdns.Load().receive(s.peer, body)
		case bgpRouteRefresh:
			b.routeRefresh(s, body)
		case bgpOpen:
			return s.fail(notif(5, 3))
		default:
			return s.fail(notif(1, 3, typ))
		}
	}
}

func (s *session) writer() {
	var tick <-chan time.Time
	if s.hold > 0 {
		ka := s.hold / 3
		if k := time.Duration(s.peer.cfg.Keepalive) * time.Second; k > 0 && k < s.hold {
			ka = k
		}
		t := time.NewTicker(ka)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-s.done:
			return
		case <-tick:
			if err := s.write(encodeKeepalive()); err != nil {
				s.close()
				return
			}
		case <-s.qsig:
			q, at := s.takeQueue() // bgp_slowpeer.go
			for i, m := range q {
				if err := s.write(m); err != nil {
					s.close()
					return
				}
				s.written(q, at, i)
			}
		}
	}
}

// Clear resets the session to one neighbor ("*" = all) with Cease/Administrative Reset.
func (b *BGP) Clear(target string) error {
	found := false
	for a, p := range b.peerMap() {
		if target != "*" && peerName(a) != target {
			continue
		}
		found = true
		p.mu.Lock()
		s := p.est
		p.mu.Unlock()
		if s != nil {
			s.abort(notif(6, 4))
		}
	}
	if !found {
		return fmt.Errorf("no such neighbor %s", target)
	}
	return nil
}

// ClearSoft re-applies policy to one neighbor ("*" = all) without resetting
// the session: in re-runs inbound policy, out resends the Adj-RIB-Out.
func (b *BGP) ClearSoft(target string, in, out bool) error {
	found := false
	var errs []error
	for a, p := range b.peerMap() {
		if target != "*" && peerName(a) != target {
			continue
		}
		found = true
		p.mu.Lock()
		s := p.est
		p.mu.Unlock()
		if s == nil {
			continue
		}
		b.mu.Lock()
		if _, ok := b.sessions[s]; ok {
			if in {
				if err := b.softIn(s); err != nil {
					errs = append(errs, err)
				}
			}
			if out {
				b.softOut(s)
			}
		}
		b.mu.Unlock()
	}
	if !found {
		return fmt.Errorf("no such neighbor %s", target)
	}
	return errors.Join(errs...)
}

// softReset evaluates one session's routes again in both directions; b.mu is held.
// A peer that supports neither route refresh nor stored routes is hard reset.
func (b *BGP) softReset(s *session, n NeighborConfig) {
	if !n.SoftReconfigIn {
		s.adjIn = nil // turned off: drop the stored routes
	}
	if err := b.softIn(s); err != nil {
		b.log.Warn("policy change needs a hard reset", "neighbor", n.Address, "err", err)
		go s.abort(notif(6, 6)) // Cease / Other Configuration Change
		return
	}
	if n.SoftReconfigIn && s.adjIn == nil {
		// turned on: start storing; the route refresh just sent fills it
		s.adjIn = map[pathKey]adjInRoute{}
	}
	b.evalCond(s)
	b.softOut(s)
}

// ApplyPolicy switches to a new routing policy on the running speaker: the
// neighbors' policy settings, network/redistribute route-maps and the compiled
// policy. Every established session is soft-reset in and out; a peer that
// supports neither route refresh nor stored routes is hard reset.
func (b *BGP) ApplyPolicy(cfg *BGPConfig, pol *routePolicy) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pol = pol
	b.cfg.NetworkRouteMap, b.cfg.RedistRouteMap = cfg.NetworkRouteMap, cfg.RedistRouteMap
	b.netRM = map[netip.Prefix]string{}
	for _, s := range cfg.Networks {
		if rm := cfg.NetworkRouteMap[s]; rm != "" {
			b.netRM[netip.MustParsePrefix(s).Masked()] = rm
		}
	}
	for _, n := range cfg.Neighbors {
		n = cfg.effective(n)
		a, err := n.key()
		if err != nil {
			continue
		}
		p := b.peerAt(a)
		if p == nil {
			continue
		}
		p.mu.Lock()
		setPeerPolicy(&p.cfg, n) // reconfig_bgp.go
		s := p.est
		p.mu.Unlock()
		if s == nil {
			continue
		}
		if _, ok := b.sessions[s]; !ok {
			continue
		}
		b.softReset(s, n)
	}
	if b.cfg.tableMapped() { // bgp_ribpolicy.go
		b.syncRIBRoutes()
	}
	// re-originate with the new network/redistribute route-maps
	for p := range b.networks {
		b.originate(prefixNLRI(p), &pathAttrs{Origin: originIGP}, b.netRM[p])
	}
	for p, r := range b.redist {
		if !b.networks[p] {
			b.originateRedist(r)
		}
	}
}
