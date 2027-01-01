package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// BFD (RFC 5880) with single-hop (RFC 5881) and multihop (RFC 5883) sessions.
// Asynchronous mode, poll/final timer negotiation, passive mode, admin shut.
// Clients (BGP, OSPF, IS-IS) watch a peer and are told when it goes down.
// ============================================================================

const (
	bfdDefMult  = 3
	bfdDefMinRx = 300 // milliseconds, as in FRR
	bfdDefMinTx = 300
	bfdSlowTx   = time.Second // RFC 5880 6.8.3: at least 1 s unless the session is Up
	bfdDefEcho  = 50          // milliseconds, as in FRR
	bfdTick     = 10 * time.Millisecond
)

type BFDProfile struct {
	Name       string `json:"name"`
	DetectMult int    `json:"detect_multiplier,omitempty"`
	MinRx      int    `json:"receive_interval,omitempty"`  // milliseconds
	MinTx      int    `json:"transmit_interval,omitempty"` // milliseconds
	Passive    bool   `json:"passive_mode,omitempty"`
	Shutdown   bool   `json:"shutdown,omitempty"`
	// Echo enables the echo function (RFC 5880 section 6.4) on single-hop IPv4
	// sessions: the peer's forwarding plane loops our probes back, and a lost probe
	// brings the session down in a fraction of the control detection time.
	Echo   bool `json:"echo_mode,omitempty"`
	EchoTx int  `json:"echo_transmit_interval,omitempty"` // milliseconds (default 50)
	EchoRx int  `json:"echo_receive_interval,omitempty"`  // milliseconds (default 50)
	// Demand asks the peer to stop periodic control packets while echo monitors the
	// path (RFC 5880 section 6.6). It needs Echo.
	Demand bool `json:"demand_mode,omitempty"`
}

type BFDPeerConf struct {
	Address      string `json:"address"`
	LocalAddress string `json:"local_address,omitempty"`
	Interface    string `json:"interface,omitempty"`
	VRF          string `json:"vrf,omitempty"`
	Multihop     bool   `json:"multihop,omitempty"`
	Profile      string `json:"profile,omitempty"`
	Description  string `json:"description,omitempty"`
	// MinimumTTL is the lowest TTL accepted on a multihop session (default 254).
	MinimumTTL int `json:"minimum_ttl,omitempty"`
	BFDProfile     // per-peer overrides (Name unused)
}

type BFDConfig struct {
	Profiles []BFDProfile  `json:"profiles,omitempty"`
	Peers    []BFDPeerConf `json:"peers,omitempty"`
}

// bfdSender transmits control packets of one session from a fixed source port.
type bfdSender interface {
	Send([]byte) error
	LocalAddr() netip.Addr
	Close()
}

// bfdListener receives control packets on the well-known port.
type bfdListener interface {
	// Recv returns the packet, its source, the received TTL / hop limit (-1 when unknown)
	// and the index of the interface it arrived on (0 when unknown).
	Recv() (data []byte, src netip.Addr, ttl int, to bfdTo, err error)
	Close()
}

type bfdKey struct {
	peer  netip.Addr
	local netip.Addr
	iface string // the device the sockets are bound to: an interface or a VRF (bfd_vrf.go)
	multi bool
}

type bfdSession struct {
	key  bfdKey
	desc string

	mult         uint8
	cfgRx, cfgTx uint32 // microseconds
	passive      bool
	shutdown     bool
	configured   bool

	state, remoteState uint8
	diag, remoteDiag   uint8
	myDisc, remoteDisc uint32
	heardDisc          uint32 // the last remoteDisc; stays when the peer is lost
	remoteMult         uint8
	remoteMinRx        uint32
	remoteDesiredTx    uint32
	remoteEchoRx       uint32 // the peer's Required Min Echo RX Interval; 0 = no echo loopback
	remoteDemand       bool   // the peer asked us to stop periodic control packets
	remoteCPI          bool   // the peer's BFD goes on without its control plane (C bit)

	// echo function and demand mode (see bfd_echo.go)
	echoOn, demand         bool
	cfgEchoTx, cfgEchoRx   uint32 // microseconds
	echoer                 bfdEchoer
	echoActive             bool
	echoTxAt, echoDetectAt time.Time
	echoSeq                uint32
	echoTx, echoRxCnt      uint64
	verify                 bool // the current Poll Sequence verifies a demand-mode session
	pollAt, pollDeadline   time.Time

	profile  string // the profile its client or configured peer named
	minTTL   int    // multihop: lowest acceptable received TTL
	ttlDrops uint64 // packets dropped for a bad TTL
	advTx    uint32 // DesiredMinTx currently advertised
	opTx     uint32 // DesiredMinTx in effect for the transmit interval
	polling  bool
	final    bool // owe a Final reply

	txAt, detectAt time.Time
	sentAt         time.Time // the last control packet (evpn_lease.go)
	sender         bfdSender
	dialErr        error
	dialWarned     bool // dialErr is in the log
	dialAt         time.Time
	dialing        bool // a goroutine is opening the socket

	clients map[int]func(up bool)

	// live upgrade (bfd_live.go): until when the long transmit interval is announced, and
	// until when a session of the previous process waits for its first client
	slowUntil, adopted time.Time

	upSince, downSince time.Time
	rxCount, txCount   uint64
	upCount, downCount uint64
	lastRx             time.Time
}

type BFD struct {
	cfg *BFDConfig
	log *slog.Logger

	// mu is held for every packet sent and received: nothing done under it may ask the
	// kernel about devices, which takes seconds while something else changes them. Sockets
	// are opened (redial) and devices looked up (facts) in goroutines of their own.
	mu       sync.Mutex
	running  bool // Run is serving; before that, everything is done in place
	sessions map[bfdKey]*bfdSession
	byDisc   map[uint32]*bfdSession
	nextDisc uint32
	ended    map[bfdEnded]time.Time // sessions of the peers that have none here any more
	nextCli  int
	profiles map[string]BFDProfile

	dial func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error)
	// dialEcho opens the echo transmitter of a session (nil: no echo)
	dialEcho func(peer, local netip.Addr, iface string) (bfdEchoer, error)
	listen   func(port int) (bfdListener, error)
	rnd      *rand.Rand
	once     sync.Once
	srcFor   func(peer netip.Addr, vrf string) netip.Addr

	// VRFs (bfd_vrf.go): the VRF of a device, and the interface toward a peer
	vrfOf   func(dev string) (string, bool)
	egress  func(peer netip.Addr, vrf string) string
	facts   bfdFacts
	waiting atomic.Int32 // packets that wait for an answer about their interface
	warned  map[bfdWarnKey]time.Time
}

// bfdEnded is a peer's session whose counterpart here was dropped. A router with two sessions to
// this one (BGP names no interface, OSPF does) goes on sending for it, soon without a
// discriminator of ours: that is no news about the other session.
type bfdEnded struct {
	peer netip.Addr
	disc uint32
}

const bfdEndedKeep = time.Minute // after the last packet

func newBFD(cfg *BFDConfig) *BFD {
	if cfg == nil {
		cfg = &BFDConfig{}
	}
	b := &BFD{cfg: cfg, log: slog.With("proto", "bfd"), sessions: map[bfdKey]*bfdSession{},
		byDisc: map[uint32]*bfdSession{}, ended: map[bfdEnded]time.Time{}, profiles: map[string]BFDProfile{},
		dial: dialBFD, dialEcho: dialBFDEcho, listen: listenBFD, srcFor: routeSource,
		vrfOf: deviceVRF, egress: egressDevice, warned: map[bfdWarnKey]time.Time{}, rnd: rand.New(rand.NewSource(time.Now().UnixNano()))}
	b.nextDisc = liveBFDAbove(uint32(b.rnd.Int31n(1<<20)) + 1)
	for _, p := range cfg.Profiles {
		b.profiles[p.Name] = p
	}
	return b
}

func validateBFD(c *BFDConfig) error {
	names := map[string]bool{}
	chk := func(where string, p BFDProfile) error {
		if p.DetectMult < 0 || p.DetectMult > 255 {
			return fmt.Errorf("bfd %s: detect-multiplier must be 2-255", where)
		}
		if p.DetectMult == 1 {
			return fmt.Errorf("bfd %s: detect-multiplier must be 2-255", where)
		}
		for _, v := range []int{p.MinRx, p.MinTx, p.EchoTx, p.EchoRx} {
			if v != 0 && (v < 10 || v > 60000) {
				return fmt.Errorf("bfd %s: interval must be 10-60000 ms", where)
			}
		}
		if p.Demand && !p.Echo {
			return fmt.Errorf("bfd %s: demand mode needs echo mode (nothing else would detect a failure)", where)
		}
		return nil
	}
	for _, p := range c.Profiles {
		if p.Name == "" || names[p.Name] {
			return fmt.Errorf("bfd profile %q: empty or duplicate name", p.Name)
		}
		names[p.Name] = true
		if err := chk("profile "+p.Name, p); err != nil {
			return err
		}
	}
	seen := map[bfdKey]bool{}
	for _, p := range c.Peers {
		a, err := netip.ParseAddr(p.Address)
		if err != nil {
			return fmt.Errorf("bfd peer %q: bad address", p.Address)
		}
		var la netip.Addr
		if p.LocalAddress != "" {
			if la, err = netip.ParseAddr(p.LocalAddress); err != nil || la.Is4() != a.Is4() {
				return fmt.Errorf("bfd peer %s: bad local-address %q", p.Address, p.LocalAddress)
			}
		}
		if p.Profile != "" && !names[p.Profile] {
			return fmt.Errorf("bfd peer %s: unknown profile %q", p.Address, p.Profile)
		}
		if p.Multihop && p.Interface != "" {
			return fmt.Errorf("bfd peer %s: multihop sessions cannot name an interface", p.Address)
		}
		if p.MinimumTTL < 0 || p.MinimumTTL > 255 || (p.MinimumTTL > 0 && !p.Multihop) {
			return fmt.Errorf("bfd peer %s: minimum-ttl (1-255) applies to multihop peers only", p.Address)
		}
		if p.Multihop && p.LocalAddress == "" {
			return fmt.Errorf("bfd peer %s: multihop needs local-address", p.Address)
		}
		if a.IsLinkLocalUnicast() && p.Interface == "" {
			return fmt.Errorf("bfd peer %s: link-local peer needs an interface", p.Address)
		}
		if p.Echo && (p.Multihop || a.Is6()) {
			return fmt.Errorf("bfd peer %s: echo mode works on single-hop IPv4 sessions only", p.Address)
		}
		if err := chk("peer "+p.Address, p.BFDProfile); err != nil {
			return err
		}
		k := p.key()
		if seen[k] {
			return fmt.Errorf("bfd peer %s: duplicate", p.Address)
		}
		seen[k] = true
	}
	return nil
}

// resolveParams returns multiplier, rx, tx (µs), passive and shutdown for a
// peer, layering defaults, the named profile and per-peer settings.
func (b *BFD) resolveParams(profile string, over BFDProfile) (mult uint8, rx, tx uint32, passive, shut bool) {
	m, r, t := bfdDefMult, bfdDefMinRx, bfdDefMinTx
	for _, p := range []BFDProfile{b.profiles[profile], over} {
		if p.DetectMult > 0 {
			m = p.DetectMult
		}
		if p.MinRx > 0 {
			r = p.MinRx
		}
		if p.MinTx > 0 {
			t = p.MinTx
		}
		passive = passive || p.Passive
		shut = shut || p.Shutdown
	}
	return uint8(m), uint32(r) * 1000, uint32(t) * 1000, passive, shut
}

// resolveEcho returns echo mode, the echo intervals (microseconds) and demand mode for a peer.
func (b *BFD) resolveEcho(profile string, over BFDProfile) (echo bool, tx, rx uint32, demand bool) {
	t, r := bfdDefEcho, bfdDefEcho
	for _, p := range []BFDProfile{b.profiles[profile], over} {
		echo = echo || p.Echo
		demand = demand || p.Demand
		if p.EchoTx > 0 {
			t = p.EchoTx
		}
		if p.EchoRx > 0 {
			r = p.EchoRx
		}
	}
	return echo, uint32(t) * 1000, uint32(r) * 1000, demand
}

// setEcho applies resolveEcho to a new session. Echo needs a single-hop IPv4 session.
func (b *BFD) setEcho(s *bfdSession, profile string, over BFDProfile) {
	echo, tx, rx, demand := b.resolveEcho(profile, over)
	if !echo || s.key.multi || !s.key.peer.Is4() {
		return
	}
	s.echoOn, s.cfgEchoTx, s.cfgEchoRx, s.demand = true, tx, rx, demand
	b.redial(s, time.Now()) // opens the echo transmitter too
}

// newSession creates a session; b.mu must be held.
func (b *BFD) newSession(k bfdKey, mult uint8, rx, tx uint32, passive, shut bool) *bfdSession {
	s := &bfdSession{key: k, mult: mult, cfgRx: rx, cfgTx: tx, passive: passive, shutdown: shut,
		state: bfdDown, minTTL: 254, myDisc: b.nextDisc, clients: map[int]func(bool){}, remoteMinRx: 1}
	b.nextDisc++
	if shut {
		s.state, s.diag = bfdAdminDown, bfdDiagAdminDown
	}
	s.advTx = max(tx, uint32(bfdSlowTx/time.Microsecond))
	s.opTx = s.advTx
	b.sessions[k] = s
	b.byDisc[s.myDisc] = s
	s.txAt = time.Now()
	b.resume(s, s.txAt) // bfd_live.go
	b.redial(s, time.Now())
	if b.running {
		b.sessionVRF(s) // asks now, so that the first packet finds the answer
	}
	return s
}

// bfdOpened is what opening a session's sockets brought.
type bfdOpened struct {
	sender  bfdSender
	err     error
	echoer  bfdEchoer
	echoErr error
}

func (o bfdOpened) close() {
	if o.sender != nil {
		o.sender.Close()
	}
	if o.echoer != nil {
		o.echoer.Close()
	}
}

// open opens the sockets of a session. It may take long.
func (b *BFD) open(k bfdKey, echo bool) (o bfdOpened) {
	if o.sender, o.err = b.dial(k.peer, k.local, k.iface, k.multi); o.err != nil {
		return bfdOpened{err: o.err}
	}
	if echo && b.dialEcho != nil {
		local := k.local
		if !local.IsValid() {
			local = o.sender.LocalAddr()
		}
		if o.echoer, o.echoErr = b.dialEcho(k.peer, local, k.iface); o.echoErr != nil {
			o.echoer = nil
		}
	}
	return o
}

// redial (re)creates the session's socket, and its echo transmitter when it has none; b.mu
// must be held. While the engine runs that happens in the background, because the other
// sessions must go on sending.
func (b *BFD) redial(s *bfdSession, now time.Time) {
	if s.dialing {
		return // it starts when b.mu is free, so it sees what the caller changes now
	}
	s.dialAt = now
	if !b.running {
		b.opened(s, b.open(s.key, s.echoOn && s.echoer == nil), now)
		return
	}
	s.dialing = true
	go func() {
		b.mu.Lock()
		echo := s.echoOn && s.echoer == nil
		b.mu.Unlock()
		o := b.open(s.key, echo)
		b.mu.Lock()
		defer b.mu.Unlock()
		s.dialing = false
		if !b.running || b.sessions[s.key] != s {
			o.close()
			return
		}
		b.opened(s, o, time.Now())
	}()
}

// opened takes over the sockets of a session; b.mu must be held.
func (b *BFD) opened(s *bfdSession, o bfdOpened, now time.Time) {
	if err := o.err; err != nil {
		if b.mayWarn(s.key, bfdErrKind(err), now) {
			b.log.Warn("cannot open session socket, retrying every second", "peer", s.key.peer, "local", s.key.local, "iface", s.key.iface, "err", err)
			s.dialWarned = true
		}
		s.dialErr = err
		return
	}
	if s.dialWarned {
		b.log.Info("session socket open again", "peer", s.key.peer, "iface", s.key.iface)
	}
	if s.sender != nil {
		s.sender.Close()
	}
	s.dialErr, s.dialWarned, s.sender = nil, false, o.sender
	if err := o.echoErr; err != nil && b.mayWarn(s.key, "echo: "+bfdErrKind(err), now) {
		b.log.Warn("echo unavailable for this session, using control packets only", "peer", s.key.peer, "iface", s.key.iface, "err", err)
	}
	if o.echoer != nil {
		if s.echoOn && s.echoer == nil {
			s.echoer = o.echoer
		} else {
			o.echoer.Close() // switched off meanwhile
		}
	}
}

func (b *BFD) addConfigured() {
	for _, p := range b.cfg.Peers {
		mult, rx, tx, pas, shut := b.resolveParams(p.Profile, p.BFDProfile)
		s := b.newSession(p.key(), mult, rx, tx, pas, shut)
		s.configured, s.desc, s.profile = true, p.Description, p.Profile
		b.setEcho(s, p.Profile, p.BFDProfile)
		if p.MinimumTTL > 0 {
			s.minTTL = p.MinimumTTL
		}
	}
}

// Watch asks BFD to monitor a peer for a client. cb is called (without locks
// held) whenever the session enters or leaves Up, but not of a session that is up already
// (watch). cancel stops the watch. iface is the
// interface toward a single-hop peer; a session in a VRF without one names the VRF
// device instead (bfd_vrf.go).
func (b *BFD) Watch(peer, local netip.Addr, iface string, multi bool, profile string, cb func(up bool)) (cancel func()) {
	cancel, _ = b.watch(peer, local, iface, multi, profile, cb)
	return cancel
}

// watch is Watch for a client that must also know the state it begins with: cb tells only
// of changes, and the session may be up already, for another client or since before a live
// upgrade. up is from before the first call of cb, which may come before watch returns.
func (b *BFD) watch(peer, local netip.Addr, iface string, multi bool, profile string, cb func(up bool)) (cancel func(), up bool) {
	if !local.IsValid() && multi && b.srcFor != nil {
		// Name the session by the address the route would use, so a client that
		// gives the address and one that does not share one session.
		local = b.srcFor(peer, iface) // a multihop session names a VRF or nothing
	}
	b.mu.Lock()
	k := bfdKey{peer, local, iface, multi}
	s := b.sessions[k]
	if s == nil {
		mult, rx, tx, pas, shut := b.resolveParams(profile, BFDProfile{})
		s = b.newSession(k, mult, rx, tx, pas, shut)
		b.setEcho(s, profile, BFDProfile{})
		// Client sessions accept any TTL from a multihop peer (FRR does the same):
		// the peer may be several hops away. Configured peers default to 254.
		s.minTTL = 1
		s.profile = profile
	} else if !s.adopted.IsZero() {
		b.claimed(s, profile)
	}
	b.nextCli++
	id := b.nextCli
	s.clients[id] = cb
	up = s.state == bfdUp
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(s.clients, id)
		if len(s.clients) == 0 && !s.configured && b.sessions[k] == s {
			b.drop(s)
		}
	}, up
}

// IsUp reports whether the session to peer is Up.
func (b *BFD) IsUp(peer, local netip.Addr, iface string, multi bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[bfdKey{peer, local, iface, multi}]
	return s != nil && s.state == bfdUp
}

// failedWithout reports whether a session that went down says that the peer does not forward
// any more, whatever its control plane does: the peer's BFD does not depend on that (the C bit,
// RFC 5882 section 4.3), and the peer has not just switched the session off. Without the C bit a
// neighbor that restarts gracefully takes its BFD session down with it.
func (b *BFD) failedWithout(peer, local netip.Addr, iface string, multi bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[bfdKey{peer, local, iface, multi}]
	return s != nil && s.remoteCPI && s.remoteState != bfdAdminDown
}

// pathState is IsUp with the time the session takes to notice that its peer is gone.
func (b *BFD) pathState(k bfdKey) (up bool, detect time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[k]
	if s == nil {
		return false, 0
	}
	return s.state == bfdUp, s.detectTime()
}

func (b *BFD) drop(s *bfdSession) {
	now := time.Now()
	maps.DeleteFunc(b.ended, func(_ bfdEnded, at time.Time) bool { return now.Sub(at) > bfdEndedKeep })
	if s.heardDisc != 0 {
		b.ended[bfdEnded{s.key.peer, s.heardDisc}] = now
	}
	delete(b.sessions, s.key)
	delete(b.byDisc, s.myDisc)
	if s.sender != nil {
		s.sender.Close()
	}
	if s.echoer != nil {
		s.echoer.Close()
	}
}

func (s *bfdSession) detectTime() time.Duration {
	rx := max(s.cfgRx, s.remoteDesiredTx)
	return time.Duration(uint64(s.remoteMult)*uint64(rx)) * time.Microsecond
}

// rxLate is how long after a packet the next one is late: a session heard within that time
// still has its peer.
func (s *bfdSession) rxLate() time.Duration {
	return time.Duration(max(s.cfgRx, s.remoteDesiredTx)) * time.Microsecond * 3 / 2
}

func (s *bfdSession) txInterval() time.Duration {
	return time.Duration(max(s.opTx, s.remoteMinRx)) * time.Microsecond
}

// setState records a transition and returns the client notifications.
func (b *BFD) setState(s *bfdSession, st, diag uint8, now time.Time) []func() {
	if s.state == st {
		return nil
	}
	was := s.state
	s.state, s.diag, s.slowUntil = st, diag, time.Time{}
	b.log.Info("session state", "peer", s.key.peer, "iface", s.key.iface, "from", bfdStateName(was), "to", bfdStateName(st), "diag", bfdDiagName(diag), "remoteDiag", bfdDiagName(s.remoteDiag))
	var out []func()
	switch {
	case st == bfdUp:
		s.upSince = now
		s.upCount++
		// Leave the slow 1 s rate: advertise the configured interval and poll.
		// A decrease takes effect at once: the peer's detect time shrinks as soon
		// as it reads the new value, so we must already send at the faster rate.
		if s.cfgTx < s.advTx {
			s.advTx, s.polling = s.cfgTx, true
			s.opTx = s.advTx
		}
		s.txAt = now
		out = b.notify(s, true)
	case was == bfdUp:
		s.downSince = now
		s.downCount++
		s.advTx = max(s.cfgTx, uint32(bfdSlowTx/time.Microsecond))
		s.opTx, s.polling = s.advTx, false
		out = b.notify(s, false)
	}
	return out
}

func (b *BFD) notify(s *bfdSession, up bool) []func() {
	var out []func()
	for _, cb := range s.clients {
		out = append(out, func() { cb(up) })
	}
	return out
}

func runAll(fs []func()) {
	for _, f := range fs {
		f()
	}
}

// receive handles a control packet whose interface is not known.
func (b *BFD) receive(data []byte, src netip.Addr, multi bool, ttl int) {
	b.receiveIn(data, src, multi, ttl, bfdArrival{})
}

// receiveIn handles a control packet that arrived from src on the given port class.
func (b *BFD) receiveIn(data []byte, src netip.Addr, multi bool, ttl int, in bfdArrival) {
	p, err := parseBFD(data)
	if err != nil {
		return
	}
	src = src.Unmap()
	iface := "" // where a link-local source is: several links may have the same address
	if p.YourDisc == 0 && src.IsLinkLocalUnicast() && src.Zone() != "" {
		iface = zoneIface(src.Zone())
	}
	src = src.WithZone("")
	now := time.Now()
	b.mu.Lock()
	var s *bfdSession
	if p.YourDisc != 0 {
		s = b.byDisc[p.YourDisc]
		if s != nil && (s.key.peer != src || s.key.multi != multi) {
			s = nil
		}
		if s != nil {
			if ok, _ := b.takes(s, in); !ok {
				s = nil // a packet of another VRF
			}
		}
	} else {
		// Match by VRF and peer address; prefer a session of the packet's own VRF to one
		// that only leaks into it, then a link-local peer's session on the packet's link,
		// then the one whose discriminator it carries, then one that waits for its peer.
		best, same := 0, false
		for _, c := range b.sessions {
			if c.key.peer != src || c.key.multi != multi || c.state == bfdAdminDown {
				continue
			}
			if iface != "" && c.key.iface != "" && c.key.iface != iface && c.key.iface != in.vrf {
				continue // the same link-local address on another link
			}
			if multi && in.dst.IsValid() && c.key.local.IsValid() && c.key.local != in.dst {
				continue // RFC 5883: the address pair names a multihop session
			}
			ok, own := b.takes(c, in)
			if !ok {
				continue
			}
			rank := 1
			if own {
				rank += 8
			}
			if iface != "" && c.key.iface == iface {
				rank += 4
			}
			if c.remoteDisc == p.MyDisc {
				rank += 2
			} else if c.remoteDisc == 0 || c.state == bfdDown {
				rank++
			}
			switch {
			case rank > best:
				s, best, same = c, rank, false
			case rank == best:
				if same = true; c.lastRx.Before(s.lastRx) {
					s = c
				}
			}
		}
		// The peer may have two sessions with this router (BGP names no interface, OSPF does)
		// and have begun only one of them again. It is the one that has become silent: a packet
		// that could be for either must not end one that is well.
		if same && s.remoteDisc != p.MyDisc && s.state != bfdDown && now.Sub(s.lastRx) < s.rxLate() {
			s = nil
		}
		// the same when this router has dropped its end of the peer's other session
		e := bfdEnded{src, p.MyDisc}
		if at, ok := b.ended[e]; ok && now.Sub(at) < bfdEndedKeep {
			b.ended[e] = now
			if s != nil && s.remoteDisc != p.MyDisc && s.state != bfdDown {
				s = nil
			}
		}
	}
	if s == nil || s.state == bfdAdminDown {
		b.mu.Unlock()
		return
	}
	// RFC 5881 5 / RFC 5883 5: a single-hop packet must arrive with TTL 255 (it
	// cannot have crossed a router); multihop sessions apply a minimum TTL.
	if ttl >= 0 && ((!multi && ttl != 255) || (multi && ttl < s.minTTL)) {
		s.ttlDrops++
		b.mu.Unlock()
		return
	}
	s.rxCount++
	s.lastRx = now
	s.remoteDisc, s.remoteState, s.remoteDiag = p.MyDisc, p.State, p.Diag
	s.heardDisc = p.MyDisc
	s.remoteMult, s.remoteMinRx, s.remoteDesiredTx = p.DetectMult, p.RequiredMinRx, p.DesiredMinTx
	s.remoteEchoRx, s.remoteDemand, s.remoteCPI = p.EchoRx, p.Demand, p.CPI
	if p.Final && s.polling {
		s.polling = false
		s.opTx = s.advTx
		if s.verify { // the peer answered a demand-mode verification poll
			s.verify = false
			s.pollAt = now.Add(demandPollEvery(s))
		}
	}
	var notes []func()
	switch {
	case p.State == bfdAdminDown:
		if s.state != bfdDown {
			notes = b.setState(s, bfdDown, bfdDiagNbrDown, now)
		}
	case s.state == bfdDown:
		switch p.State {
		case bfdDown:
			notes = b.setState(s, bfdInit, 0, now)
		case bfdInit:
			notes = b.setState(s, bfdUp, 0, now)
		}
	case s.state == bfdInit:
		if p.State == bfdInit || p.State == bfdUp {
			notes = b.setState(s, bfdUp, 0, now)
		}
	case s.state == bfdUp:
		if p.State == bfdDown {
			notes = b.setState(s, bfdDown, bfdDiagNbrDown, now)
		}
	}
	b.echoUpdate(s, now)
	if s.state == bfdDown || s.state == bfdAdminDown || s.noControlDetect() {
		s.detectAt = time.Time{}
	} else {
		s.detectAt = now.Add(s.detectTime())
	}
	if p.Poll {
		s.final = true
		b.transmit(s, now)
	} else if s.passive && s.txAt.IsZero() {
		s.txAt = now
	}
	b.mu.Unlock()
	runAll(notes)
}

// transmit sends one control packet; b.mu must be held.
func (b *BFD) transmit(s *bfdSession, now time.Time) {
	if s.sender == nil {
		return
	}
	pk := bfdPacket{Version: bfdVersion, Diag: s.diag, State: s.state, DetectMult: s.mult,
		MyDisc: s.myDisc, YourDisc: s.remoteDisc, DesiredMinTx: s.advTx, RequiredMinRx: s.cfgRx,
		Demand: s.localDemand()}
	if s.echoOn && s.echoer != nil {
		pk.EchoRx = s.cfgEchoRx
	}
	switch {
	case s.final:
		pk.Final = true
		s.final = false
	case s.polling:
		pk.Poll = true
	}
	if err := s.sender.Send(pk.encode()); err == nil {
		s.txCount++
		s.sentAt = now
	} else {
		// The socket may be bound to an address that is gone; open a new one on the next tick.
		s.sender.Close()
		s.sender, s.dialAt = nil, now
	}
	s.txAt = now.Add(b.jitter(s))
}

func (b *BFD) jitter(s *bfdSession) time.Duration {
	iv := s.txInterval()
	hi := 1.0
	if s.mult == 1 {
		hi = 0.9
	}
	return time.Duration(float64(iv) * (0.75 + (hi-0.75)*b.rnd.Float64()))
}

// tick runs the transmit and detection timers.
func (b *BFD) tick(now time.Time) {
	var notes []func()
	b.mu.Lock()
	for _, s := range b.sessions {
		if b.liveTick(s, now) {
			continue
		}
		if s.sender == nil && now.Sub(s.dialAt) >= time.Second {
			b.redial(s, now)
		}
		if s.state == bfdAdminDown && s.sender == nil {
			continue
		}
		if !s.detectAt.IsZero() && now.After(s.detectAt) && (s.state == bfdUp || s.state == bfdInit) {
			notes = append(notes, b.setState(s, bfdDown, bfdDiagTimeExpired, now)...)
			s.remoteDisc, s.remoteMinRx, s.detectAt = 0, 1, time.Time{}
			b.echoUpdate(s, now)
		}
		notes = append(notes, b.echoTick(s, now)...)
		if s.passive && s.remoteDisc == 0 {
			continue
		}
		if s.remoteMinRx == 0 && !s.final {
			continue
		}
		if s.remoteDemandActive() && !s.final && !s.polling {
			continue // the peer is in demand mode: no periodic control packets (RFC 5880 6.8.7)
		}
		if !now.Before(s.txAt) {
			b.transmit(s, now)
		}
	}
	b.mu.Unlock()
	runAll(notes)
}

// init creates the configured sessions once.
func (b *BFD) init() {
	b.once.Do(func() {
		b.mu.Lock()
		b.addConfigured()
		b.mu.Unlock()
	})
}

func (b *BFD) Run(ctx context.Context) error {
	b.init()
	b.mu.Lock()
	b.running = true
	b.adoptLive(time.Now()) // bfd_live.go
	b.mu.Unlock()
	for _, port := range []int{bfdPortSingle, bfdPortMulti, bfdPortEcho} {
		ln, err := b.listen(port)
		if err != nil {
			b.log.Warn("listen failed", "port", port, "err", err)
			continue
		}
		go func() {
			for {
				d, src, ttl, to, err := ln.Recv()
				if err != nil {
					return
				}
				b.accept(to.ifindex, func(in bfdArrival) {
					in.dst = to.addr
					if port == bfdPortEcho {
						b.receiveEcho(d, in)
						return
					}
					b.receiveIn(d, src, port == bfdPortMulti, ttl, in)
				})
			}
		}()
		defer ln.Close()
	}
	t := time.NewTicker(bfdTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			b.mu.Lock()
			b.running = false
			for _, s := range b.sessions {
				if s.sender != nil {
					s.sender.Close()
				}
			}
			b.mu.Unlock()
			return nil
		case now := <-t.C:
			b.tick(now)
		}
	}
}

// BFDPeerStatus is one session as reported by the API.
type BFDPeerStatus struct {
	Peer, Local, Interface string
	VRF                    string // "" for the default table
	Multihop               bool
	Description            string
	State, RemoteState     string
	Diag, RemoteDiag       string
	TTLDrops               uint64
	LocalDisc, RemoteDisc  uint32
	DetectMult             uint8
	RemoteMult             uint8
	RxMs, TxMs             float64 // configured, milliseconds
	RemoteRxMs, RemoteTxMs float64
	DetectMs               float64
	UptimeSec              int64
	Passive, Shutdown      bool
	EchoMode, EchoActive   bool
	DemandMode, PeerDemand bool
	EchoRxMs, EchoTxMs     float64 // configured echo intervals, milliseconds
	RemoteEchoRxMs         float64
	EchoSent, EchoReceived uint64
	Clients                int
	RxPackets, TxPackets   uint64
	UpCount, DownCount     uint64
}

type BFDStatus struct{ Peers []BFDPeerStatus }

func (b *BFD) Status() BFDStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	var st BFDStatus
	for _, s := range b.sessions {
		ps := BFDPeerStatus{Peer: s.key.peer.String(), Interface: s.key.iface, Multihop: s.key.multi,
			Description: s.desc, State: bfdStateName(s.state), RemoteState: bfdStateName(s.remoteState),
			Diag: bfdDiagName(s.diag), RemoteDiag: bfdDiagName(s.remoteDiag),
			LocalDisc: s.myDisc, RemoteDisc: s.remoteDisc, DetectMult: s.mult, RemoteMult: s.remoteMult,
			RxMs: float64(s.cfgRx) / 1000, TxMs: float64(s.cfgTx) / 1000,
			RemoteRxMs: float64(s.remoteMinRx) / 1000, RemoteTxMs: float64(s.remoteDesiredTx) / 1000,
			Passive: s.passive, Shutdown: s.shutdown, Clients: len(s.clients),
			TTLDrops: s.ttlDrops, RxPackets: s.rxCount, TxPackets: s.txCount, UpCount: s.upCount, DownCount: s.downCount}
		ps.EchoMode, ps.EchoActive, ps.DemandMode, ps.PeerDemand = s.echoOn, s.echoActive, s.demand, s.remoteDemandActive()
		ps.EchoRxMs, ps.EchoTxMs = float64(s.cfgEchoRx)/1000, float64(s.cfgEchoTx)/1000
		ps.EchoSent, ps.EchoReceived = s.echoTx, s.echoRxCnt
		ps.RemoteEchoRxMs = float64(s.remoteEchoRx) / 1000
		if ps.VRF, _ = b.sessionVRF(s); ps.VRF == s.key.iface {
			ps.Interface = "" // bound to the VRF, not to an interface
		}
		if s.key.local.IsValid() {
			ps.Local = s.key.local.String()
		} else if s.sender != nil {
			ps.Local = s.sender.LocalAddr().String()
		}
		if s.state == bfdUp {
			ps.DetectMs = float64(s.detectTime()) / float64(time.Millisecond)
			ps.UptimeSec = int64(time.Since(s.upSince).Seconds())
		}
		st.Peers = append(st.Peers, ps)
	}
	sort.Slice(st.Peers, func(i, j int) bool {
		if st.Peers[i].Peer != st.Peers[j].Peer {
			return st.Peers[i].Peer < st.Peers[j].Peer
		}
		if st.Peers[i].VRF != st.Peers[j].VRF {
			return st.Peers[i].VRF < st.Peers[j].VRF
		}
		return st.Peers[i].Interface < st.Peers[j].Interface
	})
	return st
}

// needBFD reports whether the BFD engine must run: configured peers or any client.
func needBFD(c *Config) bool {
	if c.WGMesh != nil {
		for _, v := range c.VRFs {
			if w := v.WG; w != nil && !w.NoBFD && (w.TunnelAddress != "" || w.Unnumbered != "") {
				return true
			}
		}
	}
	if c.BFD != nil {
		return true
	}
	for _, sr := range c.StaticRoutes {
		if sr.BFD {
			return true
		}
	}
	if vrfStaticBFD(c) {
		return true
	}
	if eigrpWantsBFD(c) {
		return true
	}
	if ripWantsBFD(c) { // rip_config.go
		return true
	}
	if c.BGP != nil {
		for _, bg := range append(c.vrfInstances(), c.BGP) {
			for _, n := range bg.Neighbors {
				if bg.effective(n).BFD { // also from its peer group
					return true
				}
			}
			for _, lr := range bg.ListenRanges { // neighbors that will be created on demand
				if bg.effective(NeighborConfig{PeerGroup: lr.PeerGroup}).BFD {
					return true
				}
			}
		}
	}
	if c.shamBFD() || babelWantsBFD(c) { // ospf_sham.go, babel_config.go
		return true
	}
	for _, in := range c.igpInstances() { // instances in VRFs (igp_vrf.go)
		if in.OSPF != nil {
			for _, i := range in.OSPF.Interfaces {
				if i.BFD {
					return true
				}
			}
		}
		for _, o := range in.ospf6s() {
			for _, i := range o.Interfaces {
				if i.BFD {
					return true
				}
			}
		}
		if in.ISIS != nil {
			for _, i := range in.ISIS.Interfaces {
				if i.BFD {
					return true
				}
			}
		}
	}
	return false
}
