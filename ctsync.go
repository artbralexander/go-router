package main

// Connection tracking synchronisation for a pair of stateful firewall/NAT
// routers that share their gateway addresses with VRRP, as conntrackd does in
// its FT-FW mode, but in process (see docs/ha.md):
//
//   - Each router reads its kernel's conntrack events (new, update, destroy) and
//     sends the connections it forwards to the other over UDP on a dedicated link,
//     authenticated with HMAC-SHA256 (ctsync_msg.go).
//   - Each keeps what the other sent in an external cache, outside the kernel.
//   - When a router's VRRP sync group becomes master, it writes the cache into its
//     kernel table before it takes the virtual addresses: the connections keep
//     their NAT bindings (the same outside port), zones, marks and TCP state, so
//     the firewall passes their packets as established.
//   - Sequence numbers reveal lost messages; a lost message, a peer that starts or
//     restarts and an overflow of the kernel's event queue each lead to a bulk
//     transfer of the whole table, and a bulk is also sent periodically. Entries a
//     bulk no longer contains are dropped from the cache.
//
// The engine is portable: the kernel side is a ctsBackend (ctsync_linux.go, and a
// fake in the tests), the socket a send function and calls to input.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HAConfig is the "redundancy" block and the interface-level VRRP delays.
type HAConfig struct {
	ConntrackSync *CTSyncConfig `json:"conntrack_sync,omitempty"`
	VRRPDelays    []VRRPDelay   `json:"vrrp_delays,omitempty"`
	// ConfigSync is "config sync ..." (cfgsync.go)
	ConfigSync *CfgSyncConfig `json:"config_sync,omitempty"`
}

// VRRPDelay is "vrrp delay minimum N reload M" under an interface: the groups of
// the interface wait Reload seconds after the router starts, and Minimum seconds
// after the interface comes back from a fault, before they take part.
type VRRPDelay struct {
	Interface string `json:"interface"`
	Minimum   int    `json:"minimum,omitempty"`
	Reload    int    `json:"reload,omitempty"`
}

// CTSyncConfig is "conntrack sync ..." under "redundancy".
type CTSyncConfig struct {
	Interface string `json:"interface"`
	// Peer is the other router's address on the sync link; empty: the multicast
	// group 225.0.0.50 on the interface.
	Peer string `json:"peer,omitempty"`
	// Group is the VRRP sync group whose mastership commits the cache; empty:
	// any VRRP group.
	Group          string   `json:"group,omitempty"`
	Key            string   `json:"key"`
	Port           int      `json:"port,omitempty"`            // default 3780
	ResyncInterval int      `json:"resync_interval,omitempty"` // seconds between bulk transfers, default 300
	PurgeTimeout   int      `json:"purge_timeout,omitempty"`   // seconds left to a backup's own entries, default 60
	MarkMask       *uint32  `json:"mark_mask,omitempty"`       // mark bits copied, default all
	Ignore         []string `json:"ignore,omitempty"`          // prefixes whose connections are not synchronised
}

const (
	ctsDefaultPort   = 3780
	ctsDefaultResync = 300
	ctsDefaultPurge  = 60
	ctsMulticast     = "225.0.0.50"
)

func (c *CTSyncConfig) port() int {
	if c.Port == 0 {
		return ctsDefaultPort
	}
	return c.Port
}

func (c *CTSyncConfig) markMask() uint32 {
	if c.MarkMask == nil {
		return 0xffffffff
	}
	return *c.MarkMask
}

// validateCTSync checks the redundancy block.
func validateCTSync(c *Config) error {
	h := c.Redundancy
	if h == nil {
		return nil
	}
	if h.ConntrackSync == nil && len(h.VRRPDelays) == 0 && h.ConfigSync == nil {
		c.Redundancy = nil
		return nil
	}
	seen := map[string]bool{}
	for _, d := range h.VRRPDelays {
		if !c.hasInterface(d.Interface) {
			return fmt.Errorf("vrrp delay: interface %s is not configured", d.Interface)
		}
		if seen[d.Interface] {
			return fmt.Errorf("vrrp delay: interface %s given twice", d.Interface)
		}
		seen[d.Interface] = true
		if d.Minimum < 0 || d.Minimum > 3600 || d.Reload < 0 || d.Reload > 3600 {
			return fmt.Errorf("vrrp delay on %s: delays are 0-3600 seconds", d.Interface)
		}
	}
	s := h.ConntrackSync
	if s == nil {
		return nil
	}
	if s.Interface == "" {
		return fmt.Errorf("conntrack sync: needs \"conntrack sync interface NAME\"")
	}
	if !c.hasInterface(s.Interface) {
		return fmt.Errorf("conntrack sync: interface %s is not configured", s.Interface)
	}
	if len(s.Key) < 8 || len(s.Key) > 128 || strings.ContainsAny(s.Key, " \t") {
		return fmt.Errorf("conntrack sync: needs \"conntrack sync key WORD\", 8-128 characters without spaces: the messages are authenticated with it")
	}
	if s.Peer != "" {
		a, err := netip.ParseAddr(s.Peer)
		if err != nil || a.IsMulticast() || a.IsUnspecified() || a.Zone() != "" {
			return fmt.Errorf("conntrack sync: bad peer address %q", s.Peer)
		}
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Errorf("conntrack sync: bad port %d", s.Port)
	}
	if s.ResyncInterval != 0 && (s.ResyncInterval < 10 || s.ResyncInterval > 86400) {
		return fmt.Errorf("conntrack sync: resync-interval is 10-86400 seconds")
	}
	if s.PurgeTimeout != 0 && (s.PurgeTimeout < 1 || s.PurgeTimeout > 86400) {
		return fmt.Errorf("conntrack sync: purge-timeout is 1-86400 seconds")
	}
	for _, p := range s.Ignore {
		if _, err := netip.ParsePrefix(p); err != nil {
			return fmt.Errorf("conntrack sync: bad ignore prefix %q", p)
		}
	}
	if len(c.VRRP) == 0 {
		return fmt.Errorf("conntrack sync: needs VRRP groups: their mastership decides when the synchronised connections are used")
	}
	if s.Group != "" && !slices.ContainsFunc(c.VRRP, func(g VRRPGroup) bool { return g.SyncGroup == s.Group }) {
		return fmt.Errorf("conntrack sync: no VRRP group has sync-group %s", s.Group)
	}
	return nil
}

// hasInterface tells whether an interface has an "interface NAME" block.
func (c *Config) hasInterface(name string) bool {
	for _, ic := range c.Interfaces {
		if ic.Name == name {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- engine

var errCTSExists = errors.New("conntrack entry exists")

// ctsBackend is the kernel's conntrack table.
type ctsBackend interface {
	dump() ([]ctsEntry, error)
	// create adds an entry; errCTSExists if the kernel has one with its tuple.
	create(e *ctsEntry, markMask, minTimeout uint32) error
	// update changes an existing entry's timeout, TCP state and mark bits.
	update(e *ctsEntry, markMask, timeout uint32) error
}

// CTSyncStats are the engine's counters.
type CTSyncStats struct {
	TxMessages     uint64 `json:"tx_messages"`
	RxMessages     uint64 `json:"rx_messages"`
	TxUpdates      uint64 `json:"tx_updates"`
	TxDestroys     uint64 `json:"tx_destroys"`
	RxUpdates      uint64 `json:"rx_updates"`
	RxDestroys     uint64 `json:"rx_destroys"`
	TxErrors       uint64 `json:"tx_errors"`
	RxAuthFailures uint64 `json:"rx_auth_failures"`
	RxErrors       uint64 `json:"rx_errors"`
	RxStale        uint64 `json:"rx_stale"`      // outside the clock window
	RxDuplicates   uint64 `json:"rx_duplicates"` // old sequence numbers: repeated or replayed
	LostMessages   uint64 `json:"lost_messages"` // gaps in the peer's sequence numbers
	BulkRequests   uint64 `json:"bulk_requests_sent"`
	BulkAsked      uint64 `json:"bulk_requests_received"`
	BulksSent      uint64 `json:"bulks_sent"`
	BulksReceived  uint64 `json:"bulks_received"`
	EventOverflows uint64 `json:"event_overflows"`
	PeerRestarts   uint64 `json:"peer_restarts"`
	SplitBrains    uint64 `json:"split_brains"`
	Commits        uint64 `json:"commits"`
	Ignored        uint64 `json:"ignored"` // local events not synchronised (filters)
}

// CTSyncCommit is the result of writing the cache into the kernel.
type CTSyncCommit struct {
	At         time.Time `json:"at"`
	Entries    int       `json:"entries"`
	Created    int       `json:"created"`
	Updated    int       `json:"updated"` // the kernel had them already
	Failed     int       `json:"failed"`
	DurationMS int64     `json:"duration_ms"`
	Error      string    `json:"error,omitempty"`
}

// CTSyncStatus is "show conntrack sync" and /api/conntrack/sync.
type CTSyncStatus struct {
	Interface     string        `json:"interface"`
	VRF           string        `json:"vrf,omitempty"`
	Transport     string        `json:"transport"` // "unicast PEER" or "multicast GROUP"
	Port          int           `json:"port"`
	Group         string        `json:"group,omitempty"`
	Error         string        `json:"error,omitempty"` // why the engine is not running
	Node          string        `json:"node"`
	Master        bool          `json:"master"`
	Peer          string        `json:"peer_state"` // up, down, unknown
	PeerNode      string        `json:"peer_node,omitempty"`
	PeerAddress   string        `json:"peer_address,omitempty"`
	PeerMaster    bool          `json:"peer_master"`
	PeerLastHeard time.Time     `json:"peer_last_heard,omitempty"`
	Synced        bool          `json:"synced"` // a whole bulk arrived since the peer appeared
	CacheEntries  int           `json:"cache_entries"`
	SplitBrain    bool          `json:"split_brain"`
	ResyncSec     int           `json:"resync_interval"`
	LastBulkRx    time.Time     `json:"last_bulk_received,omitempty"`
	LastBulkTx    time.Time     `json:"last_bulk_sent,omitempty"`
	Stats         CTSyncStats   `json:"statistics"`
	LastCommit    *CTSyncCommit `json:"last_commit,omitempty"`
}

type ctsCached struct {
	e     ctsEntry
	epoch uint64
	at    time.Time
}

// ctsSettings are the engine's parameters.
type ctsSettings struct {
	key      []byte
	group    string
	resync   time.Duration // 0: never
	purge    uint32
	markMask uint32
	ignore   []netip.Prefix
	port     uint16
	hello    time.Duration
	maxSkew  time.Duration
	minTO    uint32 // the least timeout a committed entry gets
}

func newCTSSettings(c *CTSyncConfig) ctsSettings {
	s := ctsSettings{key: []byte(c.Key), group: c.Group, markMask: c.markMask(), port: uint16(c.port()),
		hello: time.Second, maxSkew: 5 * time.Minute, minTO: 10,
		resync: ctsDefaultResync * time.Second, purge: ctsDefaultPurge}
	if c.ResyncInterval != 0 {
		s.resync = time.Duration(c.ResyncInterval) * time.Second
	}
	if c.PurgeTimeout != 0 {
		s.purge = uint32(c.PurgeTimeout)
	}
	for _, p := range c.Ignore {
		if x, err := netip.ParsePrefix(p); err == nil {
			s.ignore = append(s.ignore, x.Masked())
		}
	}
	return s
}

// ctSync is one router's engine.
type ctSync struct {
	be     ctsBackend
	send   func([]byte) error
	master func() bool                // is our sync group master here
	local  func(a netip.Addr) bool    // is a an address of this router (nil: none)
	now    func() time.Time           //
	pace   func(n int)                // between the messages of a bulk
	logf   func(msg string, a ...any) // warnings

	mu        sync.Mutex
	cfg       ctsSettings
	node      uint32
	txSeq     uint32
	txGen     uint32
	batch     []ctsEntry
	batchTyp  uint8
	batchLen  int
	batchBulk bool

	peerNode   uint32
	peerAddr   string
	peerSeq    uint32
	peerHeard  time.Time
	peerMaster bool
	peerUp     bool
	synced     bool

	cache      map[ctsKey]*ctsCached
	epoch      uint64
	bulkArg    uint32 // generation of the bulk being received; 0: none
	bulkEpoch  uint64
	bulkAsked  time.Time
	lastResync time.Time
	lastBulkRx time.Time
	lastBulkTx time.Time
	splitBrain bool
	splitSince time.Time // both masters since (a takeover overlaps for a moment)
	committed  bool
	lastCommit *CTSyncCommit
	stats      CTSyncStats

	bulkBusy atomic.Bool
	bulkWG   sync.WaitGroup
	closed   atomic.Bool
}

func newCTSync(cfg ctsSettings, be ctsBackend, send func([]byte) error, master func() bool) *ctSync {
	var b [4]byte
	_, _ = rand.Read(b[:])
	node := binary.BigEndian.Uint32(b[:]) | 1 // never 0: 0 is "no peer yet"
	s := &ctSync{be: be, send: send, master: master, cfg: cfg, node: node, now: time.Now,
		pace: func(n int) {
			if n%32 == 31 {
				time.Sleep(time.Millisecond)
			}
		},
		logf:  func(msg string, a ...any) { slog.Warn(msg, a...) },
		cache: map[ctsKey]*ctsCached{}}
	s.lastResync = s.now()
	return s
}

// reconfigure takes new settings that need no restart.
func (s *ctSync) reconfigure(cfg ctsSettings) {
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// close stops the background bulk transfers and drops the cache.
func (s *ctSync) close() {
	s.closed.Store(true)
	s.bulkWG.Wait()
	s.mu.Lock()
	s.cache = map[ctsKey]*ctsCached{}
	s.mu.Unlock()
}

// want tells whether a local connection is synchronised: not the sync traffic
// itself, not the router's own connections (one it opened, or one to one of its
// addresses that is not translated to a host behind it), and not an ignored
// prefix.
func (s *ctSync) want(e *ctsEntry) bool {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	return s.wantWith(e, &cfg)
}

func (s *ctSync) wantWith(e *ctsEntry, cfg *ctsSettings) bool {
	if e.Proto == 17 && (e.Orig.DPort == cfg.port || e.Orig.SPort == cfg.port) {
		return false
	}
	if e.Orig.Src.IsLoopback() || e.Orig.Dst.IsLoopback() || e.Orig.Dst.IsMulticast() || e.Orig.Src.IsLinkLocalUnicast() {
		return false
	}
	if s.local != nil && (s.local(e.Orig.Src) || s.local(e.Orig.Dst) && e.Status&ipsDstNAT == 0) {
		return false
	}
	for _, p := range cfg.ignore {
		if p.Contains(e.Orig.Src) || p.Contains(e.Orig.Dst) || p.Contains(e.Reply.Src) || p.Contains(e.Reply.Dst) {
			return false
		}
	}
	return true
}

// event takes one kernel conntrack event.
func (s *ctSync) event(e ctsEntry, destroy bool) {
	if !s.want(&e) {
		s.mu.Lock()
		s.stats.Ignored++
		s.mu.Unlock()
		return
	}
	typ := uint8(ctsUpdate)
	if destroy {
		typ = ctsDestroy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queueLocked(typ, false, e)
}

func (s *ctSync) queueLocked(typ uint8, bulk bool, e ctsEntry) {
	n := ctsEntryLen(&e)
	if len(s.batch) > 0 && (s.batchTyp != typ || s.batchBulk != bulk || ctsHdrLen+2+s.batchLen+n > ctsMaxMsg) {
		s.flushLocked()
	}
	s.batchTyp, s.batchBulk = typ, bulk
	s.batch = append(s.batch, e)
	s.batchLen += n
	if typ == ctsUpdate {
		s.stats.TxUpdates++
	} else {
		s.stats.TxDestroys++
	}
}

// flush sends what is queued; the event reader calls it after each read.
func (s *ctSync) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushLocked()
}

func (s *ctSync) flushLocked() {
	if len(s.batch) == 0 {
		return
	}
	var fl uint8
	if s.batchBulk {
		fl = ctsFlagBulk
	}
	s.emitLocked(s.batchTyp, fl, 0, s.batch)
	s.batch, s.batchLen = s.batch[:0], 0
}

// emitLocked sends one message. Data messages take the next sequence number;
// hellos and bulk requests carry the last one.
func (s *ctSync) emitLocked(typ, flags uint8, arg uint32, es []ctsEntry) {
	if typ != ctsHello && typ != ctsBulkReq {
		s.txSeq++
	}
	if s.master != nil && s.master() {
		flags |= ctsFlagMaster
	}
	h := ctsHeader{Type: typ, Flags: flags, Node: s.node, Seq: s.txSeq, Arg: arg, Time: uint32(s.now().Unix())}
	s.stats.TxMessages++
	if err := s.send(encodeCTS(h, es, s.cfg.key)); err != nil {
		s.stats.TxErrors++
	}
}

// input handles one datagram from the sync socket.
func (s *ctSync) input(b []byte, from string) {
	s.mu.Lock()
	key := s.cfg.key
	s.mu.Unlock()
	h, es, err := decodeCTS(b, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case errors.Is(err, errCTSAuth):
		s.stats.RxAuthFailures++
		return
	case err != nil:
		s.stats.RxErrors++
		return
	case h.Node == s.node:
		return // our own multicast
	}
	now := s.now()
	if d := now.Sub(time.Unix(int64(h.Time), 0)); d > s.cfg.maxSkew || d < -s.cfg.maxSkew {
		s.stats.RxStale++
		return
	}
	s.stats.RxMessages++
	data := h.Type != ctsHello && h.Type != ctsBulkReq
	needBulk := false
	if h.Node != s.peerNode {
		if s.peerNode != 0 {
			s.stats.PeerRestarts++
			slog.Info("conntrack sync: peer restarted", "from", from)
		} else {
			slog.Info("conntrack sync: peer up", "from", from)
		}
		s.peerNode, s.peerSeq, s.synced, s.bulkArg = h.Node, h.Seq, false, 0
		if data {
			s.peerSeq--
		}
		needBulk = h.Type != ctsBulkBegin
	}
	switch {
	case data && h.Seq == s.peerSeq+1:
		s.peerSeq = h.Seq
	case data && int32(h.Seq-s.peerSeq) <= 0:
		s.stats.RxDuplicates++
		return
	case data:
		s.stats.LostMessages += uint64(h.Seq - s.peerSeq - 1)
		s.peerSeq, s.bulkArg, needBulk = h.Seq, 0, true
	case int32(h.Seq-s.peerSeq) > 0:
		// a hello or request names a data message we never got
		s.stats.LostMessages += uint64(h.Seq - s.peerSeq)
		s.peerSeq, s.bulkArg, needBulk = h.Seq, 0, true
	}
	if !s.peerUp {
		s.peerUp = true
	}
	s.peerAddr, s.peerHeard, s.peerMaster = from, now, h.Flags&ctsFlagMaster != 0
	switch h.Type {
	case ctsUpdate:
		for _, e := range es {
			s.cache[e.key()] = &ctsCached{e: e, epoch: s.epoch, at: now}
		}
		s.stats.RxUpdates += uint64(len(es))
	case ctsDestroy:
		for _, e := range es {
			delete(s.cache, e.key())
		}
		s.stats.RxDestroys += uint64(len(es))
	case ctsBulkReq:
		s.stats.BulkAsked++
		s.startBulkLocked()
	case ctsBulkBegin:
		s.epoch++
		s.bulkArg, s.bulkEpoch = h.Arg, s.epoch
	case ctsBulkEnd:
		if s.bulkArg != 0 && h.Arg == s.bulkArg {
			for k, c := range s.cache {
				if c.epoch < s.bulkEpoch {
					delete(s.cache, k)
				}
			}
			s.bulkArg, s.synced, s.bulkAsked, s.lastBulkRx = 0, true, time.Time{}, now
			s.stats.BulksReceived++
		}
	}
	s.checkSplitLocked()
	if needBulk {
		s.requestBulkLocked(now)
	}
}

func (s *ctSync) requestBulkLocked(now time.Time) {
	if !s.bulkAsked.IsZero() && now.Sub(s.bulkAsked) < 2*time.Second {
		return
	}
	s.bulkAsked = now
	s.stats.BulkRequests++
	s.flushLocked()
	s.emitLocked(ctsBulkReq, 0, 0, nil)
}

// tick runs once per hello interval: hello, peer liveness, outstanding bulk
// requests, the periodic bulk and split-brain detection.
func (s *ctSync) tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.flushLocked()
	s.emitLocked(ctsHello, 0, 0, nil)
	if s.peerUp && now.Sub(s.peerHeard) > 3*s.cfg.hello {
		s.peerUp, s.peerMaster, s.bulkArg = false, false, 0
		slog.Warn("conntrack sync: peer down", "last_heard", s.peerHeard.Format(time.RFC3339))
	}
	if s.peerUp && !s.bulkAsked.IsZero() && now.Sub(s.bulkAsked) > 5*time.Second {
		s.bulkAsked = time.Time{}
		s.requestBulkLocked(now)
	}
	if s.cfg.resync > 0 && now.Sub(s.lastResync) >= s.cfg.resync {
		s.startBulkLocked()
	}
	s.checkSplitLocked()
}

// checkSplitLocked notices both routers claiming mastership over the sync link
// for two hello intervals: a takeover makes them overlap for a moment.
func (s *ctSync) checkSplitLocked() {
	both := s.peerUp && s.peerMaster && s.master != nil && s.master()
	switch {
	case !both:
		if s.splitBrain {
			slog.Info("conntrack sync: split brain over", "peer", s.peerAddr)
		}
		s.splitBrain, s.splitSince = false, time.Time{}
	case s.splitSince.IsZero():
		s.splitSince = s.now()
	case !s.splitBrain && s.now().Sub(s.splitSince) >= 2*s.cfg.hello:
		s.splitBrain = true
		s.stats.SplitBrains++
		s.logf("conntrack sync: split brain: the peer is VRRP master too", "peer", s.peerAddr)
	}
}

// overflow is called when the kernel dropped events: the peer gets the whole table.
func (s *ctSync) overflow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.EventOverflows++
	s.startBulkLocked()
}

// startBulkLocked sends the whole table in the background, one transfer at a time.
func (s *ctSync) startBulkLocked() {
	s.lastResync = s.now()
	if s.closed.Load() || !s.bulkBusy.CompareAndSwap(false, true) {
		return
	}
	s.bulkWG.Add(1)
	go func() {
		defer s.bulkWG.Done()
		defer s.bulkBusy.Store(false)
		s.sendBulk()
	}()
}

func (s *ctSync) sendBulk() {
	es, err := s.be.dump()
	if err != nil {
		s.logf("conntrack sync: cannot read the conntrack table", "err", err)
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.txGen++
	if s.txGen == 0 {
		s.txGen = 1
	}
	gen := s.txGen
	s.flushLocked()
	s.emitLocked(ctsBulkBegin, 0, gen, nil)
	s.mu.Unlock()
	n := 0
	for i := range es {
		if s.closed.Load() {
			return
		}
		if !s.wantWith(&es[i], &cfg) {
			continue
		}
		s.mu.Lock()
		before := s.txSeq
		s.queueLocked(ctsUpdate, true, es[i])
		sent := s.txSeq != before
		s.mu.Unlock()
		if sent {
			s.pace(n)
			n++
		}
	}
	s.mu.Lock()
	s.flushLocked()
	s.emitLocked(ctsBulkEnd, 0, gen, nil)
	s.stats.BulksSent++
	s.lastBulkTx = s.now()
	s.mu.Unlock()
}

// transition is called by VRRP, synchronously, when a group becomes master
// (before it takes its addresses) or stops being master. group is the VRRP
// group's sync group.
func (s *ctSync) transition(group string, master bool) {
	s.mu.Lock()
	if s.cfg.group != "" && group != s.cfg.group {
		s.mu.Unlock()
		return
	}
	if master {
		if s.committed {
			s.mu.Unlock()
			return
		}
		s.committed = true
		s.mu.Unlock()
		s.commit()
		return
	}
	if !s.committed || s.master != nil && s.master() {
		s.mu.Unlock()
		return
	}
	s.committed = false
	purge := s.cfg.purge
	s.mu.Unlock()
	// a backup's own connections expire unless traffic still refreshes them: so
	// that a later takeover does not meet stale window state
	s.bulkWG.Add(1)
	go func() {
		defer s.bulkWG.Done()
		s.purge(purge)
	}()
}

// commit writes the cache into the kernel.
func (s *ctSync) commit() CTSyncCommit {
	s.mu.Lock()
	es := make([]ctsEntry, 0, len(s.cache))
	for _, c := range s.cache {
		es = append(es, c.e)
	}
	mask, minTO := s.cfg.markMask, s.cfg.minTO
	s.mu.Unlock()
	start := s.now()
	res := CTSyncCommit{At: start, Entries: len(es)}
	var errs []string
	for i := range es {
		e := &es[i]
		err := s.be.create(e, mask, minTO)
		if errors.Is(err, errCTSExists) {
			err = s.be.update(e, mask, max(e.Timeout, minTO))
			if err == nil {
				res.Updated++
				continue
			}
		}
		if err != nil {
			res.Failed++
			if len(errs) < 3 {
				errs = append(errs, fmt.Sprintf("%s %s: %v", ctProtoName(int(e.Proto)), e.ctTuple(e.Orig), err))
			}
			continue
		}
		res.Created++
	}
	res.DurationMS = s.now().Sub(start).Milliseconds()
	res.Error = strings.Join(errs, "; ")
	slog.Info("conntrack sync: committed the peer's connections", "entries", res.Entries, "created", res.Created,
		"updated", res.Updated, "failed", res.Failed, "ms", res.DurationMS)
	if res.Failed > 0 {
		s.logf("conntrack sync: some connections could not be committed", "failed", res.Failed, "err", res.Error)
	}
	s.mu.Lock()
	s.stats.Commits++
	s.lastCommit = &res
	s.mu.Unlock()
	return res
}

// purge shortens the timeouts of the kernel's synchronised connections.
func (s *ctSync) purge(timeout uint32) {
	es, err := s.be.dump()
	if err != nil {
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	n := 0
	for i := range es {
		e := &es[i]
		if s.closed.Load() {
			return
		}
		if e.Timeout <= timeout || !s.wantWith(e, &cfg) {
			continue
		}
		if s.be.update(e, 0, timeout) == nil {
			n++
		}
	}
	if n > 0 {
		slog.Info("conntrack sync: backup: shortened the timeouts of this router's connections", "entries", n, "seconds", timeout)
	}
}

// clear drops the cache and asks the peer for its table; stats resets the counters only.
func (s *ctSync) clear(stats bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stats {
		s.stats = CTSyncStats{}
		return
	}
	s.cache = map[ctsKey]*ctsCached{}
	s.synced = false
	s.bulkAsked = time.Time{}
	s.requestBulkLocked(s.now())
}

func (s *ctSync) status() CTSyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := CTSyncStatus{Node: fmt.Sprintf("%08x", s.node), Peer: "unknown", Synced: s.synced, CacheEntries: len(s.cache),
		SplitBrain: s.splitBrain, Stats: s.stats, ResyncSec: int(s.cfg.resync / time.Second), Group: s.cfg.group,
		LastBulkRx: s.lastBulkRx, LastBulkTx: s.lastBulkTx, Port: int(s.cfg.port)}
	st.Master = s.master != nil && s.master()
	if s.peerNode != 0 {
		st.Peer, st.PeerNode, st.PeerAddress, st.PeerMaster, st.PeerLastHeard = "down", fmt.Sprintf("%08x", s.peerNode), s.peerAddr, s.peerMaster, s.peerHeard
		if s.peerUp {
			st.Peer = "up"
		}
	}
	if s.lastCommit != nil {
		c := *s.lastCommit
		st.LastCommit = &c
	}
	return st
}

// cacheEntries lists the external cache for "show conntrack sync cache".
func (s *ctSync) cacheEntries() []CTEntry {
	s.mu.Lock()
	out := make([]CTEntry, 0, len(s.cache))
	for _, c := range s.cache {
		out = append(out, c.e.ctEntry())
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b CTEntry) int {
		if c := a.Original.Src.Compare(b.Original.Src); c != 0 {
			return c
		}
		if c := a.Original.Dst.Compare(b.Original.Dst); c != 0 {
			return c
		}
		if a.Original.SPort != b.Original.SPort {
			return int(a.Original.SPort) - int(b.Original.SPort)
		}
		return strings.Compare(a.Proto+strconv.Itoa(int(a.Original.DPort)), b.Proto+strconv.Itoa(int(b.Original.DPort)))
	})
	return out
}

// run ticks until ctx ends.
func (s *ctSync) run(ctx context.Context) error {
	t := time.NewTicker(s.cfg.hello)
	defer t.Stop()
	s.mu.Lock()
	s.requestBulkLocked(s.now())
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			s.tick()
		}
	}
}
