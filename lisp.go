package main

// The LISP control plane (RFC 9301): what an ITR, an ETR and their proxies do. The map
// server and map resolver are in lisp_ms.go, the sockets in lisp_run.go, the packets in
// lisp_dp.go.
//
// The engine has one lock and does nothing outside: messages to send, packets that
// waited for a mapping and the word that the map cache changed collect while the lock is
// held and go out after it (flush). The tests join several engines without a network.
//
// What arrives can come from anybody. A mapping is only taken from an answer that
// carries the 64 random bits of a request of ours, and only for the prefix around the
// address asked about; registrations need the site's key. LISP-SEC (RFC 9303), which
// would also prove who answered, is not implemented: docs/lisp.md says what that means.

import (
	"bytes"
	"cmp"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	lispMaxPending   = 1024 // addresses being asked about
	lispMaxWaiting   = 256  // packets waiting for an answer, one for each address
	lispRequestRate  = 200  // new questions a second that traffic can cause
	lispTries        = 10   // then nothing is asked for lispGiveUp
	lispGiveUp       = 30 * time.Second
	lispReplyRate    = 1000 // answers a second, to everybody together
	lispMaxRecords   = 16   // of one answer
	lispRegisterSize = 1200 // octets of records in a Map-Register
	lispProbeEvery   = 60 * time.Second
	lispProbeRetry   = 5 * time.Second
	lispProbeFails   = 3
	lispActive       = time.Minute // traffic within it means an entry or a peer is in use
	lispSMRGap       = 3 * time.Second
	lispSMRRounds    = 3
	lispMaxPeers     = 4096 // routers that sent us packets
	lispMaxTTL       = 7 * 24 * time.Hour
)

type lispSend struct {
	Local netip.Addr // invalid: the kernel chooses
	To    netip.AddrPort
	Data  []byte
}

// lispEnv is what the engine needs from outside.
type lispEnv struct {
	send    func([]lispSend)
	changed func()                            // the map cache or a locator changed
	release func(k lispKey, packets [][]byte) // packets whose address now has an answer
	source  func(to netip.Addr) netip.Addr    // our address toward a locator, when no other is known
}

type lispStats struct {
	RequestsIn    uint64 `json:"map_requests_in"`
	RequestsOut   uint64 `json:"map_requests_out"`
	EncapIn       uint64 `json:"encapsulated_map_requests_in"`
	RepliesIn     uint64 `json:"map_replies_in"`
	RepliesOut    uint64 `json:"map_replies_out"`
	RegistersIn   uint64 `json:"map_registers_in"`
	RegistersOut  uint64 `json:"map_registers_out"`
	NotifiesIn    uint64 `json:"map_notifies_in"`
	NotifiesOut   uint64 `json:"map_notifies_out"`
	SMRIn         uint64 `json:"smr_in"`
	SMROut        uint64 `json:"smr_out"`
	ProbesIn      uint64 `json:"probes_in"`
	ProbesOut     uint64 `json:"probes_out"`
	Forwarded     uint64 `json:"map_requests_forwarded"`
	Malformed     uint64 `json:"malformed"`
	UnknownNonce  uint64 `json:"replies_without_request"`
	AuthFailures  uint64 `json:"authentication_failures"`
	Replays       uint64 `json:"replayed_registers"`
	Refused       uint64 `json:"refused_registrations"`
	RateLimited   uint64 `json:"rate_limited"`
	CacheFull     uint64 `json:"map_cache_full"`
	NotOurs       uint64 `json:"requests_for_other_eids"`
	NoAnswer      uint64 `json:"requests_without_answer"`
	BadReplies    uint64 `json:"unusable_replies"`
	PacketsQueued uint64 `json:"packets_queued"`
}

// lispEntry is an entry of the map cache.
type lispEntry struct {
	EID       lispEID
	Act       uint8 // without locators
	Locs      []lispLocator
	Static    bool
	Implied   bool // the 0/0 map-request entry every ITR has
	Created   time.Time
	Expires   time.Time // zero: never
	TTL       time.Duration
	Used      time.Time
	refreshed time.Time
	solicited time.Time
}

// lispPath is what is known about a remote locator.
type lispPath struct {
	Up    bool
	Since time.Time
	RTT   time.Duration
	nonce uint64
	sent  time.Time
	next  time.Time
	fails int
	eid   lispEID
}

// lispPend is a question that waits for its answer.
type lispPend struct {
	key     lispKey
	eid     lispEID // a host
	nonce   uint64
	tries   int
	max     int
	next    time.Time
	started time.Time
	sent    time.Time
	dead    bool // nobody answered: ask nothing until next
	refresh bool // the entry in the cache stays until the answer is there
	smr     bool
	via     netip.Addr // lig: this resolver
	packet  []byte
	done    chan lispLig
}

type lispLig struct {
	Record lispRecord
	From   netip.Addr
	RTT    time.Duration
	Err    error
}

type lispMapping struct {
	Prefix netip.Prefix
	Set    string
	Locs   []lispLocator
}

type lispPeer struct {
	seen time.Time
	eid  lispEID // a source behind it
}

type lispSMRJob struct {
	to     netip.Addr
	key    lispKey
	source lispEID // our prefix that changed
	record lispEID // theirs
	rounds int
}

// lispReg is the registration of an instance with a map server.
type lispReg struct {
	srv         LISPMapServer
	addr        netip.Addr
	full        bool // the whole digest is sent
	acked       time.Time
	sent        time.Time
	next        time.Time
	quick       time.Time // register more often until then
	wait        time.Duration
	outstanding map[uint64]bool
	lastErr     string
}

type lispInst struct {
	plan     *lispInstPlan
	mappings []lispMapping
	db       lispTable[int]
	rloc     [2]netip.Addr // our locators by family, for requests and packets
	regs     map[netip.Addr]*lispReg
}

type lispEngine struct {
	env  lispEnv
	now  func() time.Time
	rand func() uint64

	mu      sync.Mutex
	plan    *lispPlan
	ifaddrs map[string][]lispIfAddr
	own     map[netip.Addr]bool // our addresses; false: the interface is down
	xtrID   [16]byte
	nonce   uint64
	insts   map[lispKey]*lispInst
	cache   lispTable[*lispEntry]
	counts  map[lispKey]int // entries of the cache that were learned
	paths   map[netip.Addr]*lispPath
	probes  map[uint64]netip.Addr
	pend    map[uint64]*lispPend
	asked   map[lispEID]*lispPend
	waiting int
	peers   map[netip.Addr]lispPeer
	smr     []lispSMRJob
	smrAt   map[netip.Addr]time.Time
	ask     tokenBucket
	answers tokenBucket
	limit   *pmLimiter
	stats   lispStats
	ms      lispMS

	queue   []lispSend
	dirty   bool
	snap    *lispSnapshot // what forwarding returned, until something changes
	ready   map[lispKey][][]byte
	started time.Time
}

func lispRandom() uint64 {
	var b [8]byte
	crand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

func newLISPEngine(env lispEnv) *lispEngine {
	e := &lispEngine{env: env, now: time.Now, rand: lispRandom, insts: map[lispKey]*lispInst{}, counts: map[lispKey]int{},
		paths: map[netip.Addr]*lispPath{}, probes: map[uint64]netip.Addr{}, pend: map[uint64]*lispPend{}, asked: map[lispEID]*lispPend{},
		peers: map[netip.Addr]lispPeer{}, smrAt: map[netip.Addr]time.Time{}, ask: tokenBucket{rate: lispRequestRate},
		answers: tokenBucket{rate: lispReplyRate}, limit: &pmLimiter{}, own: map[netip.Addr]bool{}, ready: map[lispKey][][]byte{}}
	crand.Read(e.xtrID[:])
	e.ms.init()
	return e
}

// flush ends every method that took the lock.
func (e *lispEngine) flush() {
	q, dirty := e.queue, e.dirty
	if dirty {
		e.snap = nil
	}
	e.queue, e.dirty = nil, false
	var ready map[lispKey][][]byte // an empty one stays with the lock's next owner
	if len(e.ready) > 0 {
		ready, e.ready = e.ready, map[lispKey][][]byte{}
	}
	e.mu.Unlock()
	if len(q) > 0 && e.env.send != nil {
		e.env.send(q)
	}
	if dirty && e.env.changed != nil {
		e.env.changed()
	}
	if e.env.release != nil {
		for k, p := range ready {
			e.env.release(k, p)
		}
	}
}

func (e *lispEngine) emit(local, to netip.Addr, port uint16, b []byte) {
	e.queue = append(e.queue, lispSend{local, netip.AddrPortFrom(to, port), b})
}

// ---------------------------------------------------------------- configuration

// configure takes a plan; nil stops everything. Mappings that are not ours any more are
// withdrawn from the map servers, and routers that send to us hear of every change.
func (e *lispEngine) configure(p *lispPlan) {
	e.mu.Lock()
	defer e.flush()
	now := e.now()
	if e.started.IsZero() {
		e.started = now
		// increases over restarts, as map servers may ask; two routers started in the same
		// second do not use the same numbers
		e.nonce = uint64(now.Unix())<<24 | e.rand()&(1<<22-1)
	}
	e.plan = p
	old := e.insts
	e.insts = map[lispKey]*lispInst{}
	if p != nil {
		for k, ip := range p.Insts {
			in := &lispInst{plan: ip, regs: map[netip.Addr]*lispReg{}}
			e.insts[k] = in
			e.resolveLocators(in)
			o := old[k]
			if ip.S.ETR {
				for _, s := range ip.S.Servers {
					a, err := netip.ParseAddr(s.Address)
					if err != nil || s.Key == "" {
						continue
					}
					if o != nil {
						if r := o.regs[a]; r != nil && r.srv == s {
							in.regs[a] = r
							continue
						}
					}
					in.regs[a] = &lispReg{srv: s, addr: a, full: true, next: now, quick: now.Add(5 * time.Minute), wait: time.Second, outstanding: map[uint64]bool{}}
				}
			}
			e.mappingsChanged(k, o, in, now)
		}
		e.ms.configure(p, now)
	} else {
		e.ms.configure(&lispPlan{}, now)
	}
	for k, o := range old {
		if e.insts[k] == nil {
			e.withdraw(o, o.mappings)
		}
	}
	e.staticEntries(now)
	for _, eid := range e.cache.keys() { // of instances that send no more
		if in := e.insts[lispKeyOf(eid)]; in == nil || !in.plan.itr() {
			e.drop(eid)
		}
	}
	for n, q := range e.pend {
		if in := e.insts[q.key]; in == nil || !in.plan.itr() && q.done == nil {
			e.forget(n, q)
		}
	}
	e.dirty = true
}

type lispIfAddr struct {
	Addr netip.Addr
	Up   bool
}

// setAddrs tells the addresses the interfaces in the locator table have.
func (e *lispEngine) setAddrs(m map[string][]lispIfAddr) {
	e.mu.Lock()
	defer e.flush()
	if maps.EqualFunc(e.ifaddrs, m, slices.Equal[[]lispIfAddr]) {
		return
	}
	e.ifaddrs, e.own = m, map[netip.Addr]bool{}
	for _, as := range m {
		for _, a := range as {
			e.own[a.Addr] = e.own[a.Addr] || a.Up
		}
	}
	now := e.now()
	for k, in := range e.insts {
		o := &lispInst{plan: in.plan, mappings: in.mappings, regs: in.regs, rloc: in.rloc}
		e.resolveLocators(in)
		e.mappingsChanged(k, o, in, now)
	}
	e.dirty = true
}

func (e *lispEngine) resolveLocators(in *lispInst) {
	in.mappings, in.db, in.rloc = nil, lispTable[int]{}, [2]netip.Addr{}
	best := [2]int{256, 256}
	for _, d := range in.plan.Database {
		m := lispMapping{Prefix: d.Prefix, Set: d.Set}
		for _, l := range d.Locators {
			a, _ := netip.ParseAddr(l.Address)
			if l.Interface != "" {
				for _, x := range e.ifaddrs[l.Interface] {
					if x.Addr.Is6() == l.V6 && lispUsableRLOC(x.Addr) {
						a = x.Addr
						break
					}
				}
			}
			if !a.IsValid() || slices.ContainsFunc(m.Locs, func(o lispLocator) bool { return o.Addr == a }) {
				continue
			}
			// a locator of another router of the site is said to be reachable; whoever sends
			// there finds out by probing it
			up, own := e.own[a]
			m.Locs = append(m.Locs, lispLocator{Priority: uint8(l.Priority), Weight: uint8(l.Weight), MPriority: 255, Local: own, Reach: up || !own, Addr: a})
			if f := lispFam(a.Is6()); up && l.Priority < best[f] {
				best[f], in.rloc[f] = l.Priority, a
			}
		}
		slices.SortFunc(m.Locs, func(a, b lispLocator) int { return a.Addr.Compare(b.Addr) }) // IPv4 first
		in.db.set(lispEID{in.plan.Key.IID, d.Prefix}, len(in.mappings))
		in.mappings = append(in.mappings, m)
	}
	for _, a := range in.plan.PITR {
		if f := lispFam(a.Is6()); !in.rloc[f].IsValid() {
			in.rloc[f] = a
		}
	}
}

func (e *lispEngine) isOwn(a netip.Addr) bool { _, ok := e.own[a]; return ok }

func (in *lispInst) records(only func(lispMapping) bool) (out []lispRecord) {
	ttl := uint32(cmp.Or(in.plan.S.TTL, lispDefaultTTL))
	for _, m := range in.mappings {
		if len(m.Locs) > 0 && (only == nil || only(m)) {
			out = append(out, lispRecord{TTL: ttl, Auth: true, EID: lispEID{in.plan.Key.IID, m.Prefix}, Locators: m.Locs})
		}
	}
	return out
}

func lispLocsEqual(a, b []lispLocator) bool { return slices.Equal(a, b) }

// mappingsChanged registers what changed at once, withdraws what is gone, and solicits
// new requests from those who may still go by the old mapping, or by there being none.
func (e *lispEngine) mappingsChanged(k lispKey, o, in *lispInst, now time.Time) {
	if o == nil {
		return
	}
	var changed []lispEID
	var gone []lispMapping
	for _, m := range o.mappings {
		eid := lispEID{k.IID, m.Prefix}
		i, ok := in.db.get(eid)
		if !ok || len(in.mappings[i].Locs) == 0 {
			gone = append(gone, m)
		}
		if !ok || !lispLocsEqual(m.Locs, in.mappings[i].Locs) {
			changed = append(changed, eid)
		}
	}
	e.withdraw(o, gone)
	if len(changed) > 0 || len(in.mappings) != len(o.mappings) {
		for _, r := range in.regs {
			r.next, r.wait = now, time.Second
		}
	}
	if o.plan.S.ETR {
		// who asked before a prefix was there still has the answer that nobody has it
		for _, m := range in.mappings {
			if eid := (lispEID{k.IID, m.Prefix}); len(m.Locs) > 0 {
				if _, ok := o.db.get(eid); !ok {
					changed = append(changed, eid)
				}
			}
		}
		for _, eid := range changed {
			e.solicit(k, eid, now)
		}
	}
	// servers that are not used any more
	for a, r := range o.regs {
		if in.regs[a] == nil && !r.acked.IsZero() {
			e.sendRegister(o, r, o.records(nil), true)
		}
	}
}

func (e *lispEngine) withdraw(in *lispInst, gone []lispMapping) {
	if len(gone) == 0 {
		return
	}
	t := &lispInst{plan: in.plan, mappings: gone}
	for _, r := range in.regs {
		if !r.sent.IsZero() {
			e.sendRegister(in, r, t.records(nil), true)
		}
	}
}

// stop withdraws our registrations: the feature goes, not only this process.
func (e *lispEngine) stop() { e.configure(nil) }

// staticEntries puts the operator's entries into the cache, also where a learned one that
// had taken the place of a map-request entry ended.
func (e *lispEngine) staticEntries(now time.Time) {
	want := map[lispEID]*lispEntry{}
	for k, in := range e.insts {
		if !in.plan.itr() {
			continue
		}
		for _, m := range in.plan.S.MapCache {
			p, err := lispPrefix(m.Prefix)
			if err != nil {
				continue
			}
			x := &lispEntry{EID: lispEID{k.IID, p}, Act: lispStaticActs[m.Action], Static: true, Created: now}
			for _, l := range m.Locators {
				if a, err := netip.ParseAddr(l.Address); err == nil {
					x.Locs = append(x.Locs, lispLocator{Priority: uint8(l.Priority), Weight: uint8(l.Weight), Reach: true, Addr: a})
				}
			}
			want[x.EID] = x
		}
		all := lispEID{k.IID, netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
		if k.V6 {
			all.Prefix = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		if want[all] == nil && in.plan.S.ITR {
			want[all] = &lispEntry{EID: all, Act: lispActRequest, Static: true, Implied: true, Created: now}
		}
	}
	for _, eid := range e.cache.keys() {
		if x, _ := e.cache.get(eid); x.Static && want[eid] == nil {
			e.drop(eid)
		}
	}
	for eid, x := range want {
		if o, ok := e.cache.get(eid); ok && !o.Static && x.Act == lispActRequest && len(x.Locs) == 0 {
			continue // what was learned stays until it ends
		}
		e.put(x)
	}
}

// ---------------------------------------------------------------- the map cache

func (e *lispEngine) put(x *lispEntry) {
	k := lispKeyOf(x.EID)
	if o, ok := e.cache.get(x.EID); ok {
		x.Used = o.Used
		if lispLocsEqual(o.Locs, x.Locs) && o.Act == x.Act {
			x.Created = o.Created
		}
		if !o.Static {
			e.counts[k]--
		}
	}
	if !x.Static {
		e.counts[k]++
	}
	e.cache.set(x.EID, x)
	e.dirty = true
}

func (e *lispEngine) drop(eid lispEID) {
	if x, ok := e.cache.get(eid); ok {
		if k := lispKeyOf(eid); !x.Static {
			if e.counts[k]--; e.counts[k] <= 0 {
				delete(e.counts, k)
			}
		}
		e.cache.del(eid)
		e.dirty = true
	}
}

// room makes place for a new entry: one that carries no traffic goes before a new one is
// refused, so that somebody who scans addresses cannot push out what is in use.
func (e *lispEngine) room(in *lispInst, now time.Time) bool {
	k := in.plan.Key
	if e.counts[k] < cmp.Or(in.plan.S.CacheLimit, lispDefaultCacheLimit) {
		return true
	}
	var old *lispEntry
	last := func(x *lispEntry) time.Time {
		if x.Used.After(x.Created) {
			return x.Used
		}
		return x.Created
	}
	for eid, x := range e.cache.m {
		if !x.Static && lispKeyOf(eid) == k && now.Sub(last(x)) > lispActive && (old == nil || last(x).Before(last(old))) {
			old = x
		}
	}
	if old == nil {
		e.stats.CacheFull++
		return false
	}
	e.drop(old.EID)
	return true
}

// install puts a record of an answer into the map cache.
func (e *lispEngine) install(in *lispInst, rec lispRecord, now time.Time) bool {
	if rec.TTL == 0 {
		if x, ok := e.cache.get(rec.EID); ok && !x.Static {
			e.drop(rec.EID)
		}
		return true
	}
	if x, ok := e.cache.get(rec.EID); ok && x.Static && !(x.Act == lispActRequest && len(x.Locs) == 0) {
		return true // the operator's entry stays
	} else if (!ok || x.Static) && !e.room(in, now) {
		return false
	}
	ttl := min(time.Duration(min(rec.TTL, 1<<20))*time.Minute, lispMaxTTL)
	if rec.TTL == 0xffffffff {
		ttl = lispDefaultTTL * time.Minute
	}
	x := &lispEntry{EID: rec.EID, Act: rec.Act, Created: now, Expires: now.Add(ttl), TTL: ttl, Used: now}
	for _, l := range rec.Locators {
		if l.Addr.IsValid() && !lispUsableRLOC(l.Addr) {
			l.Addr, l.Other = netip.Addr{}, "unusable address"
		}
		x.Locs = append(x.Locs, l)
	}
	if len(x.Locs) == 0 && x.Act > lispActDropAuth {
		x.Act = lispActDrop
	}
	if s, ok := e.cache.get(rec.EID); ok && s.Static { // it takes the place of a map-request entry until it expires
		e.cache.del(rec.EID)
	}
	e.put(x)
	return true
}

// used is told by the packets: an entry carries traffic.
func (e *lispEngine) used(eids []lispEID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, eid := range eids {
		if x, ok := e.cache.get(eid); ok {
			x.Used = now
		}
	}
}

// heard is told by the packets: a router sent us something from a source behind it.
func (e *lispEngine) heard(rloc netip.Addr, k lispKey, src netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.peers[rloc]; ok || len(e.peers) < lispMaxPeers {
		e.peers[rloc] = lispPeer{e.now(), lispHost(k.IID, src)}
	}
}

// ---------------------------------------------------------------- questions

// source is our locator toward an address.
func (e *lispEngine) source(in *lispInst, to netip.Addr) netip.Addr {
	if in != nil && in.rloc[lispFam(to.Is6())].IsValid() {
		return in.rloc[lispFam(to.Is6())]
	}
	if e.env.source != nil {
		return e.env.source(to)
	}
	return netip.Addr{}
}

// miss is a packet to an address without a mapping. It may wait for the answer.
func (e *lispEngine) miss(k lispKey, dst netip.Addr, packet []byte) {
	e.mu.Lock()
	defer e.flush()
	in := e.insts[k]
	if in == nil || !in.plan.itr() || dst.Is6() != k.V6 {
		return
	}
	eid := lispHost(k.IID, dst)
	_, x, ok := e.cache.covering(eid)
	if !ok {
		return
	}
	if len(x.Locs) > 0 || x.Act != lispActRequest {
		if packet != nil { // the answer came meanwhile
			e.ready[k] = append(e.ready[k], packet)
		}
		return
	}
	now := e.now()
	p := e.asked[eid]
	if p == nil {
		if len(e.asked) >= lispMaxPending || !e.ask.take(now) {
			e.stats.RateLimited++
			return
		}
		p = e.question(in, eid, now)
	}
	if packet != nil && !p.dead && (p.packet != nil || e.waiting < lispMaxWaiting) {
		if p.packet == nil {
			e.waiting++
		}
		p.packet = packet
		e.stats.PacketsQueued++
	}
}

// question starts to ask about an address.
func (e *lispEngine) question(in *lispInst, eid lispEID, now time.Time) *lispPend {
	p := &lispPend{key: in.plan.Key, eid: eid, nonce: e.rand(), max: lispTries, started: now}
	e.pend[p.nonce], e.asked[eid] = p, p
	e.sendRequest(in, p, now)
	return p
}

func (e *lispEngine) forget(nonce uint64, p *lispPend) {
	delete(e.pend, nonce)
	if e.asked[p.eid] == p {
		delete(e.asked, p.eid)
	}
	if p.packet != nil {
		p.packet = nil
		e.waiting--
	}
	if p.done != nil {
		select {
		case p.done <- lispLig{Err: errors.New("LISP was reconfigured")}:
		default:
		}
	}
}

func (e *lispEngine) sendRequest(in *lispInst, p *lispPend, now time.Time) {
	p.sent, p.next = now, now.Add(time.Second)
	p.tries++
	to := p.via
	if !to.IsValid() {
		if len(in.plan.Resolvers) == 0 {
			return
		}
		to = in.plan.Resolvers[(p.tries-1)%len(in.plan.Resolvers)]
	}
	local := e.source(in, to)
	m := &lispMapReq{Nonce: p.nonce, Proxy: !in.plan.S.ITR && len(in.plan.PITR) > 0, Invoked: p.smr, EIDs: []lispEID{p.eid}, ITRs: e.itrRLOCs(in, local)}
	if len(in.mappings) > 0 {
		m.Source = lispHost(p.key.IID, in.mappings[0].Prefix.Addr())
	}
	if len(m.ITRs) == 0 {
		return
	}
	// the inner header is from our locator to the address asked about, when they are of
	// one family
	src, dst := in.rloc[lispFam(p.eid.Prefix.Addr().Is6())], p.eid.Prefix.Addr()
	if !src.IsValid() {
		if src, dst = m.ITRs[0], to; src.Is4() != dst.Is4() {
			src = local
		}
	}
	if !src.IsValid() {
		return
	}
	b := (&lispEncap{Src: netip.AddrPortFrom(src, lispControlPort), Dst: netip.AddrPortFrom(dst, lispControlPort), Payload: m.encode()}).encode()
	e.stats.RequestsOut++
	e.emit(local, to, lispControlPort, b)
}

func (e *lispEngine) itrRLOCs(in *lispInst, local netip.Addr) (out []netip.Addr) {
	for _, a := range in.rloc {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	if len(out) == 0 && local.IsValid() {
		out = append(out, local)
	}
	return out
}

// lig asks about an address and waits for the answer, which is not put into the cache.
func (e *lispEngine) lig(ctx context.Context, k lispKey, a, resolver netip.Addr) lispLig {
	e.mu.Lock()
	in := e.insts[k]
	switch {
	case in == nil:
		e.mu.Unlock()
		return lispLig{Err: errors.New("no such instance and address family")}
	case !resolver.IsValid() && len(in.plan.Resolvers) == 0:
		e.mu.Unlock()
		return lispLig{Err: errors.New("no map resolver is configured (itr map-resolver)")}
	case len(e.pend) >= lispMaxPending+64:
		e.mu.Unlock()
		return lispLig{Err: errors.New("too many requests are waiting for an answer")}
	}
	now := e.now()
	done := make(chan lispLig, 1) // the answer may take p.done away before we wait for it
	p := &lispPend{key: k, eid: lispHost(k.IID, a), nonce: e.rand(), max: 3, started: now, via: resolver, done: done}
	e.pend[p.nonce] = p
	e.sendRequest(in, p, now)
	e.flush()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		e.mu.Lock()
		delete(e.pend, p.nonce)
		e.mu.Unlock()
		return lispLig{Err: ctx.Err()}
	}
}

// ---------------------------------------------------------------- the clock

// tick runs about once a second.
func (e *lispEngine) tick() {
	e.mu.Lock()
	defer e.flush()
	now := e.now()
	for nonce, p := range e.pend {
		if now.Before(p.next) {
			continue
		}
		in := e.insts[p.key]
		switch {
		case in == nil || p.dead:
			e.forget(nonce, p)
		case p.tries >= p.max:
			e.stats.NoAnswer++
			if p.done != nil {
				p.done <- lispLig{Err: errors.New("no answer")}
				delete(e.pend, nonce)
				continue
			}
			if p.packet != nil {
				p.packet = nil
				e.waiting--
			}
			if p.dead, p.next = true, now.Add(lispGiveUp); p.refresh {
				e.forget(nonce, p)
			}
		default:
			e.sendRequest(in, p, now)
		}
	}
	restore := false
	for eid, x := range e.cache.m {
		if x.Expires.IsZero() {
			continue
		}
		if !now.Before(x.Expires) {
			e.drop(eid)
			restore = true
			continue
		}
		// ask again before an entry in use ends, so that its traffic goes on
		if early := max(min(x.TTL/10, time.Minute), 10*time.Second); now.Sub(x.Used) < lispActive && x.Expires.Sub(now) < early && now.Sub(x.refreshed) > early {
			x.refreshed = now
			e.refresh(eid, false, now)
		}
	}
	if restore {
		e.staticEntries(now)
	}
	for a, p := range e.peers {
		if now.Sub(p.seen) > 2*lispActive {
			delete(e.peers, a)
		}
	}
	e.probeTick(now)
	e.smrTick(now)
	for _, in := range e.insts {
		for _, r := range in.regs {
			if now.Before(r.next) {
				continue
			}
			if recs := in.records(nil); len(recs) > 0 {
				if len(r.outstanding) > 0 { // the last one was not confirmed
					if r.acked.IsZero() {
						r.full = !r.full // perhaps it wants the other length of the code
					}
					r.lastErr = "no Map-Notify"
				}
				e.sendRegister(in, r, recs, false)
				r.next, r.wait = now.Add(r.wait), min(2*r.wait, time.Minute)
			} else {
				r.next = now.Add(time.Minute)
			}
		}
	}
	e.ms.tick(e, now)
}

// refresh asks about an entry again, through the mapping system.
func (e *lispEngine) refresh(eid lispEID, smr bool, now time.Time) {
	in := e.insts[lispKeyOf(eid)]
	host := lispHost(eid.IID, eid.Prefix.Addr())
	if in == nil || e.asked[host] != nil || len(e.asked) >= lispMaxPending {
		return
	}
	p := &lispPend{key: in.plan.Key, eid: host, nonce: e.rand(), max: 3, started: now, refresh: true, smr: smr}
	e.pend[p.nonce], e.asked[host] = p, p
	e.sendRequest(in, p, now)
}

// ---------------------------------------------------------------- locator probing

func (e *lispEngine) probeTick(now time.Time) {
	want := map[netip.Addr]lispEID{}
	if e.plan != nil && e.plan.Probing {
		for _, eid := range e.cache.keys() {
			x, _ := e.cache.get(eid)
			for _, l := range x.Locs {
				if _, dup := want[l.Addr]; !dup && l.Addr.IsValid() && l.Priority != 255 && !e.isOwn(l.Addr) {
					want[l.Addr] = eid
				}
			}
		}
	}
	for a, p := range e.paths {
		if _, ok := want[a]; !ok {
			delete(e.probes, p.nonce)
			delete(e.paths, a)
			e.dirty = true
		}
	}
	for a, eid := range want {
		p := e.paths[a]
		if p == nil {
			// a little apart, so that a large cache does not send all at once
			p = &lispPath{Up: true, Since: now, next: now.Add(time.Duration(e.rand()%10) * time.Second)}
			e.paths[a] = p
		}
		p.eid = eid
		if now.Before(p.next) {
			continue
		}
		in := e.insts[lispKeyOf(eid)]
		local := e.source(in, a)
		if in == nil || !local.IsValid() {
			p.next = now.Add(lispProbeEvery)
			continue
		}
		if p.nonce != 0 { // the last one was not answered
			delete(e.probes, p.nonce)
			if p.fails++; p.fails >= lispProbeFails && p.Up {
				p.Up, p.Since, p.RTT = false, now, 0
				e.dirty = true
				slog.Warn("lisp: locator does not answer probes", "rloc", a)
			}
		}
		p.nonce, p.sent = e.rand(), now
		e.probes[p.nonce] = a
		if p.next = now.Add(lispProbeRetry); p.fails >= lispProbeFails {
			p.next = now.Add(lispProbeEvery / 2)
		}
		m := &lispMapReq{Probe: true, Nonce: p.nonce, EIDs: []lispEID{eid}, ITRs: []netip.Addr{local}}
		if len(in.mappings) > 0 {
			m.Source = lispHost(eid.IID, in.mappings[0].Prefix.Addr())
		}
		e.stats.ProbesOut++
		e.emit(local, a, lispControlPort, m.encode())
	}
}

// probed takes the answer to a probe of a. An answer from somewhere else must be the site's own
// (a proxy's says nothing about the locator); from the locator itself any will do, as the
// authoritative bit is optional (RFC 9301 section 5.4) and VPP does not set it.
func (e *lispEngine) probed(a netip.Addr, m *lispReply, from netip.Addr, now time.Time) {
	p := e.paths[a]
	delete(e.probes, m.Nonce)
	if p == nil || from.Unmap() != a && slices.ContainsFunc(m.Records, func(r lispRecord) bool { return !r.Auth }) {
		e.stats.BadReplies++
		return
	}
	p.nonce, p.fails, p.RTT = 0, 0, now.Sub(p.sent)
	p.next = now.Add(lispProbeEvery - lispProbeEvery/8 + time.Duration(e.rand()%uint64(lispProbeEvery/4)))
	if !p.Up {
		p.Up, p.Since = true, now
		e.dirty = true
		slog.Info("lisp: locator answers probes again", "rloc", a)
	}
}

// ---------------------------------------------------------------- solicited requests

// solicit tells the routers that sent us packets for a prefix, or that we send to, that
// the mapping changed. It starts a moment later, when the map servers know the new one.
func (e *lispEngine) solicit(k lispKey, eid lispEID, now time.Time) {
	to := map[netip.Addr]lispEID{}
	for a, p := range e.peers {
		if now.Sub(p.seen) <= lispActive && lispKeyOf(p.eid) == k {
			to[a] = p.eid
			if at, x, ok := e.cache.covering(p.eid); ok && len(x.Locs) > 0 {
				to[a] = at
			}
		}
	}
	for at, x := range e.cache.m {
		if lispKeyOf(at) == k && now.Sub(x.Used) <= lispActive {
			for _, l := range x.Locs {
				if l.Addr.IsValid() && !e.isOwn(l.Addr) {
					to[l.Addr] = at
				}
			}
		}
	}
	for a, rec := range to {
		e.smr = slices.DeleteFunc(e.smr, func(j lispSMRJob) bool { return j.to == a && j.source == eid })
		if len(e.smr) < lispMaxPeers {
			e.smr = append(e.smr, lispSMRJob{a, k, eid, rec, lispSMRRounds})
			if at := now.Add(2*time.Second - lispSMRGap); e.smrAt[a].Before(at) {
				e.smrAt[a] = at
			}
		}
	}
}

// smrTick sends each router one request per lispSMRGap. The prefixes take turns: what was
// sent goes to the end, so that no prefix waits for all rounds of another.
func (e *lispEngine) smrTick(now time.Time) {
	var keep, sent []lispSMRJob
	for _, j := range e.smr {
		in := e.insts[j.key]
		if in == nil {
			continue
		}
		if now.Sub(e.smrAt[j.to]) < lispSMRGap {
			keep = append(keep, j)
			continue
		}
		local := e.source(in, j.to)
		if !local.IsValid() {
			continue
		}
		e.smrAt[j.to] = now
		e.stats.SMROut++
		m := &lispMapReq{SMR: true, Nonce: e.rand(), Source: lispHost(j.source.IID, j.source.Prefix.Addr()), EIDs: []lispEID{j.record}, ITRs: e.itrRLOCs(in, local)}
		e.emit(local, j.to, lispControlPort, m.encode())
		if j.rounds--; j.rounds > 0 {
			sent = append(sent, j)
		}
	}
	e.smr = append(keep, sent...)
	for a, t := range e.smrAt {
		if now.Sub(t) > time.Minute {
			delete(e.smrAt, a)
		}
	}
}

// solicited handles an SMR: the mapping of its source changed. Whoever sends it, the
// new mapping comes from the mapping system.
func (e *lispEngine) solicited(m *lispMapReq, now time.Time) {
	e.stats.SMRIn++
	try := m.EIDs
	if m.Source.Prefix.IsValid() {
		try = append([]lispEID{m.Source}, try...)
	}
	for _, eid := range try[:min(len(try), 4)] {
		if at, x, ok := e.cache.covering(eid); ok && !x.Static {
			if now.Sub(x.solicited) >= lispSMRGap {
				x.solicited = now
				e.refresh(at, true, now)
			}
			return
		}
	}
}

// ---------------------------------------------------------------- registering

func (e *lispEngine) sendRegister(in *lispInst, r *lispReg, recs []lispRecord, withdraw bool) {
	local := e.source(in, r.addr)
	if !withdraw {
		clear(r.outstanding)
		r.sent = e.now()
	}
	send := func(part []lispRecord) {
		e.nonce++
		m := &lispRegister{Type: lispMapRegister, ProxyReply: r.srv.ProxyReply, WantNotify: !withdraw, Nonce: e.nonce, Alg: lispHashes[r.srv.Hash],
			HasID: true, XTRID: e.xtrID, Records: part}
		if !withdraw {
			r.outstanding[m.Nonce] = true
		}
		e.stats.RegistersOut++
		e.emit(local, r.addr, lispControlPort, m.encode(r.srv.Key, r.full))
	}
	var part []lispRecord
	size := 0
	for _, rec := range recs {
		if withdraw {
			rec.TTL = 0
		}
		n := len(rec.append(nil))
		if len(part) > 0 && size+n > lispRegisterSize {
			send(part)
			part, size = nil, 0
		}
		part, size = append(part, rec), size+n
	}
	if len(part) > 0 {
		send(part)
	}
}

func (e *lispEngine) notified(m *lispRegister, from netip.Addr, local netip.Addr, now time.Time) {
	e.stats.NotifiesIn++
	known := false
	// several instances register with one server: first the one whose answer this is
	for _, in := range e.insts {
		for _, r := range in.regs {
			if !r.outstanding[m.Nonce] {
				continue
			}
			known = true
			if ok, _ := m.check(r.srv.Key); !ok {
				continue
			}
			if delete(r.outstanding, m.Nonce); len(r.outstanding) == 0 {
				every := time.Minute
				if now.Before(r.quick) {
					every = 20 * time.Second
				}
				r.acked, r.wait, r.next, r.lastErr = now, time.Second, r.sent.Add(every), ""
			}
			return
		}
	}
	for _, in := range e.insts {
		for a, r := range in.regs {
			if a != from {
				continue
			}
			known = true
			if ok, _ := m.check(r.srv.Key); !ok {
				continue
			}
			// not an answer: the map server repeats it until it is acknowledged
			ack := &lispRegister{Type: lispMapNotifyAck, Nonce: m.Nonce, KeyID: m.KeyID, Alg: m.Alg, Records: m.Records}
			e.emit(local, from, lispControlPort, ack.encode(r.srv.Key, m.authLen > 16))
			return
		}
	}
	if known {
		e.stats.AuthFailures++
	} else {
		e.stats.UnknownNonce++
	}
}

// ---------------------------------------------------------------- receiving

// input is a datagram that arrived on the control port.
func (e *lispEngine) input(b []byte, from netip.AddrPort, local netip.Addr) {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if len(b) < 4 || !lispUsableRLOC(from.Addr()) {
		return
	}
	bad := func(err error) bool {
		if err != nil {
			e.mu.Lock()
			e.stats.Malformed++
			e.mu.Unlock()
			slog.Debug("lisp: message dropped", "from", from, "err", err)
		}
		return err != nil
	}
	// parsing needs no lock
	switch b[0] >> 4 {
	case lispMapRequest:
		if m, err := parseLISPMapRequest(b); !bad(err) {
			e.request(m, from, local, false)
		}
	case lispMapReply:
		if m, err := parseLISPMapReply(b); !bad(err) {
			e.reply(m, from.Addr())
		}
	case lispMapRegister, lispMapNotify, lispMapNotifyAck:
		m, err := parseLISPRegister(bytes.Clone(b))
		if bad(err) {
			return
		}
		e.mu.Lock()
		defer e.flush()
		switch m.Type {
		case lispMapRegister:
			e.ms.register(e, m, from.Addr(), local, e.now())
		case lispMapNotify:
			e.notified(m, from.Addr(), local, e.now())
		}
	case lispECM:
		x, err := parseLISPEncap(b)
		if bad(err) {
			return
		}
		m, err := parseLISPMapRequest(x.Payload)
		if bad(err) {
			return
		}
		e.encapsulated(x, m, from, local)
	default:
		bad(errors.New("unknown message type"))
	}
}

func (e *lispEngine) reply(m *lispReply, from netip.Addr) {
	e.mu.Lock()
	defer e.flush()
	now := e.now()
	e.stats.RepliesIn++
	if m.Probe {
		if a, ok := e.probes[m.Nonce]; ok {
			e.probed(a, m, from, now)
		} else {
			e.stats.UnknownNonce++
		}
		return
	}
	p := e.pend[m.Nonce]
	if p == nil {
		e.stats.UnknownNonce++
		return
	}
	// of the records, one covers the address asked about; others are only good inside it
	i := slices.IndexFunc(m.Records, func(r lispRecord) bool { return r.Other == "" && r.EID.covers(p.eid) })
	if i < 0 {
		e.stats.BadReplies++
		return
	}
	main := m.Records[i]
	for _, r := range m.Records { // the least specific one that covers it bounds the others
		if r.Other == "" && r.EID.covers(main.EID) {
			main = r
		}
	}
	if p.done != nil {
		best := main
		for _, r := range m.Records {
			if r.Other == "" && r.EID.covers(p.eid) && best.EID.covers(r.EID) {
				best = r
			}
		}
		p.done <- lispLig{Record: best, From: from, RTT: now.Sub(p.sent)}
		p.done = nil
		e.forget(m.Nonce, p)
		return
	}
	in := e.insts[p.key]
	if in == nil || !in.plan.itr() {
		return
	}
	n := 0
	for _, r := range m.Records {
		if r.Other == "" && main.EID.covers(r.EID) && n < 2*lispMaxRecords && e.install(in, r, now) {
			n++
		}
	}
	if p.packet != nil {
		e.ready[p.key] = append(e.ready[p.key], p.packet)
	}
	e.forget(m.Nonce, p)
}

// encapsulated handles a Map-Request that came through the mapping system.
func (e *lispEngine) encapsulated(x *lispEncap, m *lispMapReq, from netip.AddrPort, local netip.Addr) {
	e.mu.Lock()
	e.stats.EncapIn++
	if m.Probe || m.SMR || len(m.EIDs) == 0 { // these are only sent directly
		e.stats.Malformed++
		e.flush()
		return
	}
	// our own prefixes first: a map server that is also the ETR must not send the
	// request to itself
	k := lispKeyOf(m.EIDs[0])
	mine := false
	if in := e.insts[k]; in != nil && in.plan.S.ETR {
		_, _, mine = in.db.covering(m.EIDs[0])
	}
	if !mine && e.plan != nil && (e.plan.MapServer[lispFam(k.V6)] || e.plan.MapResolver[lispFam(k.V6)]) {
		e.ms.request(e, x, m, local, e.now())
		e.flush()
		return
	}
	e.flush()
	e.request(m, x.Src, local, true)
}

// request answers a Map-Request for our prefixes. from has the port the answer goes to.
func (e *lispEngine) request(m *lispMapReq, from netip.AddrPort, local netip.Addr, encap bool) {
	e.mu.Lock()
	defer e.flush()
	now := e.now()
	e.stats.RequestsIn++
	if m.SMR {
		e.solicited(m, now)
		return
	}
	if m.Probe {
		e.stats.ProbesIn++
	}
	if m.NoReply || len(m.EIDs) == 0 {
		return
	}
	eid := m.EIDs[0]
	in := e.insts[lispKeyOf(eid)]
	if in == nil || !in.plan.S.ETR {
		e.stats.NotOurs++
		return
	}
	at, i, ok := in.db.covering(eid)
	if !ok || len(in.mappings[i].Locs) == 0 {
		e.stats.NotOurs++
		return
	}
	recs := in.records(func(o lispMapping) bool { return at.covers(lispEID{at.IID, o.Prefix}) })
	if len(recs) > lispMaxRecords { // too many to say: a prefix that needs none of them
		at = lispHole(eid, at.Prefix.Bits()+1, func(p lispEID) bool { return len(in.db.inside(p)) > 0 })
		recs = in.records(func(o lispMapping) bool { return o.Prefix == in.mappings[i].Prefix })
		recs[0].EID = at
	}
	if m.Probe {
		for i := range recs {
			recs[i].Locators = slices.Clone(recs[i].Locators)
			for j := range recs[i].Locators {
				l := &recs[i].Locators[j]
				l.Probed = l.Addr == local
			}
		}
	}
	e.answer(in, &lispReply{Probe: m.Probe, Nonce: m.Nonce, Records: recs}, m.ITRs, from.Port(), local, now)
}

// answer sends a Map-Reply to the first locator of the asker we can reach. The asker
// names that locator, so anybody can have answers sent to anybody: the limits keep it
// from being worth something.
func (e *lispEngine) answer(in *lispInst, r *lispReply, itrs []netip.Addr, port uint16, local netip.Addr, now time.Time) {
	for _, a := range itrs {
		if !lispUsableRLOC(a) {
			continue
		}
		src := local // the address that was asked, when it can be
		if src.Is4() != a.Is4() || !src.IsValid() {
			if src = e.source(in, a); !src.IsValid() {
				continue
			}
		}
		if port == 0 || !e.limit.allow(a, now) || !e.answers.take(now) {
			e.stats.RateLimited++
			return
		}
		e.stats.RepliesOut++
		e.emit(src, a, port, r.encode())
		return
	}
}
