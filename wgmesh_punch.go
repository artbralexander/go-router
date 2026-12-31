package main

// A site behind NAT (docs/wg-mesh-internals.md, "Sites behind NAT"): it registers its
// WireGuard devices at the relays of its anchors, punches holes toward other sites, and says
// which endpoint the kernel's peer should have. No I/O and no clock: wgmesh_nat_run.go has
// the socket, and the worker of the mesh sets the endpoints.
//
// Everything is tried beside the running traffic, from the devices' own ports. The peer in the
// kernel leaves the relay only when probes have passed directly in both directions and both
// sites know that. So a failed attempt costs nothing, and both change at nearly the same time.

import (
	"bytes"
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	punchFor       = 5 * time.Second // an attempt
	punchLongest   = 12 * time.Second
	punchFast      = 100 * time.Millisecond // the first probes
	punchSlow      = 400 * time.Millisecond
	punchBetter    = 150 * time.Millisecond // wait this long for a better address than the first
	punchMaxCand   = mnMaxCand + 3
	punchBase      = time.Minute
	punchMax       = time.Hour
	punchLasting   = 10 * time.Minute // a path that lived for longer was no failure
	punchSettle    = 3 * time.Second  // after a change the kernel's endpoint may still go back and forth
	punchKeepalive = 10 * time.Second
	punchProbeWait = 400 * time.Millisecond
	punchMissed    = 3
	punchDoubt     = 1500 * time.Millisecond // sending without hearing anything
	punchRekey     = 30 * time.Second        // after a change of keys the other end may not know them yet

	legEvery  = 20 * time.Second
	legWaits  = 10 * time.Second // while the other site is not there
	legMissed = 4                // Binds without an answer: the relay is down
)

type mnAnchor struct {
	ID   netip.Addr
	Key  [32]byte
	Addr netip.AddrPort // the rendezvous
}

// mnPairConf is one peer of one WireGuard device that has no path without help.
type mnPairConf struct {
	Device   string
	Port     uint16 // the device's listen port
	Peer     netip.Addr
	PeerKey  [32]byte
	PeerPort uint16
}

func (c mnPairConf) key() mnPairKey { return mnPairKey{c.Port, mnDevKey{c.Peer, c.PeerPort}} }

type mnPairKey struct {
	port uint16
	peer mnDevKey
}

type mnSiteConf struct {
	ID        netip.Addr
	Priv      secretKey
	Pub       [32]byte
	Anchors   []mnAnchor
	Pairs     []mnPairConf
	Local     []netip.Addr  // of the interfaces toward the Internet
	Keepalive time.Duration // of a punched path; 0: punchKeepalive
	RelayOnly bool          // never punch
}

// mnRemote is the other end of sealed messages: an anchor, or a site.
type mnRemote struct {
	send, recv mnDir
	anchor     bool
	id         netip.Addr
}

// punchLeg is a pair's registration at one anchor.
type punchLeg struct {
	toldAttempt uint64 // what the last Bind said
	toldVaries  bool
	anchor      *mnAnchor
	remote      *mnRemote
	port        uint16 // the relay's port that means the peer; 0: not known, or none
	refused     byte
	cookie      [16]byte
	seenR       netip.AddrPort // our mapping toward the rendezvous
	seenP       netip.AddrPort // and toward port
	bound       bool           // the other site is there, the relay forwards
	flags       byte           // of the other site
	answered    time.Time
	next        time.Time
	missed      int
	txns        [4]uint64
	askedR      time.Time
	bounced     int // challenges in a row
}

func (l *punchLeg) up() bool { return !l.answered.IsZero() && l.missed < legMissed }

// usable: the relay forwards for this pair.
func (l *punchLeg) usable() bool { return l.up() && l.bound && l.port != 0 }

func (l *punchLeg) endpoint() netip.AddrPort {
	return netip.AddrPortFrom(l.anchor.Addr.Addr(), l.port)
}

func (l *punchLeg) mapping() netip.AddrPort {
	if l.seenP.IsValid() {
		return l.seenP
	}
	return l.seenR
}

// punchCand is an address the other site may be reached at directly.
type punchCand struct {
	addr   netip.AddrPort
	txns   [16]uint64
	n      int
	next   time.Time
	proven bool // our probe was answered
	peer   bool // the other site says the same
	heard  bool
}

type punchAttempt struct {
	id         uint64
	start, end time.Time
	cands      []*punchCand
	allowed    []netip.Addr // probes from other ports of these are answered
	ready      time.Time
	alone      bool // no relay answers: go on slowly without an anchor
}

func (a *punchAttempt) cand(ap netip.AddrPort) *punchCand {
	for _, c := range a.cands {
		if c.addr == ap {
			return c
		}
	}
	return nil
}

type punchState int

const (
	pathDown punchState = iota
	pathRelay
	pathDirect
)

func (s punchState) String() string { return [...]string{"down", "relay", "punched"}[s] }

type punchPair struct {
	mnPairConf
	remote *mnRemote
	legs   []*punchLeg // in the order of the anchors' IDs, as at every other site
	leg    *punchLeg   // the relay in use
	state  punchState
	since  time.Time
	att    *punchAttempt
	taken  uint64 // the last attempt taken up
	took   time.Time

	direct     netip.AddrPort
	kaNext     time.Time
	kaMissed   int
	moved      time.Time // when the direct address was last corrected
	next       time.Time // the next attempt we ask for
	backoff    time.Duration
	asked      bool
	reset      time.Time
	attempts   int
	successes  int
	result     string
	logged     string
	loggedDown bool
	rx, tx     uint64
	rxAt       time.Time
	doubt      time.Time
	rekeyed    time.Time // our key, the other site's or an anchor's has changed
	urgent     time.Time // until then the relay is asked quickly whether it is there
	lostAt     time.Time // the direct path ended, and nothing was heard over the relay since
}

type mnPunch struct {
	mu      sync.Mutex
	conf    *mnSiteConf
	pairs   map[mnPairKey]*punchPair
	remotes map[[32]byte]*mnRemote
	ids     map[mnKeyID]*mnRemote
	txn     uint64
	counts  map[string]uint64

	send func(port uint16, to netip.AddrPort, b []byte)
	wake func() // an endpoint must change: the worker is to ask endpoints() at once
	rnd  func() float64
}

func newMNPunch(send func(uint16, netip.AddrPort, []byte)) *mnPunch {
	return &mnPunch{pairs: map[mnPairKey]*punchPair{}, remotes: map[[32]byte]*mnRemote{}, ids: map[mnKeyID]*mnRemote{},
		counts: map[string]uint64{}, send: send, wake: func() {}, rnd: rand.Float64}
}

// configure takes the pairs of now: those without a path that needs no help. Pairs that stay
// keep their path, also with new keys: the mappings of the NATs are the same.
func (e *mnPunch) configure(c *mnSiteConf, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.conf != nil && c != nil && e.conf.Pub != c.Pub {
		clear(e.remotes)
	}
	e.conf = c
	if c == nil {
		clear(e.pairs)
		clear(e.remotes)
		clear(e.ids)
		return
	}
	used := map[[32]byte]bool{}
	remote := func(key [32]byte, id netip.Addr, anchor bool) *mnRemote {
		used[key] = true
		r := e.remotes[key]
		if r == nil || r.anchor != anchor || r.id != id {
			r = &mnRemote{anchor: anchor, id: id}
			var err error
			if r.send, r.recv, err = mnPairKeys(c.Priv, c.Pub, key); err != nil {
				return nil
			}
			e.remotes[key] = r
		}
		return r
	}
	anchors := slices.Clone(c.Anchors)
	slices.SortFunc(anchors, func(a, b mnAnchor) int { return cmp.Or(a.ID.Compare(b.ID), a.Addr.Compare(b.Addr)) })
	want := map[mnPairKey]bool{}
	for _, pc := range c.Pairs {
		// An anchor may be a spoke too. It has a public address: no help is needed.
		if slices.ContainsFunc(anchors, func(a mnAnchor) bool { return a.Key == pc.PeerKey }) {
			continue
		}
		r := remote(pc.PeerKey, pc.Peer, false)
		if r == nil {
			continue
		}
		k := pc.key()
		want[k] = true
		p := e.pairs[k]
		if p == nil {
			p = &punchPair{since: now, next: now, remote: r}
			e.pairs[k] = p
		}
		if p.remote != r {
			p.rekeyed, p.kaMissed = now, 0
		}
		p.mnPairConf, p.remote = pc, r
		old := p.legs
		p.legs = nil
		for i := range anchors {
			a := &anchors[i]
			ar := remote(a.Key, a.ID, true)
			if ar == nil {
				continue
			}
			l := &punchLeg{next: now}
			for _, o := range old {
				if o.anchor.ID == a.ID && o.anchor.Addr == a.Addr {
					if l = o; l.remote != ar {
						p.rekeyed, l.missed, l.next = now, 0, now
					}
				}
			}
			l.anchor, l.remote = a, ar
			p.legs = append(p.legs, l)
		}
		if p.leg != nil && !slices.Contains(p.legs, p.leg) {
			p.leg = nil
			if p.state == pathRelay {
				e.choose(p, now)
			}
		}
		if c.RelayOnly {
			if p.state == pathDirect {
				e.back(p, "hole punching was turned off", now)
			}
			p.att = nil
		}
	}
	for k := range e.pairs {
		if !want[k] {
			delete(e.pairs, k)
		}
	}
	clear(e.ids)
	for key, r := range e.remotes {
		if !used[key] {
			delete(e.remotes, key)
			continue
		}
		e.ids[r.recv.id] = r
	}
}

func (e *mnPunch) nextTxn(now time.Time) uint64 {
	e.txn = max(e.txn+1, uint64(now.UnixMilli())<<12) // rises over a restart too
	return e.txn
}

// varies: our NAT gave this device different mappings for different destinations.
func (p *punchPair) varies() bool {
	var first netip.AddrPort
	for _, l := range p.legs {
		if !l.up() {
			continue
		}
		for _, a := range []netip.AddrPort{l.seenR, l.seenP} {
			if !a.IsValid() {
				continue
			}
			if !first.IsValid() {
				first = a
			}
			if a != first && a.Addr().Is4() == first.Addr().Is4() {
				return true
			}
		}
	}
	return false
}

func (e *mnPunch) bind(p *punchPair, l *punchLeg, now time.Time) {
	to := l.anchor.Addr
	if l.port != 0 && l.missed < legMissed-1 && l.seenR.IsValid() {
		to = l.endpoint()
	}
	if to == l.anchor.Addr {
		l.askedR = now
	}
	m := mnRequest{Txn: e.nextTxn(now), Port: p.Port, Peer: p.Peer, PeerPort: p.PeerPort, Cookie: l.cookie, Attempt: p.taken}
	if p.varies() {
		m.Flags |= mnVaries
	}
	switch {
	case e.conf.RelayOnly:
		m.Flags |= mnNever
	case p.state == pathDirect:
		m.Flags |= mnDirect
	case p.running(now): // an attempt is going on
	case !now.Before(p.next) && l == p.first() && p.lostAt.IsZero():
		m.Flags |= mnWant
	}
	for _, a := range e.conf.Local {
		if a.Is4() == to.Addr().Is4() && len(m.Local) < mnMaxLocal && !e.conf.RelayOnly {
			m.Local = append(m.Local, netip.AddrPortFrom(a, p.Port))
		}
	}
	l.toldAttempt, l.toldVaries = m.Attempt, m.Flags&mnVaries != 0
	copy(l.txns[1:], l.txns[:])
	l.txns[0] = m.Txn
	if l.missed++; now.Sub(p.rekeyed) < punchRekey {
		l.missed = min(l.missed, 2)
	}
	l.next = now.Add(min(time.Second<<max(l.missed-1, 0), 15*time.Second))
	if now.Before(p.urgent) {
		l.next = now.Add(punchProbeWait)
	}
	e.send(p.Port, to, l.remote.send.seal(mnBind, m.bytes(), mnRelayPad))
}

// first is the leg whose anchor coordinates attempts: both sites find the same one.
func (p *punchPair) first() *punchLeg {
	for _, l := range p.legs {
		if l.usable() {
			return l
		}
	}
	for _, l := range p.legs {
		if l.up() {
			return l
		}
	}
	return nil
}

func (p *punchPair) running(now time.Time) bool {
	return p.att != nil && !p.att.alone && now.Before(p.att.end)
}

// keyIDs are those of the messages that this site takes, for the filter of its socket.
func (e *mnPunch) keyIDs() (ids []mnKeyID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id := range e.ids {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b mnKeyID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// input takes a datagram that arrived at the listen port of a device, and tells whether it
// came from an anchor or a site.
func (e *mnPunch) input(port uint16, from netip.AddrPort, b []byte, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	res := e.take(port, from, b, now)
	e.counts[res]++
	return res != "unknown sender" && res != "forged" && res != "malformed"
}

func (e *mnPunch) take(port uint16, from netip.AddrPort, b []byte, now time.Time) string {
	k := mnKind(b)
	if e.conf == nil || len(b) != mnRelayLen && len(b) != mnPingLen {
		return "malformed"
	}
	r := e.ids[mnKeyID(b[4:12])]
	if r == nil {
		return "unknown sender"
	}
	if r.anchor != (len(b) == mnRelayLen) {
		return "malformed"
	}
	plain, err := r.recv.open(b)
	if err != nil {
		return "forged"
	}
	switch {
	case k == mnChallenge && r.anchor:
		m, err := parseMNCookie(plain)
		if err != nil {
			return "malformed"
		}
		for _, p := range e.pairs {
			for _, l := range p.legs {
				if p.Port == port && l.remote == r && l.anchor.Addr.Addr() == from.Addr() && l.txns[0] == m.Txn {
					l.cookie = m.Cookie
					if l.bounced++; l.bounced <= 3 {
						l.missed = max(l.missed-1, 0)
						e.bind(p, l, now)
					}
					return "challenge"
				}
			}
		}
	case k == mnStatus && r.anchor:
		m, err := parseMNState(plain)
		if err != nil {
			return "malformed"
		}
		p := e.pairs[mnPairKey{port, mnDevKey{m.Peer, m.PeerPort}}]
		if p == nil || m.Port != port {
			return "other pair"
		}
		for _, l := range p.legs {
			if l.remote == r && l.anchor.Addr.Addr() == from.Addr() {
				if m.Txn != 0 && !slices.Contains(l.txns[:], m.Txn) {
					return "late"
				}
				e.status(p, l, from.Port(), m, now)
				return "status"
			}
		}
	case (k == mnPing || k == mnPong) && !r.anchor:
		m, err := parseMNProbe(plain)
		if err != nil {
			return "malformed"
		}
		p := e.pairs[mnPairKey{port, mnDevKey{r.id, m.Port}}]
		if p == nil || m.PeerPort != port {
			return "other pair"
		}
		if p.att == nil || p.att.id != m.Attempt {
			return "other attempt"
		}
		if k == mnPing {
			return e.ping(p, from, m, now)
		}
		return e.pong(p, from, m, now)
	}
	return "unexpected"
}

func (e *mnPunch) status(p *punchPair, l *punchLeg, asked uint16, m mnState, now time.Time) {
	was, public := l.usable(), l.mapping()
	if m.Txn != 0 {
		l.answered, l.missed, l.bounced = now, 0, 0
		l.next = now.Add(time.Duration(float64(legEvery) * (.8 + .2*e.rnd())))
		if asked == l.anchor.Addr.Port() {
			l.seenR = m.Seen
		}
		if asked == m.RelayPort {
			if l.seenP.IsValid() && l.seenP != m.Seen && l.seenR != m.Seen && now.Sub(l.askedR) > time.Second {
				l.seenR = netip.AddrPort{} // our NAT forgot us: ask again what it does
				l.next = now
			}
			l.seenP = m.Seen
		}
	}
	if m.RelayPort != l.port {
		l.port, l.seenP = m.RelayPort, netip.AddrPort{}
		if l.port == l.anchor.Addr.Port() {
			l.seenP = l.seenR
		} else if l.port != 0 {
			l.next = now
		}
	}
	if l.refused = m.Refused; m.Refused == mnNotAllowed || m.Refused == mnFull {
		l.port = 0
	}
	l.flags, l.bound = m.Flags, m.Flags&mnBound != 0
	if !l.bound && l.next.After(now.Add(legWaits)) {
		l.next = now.Add(legWaits)
	}
	if public.IsValid() && l.mapping().IsValid() && public.Addr() != l.mapping().Addr() && now.Sub(p.reset) > punchBase {
		p.reset, p.backoff, p.next = now, 0, now.Add(time.Second) // another public address: other chances
	}
	if was != l.usable() || p.state == pathDown {
		e.choose(p, now)
	}
	if m.Attempt != 0 && m.Attempt != p.taken && time.Duration(m.Age)*time.Millisecond < relayAttempt && now.Sub(p.took) >= 2*time.Second && l == p.first() && !e.conf.RelayOnly {
		e.begin(p, l, m, now)
	}
	// The anchor waits for the number of the attempt, and says it again until it has it. The other
	// site wants to know what our NAT does.
	if p.running(now) && l == p.first() && (l.toldAttempt != p.taken || l.toldVaries != p.varies() || m.Txn == 0 && m.Attempt == p.taken && now.Sub(p.took) >= 200*time.Millisecond) {
		l.next = now
	}
	if p.state == pathDirect && l == p.first() && m.Flags&mnDirect == 0 && now.Sub(p.since) >= punchSettle && l.usable() {
		e.back(p, "the other site went back to the relay", now)
	}
}

// choose keeps the relay in use while it works, and takes another one when it does not.
func (e *mnPunch) choose(p *punchPair, now time.Time) {
	was := p.leg
	if p.leg == nil || !p.leg.usable() {
		p.leg = nil
		for _, l := range p.legs {
			if l.usable() {
				p.leg = l
				break
			}
		}
	}
	switch {
	case p.state == pathDown && p.leg != nil:
		p.state, p.since, p.loggedDown = pathRelay, now, false
		slog.Info("wireguard mesh: site connected through a relay", "site", p.Peer, "device", p.Device, "relay", p.leg.endpoint(), "anchor", p.leg.anchor.ID)
		e.wake()
	case p.state == pathRelay && p.leg == nil:
		p.state, p.since = pathDown, now
		p.loggedDown = !p.lostAt.IsZero() // it went with the direct path: that was said
	case p.state == pathRelay && was != nil && was != p.leg:
		p.since = now
		slog.Warn("wireguard mesh: relay does not answer, using another one", "site", p.Peer, "device", p.Device, "relay", p.leg.endpoint(), "anchor", p.leg.anchor.ID, "before", was.anchor.ID)
		e.wake()
	case p.state == pathRelay && was == nil: // its anchor offers no relay any more
		p.since = now
		slog.Warn("wireguard mesh: relay is no longer offered, using another one", "site", p.Peer, "device", p.Device, "relay", p.leg.endpoint(), "anchor", p.leg.anchor.ID)
		e.wake()
	}
}

func (e *mnPunch) begin(p *punchPair, l *punchLeg, m mnState, now time.Time) {
	if p.state == pathDirect {
		if now.Sub(p.since) < punchSettle {
			return // it asked before it knew that the last attempt has worked
		}
		e.back(p, "the other site tries again", now)
	}
	p.taken, p.took, p.asked = m.Attempt, now, false
	p.attempts++
	p.att = &punchAttempt{id: m.Attempt, start: now, end: now.Add(punchFor)}
	for _, a := range m.Candidates {
		if e.sane(a, l, m) {
			p.att.add(a, now)
		}
	}
	e.counts["attempts"]++
	l.next = now // confirms the attempt
	e.probe(p, now)
}

func (a *punchAttempt) add(ap netip.AddrPort, now time.Time) *punchCand {
	if len(a.cands) >= punchMaxCand {
		return nil
	}
	c := &punchCand{addr: ap, next: now}
	a.cands = append(a.cands, c)
	if !slices.Contains(a.allowed, ap.Addr()) {
		a.allowed = append(a.allowed, ap.Addr())
	}
	return c
}

// makeRoom gives up an old address when the list is full, but not the one in use.
func (a *punchAttempt) makeRoom(keep netip.AddrPort) {
	if len(a.cands) >= punchMaxCand {
		i := slices.IndexFunc(a.cands, func(c *punchCand) bool { return c.addr != keep })
		a.cands = slices.Delete(a.cands, i, i+1)
	}
}

// sane refuses what no other site's address can be. An anchor is trusted with little: it can
// make a site send some small probes to an address.
func (e *mnPunch) sane(a netip.AddrPort, l *punchLeg, m mnState) bool {
	ip := a.Addr()
	if !ip.IsGlobalUnicast() || ip == l.anchor.Addr.Addr() || slices.Contains(e.conf.Local, ip) || a == m.Seen {
		return false
	}
	if ip.IsPrivate() { // only a site behind the same NAT has an address like ours
		return m.Seen.Addr().IsPrivate() || slices.ContainsFunc(m.Candidates, func(c netip.AddrPort) bool { return c.Addr() == m.Seen.Addr() })
	}
	return true
}

func (e *mnPunch) probe(p *punchPair, now time.Time) {
	for _, c := range p.att.cands {
		if now.Before(c.next) {
			continue
		}
		wait := punchSlow
		if c.n < 5 {
			wait = punchFast
		}
		if p.att.alone {
			wait = 2 * time.Second
		}
		c.next = now.Add(wait)
		e.sendPing(p, c, now)
	}
}

func (e *mnPunch) sendPing(p *punchPair, c *punchCand, now time.Time) uint64 {
	t := e.nextTxn(now)
	c.txns[c.n%len(c.txns)] = t
	c.n++
	e.sendProbe(p, mnPing, c, t)
	return t
}

func (e *mnPunch) sendProbe(p *punchPair, typ byte, c *punchCand, txn uint64) {
	m := mnProbe{Attempt: p.att.id, Txn: txn, Port: p.Port, PeerPort: p.PeerPort}
	if c.proven {
		m.Flags = mnProven
	}
	e.send(p.Port, c.addr, p.remote.send.seal(typ, m.bytes(), mnPingPad))
}

func (e *mnPunch) ping(p *punchPair, from netip.AddrPort, m mnProbe, now time.Time) string {
	a := p.att
	c := a.cand(from)
	if c == nil {
		// A NAT that gives another port per destination. The address must be one that the anchor
		// has seen: otherwise somebody could put himself between the sites with recorded probes.
		if !slices.Contains(a.allowed, from.Addr()) {
			return "unknown address"
		}
		if p.state == pathDirect {
			a.makeRoom(p.direct)
		}
		if c = a.add(from, now); c == nil {
			return "too many addresses"
		}
	}
	first := !c.heard
	c.heard = true
	c.peer = c.peer || m.Flags&mnProven != 0
	if p.state != pathDirect {
		if e := now.Add(time.Second); a.end.Before(e) && e.Before(a.start.Add(punchLongest)) {
			a.end = e // the other site is still trying
		}
	}
	e.sendProbe(p, mnPong, c, m.Txn)
	if first && !c.proven {
		e.sendPing(p, c, now) // its NAT has just let us in
	}
	e.ready(p, now)
	return "ping"
}

func (e *mnPunch) pong(p *punchPair, from netip.AddrPort, m mnProbe, now time.Time) string {
	c := p.att.cand(from)
	if c == nil || m.Txn == 0 || !slices.Contains(c.txns[:], m.Txn) {
		return "unexpected"
	}
	first := !c.proven
	c.heard, c.proven = true, true
	c.peer = c.peer || m.Flags&mnProven != 0
	if first {
		e.sendPing(p, c, now) // tells the other site
	}
	if p.state == pathDirect && from == p.direct {
		p.kaMissed = 0
		p.kaNext = now.Add(e.keepalive())
	}
	e.ready(p, now)
	return "pong"
}

func (e *mnPunch) keepalive() time.Duration {
	if e.conf.Keepalive > 0 {
		return e.conf.Keepalive
	}
	return punchKeepalive
}

// ready changes to the direct path when both sites have proof.
func (e *mnPunch) ready(p *punchPair, now time.Time) {
	if p.state == pathDirect || p.att == nil {
		return
	}
	var best *punchCand
	for _, c := range p.att.cands {
		if c.proven && c.peer && (best == nil || c.addr.Addr().IsPrivate() && !best.addr.Addr().IsPrivate()) {
			best = c
		}
	}
	if best == nil {
		return
	}
	if p.att.ready.IsZero() {
		p.att.ready = now
	}
	if len(p.att.cands) == 1 || best.addr.Addr().IsPrivate() || now.Sub(p.att.ready) >= punchBetter {
		e.punched(p, best, now)
	}
}

func (e *mnPunch) punched(p *punchPair, c *punchCand, now time.Time) {
	p.state, p.since, p.direct = pathDirect, now, c.addr
	p.kaMissed, p.kaNext = 0, now.Add(200*time.Millisecond) // tells the other site once more
	p.successes++
	p.result, p.logged = "punched", ""
	p.att.alone = false
	e.counts["successes"]++
	slog.Info("wireguard mesh: hole punching worked", "site", p.Peer, "device", p.Device, "endpoint", c.addr, "took", now.Sub(p.att.start).Round(time.Millisecond).String(), "attempt", p.attempts, "nat", p.nat())
	e.report(p, now)
	e.wake()
}

// report tells the anchors at once which path is in use.
func (e *mnPunch) report(p *punchPair, now time.Time) {
	for _, l := range p.legs {
		if l.up() {
			e.bind(p, l, now)
		}
	}
}

// back returns to the relay.
func (e *mnPunch) back(p *punchPair, why string, now time.Time) {
	lived, was := now.Sub(p.since), p.direct
	p.state, p.since, p.direct = pathDown, now, netip.AddrPort{}
	id := p.taken
	p.att = nil
	if lived >= punchLasting {
		p.backoff = 0
		p.next = now.Add(5 * time.Second)
	} else {
		e.later(p, now)
	}
	p.result = "lost: " + why
	p.lostAt, p.rxAt = time.Time{}, time.Time{}
	for _, l := range p.legs {
		if l.usable() {
			// Is the other site there at all? There is no new attempt before it is heard.
			p.state, p.leg, p.lostAt = pathRelay, l, now
			break
		}
	}
	e.counts["lost"]++
	if p.state == pathRelay {
		slog.Warn("wireguard mesh: direct path lost, back on the relay", "site", p.Peer, "device", p.Device, "endpoint", was, "reason", why, "lasted", lived.Round(time.Second).String(), "relay", p.leg.endpoint(), "next-try", p.next.Sub(now).Round(time.Second).String())
	} else {
		slog.Warn("wireguard mesh: direct path lost, and no relay answers", "site", p.Peer, "device", p.Device, "endpoint", was, "reason", why, "lasted", lived.Round(time.Second).String())
		p.loggedDown = true
		p.att = &punchAttempt{id: id, start: now, alone: true}
		p.att.add(was, now)
	}
	e.report(p, now)
	e.wake()
}

func (e *mnPunch) later(p *punchPair, now time.Time) {
	p.backoff = min(max(2*p.backoff, punchBase), punchMax)
	p.next = now.Add(time.Duration(float64(p.backoff) * (.9 + .2*e.rnd())))
}

func (p *punchPair) nat() string {
	seen := false
	for _, l := range p.legs {
		if !l.up() || !l.mapping().IsValid() {
			continue
		}
		seen = true
	}
	switch {
	case !seen:
		return "unknown"
	case p.varies():
		return "another port per destination"
	}
	return "same port for every destination"
}

func (p *punchPair) peerVaries() bool {
	return slices.ContainsFunc(p.legs, func(l *punchLeg) bool { return l.up() && l.flags&mnVaries != 0 })
}

// why guesses the reason of a failure.
func (p *punchPair) why() string {
	heard, proven, same := false, false, false
	for _, c := range p.att.cands {
		heard = heard || c.heard
		proven = proven || c.proven
		for _, l := range p.legs {
			same = same || l.mapping().Addr() == c.addr.Addr()
		}
	}
	switch own, other := p.varies(), p.peerVaries(); {
	case own && other:
		return "both NATs give another port per destination"
	case own:
		return "our NAT gives another port per destination"
	case other:
		return "the other site's NAT gives another port per destination"
	case len(p.att.cands) == 0:
		return "the anchor named no address of the other site"
	case heard && !proven:
		return "the other site's packets arrive, ours do not"
	case same:
		return "both sites are behind the same NAT, which does not connect its own hosts"
	}
	return "no answer: a firewall or NAT between the sites drops UDP"
}

func (e *mnPunch) failed(p *punchPair, now time.Time) {
	why := p.why()
	p.result = why
	e.counts["failures"]++
	e.later(p, now)
	level := slog.LevelDebug // the same again is no news
	if p.logged != why {
		level = slog.LevelInfo
	}
	p.logged = why
	msg := "wireguard mesh: hole punching failed, staying on the relay"
	if p.state == pathDown {
		msg = "wireguard mesh: hole punching failed, and there is no relay for the site"
	}
	slog.Log(nil, level, msg, "site", p.Peer, "device", p.Device, "reason", why, "attempt", p.attempts, "next-try", p.next.Sub(now).Round(time.Second).String())
	p.att = nil
}

func later3(a, b, c time.Time) time.Time {
	if b.After(a) {
		a = b
	}
	if c.After(a) {
		a = c
	}
	return a
}

// lost is told by somebody who knows sooner, such as BFD, that a device's path is dead. false:
// the path is so new that this may still be about the one before. Ask again.
func (e *mnPunch) lost(device string, peer netip.Addr, why string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	done := true
	for _, p := range e.pairs {
		switch {
		case p.Peer != peer || p.state == pathDown:
		case p.state == pathRelay:
			if p.Device == device && p.leg != nil { // is it the relay?
				p.urgent, p.leg.next = now.Add(3*time.Second), now
			}
		case p.Device != device:
			p.kaNext = now // a mapping of its own, but the same Internet: look at once
		case now.Sub(p.since) < punchSettle:
			done = false
		default:
			e.back(p, why, now)
		}
	}
	return done
}

// observe takes a peer as the kernel has it. WireGuard answers to where the last packet came
// from, so the endpoint can be another one than it was set to.
func (e *mnPunch) observe(k mnPairKey, st wgPeerState, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.pairs[k]
	if p == nil {
		return
	}
	alive := st.RxBytes > p.rx
	if alive {
		p.rxAt = now
		if p.state != pathDirect && now.Sub(p.lostAt) >= punchDoubt {
			p.lostAt = time.Time{} // the other site lives
		}
	} else if quiet := now.Sub(later3(p.rxAt, p.since, p.doubt)); st.TxBytes > p.tx && (quiet >= punchDoubt && p.state == pathDirect || quiet >= 2*punchDoubt) {
		p.doubt = now // we send and hear nothing: look at once, our NAT may have forgotten us
		p.kaNext = now
		if p.state != pathDirect && p.leg != nil {
			p.urgent, p.leg.next = now.Add(3*time.Second), now
		}
	}
	p.rx, p.tx = st.RxBytes, st.TxBytes
	ep := netip.AddrPortFrom(st.Endpoint.Addr().Unmap(), st.Endpoint.Port())
	if !st.Endpoint.IsValid() {
		return
	}
	var leg *punchLeg
	for _, l := range p.legs {
		if l.usable() && l.endpoint() == ep {
			leg = l
		}
	}
	switch p.state {
	case pathDirect:
		if alive && ep == p.direct {
			p.kaMissed = 0 // probes get lost, too
		}
		switch {
		case now.Sub(p.since) < punchSettle || now.Sub(p.moved) < punchSettle || !alive || ep == p.direct:
		case leg == nil && !p.relay(ep.Addr()):
			// Its NAT has given the other site another port, and WireGuard has followed.
			p.moved, p.direct, p.kaMissed, p.kaNext = now, ep, 0, now
			if p.att.cand(ep) == nil {
				p.att.makeRoom(ep)
				p.att.add(ep, now)
			}
		}
	case pathRelay:
		if leg != nil {
			p.leg = leg // the other site uses another anchor: follow it
			return
		}
		if p.att != nil {
			if c := p.att.cand(ep); c != nil && c.proven && alive {
				c.peer = true // it uses the direct path already
				e.punched(p, c, now)
			}
		}
	}
}

func (p *punchPair) relay(a netip.Addr) bool {
	return slices.ContainsFunc(p.legs, func(l *punchLeg) bool { return l.anchor.Addr.Addr() == a })
}

// mnEndpoint is where a peer in the kernel should send; no address: no path yet.
//
// Wait: the other site is about to start the handshake, and WireGuard takes the address from
// that. Both sites get their paths at the same moment. If both then started a handshake, each
// would give up its own for the other's, and nothing would pass until the next try, 5 seconds
// later. So the site with the lower ID starts. It matters only without a session.
type mnEndpoint struct {
	Addr netip.AddrPort
	Wait bool
}

const punchFollow = 2 * time.Second

func (e *mnPunch) endpoints(now time.Time) map[mnPairKey]mnEndpoint {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[mnPairKey]mnEndpoint{}
	for k, p := range e.pairs {
		out[k] = e.endpointOf(p, now)
	}
	return out
}

// endpoint is endpoints for one pair.
func (e *mnPunch) endpoint(k mnPairKey, now time.Time) mnEndpoint {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p := e.pairs[k]; p != nil {
		return e.endpointOf(p, now)
	}
	return mnEndpoint{}
}

func (e *mnPunch) endpointOf(p *punchPair, now time.Time) mnEndpoint {
	ep := mnEndpoint{Wait: p.Peer.Less(e.conf.ID) && now.Sub(p.since) < punchFollow}
	switch {
	case p.state == pathDirect:
		ep.Addr = p.direct
	case p.state == pathRelay && p.leg != nil:
		ep.Addr = p.leg.endpoint()
	}
	return ep
}

// changing: an endpoint may move by itself in these moments, so the kernel is to be read often.
func (e *mnPunch) changing(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.pairs {
		if p.att != nil && !p.att.alone && p.state != pathDirect || now.Sub(p.since) < punchSettle {
			return true
		}
	}
	return false
}

// tick does what is due and returns when it wants to be called again.
func (e *mnPunch) tick(now time.Time) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := now.Add(time.Second)
	soon := func(t time.Time) {
		if t.Before(next) {
			next = t
		}
	}
	if e.conf == nil {
		return next
	}
	for _, p := range e.pairs {
		if f := p.first(); f != nil && !e.conf.RelayOnly && p.lostAt.IsZero() && p.state != pathDirect && !p.asked && !p.running(now) && !now.Before(p.next) {
			p.asked = true
			f.next = now
		}
		for _, l := range p.legs {
			if !now.Before(l.next) {
				e.bind(p, l, now)
				if l.missed == legMissed { // four in a row had no answer
					e.choose(p, now)
				}
			}
			soon(l.next)
		}
		if p.state == pathDown && !p.loggedDown && now.Sub(p.since) >= 15*time.Second && len(p.legs) > 0 {
			p.loggedDown = true
			slog.Warn("wireguard mesh: no path to a site behind NAT", "site", p.Peer, "device", p.Device, "reason", p.noRelay())
		}
		if p.state == pathDirect {
			if !now.Before(p.kaNext) {
				if p.kaMissed > punchMissed && now.Sub(p.rekeyed) >= punchRekey {
					e.back(p, "no answer on the direct path", now)
				} else {
					c := p.att.cand(p.direct)
					e.sendPing(p, c, now)
					p.kaMissed++
					p.kaNext = now.Add(punchProbeWait)
				}
			}
			soon(p.kaNext)
			continue
		}
		if a := p.att; a != nil {
			switch {
			case a.alone && p.state != pathDown:
				p.att = nil // a relay answers again
			case !a.alone && !now.Before(a.end):
				e.failed(p, now)
			default:
				e.probe(p, now)
				e.ready(p, now)
				soon(now.Add(50 * time.Millisecond))
			}
		}
	}
	return next
}

func (p *punchPair) noRelay() string {
	if len(p.legs) == 0 {
		return "both sites are behind NAT, and no anchor offers a relay"
	}
	why := "no anchor answers: UDP to its relay ports is blocked, or its relay is off"
	for _, l := range p.legs {
		if !l.up() {
			continue
		}
		switch l.refused {
		case mnNotAllowed:
			why = "the anchor does not allow the pair: the other site is not enrolled there, or has no such device"
		case mnFull:
			why = "the anchor's limit of pairs is reached"
		case mnNoPort:
			why = "the relay has no port left for this device"
		case mnRelayOff:
			why = "the anchor does not relay"
		default:
			return "the other site has not registered at the anchor"
		}
	}
	return why
}

// punchStatus is a pair for show commands and metrics.
type punchStatus struct {
	Site                netip.Addr
	Device              string
	Path                string // punched, relay, down
	Endpoint            netip.AddrPort
	Anchor              netip.Addr     // of the relay in use, or to go back to
	Public              netip.AddrPort // how the anchor sees us
	NAT                 string
	PeerNATVaries       bool
	Since               time.Time
	Trying              bool
	Attempts, Successes int
	Result              string    // of the last attempt; without a path: why there is none
	NextTry             time.Time `json:",omitzero"`
}

func (e *mnPunch) status4show(now time.Time) (out []punchStatus) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.pairs {
		out = append(out, e.statusOf(p, now))
	}
	slices.SortFunc(out, func(a, b punchStatus) int {
		return cmp.Or(a.Site.Compare(b.Site), cmp.Compare(a.Device, b.Device))
	})
	return out
}

// results are the counters of attempts.
func (e *mnPunch) results() map[string]uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.counts)
}

// punchedNow: the pair has a direct path.
func (e *mnPunch) punchedNow(k mnPairKey) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.pairs[k]
	return p != nil && p.state == pathDirect
}

// pair is status4show for one pair.
func (e *mnPunch) pair(k mnPairKey, now time.Time) *punchStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.pairs[k]
	if p == nil {
		return nil
	}
	s := e.statusOf(p, now)
	return &s
}

func (e *mnPunch) statusOf(p *punchPair, now time.Time) punchStatus {
	s := punchStatus{Site: p.Peer, Device: p.Device, Path: p.state.String(), NAT: p.nat(), PeerNATVaries: p.peerVaries(), Since: p.since,
		Trying: p.running(now) && p.state != pathDirect, Attempts: p.attempts, Successes: p.successes, Result: p.result}
	never := func(l *punchLeg) bool { return l.up() && l.flags&mnNever != 0 }
	switch {
	case p.state == pathDown:
		s.Result = p.noRelay()
	case p.state == pathDirect:
	case e.conf.RelayOnly:
		s.Result = "off: this site has \"nat-traversal relay-only\""
	case slices.ContainsFunc(p.legs, never):
		s.Result = "off: the other site has \"nat-traversal relay-only\""
	case p.lostAt.IsZero():
		s.NextTry = p.next
	}
	if p.leg != nil {
		s.Anchor, s.Endpoint, s.Public = p.leg.anchor.ID, p.leg.endpoint(), p.leg.mapping()
	} else if f := p.first(); f != nil {
		s.Public = f.mapping()
	}
	if p.state == pathDirect {
		s.Endpoint = p.direct
	}
	return s
}

func (s punchStatus) String() string {
	return fmt.Sprintf("%s %s %s %s nat=%q attempts=%d successes=%d result=%q", s.Site, s.Device, s.Path, s.Endpoint, s.NAT, s.Attempts, s.Successes, s.Result)
}
