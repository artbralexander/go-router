package main

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ============================================================================
// Live upgrade: BFD sessions that are up go on with their discriminators, so a neighbor
// sees at most a pause between two packets (live_upgrade.go).
//
// The pause is longer than most detection times (300 ms x 3 by default). So the old process
// first asks for longer ones: it announces a longer transmit interval with a Poll Sequence,
// and goes on sending at the old rate until the neighbor's Final says that it has taken the
// new one (RFC 5880 section 6.8.3). What the neighbor expects then is our multiplier times
// the larger of our interval and its own required minimum (section 6.8.4). The new process
// goes back to the configured interval a few seconds after its start.
//
// The new process sends from the start of its engine, although the client of a session may
// come much later: an OSPF neighbor asks for BFD only when it is Full again.
// ============================================================================

const (
	liveBFDDetect = 10 * time.Second // the detection time the neighbors get
	liveBFDHold   = 30 * time.Second // when a handover that did not happen is forgotten
	liveBFDKeep   = 3 * time.Minute  // for a client to come: longer than the IGPs' grace period
)

var (
	liveBFDWait = 2 * time.Second // bounds the wait for the neighbors' answers
	liveBFDCalm = 5 * time.Second // how long the new process keeps the long interval
)

type liveBFDSession struct {
	Peer    string `json:"peer"`
	Local   string `json:"local,omitempty"`
	Iface   string `json:"iface,omitempty"`
	Multi   bool   `json:"multi,omitempty"`
	My      uint32 `json:"my"`
	Remote  uint32 `json:"remote"`
	Mult    uint8  `json:"mult"`
	MinRx   uint32 `json:"min_rx"`
	Tx      uint32 `json:"tx"`
	EchoRx  uint32 `json:"echo_rx,omitempty"`
	Demand  bool   `json:"demand,omitempty"`
	AdvTx   uint32 `json:"adv_tx"`
	UpSince int64  `json:"up_since"`
	// Client: a session that clients asked for, not a configured peer, and its profile
	Client  bool   `json:"client,omitempty"`
	Profile string `json:"profile,omitempty"`
	Slow    bool   `json:"slow,omitempty"` // the neighbor has confirmed AdvTx, the long interval
}

func (l *liveBFDSession) key() (bfdKey, bool) {
	k := bfdKey{iface: l.Iface, multi: l.Multi}
	var err error
	if k.peer, err = netip.ParseAddr(l.Peer); err != nil {
		return k, false
	}
	if l.Local != "" {
		k.local, err = netip.ParseAddr(l.Local)
	}
	return k, err == nil
}

// liveInterval is the transmit interval, in microseconds, that gives the neighbor
// liveBFDDetect.
func (s *bfdSession) liveInterval() uint32 {
	return uint32((liveBFDDetect/time.Microsecond + time.Duration(s.mult) - 1) / time.Duration(s.mult))
}

// normalTx is the interval to announce for a session that is up, without a live upgrade.
func (s *bfdSession) normalTx() uint32 {
	if s.echoActive {
		return max(s.cfgTx, uint32(bfdSlowTx/time.Microsecond))
	}
	return s.cfgTx
}

// liveSlow prepares the neighbors for the pause and returns, as warnings, those that may
// not survive it. When no handover follows, the tick takes it back after liveBFDHold. It
// may be called again.
func (b *BFD) liveSlow() []string {
	if b == nil {
		return nil
	}
	for end := time.Now().Add(liveBFDWait); ; time.Sleep(bfdTick) {
		now := time.Now()
		b.mu.Lock()
		waiting, risks := b.slowStep(now)
		b.mu.Unlock()
		if !waiting || now.After(end) {
			slices.Sort(risks)
			return risks
		}
	}
}

// slowStep asks every neighbor that has not been asked, and tells whether an answer is
// missing. b.mu must be held.
func (b *BFD) slowStep(now time.Time) (waiting bool, risks []string) {
	for _, s := range b.sessions {
		if s.state != bfdUp || s.remoteMinRx == 0 { // 0: it wants no packets, so it misses none
			continue
		}
		who := "BFD neighbor " + s.key.peer.String()
		if s.key.iface != "" {
			who += " on " + s.key.iface
		}
		if s.remoteDemandActive() {
			// it asks whenever it likes, and expects an answer within a time of its own
			risks = append(risks, who+" uses demand mode: it may see this router as down for a moment")
			continue
		}
		need := s.liveInterval()
		if s.advTx < need && s.remoteMinRx < need {
			if s.polling { // one Poll Sequence at a time: its Final would count for this one
				waiting = true
				risks = append(risks, who+" does not answer: it may see this router as down for a moment")
				continue
			}
			s.advTx, s.polling = need, true // opTx, the rate in use, stays until the Final
			s.slowUntil = now.Add(liveBFDHold)
			b.transmit(s, now)
		}
		if !s.slowUntil.IsZero() {
			s.slowUntil = now.Add(liveBFDHold)
		}
		if s.opTx < need && s.remoteMinRx < need {
			waiting = true
			risks = append(risks, who+" does not confirm a longer detection time: it may see this router as down for a moment")
		}
	}
	return waiting, risks
}

// slowEnd goes back to the configured interval. The neighbor expects more packets as soon as
// it reads the new value, so they are sent at once. b.mu must be held.
func (b *BFD) slowEnd(s *bfdSession, now time.Time) {
	s.slowUntil = time.Time{}
	if tx := s.normalTx(); s.state == bfdUp && s.advTx > tx {
		s.advTx, s.opTx, s.polling = tx, tx, true
		s.txAt = now
	}
}

// handOver returns the sessions that are up. The engine sends nothing afterwards.
func (b *BFD) handOver() []liveBFDSession {
	b.mu.Lock() // for good: a packet sent from now on would be one of a second router
	now := time.Now()
	var out []liveBFDSession
	for k, s := range b.sessions {
		if s.state != bfdUp {
			continue
		}
		l := liveBFDSession{Peer: k.peer.String(), Iface: k.iface, Multi: k.multi, My: s.myDisc, Remote: s.remoteDisc,
			Mult: s.remoteMult, MinRx: s.remoteMinRx, Tx: s.remoteDesiredTx, EchoRx: s.remoteEchoRx, Demand: s.remoteDemand,
			AdvTx: s.advTx, UpSince: s.upSince.Unix(), Client: !s.configured, Profile: s.profile,
			Slow: !s.slowUntil.IsZero() && s.opTx == s.advTx}
		if k.local.IsValid() {
			l.Local = k.local.String()
		}
		if s.remoteMinRx > 0 && !s.remoteDemandActive() {
			b.transmit(s, now) // the neighbor's timer starts now, not at the last regular packet
		}
		out = append(out, l)
	}
	return out
}

var liveBFD struct {
	mu   sync.Mutex
	left map[bfdKey]liveBFDSession
}

func setLiveBFD(l []liveBFDSession) {
	liveBFD.mu.Lock()
	defer liveBFD.mu.Unlock()
	liveBFD.left = map[bfdKey]liveBFDSession{}
	for _, s := range l {
		if k, ok := s.key(); ok {
			liveBFD.left[k] = s
		}
	}
}

// liveBFDAbove returns n, or the first number above the discriminators that were handed over:
// a new session must not get one of them before its own session comes.
func liveBFDAbove(n uint32) uint32 {
	liveBFD.mu.Lock()
	defer liveBFD.mu.Unlock()
	for _, l := range liveBFD.left {
		n = max(n, l.My+1)
	}
	return n
}

// bfdLiveGrace is what the neighbor gets on top of its detection time until its first
// packet reaches the new process: the socket opens a moment after the session.
const bfdLiveGrace = 2 * time.Second

// resume continues s where the previous process stopped. b.mu must be held.
func (b *BFD) resume(s *bfdSession, now time.Time) {
	liveBFD.mu.Lock()
	l, ok := liveBFD.left[s.key]
	delete(liveBFD.left, s.key)
	liveBFD.mu.Unlock()
	if !ok || s.state == bfdAdminDown {
		return
	}
	if o := b.byDisc[l.My]; o != nil && o != s {
		b.log.Warn("live upgrade: BFD session not taken over, the neighbor will see it go down", "peer", l.Peer, "iface", l.Iface,
			"reason", "its discriminator is in use")
		return
	}
	delete(b.byDisc, s.myDisc)
	s.myDisc = l.My
	b.byDisc[s.myDisc] = s
	b.nextDisc = max(b.nextDisc, l.My+1)
	s.remoteDisc, s.remoteMult, s.remoteMinRx, s.remoteDesiredTx = l.Remote, l.Mult, l.MinRx, l.Tx
	s.remoteEchoRx, s.remoteDemand, s.heardDisc = l.EchoRx, l.Demand, l.Remote
	s.state, s.remoteState = bfdUp, bfdUp
	s.upSince, s.upCount = time.Unix(l.UpSince, 0), 1
	s.advTx = l.AdvTx
	switch {
	case l.Slow:
		s.slowUntil = now.Add(liveBFDCalm) // the router is still busy with its start
	case s.cfgTx < s.advTx:
		s.advTx, s.polling = s.cfgTx, true
	}
	s.opTx = s.advTx
	s.txAt, s.detectAt = now, now.Add(s.detectTime()+bfdLiveGrace)
	s.lastRx = now // the previous process has just heard it
}

// adoptLive goes on with the sessions of the previous process whose clients have not come
// yet. b.mu must be held.
func (b *BFD) adoptLive(now time.Time) {
	liveBFD.mu.Lock()
	var list []liveBFDSession
	for k, l := range liveBFD.left {
		if l.Client && b.sessions[k] == nil {
			list = append(list, l)
		}
	}
	liveBFD.mu.Unlock()
	for _, l := range list {
		mult, rx, tx, pas, shut := b.resolveParams(l.Profile, BFDProfile{})
		if shut {
			continue
		}
		k, _ := l.key()
		s := b.newSession(k, mult, rx, tx, pas, false)
		if s.state != bfdUp {
			b.drop(s)
			continue
		}
		s.profile, s.minTTL = l.Profile, 1 // as Watch does
		s.adopted = now.Add(liveBFDKeep)
		b.setEcho(s, l.Profile, BFDProfile{})
	}
}

// claimed is called when a client asks for an adopted session. b.mu must be held.
func (b *BFD) claimed(s *bfdSession, profile string) {
	s.adopted = time.Time{}
	if s.profile != profile && !s.configured && len(s.clients) == 0 {
		s.profile = profile
		b.retime(s, BFDProfile{}) // nobody to notify yet
	}
}

// liveTick ends what a live upgrade left behind, and reports whether s is gone. b.mu must
// be held.
func (b *BFD) liveTick(s *bfdSession, now time.Time) bool {
	if !s.slowUntil.IsZero() && now.After(s.slowUntil) {
		b.slowEnd(s, now)
	}
	if s.adopted.IsZero() || now.Before(s.adopted) {
		return false
	}
	s.adopted = time.Time{}
	if s.configured || len(s.clients) > 0 {
		return false
	}
	b.sayAdminDown(s, now) // nobody wants it any more: no failure
	b.drop(s)
	return true
}
