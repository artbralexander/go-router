package main

import (
	"net/netip"
	"sync"
	"time"
)

// Live upgrade: BFD sessions that are up go on with their discriminators, so a neighbor
// sees at most a pause between two packets (live_upgrade.go).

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

// handOver returns the sessions that are up. The engine sends nothing afterwards.
func (b *BFD) handOver() []liveBFDSession {
	b.mu.Lock() // for good: a packet sent from now on would be one of a second router
	var out []liveBFDSession
	for k, s := range b.sessions {
		if s.state != bfdUp {
			continue
		}
		l := liveBFDSession{Peer: k.peer.String(), Iface: k.iface, Multi: k.multi, My: s.myDisc, Remote: s.remoteDisc,
			Mult: s.remoteMult, MinRx: s.remoteMinRx, Tx: s.remoteDesiredTx, EchoRx: s.remoteEchoRx, Demand: s.remoteDemand,
			AdvTx: s.advTx, UpSince: s.upSince.Unix()}
		if k.local.IsValid() {
			l.Local = k.local.String()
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

// bfdLiveGrace is what the neighbor gets on top of its detection time until its first
// packet reaches the new process: the socket opens a moment after the session.
const bfdLiveGrace = 2 * time.Second

// resume continues s where the previous process stopped. b.mu must be held.
func (b *BFD) resume(s *bfdSession, now time.Time) {
	liveBFD.mu.Lock()
	l, ok := liveBFD.left[s.key]
	delete(liveBFD.left, s.key)
	liveBFD.mu.Unlock()
	if !ok || s.state == bfdAdminDown || b.byDisc[l.My] != nil {
		return
	}
	delete(b.byDisc, s.myDisc)
	s.myDisc = l.My
	b.byDisc[s.myDisc] = s
	b.nextDisc = max(b.nextDisc, l.My+1)
	s.remoteDisc, s.remoteMult, s.remoteMinRx, s.remoteDesiredTx = l.Remote, l.Mult, l.MinRx, l.Tx
	s.remoteEchoRx, s.remoteDemand = l.EchoRx, l.Demand
	s.state, s.remoteState = bfdUp, bfdUp
	s.upSince, s.upCount = time.Unix(l.UpSince, 0), 1
	s.advTx = l.AdvTx
	if s.cfgTx < s.advTx {
		s.advTx, s.polling = s.cfgTx, true
	}
	s.opTx = s.advTx
	s.txAt, s.detectAt = now, now.Add(s.detectTime()+bfdLiveGrace)
}
