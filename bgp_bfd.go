package main

// BFD for BGP neighbors: which sessions a neighbor watches, what their end does to it,
// strict mode, and changing all of it while the BGP session is up.

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// bfdReset is told of the neighbor's BFD state; Down resets the session.
func (p *Peer) bfdReset(up bool) {
	if !up && !p.bfdSettings().on {
		return // removed from the configuration just now
	}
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

// bfdWant lists the BFD sessions the neighbor needs now with settings s. They are in its
// VRF: a session with no interface names the VRF device (bfd_vrf.go).
func (p *Peer) bfdWant(b *BFD, s bfdSettings) []bfdKey {
	if p.unnum != nil {
		// single-hop on the interface, whatever the kind of BGP session: the neighbor is
		// on the link; none while its address is not known
		a, _, err := p.unnum.remote()
		if err != nil {
			return nil
		}
		return []bfdKey{{a, netip.Addr{}, p.unnum.name, false}}
	}
	vrf := p.bgp.vrf
	local, _ := sourceAddr(p.cfg.LocalAddress, p.addr)
	// FRR uses multihop BFD with GTSM, even on a directly attached link.
	multi := p.ibgp || p.cfg.EBGPMultihop > 1 || p.cfg.TTLSecurity > 0
	if s.mode != "" {
		multi = s.mode == "multi-hop"
	}
	if multi && !local.IsValid() && b.srcFor != nil {
		local = b.srcFor(p.addr, vrf)
	}
	keys := []bfdKey{{p.addr, local, vrf, multi}}
	if s.mode != "" || p.ibgp || p.cfg.EBGPMultihop > 1 || p.cfg.TTLSecurity != 1 {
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

// bfdSettings are the BFD settings of a neighbor. They change on a running session
// (reconfig_bgp.go), so everything reads them through this, or with p.mu held.
type bfdSettings struct {
	on, strict    bool
	mode, profile string
}

func (n *NeighborConfig) bfdSettings() bfdSettings {
	return bfdSettings{on: n.BFD, strict: n.BFDStrict, mode: n.BFDMode, profile: n.BFDProfile}
}

func (n *NeighborConfig) setBFD(s bfdSettings) {
	n.BFD, n.BFDStrict, n.BFDMode, n.BFDProfile = s.on, s.strict, s.mode, s.profile
}

func (p *Peer) bfdSettings() bfdSettings {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.bfdSettings()
}

// peerBFD is what a neighbor watches with BFD. mu is taken before Peer.mu and before the
// BFD engine's lock, and never by BFD's callback (bfdReset).
type peerBFD struct {
	mu   sync.Mutex
	runs bool        // the neighbor is started: sessions may exist
	cur  bfdSettings // what the sessions were made with
	stop func()      // ends them, nil when there are none

	// written with Peer.mu held too, for bfdReady
	engine *BFD
	keys   []bfdKey
}

func (p *Peer) startBFD() {
	p.bfdw.mu.Lock()
	p.bfdw.runs = true
	p.bfdw.mu.Unlock()
	p.syncBFD()
}

func (p *Peer) endBFD() {
	p.bfdw.mu.Lock()
	defer p.bfdw.mu.Unlock()
	p.bfdw.runs = false
	p.setBFDSessions(nil, nil, nil)
}

// setBFDSessions replaces the sessions; bfdw.mu is held.
func (p *Peer) setBFDSessions(e *BFD, keys []bfdKey, stop func()) {
	w := &p.bfdw
	p.mu.Lock()
	w.engine, w.keys = e, keys
	p.mu.Unlock()
	old := w.stop
	w.stop = stop
	if old != nil {
		old()
	}
}

// changeBFD gives the running neighbor other BFD settings. The BGP session stays, also
// with strict mode, which only holds back a session that is not up yet.
func (p *Peer) changeBFD(s bfdSettings) {
	p.mu.Lock()
	same := p.cfg.bfdSettings() == s
	p.cfg.setBFD(s)
	p.mu.Unlock()
	if same {
		return
	}
	p.bgp.log.Info("bfd settings changed, the session stays", "peer", p.name(), "bfd", s.on, "mode", s.mode, "strict", s.strict, "profile", s.profile)
	p.syncBFD()
	if !s.on {
		p.peerDead(false) // nothing says so any more
	}
}

// syncBFD makes the neighbor's BFD sessions what its settings, its address and its source
// address ask for. A changed source moves them only while the neighbor is not connected;
// one that is missing for a while is no reason to move.
func (p *Peer) syncBFD() {
	p.bgp.mu.Lock()
	e := p.bgp.bfd
	p.bgp.mu.Unlock()
	w := &p.bfdw
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.runs {
		return
	}
	s := p.bfdSettings()
	was, had := w.cur, w.stop != nil
	w.cur = s
	if e == nil || !s.on {
		if had {
			w.engine.retire(w.keys)
			p.setBFDSessions(nil, nil, nil)
		}
		return
	}
	p.mu.Lock()
	idle := len(p.sessions) == 0
	p.mu.Unlock()
	if !had || idle || p.unnum != nil || s.mode != was.mode {
		keys := p.bfdWant(e, s)
		switch {
		case len(keys) == 0, slices.Equal(keys, w.keys):
		case had && s.mode == was.mode && p.unnum == nil && !keys[0].local.IsValid():
		default:
			if !had && keys[0].multi && !keys[0].local.IsValid() {
				p.bgp.log.Warn("bfd multihop needs local-address; session uses the route's source", "peer", p.name())
			}
			var cancels []func()
			for _, k := range keys {
				cancels = append(cancels, e.Watch(k.peer, k.local, k.iface, k.multi, s.profile, func(up bool) {
					if !up && e.byAdmin(k) {
						p.bgp.log.Info("bfd administratively down, the session stays", "peer", p.name())
						return
					}
					p.bfdReset(up)
				}))
			}
			if had && s.mode != was.mode {
				w.engine.retire(slices.DeleteFunc(slices.Clone(w.keys), func(k bfdKey) bool { return slices.Contains(keys, k) }))
			}
			p.setBFDSessions(e, keys, func() {
				for _, c := range cancels {
					c()
				}
			})
		}
	}
	if had && s.profile != was.profile {
		for _, k := range w.keys {
			e.setProfile(k, s.profile)
		}
	}
}

// retire says AdminDown on the sessions that nobody else uses, before their owner drops
// them. To the peer this is no failure (RFC 5882 section 4.2), while silence would be one
// after the detection time and reset the BGP session from its side.
func (b *BFD) retire(keys []bfdKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		s := b.sessions[k]
		if s == nil || s.configured || len(s.clients) > 1 || s.state != bfdUp {
			continue
		}
		b.sayAdminDown(s, now)
	}
}

func (b *BFD) sayAdminDown(s *bfdSession, now time.Time) {
	s.state, s.diag, s.polling, s.final = bfdAdminDown, bfdDiagAdminDown, false, false
	for range 3 { // a packet can get lost
		b.transmit(s, now)
	}
}

// byAdmin reports whether the session is down because one of its ends was shut down or no
// longer wants it, which says nothing about the path (RFC 5882 section 4.2).
func (b *BFD) byAdmin(k bfdKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[k]
	return s != nil && (s.state == bfdAdminDown || s.state == bfdDown && s.diag == bfdDiagNbrDown && s.remoteState == bfdAdminDown)
}

// setProfile gives a client's session another profile, without leaving Up. A configured
// peer entry keeps its own.
func (b *BFD) setProfile(k bfdKey, profile string) {
	b.mu.Lock()
	s := b.sessions[k]
	if s == nil || s.configured || s.profile == profile {
		b.mu.Unlock()
		return
	}
	s.profile = profile
	notes := b.retime(s, BFDProfile{})
	b.mu.Unlock()
	runAll(notes)
}

// Called with p.mu held. Query actual state, including sessions already
// Up when BGP joined an existing BFD watcher.
func (p *Peer) bfdReady() bool {
	if !p.cfg.BFDStrict {
		return true
	}
	for _, k := range p.bfdw.keys {
		if p.bfdw.engine.IsUp(k.peer, k.local, k.iface, k.multi) {
			return true
		}
	}
	return false
}

// Local strict mode also covers peers that predate capability 74.
// Allow both speakers to exchange OPEN before waiting for BFD.
func (s *session) waitBFD() error {
	p := s.peer
	if !p.bfdSettings().strict {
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
