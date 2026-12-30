package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"time"
)

// ============================================================================
// Live upgrade: BGP sessions that outlive the process (live_upgrade.go).
//
// The old process decides nothing new about what its neighbors get, waits until they have
// taken what is queued, stops reading and writing each established session at the edge of a
// message and hands its TCP connection over, with the two OPENs, the part of a message
// that has arrived already, and what it has told the neighbor. The new process runs the
// session on a connection that first plays the neighbor's OPEN and KEEPALIVE back and
// swallows its own: from there on the session is an ordinary one, and the neighbor has
// seen nothing. It asks for the neighbor's routes with ROUTE-REFRESH. Until all are there,
// nothing is withdrawn from the neighbor, and the kernel keeps the old routes (the
// deferral of bgp_grrestart.go).
//
// A session that cannot be handed over (no route refresh, a capability of which the state
// is not carried) ends as at a graceful restart.
// ============================================================================

// liveSession is one session in the handover.
type liveSession struct {
	VRF      string   `json:"vrf,omitempty"`
	Peer     string   `json:"peer"` // its key in BGP.peers
	Outbound bool     `json:"outbound,omitempty"`
	FD       int      `json:"fd"`
	Sent     []byte   `json:"sent"`    // our OPEN, the whole message
	Recv     []byte   `json:"recv"`    // the neighbor's
	Partial  []byte   `json:"partial"` // of a message that has arrived in part
	Out      [][]byte `json:"out"`     // the messages that withdraw what the neighbor has from us
	Since    int64    `json:"since"`   // when it was established, Unix seconds

	conn *net.TCPConn // instead of FD, between two speakers of one process (tests)
}

// liveFreezeWait bounds the wait for a session's reader and writer to come to a stop.
const liveFreezeWait = 2 * time.Second

var errLiveFrozen = errors.New("handed over to the new process")

// livePart notes what of the current message has been read.
type livePart struct {
	r   io.Reader
	got []byte
}

func (p *livePart) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.got = append(p.got, b[:n]...)
	return n, err
}

// liveAble says why the session cannot be handed over ("": it can).
func (s *session) liveAble() string {
	cfg := &s.peer.cfg
	switch {
	case s.sentOpen == nil || s.recvOpen == nil:
		return "no OPEN"
	case !s.refresh:
		return "the neighbor does not support route refresh"
	case cfg.overlay() || cfg.discovery() || cfg.WGDirect || s.mdns:
		return "a session of the WireGuard mesh or of the mDNS relay"
	case len(s.orf.tx) > 0 || len(s.orf.rx) > 0:
		return "outbound route filters are in use"
	}
	if o, _ := s.ourOpen(); !sameOpen(encodeOpen(o), s.sentOpen) {
		return "its settings changed since it came up"
	}
	if _, ok := s.conn.(*net.TCPConn); !ok {
		if _, ok := s.conn.(*liveConn); !ok {
			return "not a TCP connection"
		}
	}
	return ""
}

// withdrawals are the messages that take back everything s has announced.
// Caller holds b.mu.
func (b *BGP) withdrawals(s *session) [][]byte {
	out := make([][]byte, 0, len(s.adjOut))
	for n := range s.adjOut {
		if ids := s.addOut[n]; s.addTX[n.Fam] {
			for id := range ids {
				if n.Fam == famIPv4 {
					out = append(out, encodeUpdate(&bgpUpdateMsg{Withdrawn: []netip.Prefix{n.Prefix}, WithdrawnIDs: []uint32{id}}, s.as4))
				} else {
					out = append(out, encodeMPUpdateAP(n.Fam, nil, nil, nil, []nlri{n}, []uint32{id}, s.as4, nil))
				}
			}
			continue
		}
		wire := s.wireFamily(n.Fam)
		if n.Fam == famIPv4 && wire == famIPv4 {
			out = append(out, encodeUpdate(&bgpUpdateMsg{Withdrawn: []netip.Prefix{n.Prefix}}, s.as4))
			continue
		}
		n.Fam = wire
		out = append(out, encodeMPUpdate(wire, nil, nil, []nlri{n}, s.as4, nil))
	}
	return out
}

// liveDrain bounds the wait for the neighbors to take what waits for them.
var liveDrain = 3 * time.Second

// drained waits until the sessions in list have written everything that was queued, and
// returns those that have. A queued withdrawal must not get lost: its prefix has left
// adjOut already, so nobody would ever withdraw it again. Nothing new may be queued.
func drained(list []*session) map[*session]bool {
	done := map[*session]bool{}
	for end := time.Now().Add(liveDrain); ; time.Sleep(2 * time.Millisecond) {
		for _, s := range list {
			s.qmu.Lock()
			// a queue that overflowed was thrown away
			if len(s.queue)+s.qwriting == 0 && !s.qfull {
				done[s] = true
			}
			s.qmu.Unlock()
			select {
			case <-s.done: // freeze says so
				done[s] = true
			default:
			}
		}
		if len(done) == len(list) || time.Now().After(end) {
			return done
		}
	}
}

// handOver stops every session of b and returns those that can go on in another process.
// The others are ended. b does nothing with its neighbors any more.
func (b *BGP) handOver() []liveSession {
	b.stopping.Store(true)
	b.mu.Lock()
	b.handing = true // what the neighbors have been told changes no more
	b.mu.Unlock()
	var list []*session
	for _, p := range b.peerMap() {
		p.mu.Lock()
		if p.est != nil {
			list = append(list, p.est)
		}
		for s := range p.sessions {
			if s != p.est {
				s.close()
			}
		}
		p.mu.Unlock()
	}
	var out []liveSession
	reason := map[*session]string{}
	var able []*session
	for _, s := range list {
		if reason[s] = s.liveAble(); reason[s] == "" {
			able = append(able, s)
		}
	}
	done := drained(able)
	for _, s := range list {
		why := reason[s]
		switch {
		case why != "":
		case !done[s]:
			why = "the neighbor did not take its updates in time"
		case !s.freeze():
			why = "it did not come to a stop in time"
		}
		if why != "" {
			b.log.Warn("live upgrade: session not handed over", "peer", s.peer.name(), "reason", why)
			if b.cfg.GracefulRestart && s.grPeer {
				s.close() // the neighbor keeps our routes (RFC 4724)
			} else {
				go s.abort(notif(6, 2))
			}
			continue
		}
		s.peer.mu.Lock()
		since := s.peer.upSince
		s.peer.mu.Unlock()
		l := liveSession{VRF: b.vrf, Peer: s.peer.addr.String(), Outbound: s.outbound, Sent: s.sentOpen, Recv: s.recvOpen,
			Partial: s.part, Since: since.Unix()}
		switch c := s.conn.(type) {
		case *net.TCPConn:
			l.conn = c
		case *liveConn:
			l.conn = c.TCPConn
			l.Partial = append(slices.Clone(c.rest()), l.Partial...)
		}
		b.mu.Lock()
		l.Out = b.withdrawals(s)
		for m := range s.liveOut { // of the process before this one, not settled yet
			l.Out = append(l.Out, []byte(m))
		}
		b.mu.Unlock()
		out = append(out, l)
	}
	return out
}

// freeze stops the session's reader at what it has read, and its writer between two
// messages. Both stay stopped.
func (s *session) freeze() bool {
	s.parked = make(chan struct{})
	s.frozen.Store(true)
	_ = s.conn.SetReadDeadline(time.Unix(1, 0))
	end := time.Now().Add(liveFreezeWait)
	select {
	case <-s.parked:
	case <-s.done:
		return false
	case <-time.After(liveFreezeWait):
		return false
	}
	for !s.writeMu.TryLock() { // kept: nothing is written any more
		if time.Now().After(end) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// park is where the reader of a session that is handed over ends.
func (s *session) park(part []byte) {
	s.part = part
	close(s.parked)
	<-s.done
}

// ---- the new process

// liveBGP holds the sessions handed over that no neighbor has taken yet.
var liveBGP struct {
	atomic.Pointer[liveInbox]
}

type liveInbox struct{ ch chan []liveSession } // one element: the sessions left

func setLiveBGP(l []liveSession) {
	in := &liveInbox{ch: make(chan []liveSession, 1)}
	in.ch <- l
	liveBGP.Store(in)
}

// takeLive takes the session of p, if the previous process handed one over.
func (p *Peer) takeLive() *liveConn {
	in := liveBGP.Load()
	if in == nil || p.cfg.Shutdown {
		return nil
	}
	left := <-in.ch
	i := slices.IndexFunc(left, func(l liveSession) bool { return l.VRF == p.bgp.vrf && l.Peer == p.addr.String() })
	if i < 0 {
		in.ch <- left
		return nil
	}
	l := left[i]
	in.ch <- slices.Delete(left, i, i+1)
	return newLiveConn(l)
}

// takeLiveRanges takes the sessions of neighbors from listen ranges: nobody else makes those
// neighbors before they connect, which they do not while the session is up. It must run
// before any neighbor starts, or the wait for the neighbors' routes could end without them.
func (b *BGP) takeLiveRanges(ctx context.Context) {
	in := liveBGP.Load()
	if in == nil || len(b.cfg.ListenRanges) == 0 {
		return
	}
	left := <-in.ch
	var addrs []netip.Addr
	for _, l := range left {
		if a, err := netip.ParseAddr(l.Peer); err == nil && l.VRF == b.vrf && b.peerAt(a) == nil {
			addrs = append(addrs, a)
		}
	}
	in.ch <- left
	for _, a := range addrs {
		p := b.dynamicPeer(ctx, a)
		if p == nil {
			continue // in no range any more: dropLiveBGP
		}
		if c := p.takeLive(); c != nil {
			p.live.Store(true)
			go p.handleConn(c, c.live.Outbound)
		}
	}
}

func newLiveConn(l liveSession) *liveConn {
	play := slices.Concat(l.Recv, encodeKeepalive(), l.Partial)
	return &liveConn{TCPConn: l.conn, play: bytes.NewReader(play), live: l}
}

// dropLiveBGP closes the sessions that nobody took: neighbors that are not configured.
func dropLiveBGP() {
	in := liveBGP.Swap(nil)
	if in == nil {
		return
	}
	for _, l := range <-in.ch {
		_ = l.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = l.conn.Write(encodeNotification(notif(6, 3))) // peer de-configured
		l.conn.Close()
	}
}

// liveConn is the connection of a session that another process established.
type liveConn struct {
	*net.TCPConn
	live  liveSession
	play  *bytes.Reader // the neighbor's OPEN, its KEEPALIVE and what had arrived
	wrote int           // messages of ours that were swallowed: OPEN and KEEPALIVE
}

func (c *liveConn) rest() []byte {
	b := make([]byte, c.play.Len())
	_, _ = c.play.Read(b)
	return b
}

func (c *liveConn) Read(b []byte) (int, error) {
	if c.play.Len() > 0 {
		return c.play.Read(b)
	}
	return c.TCPConn.Read(b)
}

var errLiveOpen = errors.New("this version negotiates the session differently")

// Write swallows the two messages of the start: the neighbor has them. The session's
// writer starts after them, so nothing here is concurrent.
func (c *liveConn) Write(b []byte) (int, error) {
	switch c.wrote {
	case 0:
		if !sameOpen(b, c.live.Sent) {
			return 0, errLiveOpen
		}
		c.wrote++
		return len(b), nil
	case 1:
		if len(b) == bgpHeaderLen && b[18] == bgpKeepalive {
			c.wrote++
			return len(b), nil
		}
	}
	return c.TCPConn.Write(b)
}

// sameOpen compares two OPENs of ours, except for what a restart changes in the graceful
// restart capabilities (64, and 71 for the long-lived one): the session goes on, so the
// neighbor never uses it.
func sameOpen(a, b []byte) bool {
	x, y := liveOpen(a), liveOpen(b)
	return x != nil && y != nil && reflect.DeepEqual(x, y)
}

func liveOpen(m []byte) *bgpOpenMsg {
	if len(m) < bgpHeaderLen {
		return nil
	}
	o, err := decodeOpen(m[bgpHeaderLen:])
	if err != nil {
		return nil
	}
	o.GRRestarted, o.GRFams = false, nil
	for f, l := range o.LLGR {
		l.Fwd = false
		o.LLGR[f] = l
	}
	delete(o.Caps, 64)
	delete(o.Caps, capLLGR) // compared as o.LLGR
	return o
}

// liveQuiet is how long a neighbor must send nothing before its routes count as complete.
// Few send an End-of-RIB after a refresh. Waiting costs nothing: the old routes forward.
var liveQuiet = 5 * time.Second

// liveLimit is when the old announcements are settled at the latest, once nothing else is
// waited for: a neighbor with a full table may never be quiet, and those that nobody
// announces any more would attract traffic for ever.
var liveLimit = time.Minute

// resumed asks for the neighbor's routes and waits for all of them. Caller holds b.mu.
func (b *BGP) resumed(s *session, c *liveConn) {
	s.liveOut = map[string]bool{}
	for _, m := range c.live.Out {
		s.liveOut[string(m)] = true
	}
	if t := c.live.Since; t > 0 {
		s.peer.mu.Lock()
		s.peer.upSince = time.Unix(t, 0)
		s.peer.mu.Unlock()
	}
	fams := make([]afiSafi, 0, len(s.families))
	for f := range s.families {
		fams = append(fams, f)
	}
	slices.Sort(fams)
	for _, f := range fams {
		s.enqueue(encodeRouteRefresh(f))
	}
	start := sinceStart(time.Now())
	s.liveHeard.Store(start)
	go func() {
		t := time.NewTicker(liveQuiet / 10)
		defer t.Stop()
		was, others := true, true // whether another instance waited, at the last two looks
		for {
			select {
			case <-s.done:
				return
			case <-t.C:
			}
			was, others = others, b.gr.waits() // not with b.mu held: it may wait for the kernel
			b.mu.Lock()
			if s.liveOut == nil {
				b.mu.Unlock()
				return
			}
			now := sinceStart(time.Now())
			quiet := time.Duration(now-s.liveHeard.Load()) > liveQuiet
			if quiet {
				for _, f := range fams {
					if !s.eorIn[f] {
						b.grEOR(s, f)
					}
				}
			}
			// not before the other neighbors' routes are here (select-defer-time bounds that),
			// nor while an IGP is still learning what is redistributed here. Routes of VRFs and
			// VPN routes come from each other's instances: those must have theirs, too, and one
			// look more lets the last ones arrive.
			if (quiet || time.Duration(now-start) > liveLimit) && !b.grWait && !was && !others && !igpRestarting() {
				b.liveSettled(s)
			}
			b.mu.Unlock()
		}
	}()
}

// liveSettled withdraws what the previous process announced on s and this one does not.
// Caller holds b.mu.
func (b *BGP) liveSettled(s *session) {
	if s.liveOut == nil || b.handing {
		return
	}
	for _, m := range b.withdrawals(s) {
		delete(s.liveOut, string(m))
	}
	for m := range s.liveOut {
		s.enqueue([]byte(m))
	}
	b.log.Info("live upgrade: session goes on", "peer", s.peer.name(), "announced", len(s.adjOut), "withdrawn", len(s.liveOut))
	s.liveOut = nil
}
