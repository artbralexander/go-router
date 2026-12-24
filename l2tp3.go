package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// The L2TPv3 control protocol (RFC 3931) for Ethernet pseudowires (RFC 4719). The
// engine is pure: SetWants gives it the pseudowires, Input the packets, Tick the time;
// it acts through send and wakes its owner with notify. l2tp3_test.go wires two
// engines together over a lossy network.
//
// Between a local address and a peer there is one control connection, which either
// side opens and which carries a session per pseudowire, identified by its VC ID (the
// Remote End ID). Both sides try to open both, so ties are normal: the tie breaker
// decides, and the lower value wins.
//
// What an outsider can do: a message for a connection needs its random 32-bit ID, and
// the digest when there is one. An SCCRQ needs only a configured peer's address,
// which can be forged, so unanswered connections are limited in number and rate per
// peer, live a short time, and never disturb an established connection: that one is
// replaced only when the new one has completed the handshake, which proves the
// address.
type l2tp3Engine struct {
	log      *slog.Logger
	send     func(l2tpPath, []byte)
	notify   func()
	mu       sync.Mutex
	routerID uint32
	host     string
	peers    map[l2tpPath]*l2tpPeer
	conns    map[uint32]*l2tpConn // by our control connection ID
	sess     map[uint32]*l2tpSess // by our session ID
	reserved map[uint32]bool      // session IDs of static pseudowires
	serial   uint32
	now      time.Time // of the call being handled
}

// l2tpPath is where a control connection and its sessions run.
type l2tpPath struct {
	VRF           string // "" is the default table
	Local, Remote netip.Addr
}

func (p l2tpPath) String() string {
	s := p.Local.String() + " to " + p.Remote.String()
	if p.VRF != "" {
		s += " in vrf " + p.VRF
	}
	return s
}

// l2tpWant is a pseudowire to signal, or with KeepaliveOnly a static one that only
// needs the control connection as its keepalive.
type l2tpWant struct {
	Key           string
	Path          l2tpPath
	Class         L2TPClassConfig
	VCID          uint32
	PWType        uint16
	MTU           int
	Active        bool // the attachment circuit is up
	SeqTx, SeqRx  bool
	KeepaliveOnly bool
}

// l2tpSessState is a pseudowire as the dataplane and the show commands need it.
type l2tpSessState struct {
	Up                        bool
	Reason                    string
	LocalSID, RemoteSID       uint32
	LocalCookie, RemoteCookie string // raw bytes; never shown
	Sublayer                  bool
	SeqTx, SeqRx              bool
	RemoteMTU                 int
	Established               bool
	RemoteActive              bool
}

// sameSession reports whether a session signalled for w serves o too.
func (w *l2tpWant) sameSession(o *l2tpWant) bool {
	return w.VCID == o.VCID && w.PWType == o.PWType && w.MTU == o.MTU && w.SeqTx == o.SeqTx && w.SeqRx == o.SeqRx &&
		w.KeepaliveOnly == o.KeepaliveOnly && w.Class.Name == o.Class.Name && w.Class.CookieSize == o.Class.CookieSize
}

const (
	l2tpWaitReply = iota // SCCRQ or ICRQ sent
	l2tpWaitConn         // SCCRP or ICRP sent
	l2tpUp
	l2tpClosing // StopCCN sent or received: only the delivery goes on
)

var l2tpStateNames = []string{"wait-reply", "wait-connected", "established", "closing"}

type l2tpPeer struct {
	path     l2tpPath
	class    L2TPClassConfig
	pws      map[string]*l2tpPW
	conn     *l2tpConn   // established, or our own attempt
	pending  []*l2tpConn // the peer's attempts, oldest first
	retryAt  time.Time
	backoff  time.Duration
	deferred bool // our own attempt has waited once for the peer's
	tokens   float64
	tokensAt time.Time
	reason   string // why there is no connection
	authFail uint64
	refused  uint64 // SCCRQs over the limits
}

type l2tpPW struct {
	want    l2tpWant
	sess    *l2tpSess
	retryAt time.Time
	backoff time.Duration
	reason  string
}

type l2tpConn struct {
	peer      *l2tpPeer
	path      l2tpPath
	digests   []L2TPDigest
	secret    string // of hidden AVPs
	hidden    bool
	lcc, rcc  uint32
	state     int
	initiator bool
	tie       []byte
	nonce     []byte
	peerNonce []byte
	ch        *l2tpChan
	since     time.Time
	deadline  time.Time // of the setup, or of the closing state
	hello     time.Duration
	helloAt   time.Time
	host      string
	vendor    string
	peerRID   uint32
	pwTypes   []uint16 // nil: the peer sent no list
	wasUp     bool
	linger    bool // closed by the peer: stay to acknowledge its StopCCN again
	badDigest bool
}

type l2tpSess struct {
	pw         *l2tpPW
	conn       *l2tpConn
	lsid, rsid uint32
	state      int
	tie        []byte
	lcookie    []byte
	rcookie    []byte
	peerSub    bool // the peer wants the sublayer on what it receives
	peerSeq    bool // and sequence numbers
	remoteAct  bool
	remoteMTU  int
	active     bool // our circuit, as last told to the peer
	since      time.Time
	deadline   time.Time
}

const (
	l2tpSetupTimeout  = 30 * time.Second // of a session, and of a peer's SCCRQ
	l2tpMaxPending    = 8
	l2tpSCCRQRate     = 5.0 // per second and peer
	l2tpSCCRQBurst    = 10
	l2tpBackoffMin    = 2 * time.Second
	l2tpBackoffMax    = 60 * time.Second
	l2tpRaceWindow    = 10 * time.Second // two connections completed this close are a tie
	l2tpPeerFirst     = 6 * time.Second  // for the calls of the end that opened the connection; freeRtr takes 5 s
	l2tpClosedLinger  = 10 * time.Second // to acknowledge the peer's repeated StopCCN
	l2tpVendorNameTxt = "bgprouter"
	l2tpBadDigest     = "the peer's digest does not match"
)

func newL2TP3Engine(log *slog.Logger, send func(l2tpPath, []byte), notify func()) *l2tp3Engine {
	return &l2tp3Engine{log: log, send: send, notify: notify, peers: map[l2tpPath]*l2tpPeer{}, conns: map[uint32]*l2tpConn{},
		sess: map[uint32]*l2tpSess{}, reserved: map[uint32]bool{}, serial: rand.Uint32() >> 8}
}

// ---------------------------------------------------------------- owner's side

// SetWants replaces the pseudowires. reserved are session IDs that others use.
func (e *l2tp3Engine) SetWants(wants []l2tpWant, reserved []uint32, routerID netip.Addr, host string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	e.host = host
	e.routerID = 0
	if routerID.Is4() {
		b := routerID.As4()
		e.routerID = binary.BigEndian.Uint32(b[:])
	}
	clear(e.reserved)
	for _, id := range reserved {
		e.reserved[id] = true
		if s := e.sess[id]; s != nil {
			e.dropSession(s, 3, "session ID taken by a static pseudowire", true)
		}
	}
	byPath := map[l2tpPath][]l2tpWant{}
	for _, w := range wants {
		byPath[w.Path] = append(byPath[w.Path], w)
	}
	for path, p := range e.peers {
		if len(byPath[path]) == 0 {
			e.closePeer(p, 1, "")
			delete(e.peers, path)
		}
	}
	for path, ws := range byPath {
		// all pseudowires to a peer share its control connection, so one l2tp-class
		sort.Slice(ws, func(i, j int) bool { return ws[i].Key < ws[j].Key })
		p := e.peers[path]
		if p == nil {
			p = &l2tpPeer{path: path, class: ws[0].Class, pws: map[string]*l2tpPW{}, tokens: l2tpSCCRQBurst, tokensAt: now, retryAt: now}
			e.peers[path] = p
		}
		c := classNamed(ws, p.class.Name)
		if !p.class.sameConnection(&c) {
			e.closePeer(p, 1, "")
			p.retryAt, p.backoff = now, 0
		}
		p.class = c // the timers and the window count from the next connection on
		if p.conn != nil {
			p.conn.hello = p.class.hello()
		}
		seen := map[string]bool{}
		for _, w := range ws {
			seen[w.Key] = true
			e.setPW(p, w)
		}
		for key, pw := range p.pws {
			if !seen[key] {
				if pw.sess != nil {
					e.dropSession(pw.sess, 3, "", true)
				}
				delete(p.pws, key)
			}
		}
	}
	e.run()
}

// classNamed is the class the peer uses already, or else the first pseudowire's.
func classNamed(ws []l2tpWant, name string) L2TPClassConfig {
	for _, w := range ws {
		if w.Class.Name == name {
			return w.Class
		}
	}
	return ws[0].Class
}

func (e *l2tp3Engine) setPW(p *l2tpPeer, w l2tpWant) {
	pw := p.pws[w.Key]
	if pw == nil {
		pw = &l2tpPW{retryAt: e.now}
		p.pws[w.Key] = pw
	}
	same := pw.want.sameSession(&w)
	pw.want = w
	s := pw.sess
	if s == nil {
		return
	}
	if !same {
		e.dropSession(s, 3, "", true)
		pw.retryAt, pw.backoff = e.now, 0
		return
	}
	if s.active != w.Active && s.state == l2tpUp {
		s.active = w.Active
		m := e.sessMsg(l2tpSLI, s)
		m.addU16(avpCircuitStatus, true, l2tpCircuit(w.Active, false))
		e.push(s.conn, m)
	}
}

// States returns every pseudowire's state by its key.
func (e *l2tp3Engine) States() map[string]l2tpSessState {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]l2tpSessState{}
	for _, p := range e.peers {
		for key, pw := range p.pws {
			out[key] = p.pwState(pw)
		}
	}
	return out
}

func (p *l2tpPeer) pwState(pw *l2tpPW) l2tpSessState {
	up := p.conn != nil && p.conn.state == l2tpUp
	if pw.want.Class.Name != p.class.Name {
		return l2tpSessState{Reason: "another pseudowire to this peer uses l2tp-class " + orDash(p.class.Name)}
	}
	if !up {
		r := "no control connection to the peer"
		if p.reason != "" {
			r += ": " + p.reason
		}
		return l2tpSessState{Reason: r}
	}
	if pw.want.KeepaliveOnly {
		return l2tpSessState{Up: true, Established: true, RemoteActive: true}
	}
	s := pw.sess
	if s == nil {
		return l2tpSessState{Reason: "no session" + map[bool]string{true: ": " + pw.reason}[pw.reason != ""]}
	}
	st := l2tpSessState{LocalSID: s.lsid, RemoteSID: s.rsid, LocalCookie: string(s.lcookie), RemoteCookie: string(s.rcookie),
		Sublayer: s.sublayer(), SeqTx: pw.want.SeqTx || s.peerSeq, SeqRx: pw.want.SeqRx,
		RemoteMTU: s.remoteMTU, RemoteActive: s.remoteAct, Established: s.state == l2tpUp}
	switch {
	case s.state != l2tpUp:
		st.Reason = "waiting for the peer's answer (" + l2tpStateNames[s.state] + ")"
	case !s.remoteAct:
		st.Reason = "remote attachment circuit down"
	default:
		st.Up = true
	}
	return st
}

// needSub reports whether our side needs the sublayer. The kernel has it in both
// directions or in none, so it is used as soon as one side wants it.
func (w *l2tpWant) needSub() bool  { return w.SeqTx || w.SeqRx }
func (s *l2tpSess) sublayer() bool { return s.peerSub || s.pw.want.needSub() }
func (e *l2tp3Engine) Paths() (out []l2tpPath) {
	e.mu.Lock()
	defer e.mu.Unlock()
	seen := map[l2tpPath]bool{}
	for path := range e.peers {
		seen[path] = true
	}
	for _, c := range e.conns {
		seen[c.path] = true // closing ones too
	}
	for p := range seen {
		out = append(out, p)
	}
	return out
}

// Close tells every peer, once, that the connections end.
func (e *l2tp3Engine) Close(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	for _, p := range e.peers {
		e.closePeer(p, 6, "")
	}
	e.run()
	clear(e.peers)
	clear(e.conns)
	clear(e.sess)
}

// Reset closes the connections to a peer (the zero address: to all); they are opened
// again at once. It returns how many there were.
func (e *l2tp3Engine) Reset(peer netip.Addr, now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	n := 0
	for _, p := range e.peers {
		if peer.IsValid() && p.path.Remote != peer {
			continue
		}
		if p.conn != nil {
			n++
		}
		e.closePeer(p, 1, "cleared")
		p.retryAt, p.backoff, p.reason = now.Add(time.Second), 0, "cleared"
	}
	e.run()
	return n
}

// L2TPTunnelStatus is a control connection in the show commands.
type L2TPTunnelStatus struct {
	Local       string    `json:"local"`
	Remote      string    `json:"remote"`
	VRF         string    `json:"vrf,omitempty"`
	Class       string    `json:"l2tp_class,omitempty"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	LocalID     uint32    `json:"local_id,omitempty"`
	RemoteID    uint32    `json:"remote_id,omitempty"`
	RemoteName  string    `json:"remote_name,omitempty"`
	Vendor      string    `json:"remote_vendor,omitempty"`
	Initiator   bool      `json:"initiator,omitempty"`
	Digest      bool      `json:"digest,omitempty"`
	Hidden      bool      `json:"hidden,omitempty"`
	Since       time.Time `json:"since"`
	Sessions    int       `json:"sessions"`
	Hello       int       `json:"hello_seconds"`
	Ns          uint16    `json:"ns"`
	Nr          uint16    `json:"nr"`
	Queued      int       `json:"queued"`
	Retransmits uint64    `json:"retransmits"`
	Pending     int       `json:"pending,omitempty"`
	AuthFailed  uint64    `json:"authentication_failures"`
	Refused     uint64    `json:"refused"`
}

func (e *l2tp3Engine) Tunnels() []L2TPTunnelStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []L2TPTunnelStatus{}
	for _, p := range e.peers {
		st := L2TPTunnelStatus{Local: p.path.Local.String(), Remote: p.path.Remote.String(), VRF: p.path.VRF, Class: p.class.Name, State: "idle",
			Reason: p.reason, Pending: len(p.pending), AuthFailed: p.authFail, Refused: p.refused, Hello: int(p.class.hello() / time.Second)}
		if c := p.conn; c != nil {
			st.State, st.LocalID, st.RemoteID, st.RemoteName, st.Vendor = l2tpStateNames[c.state], c.lcc, c.rcc, c.host, c.vendor
			st.Initiator, st.Digest, st.Hidden, st.Since = c.initiator, len(c.digests) > 0, c.hidden, c.since
			st.Ns, st.Nr, st.Queued, st.Retransmits = c.ch.ns, c.ch.nr, len(c.ch.queue), c.ch.Retransmits
			if c.state == l2tpUp {
				st.Reason = ""
			}
			for _, s := range e.sess {
				if s.conn == c && s.state == l2tpUp {
					st.Sessions++
				}
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Remote != b.Remote {
			return a.Remote < b.Remote
		}
		return a.Local+a.VRF < b.Local+b.VRF
	})
	return out
}

// ---------------------------------------------------------------- time

// Tick runs the timers; call it a few times a second.
func (e *l2tp3Engine) Tick(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	e.run()
}

func (e *l2tp3Engine) run() {
	now := e.now
	for _, c := range e.conns {
		if !c.ch.tick(now, func(m *l2tpMsg) { e.transmit(c, m) }) {
			reason := "the peer does not answer"
			if c.badDigest {
				reason = l2tpBadDigest
			}
			e.connLost(c, reason)
			delete(e.conns, c.lcc)
			continue
		}
		switch c.state {
		case l2tpClosing:
			if !now.Before(c.deadline) || len(c.ch.queue) == 0 && !c.linger {
				delete(e.conns, c.lcc)
			}
		case l2tpUp:
			if c.hello > 0 && now.Sub(c.ch.lastRx) >= c.hello && !now.Before(c.helloAt) && len(c.ch.queue) == 0 {
				// a little jitter, so that several connections do not beat together
				c.helloAt = now.Add(c.hello - time.Duration(rand.Int64N(int64(c.hello)/10+1)))
				e.push(c, l2tp3Msg(l2tpHello))
			}
		default:
			if !now.Before(c.deadline) {
				if c.initiator { // an SCCRQ that nobody completed may be forged: send no more
					e.stop(c, 7, "setup timeout")
				}
				e.connLost(c, "setup timeout")
			}
		}
	}
	for _, s := range e.sess {
		if s.state != l2tpUp && !now.Before(s.deadline) {
			e.dropSession(s, 16, "the peer did not complete the session", true)
		}
	}
	for _, p := range e.peers {
		if p.conn == nil && !now.Before(p.retryAt) {
			if len(p.pending) > 0 && !p.deferred {
				p.deferred, p.retryAt = true, now.Add(3*time.Second) // let the peer finish
			} else {
				e.connect(p)
			}
		}
		if p.conn == nil || p.conn.state != l2tpUp {
			continue
		}
		for _, pw := range p.pws {
			if pw.sess == nil && !pw.want.KeepaliveOnly && pw.want.Class.Name == p.class.Name && !now.Before(pw.retryAt) {
				e.call(p.conn, pw)
			}
		}
	}
	for _, c := range e.conns {
		if c.ch.flush(now, func(m *l2tpMsg) { e.transmit(c, m) }) {
			e.transmit(c, e.ack(c))
		}
	}
}

// ack is a message without a body (RFC 3931 section 6.15), which encodeSigned makes an
// explicit ACK when there is a digest to carry. Both acknowledge the same, but there are
// peers (freeRtr) that count an explicit ACK as a message in the sequence, and lose step.
func (e *l2tp3Engine) ack(c *l2tpConn) *l2tpMsg {
	return &l2tpMsg{Ver: 3, Ns: c.ch.ns, Nr: c.ch.nr}
}

func (e *l2tp3Engine) push(c *l2tpConn, m *l2tpMsg) {
	if c.hidden && c.secret != "" {
		m.hide(c.secret)
	}
	c.ch.push(m)
}

func (e *l2tp3Engine) transmit(c *l2tpConn, m *l2tpMsg) {
	m.ID = c.rcc
	var nonces []byte
	if m.typ() != l2tpSCCRQ {
		nonces = slices.Concat(c.nonce, c.peerNonce)
	}
	e.send(c.path, m.encodeSigned(c.digests, nonces))
}

func l2tpJitter(d time.Duration) time.Duration {
	return d + time.Duration(rand.Int64N(int64(d)/2+1))
}

func l2tpNextBackoff(d time.Duration) time.Duration {
	return min(max(2*d, l2tpBackoffMin), l2tpBackoffMax)
}

// ---------------------------------------------------------------- control connections

func (e *l2tp3Engine) newConn(p *l2tpPeer, initiator bool) *l2tpConn {
	k := p.class
	retries, lo, hi := k.retransmit(initiator)
	c := &l2tpConn{peer: p, path: p.path, digests: k.digests(), secret: k.hideSecret(), hidden: k.Hidden, initiator: initiator,
		ch: newL2TPChan(retries, lo, hi, k.window(), e.now), since: e.now, hello: k.hello(), helloAt: e.now, deadline: e.now.Add(k.setupTimeout())}
	for {
		c.lcc = l2tpRandomID()
		if e.conns[c.lcc] == nil {
			break
		}
	}
	if k.authenticated() {
		c.nonce = l2tpRandom(16)
	}
	e.conns[c.lcc] = c
	return c
}

// describe adds what an SCCRQ and an SCCRP say about us.
func (e *l2tp3Engine) describe(c *l2tpConn, m *l2tpMsg) {
	host := c.peer.class.Hostname
	if host == "" {
		host = e.host
	}
	if host == "" {
		host = "router"
	}
	m.add(avpHostName, true, []byte(host))
	rid := e.routerID
	if rid == 0 {
		a := c.path.Local.As4()
		rid = binary.BigEndian.Uint32(a[:])
	}
	m.addU32(avpRouterID, true, rid)
	m.add(avpVendorName, false, []byte(l2tpVendorNameTxt))
	m.addU32(avpAssignedCCID, true, c.lcc)
	m.addU16(avpRecvWindow, true, uint16(c.ch.Window))
	caps := binary.BigEndian.AppendUint16(nil, pwTypeEthVLAN)
	m.add(avpPWCapabilities, true, binary.BigEndian.AppendUint16(caps, pwTypeEth))
	if c.nonce != nil {
		m.add(avpAuthNonce, true, c.nonce)
	}
}

func (e *l2tp3Engine) connect(p *l2tpPeer) {
	c := e.newConn(p, true)
	c.tie = l2tpRandom(8)
	p.conn = c
	m := l2tp3Msg(l2tpSCCRQ)
	e.describe(c, m)
	m.add(avpTieBreaker, true, c.tie)
	e.push(c, m)
}

// stop queues a StopCCN. The connection then only waits for its acknowledgment.
func (e *l2tp3Engine) stop(c *l2tpConn, code uint16, text string) {
	if c.state == l2tpClosing {
		return
	}
	m := l2tp3Msg(l2tpStopCCN)
	m.add(avpResultCode, true, l2tpResult(code, 0, text))
	m.addU32(avpAssignedCCID, true, c.lcc)
	e.push(c, m)
	c.state, c.deadline = l2tpClosing, e.now.Add(60*time.Second)
}

// connLost takes a connection from its peer, with its sessions. One that is closing
// stays in conns until the delivery is done.
func (e *l2tp3Engine) connLost(c *l2tpConn, reason string) {
	for _, s := range e.sess {
		if s.conn == c {
			e.dropSession(s, 0, "", false)
		}
	}
	if c.state != l2tpClosing {
		delete(e.conns, c.lcc)
	}
	p := c.peer
	p.pending = slices.DeleteFunc(p.pending, func(x *l2tpConn) bool { return x == c })
	if p.conn != c {
		return
	}
	p.conn = nil
	p.reason = reason
	if e.now.Sub(c.since) > time.Minute {
		p.backoff = 0
	}
	p.backoff = l2tpNextBackoff(p.backoff)
	p.retryAt = e.now.Add(l2tpJitter(p.backoff))
	if c.wasUp {
		e.log.Info("l2tp: control connection down", "path", p.path, "reason", reason)
	}
	e.notify()
}

func (e *l2tp3Engine) closePeer(p *l2tpPeer, code uint16, text string) {
	for _, c := range slices.Concat([]*l2tpConn{p.conn}, p.pending) {
		if c != nil {
			e.stop(c, code, text)
			e.connLost(c, "closed")
		}
	}
	p.reason = ""
}

// established completes a handshake. A second established connection normally means
// that the peer restarted, and the new one stands. When both completed at about the
// same time, both ends must keep the same one: that of the lower address.
func (e *l2tp3Engine) established(c *l2tpConn) {
	p := c.peer
	c.state, c.since, c.helloAt, c.wasUp = l2tpUp, e.now, e.now, true
	p.pending = slices.DeleteFunc(p.pending, func(x *l2tpConn) bool { return x == c })
	if old := p.conn; old != nil && old != c {
		if old.state == l2tpUp && e.now.Sub(old.since) < l2tpRaceWindow && old.initiator != c.initiator {
			if old.initiator == p.path.Local.Less(p.path.Remote) {
				e.stop(c, 3, "")
				return
			}
		}
		if old.state == l2tpUp {
			e.stop(old, 3, "")
			e.connLost(old, "replaced by a new connection")
		} else {
			e.connLost(old, "")
		}
	}
	p.conn, p.reason, p.backoff, p.deferred = c, "", 0, false
	for _, pw := range p.pws {
		pw.backoff, pw.retryAt = 0, e.now
		if !c.initiator { // the peer goes first: fewer ties
			pw.retryAt = e.now.Add(l2tpJitter(l2tpPeerFirst))
		}
	}
	e.log.Info("l2tp: control connection up", "path", p.path, "peer", c.host)
	e.notify()
}

// ---------------------------------------------------------------- input

// Input takes one control message received on a path.
func (e *l2tp3Engine) Input(path l2tpPath, b []byte, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer recoverInput("l2tp message", nil)
	e.now = now
	m, err := l2tpDecode(bytes.Clone(b))
	if err != nil || m.Ver != 3 {
		return
	}
	if m.ID == 0 {
		switch m.typ() {
		case l2tpSCCRQ:
			e.sccrq(path, m)
		case l2tpStopCCN: // for an SCCRQ whose SCCRP the peer never got
			if id, ok := m.u32(avpAssignedCCID); ok {
				for _, c := range e.conns {
					if c.path == path && c.rcc == id && !c.initiator && c.state == l2tpWaitConn && len(c.digests) == 0 {
						e.connLost(c, "closed by the peer")
						break
					}
				}
			}
		}
		e.run()
		return
	}
	c := e.conns[m.ID]
	if c == nil || c.path != path {
		return
	}
	if !c.authentic(m) {
		c.peer.authFail++
		c.badDigest = true
		return
	}
	for _, x := range c.ch.recv(m, now) {
		if e.conns[c.lcc] != c {
			break
		}
		e.handle(c, x)
	}
	e.run()
}

// authentic checks the digest, before anything in the message is used. The SCCRP
// brings the nonce it is signed with.
func (c *l2tpConn) authentic(m *l2tpMsg) bool {
	if len(c.digests) == 0 {
		return true
	}
	peer := c.peerNonce
	if c.nonce != nil && peer == nil {
		if m.typ() != l2tpSCCRP {
			return false
		}
		if peer, _ = m.get(avpAuthNonce); len(peer) == 0 {
			return false
		}
	}
	return m.verifyDigest(c.digests, slices.Concat(peer, c.nonce))
}

func (e *l2tp3Engine) sccrq(path l2tpPath, m *l2tpMsg) {
	p := e.peers[path]
	if p == nil || m.Ns != 0 {
		return
	}
	digests := p.class.digests()
	nonce, hasNonce := m.get(avpAuthNonce)
	switch {
	case len(digests) > 0 && (!m.verifyDigest(digests, nil) || p.class.authenticated() != (hasNonce && len(nonce) > 0)):
		p.authFail++
		if p.conn == nil || p.conn.state != l2tpUp {
			p.reason = l2tpBadDigest
		}
		return
	case len(digests) == 0 && hasNonce:
		p.authFail++
		if p.conn == nil || p.conn.state != l2tpUp {
			p.reason = "the peer requires a digest"
		}
		return
	}
	if err := m.unhide(p.class.hideSecret()); err != nil {
		p.authFail++
		return
	}
	id, ok := m.u32(avpAssignedCCID)
	if !ok || id == 0 {
		return
	}
	for _, c := range e.conns { // the same one again: our SCCRP or an ACK got lost
		if c.path == path && c.rcc == id && !c.initiator {
			c.ch.recv(m, e.now)
			return
		}
	}
	// at most a few unanswered attempts, at a limited rate: the address may be forged
	p.tokens = min(l2tpSCCRQBurst, p.tokens+e.now.Sub(p.tokensAt).Seconds()*l2tpSCCRQRate)
	p.tokensAt = e.now
	if p.tokens < 1 {
		p.refused++
		return
	}
	p.tokens--
	if own := p.conn; own != nil && own.state == l2tpWaitReply { // both sides are connecting
		tie, has := m.get(avpTieBreaker)
		cmp := 1 // without a tie breaker the peer loses
		if has {
			cmp = bytes.Compare(tie, own.tie)
		}
		if cmp > 0 {
			return // the peer yields when it sees our SCCRQ
		}
		delete(e.conns, own.lcc)
		p.conn = nil
		p.retryAt = e.now.Add(l2tpJitter(l2tpBackoffMin))
		if cmp == 0 {
			return
		}
	}
	if len(p.pending) >= l2tpMaxPending {
		old := p.pending[0]
		delete(e.conns, old.lcc)
		p.pending = p.pending[1:]
		p.refused++
	}
	c := e.newConn(p, false)
	c.deadline = e.now.Add(min(l2tpSetupTimeout, p.class.setupTimeout()))
	c.rcc, c.state = id, l2tpWaitConn
	if hasNonce {
		c.peerNonce = bytes.Clone(nonce)
	}
	c.learn(m)
	p.pending = append(p.pending, c)
	c.ch.recv(m, e.now)
	if a := m.unknownMandatory(); a != "" {
		e.stop(c, 2, "unknown mandatory "+a)
		e.connLost(c, "")
		return
	}
	r := l2tp3Msg(l2tpSCCRP)
	e.describe(c, r)
	e.push(c, r)
}

func (c *l2tpConn) learn(m *l2tpMsg) {
	if v, ok := m.get(avpHostName); ok {
		c.host = l2tpText(v)
	}
	if v, ok := m.get(avpVendorName); ok {
		c.vendor = l2tpText(v)
	}
	c.peerRID, _ = m.u32(avpRouterID)
	if v, ok := m.u16(avpRecvWindow); ok {
		c.ch.setPeerWindow(v)
	}
	if v, ok := m.get(avpPWCapabilities); ok {
		c.pwTypes = []uint16{}
		for ; len(v) >= 2; v = v[2:] {
			c.pwTypes = append(c.pwTypes, binary.BigEndian.Uint16(v))
		}
	}
}

// handle processes a message that is authentic and in order.
func (e *l2tp3Engine) handle(c *l2tpConn, m *l2tpMsg) {
	if c.state == l2tpClosing {
		return
	}
	if err := m.unhide(c.secret); err != nil {
		e.fail(c, 2, err.Error())
		return
	}
	t := m.typ()
	known := l2tpMsgNames[t] != "" && m.AVPs[0].Vendor == 0
	if a := m.unknownMandatory(); a != "" && t != l2tpStopCCN && t != l2tpCDN {
		if t < l2tpICRQ || t > l2tpSLI {
			e.fail(c, 2, "unknown mandatory "+a)
			return
		}
		e.sessionAVPError(c, m, a)
		return
	}
	switch {
	case t == l2tpStopCCN:
		_, text := m.result()
		c.state, c.linger, c.deadline = l2tpClosing, true, e.now.Add(l2tpClosedLinger)
		c.ch.queue, c.ch.inflight = nil, 0
		e.connLost(c, "closed by the peer: "+text)
	case t == l2tpSCCRP && c.state == l2tpWaitReply:
		id, ok := m.u32(avpAssignedCCID)
		if !ok || id == 0 {
			e.fail(c, 2, "no control connection ID")
			return
		}
		nonce, has := m.get(avpAuthNonce)
		if has && len(c.digests) == 0 {
			e.fail(c, 4, "a digest is required and none is configured")
			return
		}
		if c.nonce != nil {
			c.peerNonce = bytes.Clone(nonce)
		}
		c.rcc = id
		c.learn(m)
		e.push(c, l2tp3Msg(l2tpSCCCN))
		e.established(c)
	case t == l2tpSCCCN && c.state == l2tpWaitConn:
		e.established(c)
	case t == l2tpSCCRP || t == l2tpSCCCN || t == l2tpSCCRQ:
		e.fail(c, 7, l2tpMsgName(t)+" in state "+l2tpStateNames[c.state])
	case t == l2tpHello || t == l2tpWEN:
	case c.state != l2tpUp:
		e.fail(c, 7, l2tpMsgName(t)+" in state "+l2tpStateNames[c.state])
	case t == l2tpICRQ:
		e.icrq(c, m)
	case t == l2tpICRP, t == l2tpICCN, t == l2tpSLI, t == l2tpCDN:
		e.sessionMsg(c, m, t)
	case t == l2tpOCRQ: // outgoing calls have no use between two circuits
		e.reject(c, m, 5, "outgoing calls are not supported")
	case known || !m.AVPs[0].Mandatory:
	default:
		e.fail(c, 2, "unknown message "+l2tpMsgName(t))
	}
}

// fail ends a connection because of what the peer sent.
func (e *l2tp3Engine) fail(c *l2tpConn, code uint16, text string) {
	e.stop(c, code, text)
	e.connLost(c, text)
}

// ---------------------------------------------------------------- sessions

func l2tpCircuit(active, first bool) uint16 {
	v := uint16(0)
	if active {
		v |= 1
	}
	if first {
		v |= 2
	}
	return v
}

func (e *l2tp3Engine) newSession(c *l2tpConn, pw *l2tpPW) *l2tpSess {
	s := &l2tpSess{pw: pw, conn: c, since: e.now, deadline: e.now.Add(l2tpSetupTimeout), active: pw.want.Active}
	for {
		s.lsid = l2tpRandomID()
		if e.sess[s.lsid] == nil && !e.reserved[s.lsid] {
			break
		}
	}
	if n := pw.want.Class.CookieSize; n > 0 {
		s.lcookie = l2tpRandom(n)
	}
	e.sess[s.lsid] = s
	pw.sess = s
	return s
}

func (e *l2tp3Engine) sessMsg(typ uint16, s *l2tpSess) *l2tpMsg {
	return l2tp3Msg(typ).addU32(avpLocalSession, true, s.lsid).addU32(avpRemoteSession, true, s.rsid)
}

// offer adds the parameters of a session to an ICRQ or ICRP.
func (e *l2tp3Engine) offer(s *l2tpSess, m *l2tpMsg) {
	w := &s.pw.want
	if len(s.lcookie) > 0 {
		m.add(avpAssignedCookie, true, s.lcookie)
	}
	m.addU16(avpCircuitStatus, true, l2tpCircuit(w.Active, true))
	if s.sublayer() {
		m.addU16(avpL2SpecificSub, true, 1)
	}
	if w.SeqRx {
		m.addU16(avpDataSequencing, true, 2)
	}
	if w.MTU > 0 {
		m.addU16(avpInterfaceMTU, false, uint16(w.MTU))
	}
}

// call opens the session of a pseudowire.
func (e *l2tp3Engine) call(c *l2tpConn, pw *l2tpPW) {
	if c.pwTypes != nil && !slices.Contains(c.pwTypes, pw.want.PWType) {
		pw.reason = "the peer does not support " + pwTypeName(pw.want.PWType) + " pseudowires"
		pw.retryAt = e.now.Add(l2tpBackoffMax)
		return
	}
	s := e.newSession(c, pw)
	s.state, s.tie = l2tpWaitReply, l2tpRandom(8)
	m := e.sessMsg(l2tpICRQ, s)
	e.serial++
	m.addU32(avpSerialNumber, false, e.serial)
	m.addU16(avpPWType, true, pw.want.PWType)
	m.add(avpRemoteEndID, true, []byte(strconv.FormatUint(uint64(pw.want.VCID), 10)))
	m.add(avpTieBreaker, true, s.tie)
	e.offer(s, m)
	e.push(c, m)
}

// reject answers an ICRQ or OCRQ for which there is no session.
func (e *l2tp3Engine) reject(c *l2tpConn, m *l2tpMsg, code uint16, text string) {
	rsid, _ := m.u32(avpLocalSession)
	r := l2tp3Msg(l2tpCDN)
	r.add(avpResultCode, true, l2tpResult(code, 0, text))
	r.addU32(avpLocalSession, true, 0).addU32(avpRemoteSession, true, rsid)
	e.push(c, r)
}

func (e *l2tp3Engine) sessionAVPError(c *l2tpConn, m *l2tpMsg, attr string) {
	if s := e.lookup(c, m); s != nil && m.typ() != l2tpICRQ {
		e.dropSession(s, 2, "unknown mandatory "+attr, true)
	} else if m.typ() == l2tpICRQ {
		e.reject(c, m, 2, "unknown mandatory "+attr)
	}
}

// dropSession forgets a session, tells the peer when asked to, and tries again later.
func (e *l2tp3Engine) dropSession(s *l2tpSess, code uint16, text string, tell bool) {
	if tell && s.conn.state == l2tpUp {
		m := l2tp3Msg(l2tpCDN)
		m.add(avpResultCode, true, l2tpResult(code, 0, text))
		m.addU32(avpLocalSession, true, s.lsid).addU32(avpRemoteSession, true, s.rsid)
		e.push(s.conn, m)
	}
	delete(e.sess, s.lsid)
	if pw := s.pw; pw.sess == s {
		pw.sess = nil
		if s.state == l2tpUp && e.now.Sub(s.since) > time.Minute {
			pw.backoff = 0
		}
		if text != "" {
			pw.reason = text
		}
		pw.backoff = l2tpNextBackoff(pw.backoff)
		pw.retryAt = e.now.Add(l2tpJitter(pw.backoff))
	}
	e.notify()
}

// lookup finds the session of a message: by our ID, which the peer echoes, or by the
// peer's when it does not know ours yet.
func (e *l2tp3Engine) lookup(c *l2tpConn, m *l2tpMsg) *l2tpSess {
	if id, ok := m.u32(avpRemoteSession); ok && id != 0 {
		if s := e.sess[id]; s != nil && s.conn == c {
			return s
		}
		return nil
	}
	if id, ok := m.u32(avpLocalSession); ok && id != 0 {
		for _, s := range e.sess {
			if s.conn == c && s.rsid == id {
				return s
			}
		}
	}
	return nil
}

// byEndID finds the pseudowire of a Remote End ID: the VC ID in decimal digits, as we
// send it, or as four octets.
func (p *l2tpPeer) byEndID(v []byte) *l2tpPW {
	find := func(id uint32) *l2tpPW {
		for _, pw := range p.pws {
			if pw.want.VCID == id && !pw.want.KeepaliveOnly && pw.want.Class.Name == p.class.Name {
				return pw
			}
		}
		return nil
	}
	if n, err := strconv.ParseUint(string(v), 10, 32); err == nil {
		if pw := find(uint32(n)); pw != nil {
			return pw
		}
	}
	if len(v) == 4 {
		return find(binary.BigEndian.Uint32(v))
	}
	return nil
}

// accept reads the peer's parameters. The code is 0 when they fit.
func (s *l2tpSess) accept(m *l2tpMsg) (code uint16, text string) {
	w := &s.pw.want
	if id, ok := m.u32(avpLocalSession); ok && id != 0 {
		s.rsid = id
	} else {
		return 2, "no session ID"
	}
	if v, ok := m.get(avpAssignedCookie); ok {
		if len(v) != 0 && len(v) != 4 && len(v) != 8 {
			return 2, "cookie of the wrong length"
		}
		s.rcookie = bytes.Clone(v)
	}
	if code, text = s.options(m); code != 0 {
		return code, text
	}
	if v, ok := m.u16(avpInterfaceMTU); ok {
		s.remoteMTU = int(v)
		if w.MTU != 0 && s.remoteMTU != w.MTU {
			return 23, fmt.Sprintf("MTU mismatch: local %d, remote %d", w.MTU, s.remoteMTU)
		}
	}
	return 0, ""
}

// options reads what may also come in an ICCN.
func (s *l2tpSess) options(m *l2tpMsg) (code uint16, text string) {
	if v, ok := m.u16(avpCircuitStatus); ok {
		s.remoteAct = v&1 != 0
	}
	if v, ok := m.u16(avpL2SpecificSub); ok {
		if v > 1 {
			return 5, fmt.Sprintf("L2-specific sublayer %d is not supported", v)
		}
		s.peerSub = v == 1
	}
	if v, ok := m.u16(avpDataSequencing); ok {
		s.peerSeq = v != 0
	}
	if s.peerSeq && !s.peerSub {
		return 15, "sequencing without an L2-specific sublayer"
	}
	return 0, ""
}

func (e *l2tp3Engine) icrq(c *l2tpConn, m *l2tpMsg) {
	end, _ := m.get(avpRemoteEndID)
	pw := c.peer.byEndID(end)
	if pw == nil {
		e.reject(c, m, 24, "no such VC ID")
		return
	}
	if t, ok := m.u16(avpPWType); !ok || t != pw.want.PWType {
		pw.reason = fmt.Sprintf("PW type mismatch: local %s, remote %s", pwTypeName(pw.want.PWType), pwTypeName(t))
		e.reject(c, m, 14, "")
		return
	}
	if old := pw.sess; old != nil {
		if old.state == l2tpWaitReply {
			tie, has := m.get(avpTieBreaker)
			cmp := 1
			if has {
				cmp = bytes.Compare(tie, old.tie)
			}
			if cmp > 0 {
				e.reject(c, m, 13, "")
				return
			}
			e.dropSession(old, 13, "", cmp == 0)
			if cmp == 0 {
				e.reject(c, m, 13, "")
				return
			}
		} else {
			e.dropSession(old, 3, "", true) // the peer starts over
		}
	}
	s := e.newSession(c, pw)
	s.state = l2tpWaitConn
	if code, text := s.accept(m); code != 0 {
		e.dropSession(s, code, text, true)
		return
	}
	r := e.sessMsg(l2tpICRP, s)
	e.offer(s, r)
	e.push(c, r)
}

func (e *l2tp3Engine) sessionMsg(c *l2tpConn, m *l2tpMsg, t uint16) {
	s := e.lookup(c, m)
	if s == nil {
		if t == l2tpICRP {
			e.reject(c, m, 16, "no such session")
		}
		return
	}
	switch {
	case t == l2tpCDN:
		code, text := m.result()
		e.dropSession(s, 0, "closed by the peer: "+text, false)
		if code == 13 && s.pw.sess == nil { // the peer's own ICRQ is on its way
			s.pw.reason = ""
		}
	case t == l2tpICRP && s.state == l2tpWaitReply:
		before := s.pw.want.needSub()
		if code, text := s.accept(m); code != 0 {
			e.dropSession(s, code, text, true)
			return
		}
		r := e.sessMsg(l2tpICCN, s)
		if s.sublayer() && !before {
			r.addU16(avpL2SpecificSub, true, 1) // the peer wants it: both ways
		}
		if s.active != s.pw.want.Active {
			s.active = s.pw.want.Active
			r.addU16(avpCircuitStatus, true, l2tpCircuit(s.active, false))
		}
		e.push(c, r)
		e.sessionUp(s)
	case t == l2tpICCN && s.state == l2tpWaitConn:
		if code, text := s.options(m); code != 0 {
			e.dropSession(s, code, text, true)
			return
		}
		if s.sublayer() != s.peerSub {
			e.dropSession(s, 5, "the L2-specific sublayer must be used in both directions", true)
			return
		}
		e.sessionUp(s)
	case t == l2tpSLI:
		if v, ok := m.u16(avpCircuitStatus); ok {
			s.remoteAct = v&1 != 0
			e.notify()
		}
	default:
		e.dropSession(s, 16, l2tpMsgName(t)+" in state "+l2tpStateNames[s.state], true)
	}
}

func (e *l2tp3Engine) sessionUp(s *l2tpSess) {
	s.state, s.since = l2tpUp, e.now
	s.pw.reason = ""
	if w := s.pw.want; s.active != w.Active { // changed since our offer
		s.active = w.Active
		e.push(s.conn, e.sessMsg(l2tpSLI, s).addU16(avpCircuitStatus, true, l2tpCircuit(w.Active, false)))
	}
	e.notify()
}
