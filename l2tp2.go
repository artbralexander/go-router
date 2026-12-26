package main

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// L2TP version 2 (RFC 2661), see docs/l2tp.md: tunnels that carry PPP sessions over UDP
// port 1701. This router is the LNS, which ends the PPP sessions of remote users
// ("accept-dialin"), or the LAC, which passes the PPP sessions of a PPPoE port on
// ("request-dialin"). The engine is pure: Input and Tick drive it with the time, and it
// acts through l2tp2Env. The codec and the reliable delivery are those of version 3
// (l2tp_msg.go, l2tp_chan.go).
//
// Whoever can send a datagram can send an SCCRQ, with any source address. So before the
// peer has shown that it receives our answers (its SCCCN) a tunnel has no socket and no
// kernel state, there is a limit to such tunnels per address and in total (the oldest
// goes first: a real client has answered long since), and to the rate of requests.

const (
	l2tpPort = 1701

	l2tp2MaxHalf     = 256 // tunnels that wait for their SCCCN
	l2tp2MaxHalfPeer = 8   // of one address, and those that carry no session
	l2tp2MaxTunnels  = 4096
	l2tp2Rate        = 100 // SCCRQ per second, with twice that at once
	l2tp2Setup       = 20 * time.Second
	l2tp2IdleTunnel  = 60 * time.Second // a tunnel without sessions
	l2tp2Linger      = 31 * time.Second // RFC 2661 section 5.7: a closed tunnel still acknowledges
	l2tp2Hello       = 60 * time.Second
)

// attribute types that only version 2 has
const (
	avpAssignedTunnel  = 9
	avpChallenge       = 11
	avpChallengeResp   = 13
	avpAssignedSession = 14
	avpFramingType     = 19
	avpCalledNumber    = 21
	avpCallingNumber   = 22
	avpTxConnectSpeed  = 24
	avpSequencingReq   = 39
)

// l2tp2Path is where a tunnel's packets go.
type l2tp2Path struct {
	VRF    string
	Local  netip.Addr
	Remote netip.AddrPort
}

// l2tp2Group is a vpdn-group as the engine needs it.
type l2tp2Group struct {
	Name     string
	Accept   bool // LNS; else LAC
	VRF      string
	Source   netip.Addr // not valid: any
	From     string     // accept only this host name
	Host     string     // our name
	To       []netip.Addr
	Secret   string
	Auth     bool // the peer must know Secret
	Hidden   bool
	Hello    time.Duration
	Window   int
	Sessions int    // limit; 0 is none
	Key      string // what else ends the tunnels when it changes: PPP settings, IPsec
}

// l2tp2ID names a session on this router.
type l2tp2ID struct{ Tunnel, Session uint16 }

type l2tp2TunInfo struct {
	Path       l2tp2Path
	ID, PeerID uint16
	Group      string
	Gen        uint64 // tells it from another tunnel that had the ID before
}

type l2tp2SessInfo struct {
	l2tp2ID
	Gen                     uint64 // tells it from another session that had the ID before
	PeerTunnel, PeerSession uint16
	Path                    l2tp2Path
	Group                   string
	Accept                  bool
	Seq                     bool // the peer wants sequence numbers in data packets
	Calling                 string
	Token                   any // of Open
}

// l2tp2Env is what the engine acts through. It is called with the engine locked and must
// not call back, nor wait for anything: all tunnels' acknowledgements and hellos would wait
// too. So TunnelUp and SessionUp are orders. What became of them is told afterwards, with
// TunnelFailed, SessionStarted and SessionEnd; the answers may come after the tunnel or the
// session has gone.
type l2tp2Env interface {
	Send(l2tp2Path, []byte)
	TunnelUp(l2tp2TunInfo)
	TunnelDown(id uint16)
	SessionUp(l2tp2SessInfo)
	SessionDown(s l2tp2SessInfo, reason string) // also of a session that never came up
}

type l2tp2State int

const (
	l2tp2WaitReply l2tp2State = iota // sent SCCRQ or ICRQ
	l2tp2WaitConn                    // sent SCCRP or ICRP
	l2tp2WaitTunnel
	l2tp2Connecting // a session whose SessionUp has no answer yet
	l2tp2Up
	l2tp2Closing
)

func (s l2tp2State) String() string {
	return [...]string{"wait-reply", "wait-connect", "wait-tunnel", "connecting", "established", "closing"}[s]
}

type l2tp2Tun struct {
	id, peerID uint16
	gen        uint64
	path       l2tp2Path
	group      *l2tp2Group
	initiator  bool
	state      l2tp2State
	ch         *l2tpChan
	created    time.Time
	since      time.Time // up
	deadline   time.Time // of the setup, or of closing
	empty      time.Time // without sessions since
	challenge  []byte    // ours
	peerName   string
	vendor     string
	kernel     bool // TunnelUp was called
	stopSent   bool // our StopCCN is queued or sent
	sess       map[uint16]*l2tp2Sess
}

type l2tp2Sess struct {
	info    l2tp2SessInfo
	state   l2tp2State
	created time.Time
	since   time.Time
}

type l2tp2Engine struct {
	mu      sync.Mutex
	env     l2tp2Env
	log     *slog.Logger
	groups  []*l2tp2Group
	tunnels map[uint16]*l2tp2Tun
	now     time.Time
	next    map[string]int // LAC: which address of "initiate-to" is tried next
	serial  uint32
	gen     uint64
	tokens  float64
	filled  time.Time

	stats L2TP2Stats
}

// L2TP2Stats counts what the engine refused.
type L2TP2Stats struct {
	Refused   uint64 `json:"refused"`      // tunnels and calls
	AuthFail  uint64 `json:"auth_failed"`  // tunnel authentication
	Limited   uint64 `json:"rate_limited"` // tunnel requests over the rate
	Evicted   uint64 `json:"half_open_dropped"`
	Malformed uint64 `json:"malformed"`
}

func newL2TP2Engine(env l2tp2Env, log *slog.Logger) *l2tp2Engine {
	return &l2tp2Engine{env: env, log: log, tunnels: map[uint16]*l2tp2Tun{}, next: map[string]int{}, tokens: 2 * l2tp2Rate}
}

func l2tp2Msg(typ uint16) *l2tpMsg {
	return (&l2tpMsg{Ver: 2}).addU16(avpMessageType, true, typ)
}

// l2tp2Response is the CHAP-like answer to a challenge (section 5.1.1). The type of the
// message that carries it is hashed, so the two directions never give the same value.
func l2tp2Response(typ uint16, secret string, challenge []byte) []byte {
	h := md5.New()
	h.Write([]byte{byte(typ)})
	h.Write([]byte(secret))
	h.Write(challenge)
	return h.Sum(nil)
}

func l2tp2FreeID(used func(uint16) bool) uint16 {
	for range 100000 {
		if v := binary.BigEndian.Uint16(l2tpRandom(2)); v != 0 && !used(v) {
			return v
		}
	}
	return 0
}

// SetGroups takes over a configuration. Tunnels of a group that changed end.
func (e *l2tp2Engine) SetGroups(groups []l2tp2Group, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	var out []*l2tp2Group
	for i := range groups {
		out = append(out, &groups[i])
	}
	for _, t := range e.tunnels {
		if t.state == l2tp2Closing {
			continue
		}
		i := slices.IndexFunc(out, func(g *l2tp2Group) bool { return g.Name == t.group.Name && g.keeps(t) })
		if i < 0 {
			e.stop(t, 6, 0, "configuration changed")
			continue
		}
		g := *out[i] // what this tunnel was opened with stays: both ends know it
		g.Host, g.Secret, g.Auth, g.Hidden, g.Window = t.group.Host, t.group.Secret, t.group.Auth, t.group.Hidden, t.group.Window
		t.group = &g
	}
	// a named peer before any peer, an address before every address
	slices.SortStableFunc(out, func(a, b *l2tp2Group) int { return b.rank() - a.rank() })
	e.groups = out
}

// keeps reports whether a tunnel of the group's earlier form may stay.
func (g *l2tp2Group) keeps(t *l2tp2Tun) bool {
	o := t.group
	return g.Accept == o.Accept && g.VRF == o.VRF && g.Source == o.Source && strings.EqualFold(g.From, o.From) && g.Key == o.Key &&
		(g.Accept || slices.Contains(g.To, t.path.Remote.Addr()))
}

func (g *l2tp2Group) rank() (n int) {
	if g.From != "" {
		n += 2
	}
	if g.Source.IsValid() {
		n++
	}
	return n
}

// ---------------------------------------------------------------- receiving

// Input takes a datagram. Data packets, which the kernel handles, and everything that
// belongs to no tunnel are ignored.
func (e *l2tp2Engine) Input(path l2tp2Path, b []byte, now time.Time) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	m, err := l2tpDecode(b)
	if err != nil || m.Ver != 2 {
		e.stats.Malformed++
		return
	}
	if m.ID == 0 {
		if m.typ() == l2tpSCCRQ && m.SID == 0 {
			e.sccrq(path, m)
		}
		return
	}
	t := e.tunnels[uint16(m.ID)]
	if t == nil || t.path.VRF != path.VRF || t.path.Local != path.Local || t.path.Remote.Addr() != path.Remote.Addr() {
		return
	}
	if t.path.Remote.Port() != path.Remote.Port() {
		// the peer may answer our SCCRQ from another port, and keeps it then
		if !t.initiator || t.state != l2tp2WaitReply || m.typ() != l2tpSCCRP {
			return
		}
		t.path.Remote = path.Remote
	}
	for _, m := range t.ch.recv(m, now) {
		if t.state != l2tp2Closing {
			e.handle(t, m)
		}
	}
	e.flush(t)
}

func (e *l2tp2Engine) flush(t *l2tp2Tun) {
	send := func(m *l2tpMsg) { e.send(t, m) }
	if t.ch.flush(e.now, send) {
		e.send(t, &l2tpMsg{Ver: 2, Ns: t.ch.ns, Nr: t.ch.nr})
	}
	if t.stopSent && len(t.ch.queue) == 0 {
		delete(e.tunnels, t.id) // the StopCCN has arrived
	}
}

func (e *l2tp2Engine) send(t *l2tp2Tun, m *l2tpMsg) {
	m.ID = uint32(t.peerID)
	e.env.Send(t.path, m.encode())
}

func (e *l2tp2Engine) push(t *l2tp2Tun, m *l2tpMsg) {
	if t.group.Hidden && t.group.Secret != "" {
		m.hide(t.group.Secret)
	}
	t.ch.push(m)
}

// allowed is the limit to tunnel requests (a token bucket).
func (e *l2tp2Engine) allowed() bool {
	if !e.filled.IsZero() {
		e.tokens = min(2*l2tp2Rate, e.tokens+e.now.Sub(e.filled).Seconds()*l2tp2Rate)
	}
	e.filled = e.now
	if e.tokens < 1 {
		e.stats.Limited++
		return false
	}
	e.tokens--
	return true
}

// sccrq answers a request for a tunnel.
func (e *l2tp2Engine) sccrq(path l2tp2Path, m *l2tpMsg) {
	name := ""
	if v, ok := m.get(avpHostName); ok {
		name = l2tpText(v)
	}
	var g *l2tp2Group
	for _, x := range e.groups {
		if x.Accept && x.VRF == path.VRF && (!x.Source.IsValid() || x.Source == path.Local) && (x.From == "" || strings.EqualFold(x.From, name)) {
			g = x
			break
		}
	}
	var unhide error
	if g != nil {
		unhide = m.unhide(g.Secret)
	}
	peerID, _ := m.u16(avpAssignedTunnel)
	var half []*l2tp2Tun
	samePeer := 0 // tunnels of this address that carry nothing
	for _, t := range e.tunnels {
		if peerID != 0 && !t.initiator && t.state != l2tp2Closing && t.path == path && t.peerID == peerID {
			t.ch.recv(m, e.now) // sent again: acknowledge it
			e.flush(t)
			return
		}
		if t.state == l2tp2WaitConn {
			half = append(half, t)
		}
		if t.state != l2tp2Closing && len(t.sess) == 0 && t.path.Remote.Addr() == path.Remote.Addr() {
			samePeer++
		}
	}
	if !e.allowed() || samePeer >= l2tp2MaxHalfPeer {
		return
	}
	refuse := func(code, errCode uint16, text string) {
		e.stats.Refused++
		e.log.Info("l2tp: tunnel refused", "peer", path.Remote.String(), "host", name, "reason", text)
		if peerID == 0 {
			return
		}
		r := l2tp2Msg(l2tpStopCCN).addU16(avpAssignedTunnel, true, l2tp2FreeID(func(uint16) bool { return false })).
			add(avpResultCode, true, l2tpResult(code, errCode, ""))
		r.ID, r.Nr = uint32(peerID), m.Ns+1
		e.env.Send(path, r.encode())
	}
	switch {
	case g == nil:
		refuse(4, 0, "no vpdn-group accepts it")
		return
	case unhide != nil:
		refuse(4, 0, unhide.Error())
		return
	case peerID == 0 || m.Ns != 0:
		e.stats.Malformed++
		return
	}
	if v, _ := m.u16(avpProtoVersion); v != 0x0100 {
		refuse(5, 0x0100, "not protocol version 1.0")
		return
	}
	if a := m.unknownMandatory(); a != "" {
		refuse(2, 8, "it requires "+a)
		return
	}
	challenge, asked := m.get(avpChallenge)
	if asked && g.Secret == "" {
		refuse(4, 0, "it wants tunnel authentication, and the group has no password")
		return
	}
	if len(e.tunnels) >= l2tp2MaxTunnels {
		refuse(2, 4, "too many tunnels")
		return
	}
	if len(half) >= l2tp2MaxHalf {
		old := slices.MinFunc(half, func(a, b *l2tp2Tun) int { return a.created.Compare(b.created) })
		delete(e.tunnels, old.id)
		e.stats.Evicted++
	}
	t := e.newTunnel(g, path, false)
	if t == nil {
		return
	}
	t.peerID, t.state = peerID, l2tp2WaitConn
	t.ch.Retries = 2 // not to be a means to flood somebody else; the peer asks again
	t.learn(m)
	t.ch.recv(m, e.now)
	r := e.describe(t, l2tpSCCRP)
	if asked {
		r.add(avpChallengeResp, true, l2tp2Response(l2tpSCCRP, g.Secret, challenge))
	}
	e.push(t, r)
	e.flush(t)
}

func (e *l2tp2Engine) newTunnel(g *l2tp2Group, path l2tp2Path, initiator bool) *l2tp2Tun {
	id := l2tp2FreeID(func(v uint16) bool { return e.tunnels[v] != nil })
	if id == 0 {
		return nil
	}
	e.gen++
	t := &l2tp2Tun{id: id, gen: e.gen, path: path, group: g, initiator: initiator, created: e.now, deadline: e.now.Add(l2tp2Setup), empty: e.now,
		sess: map[uint16]*l2tp2Sess{}, ch: newL2TPChan(5, time.Second, 8*time.Second, g.Window, e.now)}
	e.tunnels[id] = t
	return t
}

// describe starts an SCCRQ or SCCRP.
func (e *l2tp2Engine) describe(t *l2tp2Tun, typ uint16) *l2tpMsg {
	m := l2tp2Msg(typ).addU16(avpProtoVersion, true, 0x0100).
		addU32(avpFramingCaps, true, 3).
		add(avpHostName, true, []byte(t.group.Host)).
		add(avpVendorName, false, []byte("bgprouter")).
		addU16(avpAssignedTunnel, true, t.id).
		addU16(avpRecvWindow, true, uint16(t.group.Window))
	if t.group.Auth {
		t.challenge = l2tpRandom(16)
		m.add(avpChallenge, true, t.challenge)
	}
	return m
}

func (t *l2tp2Tun) learn(m *l2tpMsg) {
	if v, ok := m.get(avpHostName); ok {
		t.peerName = l2tpText(v)
	}
	if v, ok := m.get(avpVendorName); ok {
		t.vendor = l2tpText(v)
	}
	if v, ok := m.u16(avpRecvWindow); ok {
		t.ch.setPeerWindow(v)
	}
}

// authentic checks the answer to our challenge.
func (e *l2tp2Engine) authentic(t *l2tp2Tun, m *l2tpMsg) bool {
	if !t.group.Auth {
		return true
	}
	v, _ := m.get(avpChallengeResp)
	return subtle.ConstantTimeCompare(v, l2tp2Response(m.typ(), t.group.Secret, t.challenge)) == 1
}

func (e *l2tp2Engine) handle(t *l2tp2Tun, m *l2tpMsg) {
	if err := m.unhide(t.group.Secret); err != nil {
		e.stop(t, 2, 6, err.Error())
		return
	}
	typ := m.typ()
	switch typ {
	case l2tpStopCCN:
		_, text := m.result()
		e.log.Info("l2tp: the peer closed the tunnel", "tunnel", t.id, "peer", t.name(), "reason", text)
		e.lost(t, "the peer closed the tunnel: "+text)
		t.state, t.deadline = l2tp2Closing, e.now.Add(l2tp2Linger)
		t.ch.queue, t.ch.inflight = nil, 0
		return
	case l2tpHello:
		return
	}
	if a := m.unknownMandatory(); a != "" {
		if s := t.sess[m.SID]; s != nil {
			e.hangUp(t, s, 2, 8, "it requires "+a)
		} else {
			e.stop(t, 2, 8, "it requires "+a)
		}
		return
	}
	switch {
	case typ == l2tpSCCRP && t.initiator && t.state == l2tp2WaitReply:
		id, _ := m.u16(avpAssignedTunnel)
		if v, _ := m.u16(avpProtoVersion); id == 0 || v != 0x0100 {
			e.stop(t, 2, 6, "a bad SCCRP")
			return
		}
		t.peerID = id
		t.learn(m)
		if !e.authentic(t, m) {
			e.stats.AuthFail++
			e.stop(t, 4, 0, "the peer does not know the tunnel password")
			return
		}
		c := l2tp2Msg(l2tpSCCCN)
		if v, ok := m.get(avpChallenge); ok {
			if t.group.Secret == "" {
				e.stop(t, 4, 0, "the peer wants tunnel authentication, and the group has no password")
				return
			}
			c.add(avpChallengeResp, true, l2tp2Response(l2tpSCCCN, t.group.Secret, v))
		}
		e.push(t, c)
		e.established(t)
	case typ == l2tpSCCCN && !t.initiator && t.state == l2tp2WaitConn:
		if !e.authentic(t, m) {
			e.stats.AuthFail++
			e.stop(t, 4, 0, "the peer does not know the tunnel password")
			return
		}
		t.ch.Retries = 5
		e.established(t)
	case t.state != l2tp2Up:
		e.stop(t, 7, 0, "unexpected "+l2tpMsgName(typ))
	case typ == l2tpICRQ:
		e.icrq(t, m)
	case typ == l2tpOCRQ:
		if id, _ := m.u16(avpAssignedSession); id != 0 {
			e.refuseCall(t, id, 5, "outgoing calls are not supported")
		}
	case typ == l2tpICRP, typ == l2tpICCN, typ == l2tpCDN:
		s := t.sess[m.SID]
		if typ == l2tpCDN && m.SID == 0 { // it does not know our ID yet
			id, _ := m.u16(avpAssignedSession)
			for _, x := range t.sess {
				if id != 0 && x.info.PeerSession == id {
					s = x
				}
			}
		}
		if s != nil {
			e.sessionMsg(t, s, m)
		}
	case typ == l2tpWEN, typ == l2tpSLI:
	case m.AVPs[0].Mandatory:
		e.stop(t, 2, 8, "unknown message "+l2tpMsgName(typ))
	}
}

func (t *l2tp2Tun) name() string {
	if t.peerName != "" {
		return t.peerName + " (" + t.path.Remote.String() + ")"
	}
	return t.path.Remote.String()
}

func (e *l2tp2Engine) established(t *l2tp2Tun) {
	e.env.TunnelUp(l2tp2TunInfo{Path: t.path, ID: t.id, PeerID: t.peerID, Group: t.group.Name, Gen: t.gen})
	t.kernel, t.state, t.since, t.empty = true, l2tp2Up, e.now, e.now
	e.log.Info("l2tp: tunnel up", "tunnel", t.id, "peer", t.name(), "group", t.group.Name)
	for _, s := range t.sess {
		e.call(t, s)
	}
}

// TunnelFailed ends a tunnel that the kernel does not take.
func (e *l2tp2Engine) TunnelFailed(i l2tp2TunInfo, reason string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	if t := e.tunnels[i.ID]; t != nil && t.gen == i.Gen {
		e.stop(t, 2, 6, reason)
	}
}

// ---------------------------------------------------------------- closing

// lost ends the sessions and the kernel's part of a tunnel.
func (e *l2tp2Engine) lost(t *l2tp2Tun, reason string) {
	for _, s := range t.sess {
		e.dropSession(t, s, reason)
	}
	if t.kernel {
		t.kernel = false
		e.env.TunnelDown(t.id)
	}
}

// stop closes a tunnel with a StopCCN.
func (e *l2tp2Engine) stop(t *l2tp2Tun, code, errCode uint16, reason string) {
	if t.state == l2tp2Closing {
		return
	}
	e.log.Info("l2tp: tunnel closed", "tunnel", t.id, "peer", t.name(), "reason", reason)
	if t.initiator && t.state != l2tp2Up {
		e.next[t.group.Name]++ // the next address
	}
	e.lost(t, reason)
	t.state, t.deadline = l2tp2Closing, e.now.Add(l2tp2Linger)
	if len(t.ch.queue) > 0 { // nothing before the StopCCN that was not sent yet
		t.ch.queue = t.ch.queue[:l2tpSeqDiff(t.ch.sentMax, t.ch.queue[0].Ns)]
		t.ch.ns = t.ch.sentMax
	}
	if t.peerID == 0 {
		delete(e.tunnels, t.id)
		return
	}
	t.stopSent = true
	e.push(t, l2tp2Msg(l2tpStopCCN).addU16(avpAssignedTunnel, true, t.id).add(avpResultCode, true, l2tpResult(code, errCode, "")))
	e.flush(t)
}

func (e *l2tp2Engine) dropSession(t *l2tp2Tun, s *l2tp2Sess, reason string) {
	delete(t.sess, s.info.Session)
	if len(t.sess) == 0 {
		t.empty = e.now
	}
	e.env.SessionDown(s.info, reason)
}

// hangUp ends a session with a CDN.
func (e *l2tp2Engine) hangUp(t *l2tp2Tun, s *l2tp2Sess, code, errCode uint16, reason string) {
	e.log.Info("l2tp: session closed", "tunnel", t.id, "session", s.info.Session, "peer", t.name(), "reason", reason)
	if s.state != l2tp2WaitTunnel {
		m := l2tp2Msg(l2tpCDN).add(avpResultCode, true, l2tpResult(code, errCode, "")).addU16(avpAssignedSession, true, s.info.Session)
		m.SID = s.info.PeerSession
		e.push(t, m)
	}
	e.dropSession(t, s, reason)
}

// ---------------------------------------------------------------- sessions

func (e *l2tp2Engine) refuseCall(t *l2tp2Tun, peer, code uint16, reason string) {
	e.stats.Refused++
	e.log.Info("l2tp: call refused", "tunnel", t.id, "peer", t.name(), "reason", reason)
	m := l2tp2Msg(l2tpCDN).add(avpResultCode, true, l2tpResult(code, 0, "")).
		addU16(avpAssignedSession, true, l2tp2FreeID(func(v uint16) bool { return t.sess[v] != nil }))
	m.SID = peer
	e.push(t, m)
}

func (e *l2tp2Engine) groupSessions(g *l2tp2Group) (n int) {
	for _, t := range e.tunnels {
		if t.group.Name == g.Name {
			n += len(t.sess)
		}
	}
	return n
}

func (e *l2tp2Engine) newSession(t *l2tp2Tun) *l2tp2Sess {
	id := l2tp2FreeID(func(v uint16) bool { return t.sess[v] != nil })
	e.gen++
	s := &l2tp2Sess{created: e.now, info: l2tp2SessInfo{l2tp2ID: l2tp2ID{t.id, id}, Gen: e.gen, Path: t.path, Group: t.group.Name, Accept: t.group.Accept}}
	t.sess[id] = s
	return s
}

func (e *l2tp2Engine) icrq(t *l2tp2Tun, m *l2tpMsg) {
	peer, _ := m.u16(avpAssignedSession)
	switch {
	case peer == 0:
		e.stats.Malformed++ // nothing could name the call in an answer
		return
	case !t.group.Accept:
		e.refuseCall(t, peer, 5, "the group does not accept calls")
		return
	case t.group.Sessions > 0 && e.groupSessions(t.group) >= t.group.Sessions:
		e.refuseCall(t, peer, 4, "session limit reached")
		return
	}
	for _, s := range t.sess {
		if s.info.PeerSession == peer {
			e.refuseCall(t, peer, 2, "the peer uses one session ID twice")
			return
		}
	}
	s := e.newSession(t)
	s.info.PeerSession, s.state = peer, l2tp2WaitConn
	if v, ok := m.get(avpCallingNumber); ok {
		s.info.Calling = l2tpText(v)
	}
	r := l2tp2Msg(l2tpICRP).addU16(avpAssignedSession, true, s.info.Session)
	r.SID = peer
	e.push(t, r)
}

func (e *l2tp2Engine) sessionMsg(t *l2tp2Tun, s *l2tp2Sess, m *l2tpMsg) {
	switch typ := m.typ(); {
	case typ == l2tpCDN:
		_, text := m.result()
		e.log.Info("l2tp: the peer closed the session", "tunnel", t.id, "session", s.info.Session, "reason", text)
		e.dropSession(t, s, "the peer closed the session: "+text)
	case typ == l2tpICRP && s.state == l2tp2WaitReply:
		if s.info.PeerSession, _ = m.u16(avpAssignedSession); s.info.PeerSession == 0 {
			e.hangUp(t, s, 2, 6, "a bad ICRP")
			return
		}
		r := l2tp2Msg(l2tpICCN).addU32(avpTxConnectSpeed, true, 100_000_000).addU32(avpFramingType, true, 1)
		r.SID = s.info.PeerSession
		e.push(t, r)
		e.sessionUp(t, s)
	case typ == l2tpICCN && s.state == l2tp2WaitConn:
		_, s.info.Seq = m.get(avpSequencingReq)
		e.sessionUp(t, s)
	default:
		e.hangUp(t, s, 2, 6, "unexpected "+l2tpMsgName(typ))
	}
}

func (e *l2tp2Engine) sessionUp(t *l2tp2Tun, s *l2tp2Sess) {
	s.info.PeerTunnel, s.info.Path = t.peerID, t.path
	s.state, s.created = l2tp2Connecting, e.now
	e.env.SessionUp(s.info)
}

// find returns the session that i was about, unless it has gone.
func (e *l2tp2Engine) find(i l2tp2SessInfo) (*l2tp2Tun, *l2tp2Sess) {
	if t := e.tunnels[i.Tunnel]; t != nil {
		if s := t.sess[i.Session]; s != nil && s.info.Gen == i.Gen {
			return t, s
		}
	}
	return nil, nil
}

// SessionStarted answers SessionUp: PPP runs, or the bridge stands.
func (e *l2tp2Engine) SessionStarted(i l2tp2SessInfo, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	if t, s := e.find(i); s != nil && s.state == l2tp2Connecting {
		s.state, s.since = l2tp2Up, now
		e.log.Info("l2tp: session up", "tunnel", t.id, "session", s.info.Session, "peer", t.name())
	}
}

// SessionEnd ends a session: it could not be started, or its PPP link has ended.
func (e *l2tp2Engine) SessionEnd(i l2tp2SessInfo, reason string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	if t, s := e.find(i); s != nil {
		code := uint16(3) // administrative reasons
		if s.state == l2tp2Connecting {
			code = 4 // no facilities, temporarily
		}
		e.hangUp(t, s, code, 0, reason)
		e.flush(t)
	}
}

// call sends the ICRQ of a session that waited for its tunnel.
func (e *l2tp2Engine) call(t *l2tp2Tun, s *l2tp2Sess) {
	e.serial++
	m := l2tp2Msg(l2tpICRQ).addU16(avpAssignedSession, true, s.info.Session).addU32(avpSerialNumber, true, e.serial)
	if s.info.Calling != "" {
		m.add(avpCallingNumber, false, []byte(s.info.Calling))
	}
	s.state, s.created = l2tp2WaitReply, e.now
	e.push(t, m)
}

// Open makes a session of a LAC group to its LNS, over the group's tunnel. What becomes
// of it is told by SessionUp and SessionDown, with the token.
func (e *l2tp2Engine) Open(group, calling string, token any, local func(l2tp2Group, netip.Addr) (netip.Addr, error), now time.Time) (l2tp2ID, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	i := slices.IndexFunc(e.groups, func(g *l2tp2Group) bool { return g.Name == group && !g.Accept })
	if i < 0 || len(e.groups[i].To) == 0 {
		return l2tp2ID{}, fmt.Errorf("vpdn-group %s has no L2TP network server", group)
	}
	g := e.groups[i]
	if g.Sessions > 0 && e.groupSessions(g) >= g.Sessions {
		return l2tp2ID{}, errors.New("session limit reached")
	}
	var t *l2tp2Tun
	for _, x := range e.tunnels {
		if x.group.Name == g.Name && x.state != l2tp2Closing {
			t = x
		}
	}
	if t == nil {
		to := g.To[e.next[g.Name]%len(g.To)]
		from, err := local(*g, to)
		if err != nil {
			e.next[g.Name]++
			return l2tp2ID{}, err
		}
		if t = e.newTunnel(g, l2tp2Path{VRF: g.VRF, Local: from, Remote: netip.AddrPortFrom(to, l2tpPort)}, true); t == nil {
			return l2tp2ID{}, errors.New("no free tunnel ID")
		}
		e.push(t, e.describe(t, l2tpSCCRQ))
	}
	s := e.newSession(t)
	s.state, s.info.Calling, s.info.Token = l2tp2WaitTunnel, calling, token
	if t.state == l2tp2Up {
		e.call(t, s)
	}
	e.flush(t)
	return s.info.l2tp2ID, nil
}

// Hangup ends a session: its PPP link is gone, or an operator said so.
func (e *l2tp2Engine) Hangup(id l2tp2ID, reason string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	t := e.tunnels[id.Tunnel]
	if t == nil || t.sess[id.Session] == nil {
		return false
	}
	e.hangUp(t, t.sess[id.Session], 3, 0, reason)
	e.flush(t)
	return true
}

// Stop closes one tunnel, or all with 0. It returns how many.
func (e *l2tp2Engine) Stop(id uint16, reason string, now time.Time) (n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	for _, t := range e.tunnels {
		if (id == 0 || t.id == id) && t.state != l2tp2Closing {
			e.stop(t, 6, 0, reason)
			n++
		}
	}
	return n
}

// Unheard reports whether a peer has not acknowledged yet that its tunnel is closed.
func (e *l2tp2Engine) Unheard() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.tunnels {
		if t.stopSent {
			return true
		}
	}
	return false
}

// Tick does what time asks for. Call it about once a second.
func (e *l2tp2Engine) Tick(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
	for _, t := range e.tunnels {
		if !t.ch.tick(now, func(m *l2tpMsg) { e.send(t, m) }) {
			if t.state != l2tp2Closing && t.state != l2tp2WaitConn {
				e.log.Warn("l2tp: the peer does not answer", "tunnel", t.id, "peer", t.name())
				if t.initiator && t.state != l2tp2Up {
					e.next[t.group.Name]++
				}
			}
			e.lost(t, "the peer does not answer")
			delete(e.tunnels, t.id)
			continue
		}
		if t.state == l2tp2Closing {
			if now.After(t.deadline) {
				delete(e.tunnels, t.id)
			}
			continue
		}
		for _, s := range t.sess {
			if s.state != l2tp2Up && s.state != l2tp2WaitTunnel && now.Sub(s.created) > l2tp2Setup {
				e.hangUp(t, s, 2, 6, "the call was not completed in time")
			}
		}
		switch {
		case t.state != l2tp2Up && now.After(t.deadline):
			if t.state == l2tp2WaitConn {
				delete(e.tunnels, t.id)
				continue
			}
			e.stop(t, 1, 0, "the tunnel was not completed in time")
		case t.state == l2tp2Up && len(t.sess) == 0 && now.Sub(t.empty) > l2tp2IdleTunnel:
			e.stop(t, 1, 0, "no sessions")
		case t.state == l2tp2Up && now.Sub(t.ch.lastRx) >= t.group.Hello && len(t.ch.queue) == 0:
			e.push(t, l2tp2Msg(l2tpHello))
		}
		e.flush(t)
	}
}

// ---------------------------------------------------------------- status

// VPDNTunnel is one tunnel in "show vpdn".
type VPDNTunnel struct {
	ID       uint16        `json:"id"`
	PeerID   uint16        `json:"peer_id"`
	Group    string        `json:"group"`
	Role     string        `json:"role"` // LNS or LAC
	State    string        `json:"state"`
	VRF      string        `json:"vrf,omitempty"`
	Local    string        `json:"local"`
	Remote   string        `json:"remote"`
	PeerName string        `json:"peer_name,omitempty"`
	Vendor   string        `json:"vendor,omitempty"`
	Auth     bool          `json:"authenticated"`
	Since    time.Time     `json:"since,omitzero"`
	Resent   uint64        `json:"retransmits"`
	Sessions []VPDNSession `json:"sessions"`
}

// VPDNSession is one session; the runner adds what PPP knows.
type VPDNSession struct {
	ID      uint16    `json:"id"`
	PeerID  uint16    `json:"peer_id"`
	State   string    `json:"state"`
	Calling string    `json:"calling,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	Device  string    `json:"device,omitempty"`
	User    string    `json:"user,omitempty"`
	Address string    `json:"address,omitempty"`
	Source  string    `json:"source,omitempty"` // LAC: the PPPoE session
}

func (e *l2tp2Engine) Status() ([]VPDNTunnel, L2TP2Stats) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []VPDNTunnel{}
	for _, t := range e.tunnels {
		if t.state == l2tp2Closing {
			continue
		}
		v := VPDNTunnel{ID: t.id, PeerID: t.peerID, Group: t.group.Name, Role: "LAC", State: t.state.String(), VRF: t.path.VRF, Local: t.path.Local.String(),
			Remote: t.path.Remote.String(), PeerName: t.peerName, Vendor: t.vendor, Auth: t.group.Auth && t.state == l2tp2Up, Since: t.since,
			Resent: t.ch.Retransmits, Sessions: []VPDNSession{}}
		if t.group.Accept {
			v.Role = "LNS"
		}
		for _, s := range t.sess {
			v.Sessions = append(v.Sessions, VPDNSession{ID: s.info.Session, PeerID: s.info.PeerSession, State: s.state.String(), Calling: s.info.Calling, Since: s.since})
		}
		slices.SortFunc(v.Sessions, func(a, b VPDNSession) int { return a.Since.Compare(b.Since) })
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b VPDNTunnel) int { return int(a.ID) - int(b.ID) })
	return out, e.stats
}
