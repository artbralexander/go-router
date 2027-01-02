package main

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Live upgrade: LDP that outlives the process (live_upgrade.go; docs/mpls.md, "Live upgrade").
//
// The old process sends a last hello and a last keepalive, stops reading and writing each
// session wherever it is, also in the middle of a message, and hands over the connections
// with the bytes that were read and not understood yet, those that were queued and not
// sent, the bindings of both directions, the adjacencies and the pseudowires' labels. The
// new process goes on from there. The kernel's label table and labelled routes stay.
//
// The routes are not there yet when LDP starts again: an IGP needs seconds to learn them.
// Until then the bindings of the old process hold (ldpLive): they are not withdrawn and the
// kernel's entries not touched. Each is confirmed or corrected when a route of the same
// protocol is back, or when the time for that is over.
// ============================================================================

// livePartLDP is LDP's part of the handover (liveParts): a version that does not know it would
// keep the connections open and serve nobody.
const livePartLDP = "ldp"

// Times of a live upgrade, shorter in tests.
var (
	ldpLiveWait  = 10 * time.Second             // for the routes of a static route or an IGP
	ldpLiveCalm  = 3 * time.Second              // after the last IGP has ended its restart
	ldpLiveOther = time.Minute                  // for RIP, EIGRP and Babel, which find their neighbors again
	ldpLiveMax   = mplsOldKept - 10*time.Second // then the kernel's entries go (mplsFwd.sweep)
)

// ldpLastHold is the hold time of the last hellos, in seconds. The neighbor takes the smaller
// one of ours and its own.
const ldpLastHold = 60

// ldpLiveShort: a neighbor that waits less may miss the router.
const ldpLiveShort = 6 * time.Second

// liveLDP is LDP in the handover.
type liveLDP struct {
	ID        ldpID            `json:"id"`
	Transport netip.Addr       `json:"transport"`
	Kernel    bool             `json:"kernel"` // labels are in the kernel
	MsgID     uint32           `json:"msg_id"`
	Addrs     []netip.Addr     `json:"addrs"` // what the neighbors were told
	Sessions  []liveLDPSession `json:"sessions"`
	Adjs      []liveLDPAdj     `json:"adjs"`
	Local     []liveLDPLocal   `json:"local"`
	LFIB      []uint32         `json:"lfib"`
	Protected []liveLDPProt    `json:"protected,omitempty"`
	PWs       []liveLDPPW      `json:"pws,omitempty"`
}

type liveLDPSession struct {
	Peer      ldpID                   `json:"peer"`
	FD        int                     `json:"fd"`
	State     string                  `json:"state"`
	Active    bool                    `json:"active,omitempty"`
	Hold      time.Duration           `json:"hold"`
	Keepalive time.Duration           `json:"keepalive"`
	MaxPDU    int                     `json:"max_pdu"`
	Since     int64                   `json:"since"` // Unix
	Addrs     []netip.Addr            `json:"addrs"`
	Bindings  map[netip.Prefix]uint32 `json:"bindings"`
	PWs       []liveLDPRemotePW       `json:"pws,omitempty"`
	Partial   []byte                  `json:"partial,omitempty"` // of a PDU that has arrived, or all of it
	Unsent    []byte                  `json:"unsent,omitempty"`  // may begin in the middle of a PDU

	conn *net.TCPConn
}

type liveLDPAdj struct {
	Iface     string        `json:"iface,omitempty"`
	Peer      ldpID         `json:"peer"`
	Source    netip.Addr    `json:"source"`
	Transport netip.Addr    `json:"transport"`
	Hold      time.Duration `json:"hold"`
	Theirs    time.Duration `json:"theirs"`
	Since     int64         `json:"since"`
}

type liveLDPLocal struct {
	Prefix netip.Prefix `json:"prefix"`
	Label  uint32       `json:"label"`
	Egress bool         `json:"egress,omitempty"`
	Proto  string       `json:"proto"`
}

type liveLDPProt struct {
	Peer      ldpID      `json:"peer"`
	Transport netip.Addr `json:"transport"`
	Since     int64      `json:"since"`
	Lost      int64      `json:"lost,omitempty"`
}

type liveLDPPW struct {
	Spec      PWSpec `json:"spec"`
	Label     uint32 `json:"label"`
	Adv       bool   `json:"adv,omitempty"`
	AdvCW     bool   `json:"adv_cw,omitempty"`
	AdvStatus uint32 `json:"adv_status,omitempty"`
	Withdrawn bool   `json:"withdrawn,omitempty"`
	Released  string `json:"released,omitempty"`
	Acks      int    `json:"acks,omitempty"`
	Since     int64  `json:"since"`
	Up        bool   `json:"up,omitempty"`
	Session   *ldpID `json:"session,omitempty"`
}

type liveLDPRemotePW struct {
	Key       string   `json:"key"`
	FEC       pwFEC    `json:"fec"`
	Params    pwParams `json:"params"`
	Label     uint32   `json:"label"`
	Status    uint32   `json:"status,omitempty"`
	HasStatus bool     `json:"has_status,omitempty"`
}

func liveUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func liveFromUnix(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0)
}

// ---- a session that can stop anywhere

// ldpSessionLive is the part of a session that lets its two goroutines stop for a handover.
type ldpSessionLive struct {
	in      io.Reader     // what the previous process had read, then the connection
	halt    chan struct{} // closed: the writer stops
	parked  chan struct{} // closed: the reader has stopped
	wrote   chan struct{} // closed: the writer has stopped
	mu      sync.Mutex    // for frozen and the deadlines
	frozen  bool
	partial []byte // read, and not processed
	unsent  []byte
	dead    bool // the connection is broken
}

func newLDPSessionLive(conn net.Conn) ldpSessionLive {
	return ldpSessionLive{in: conn, halt: make(chan struct{}), parked: make(chan struct{}), wrote: make(chan struct{})}
}

// write is the session's writer. It closes the connection after the last message.
func (s *ldpSession) write() {
	v := &s.live
	for {
		select {
		case <-v.halt:
			s.stopWriting(nil)
			return
		case b, ok := <-s.out:
			if !ok {
				s.conn.Close()
				return
			}
			v.mu.Lock()
			if !v.frozen {
				_ = s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			}
			v.mu.Unlock()
			n, err := s.conn.Write(b)
			if err == nil {
				continue
			}
			v.mu.Lock()
			frozen := v.frozen
			v.mu.Unlock()
			if ne, ok := err.(net.Error); frozen && ok && ne.Timeout() {
				<-v.halt
				s.stopWriting(b[n:])
				return
			}
			s.conn.Close() // the reader notices and tears the session down
			for {
				select {
				case <-v.halt:
					v.dead = true
					close(v.wrote)
					return
				case _, ok := <-s.out:
					if !ok {
						return
					}
				}
			}
		}
	}
}

// stopWriting keeps what is left: rest of the message under way, and the queue, to which
// nobody adds any more.
func (s *ldpSession) stopWriting(rest []byte) {
	s.live.unsent = slices.Clone(rest)
	for {
		select {
		case b := <-s.out:
			s.live.unsent = append(s.live.unsent, b...)
		default:
			close(s.live.wrote)
			return
		}
	}
}

// park is where the reader of a session that is handed over ends.
func (s *ldpSession) park(got []byte) {
	s.live.partial = got
	close(s.live.parked)
}

// freeze stops the session's reader and writer. LDP is handing over already.
func (s *ldpSession) freeze() bool {
	v := &s.live
	v.mu.Lock()
	v.frozen = true
	_ = s.conn.SetDeadline(time.Unix(1, 0))
	v.mu.Unlock()
	close(v.halt)
	t := time.NewTimer(liveFreezeWait)
	defer t.Stop()
	for _, c := range []chan struct{}{v.parked, v.wrote} {
		select {
		case <-c:
		case <-t.C:
			return false
		}
	}
	return !v.dead
}

// ---- the old process

// helloHold is the hold time for a hello.
func (l *LDP) helloHold(seconds, def int) uint16 {
	n := orDefault(seconds, def)
	if l.lastHello {
		n = max(n, ldpLastHold)
	}
	return uint16(n)
}

// liveRisks names the neighbors that wait for less time than a new process may need.
func (l *LDP) liveRisks() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for id, s := range l.sessions {
		t := s.hold
		if a := l.adjacency(id); a != nil && a.theirs > 0 {
			t = min(t, a.theirs)
		}
		if s.state == "operational" && t < ldpLiveShort {
			out = append(out, fmt.Sprintf("LDP neighbor %s waits only %s for this router: its session may start again", id, t))
		}
	}
	slices.Sort(out)
	return out
}

// handOver stops LDP and returns what goes on in another process. LDP does nothing any more.
func (l *LDP) handOver() *liveLDP {
	l.mu.Lock()
	// the neighbors' timers start now, not at the last regular hello
	l.lastHello = true
	for name, i := range l.ifaces {
		l.sendHello(name, i)
	}
	if l.targeted != nil {
		l.sendTargeted()
	}
	for _, s := range l.sessions {
		if s.state == "operational" {
			l.send(s, ldpMsg{Type: ldpMsgKeepalive, ID: l.nextID()})
		}
	}
	l.handing = true // from here on whoever takes mu leaves everything as it is
	list := slices.Collect(maps.Values(l.sessions))
	l.mu.Unlock()

	for end := time.Now().Add(100 * time.Millisecond); time.Now().Before(end) &&
		slices.ContainsFunc(list, func(s *ldpSession) bool { return len(s.out) > 0 }); {
		time.Sleep(time.Millisecond)
	}
	var wg sync.WaitGroup
	able := make([]bool, len(list))
	for i, s := range list {
		wg.Add(1)
		go func() { defer wg.Done(); able[i] = s.freeze() }()
	}
	wg.Wait()
	select { // what the neighbors were told is in the kernel
	case <-l.dpw.flushed():
	case <-time.After(liveFreezeWait):
		l.log.Warn("live upgrade: the kernel has not taken all labels")
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	h := &liveLDP{ID: l.id, Transport: l.transport, Kernel: l.dp != nil, MsgID: l.msgID, Addrs: l.addrs}
	for i, s := range list {
		conn, tcp := s.conn.(*net.TCPConn)
		if !able[i] || !tcp {
			l.log.Warn("live upgrade: LDP session not handed over", "neighbor", s.peer, "reason", "its connection did not come to a stop")
			s.conn.Close()
			continue
		}
		ls := liveLDPSession{Peer: s.peer, State: s.state, Active: s.active, Hold: s.hold, Keepalive: s.keepalive, MaxPDU: s.maxPDU,
			Since: s.since.Unix(), Addrs: slices.Collect(maps.Keys(s.addrs)), Bindings: s.bindings,
			Partial: s.live.partial, Unsent: s.live.unsent, conn: conn}
		for k, r := range s.pwRemote {
			ls.PWs = append(ls.PWs, liveLDPRemotePW{k, r.fec, r.params, r.label, r.status, r.hasStatus})
		}
		h.Sessions = append(h.Sessions, ls)
	}
	for k, a := range l.adjs {
		h.Adjs = append(h.Adjs, liveLDPAdj{k.iface, k.peer, a.source, a.transport, a.hold, a.theirs, a.since.Unix()})
	}
	for p, loc := range l.local {
		h.Local = append(h.Local, liveLDPLocal{p, loc.label, loc.egress, loc.proto})
	}
	h.LFIB = slices.Collect(maps.Keys(l.lfib))
	if l.live != nil { // of the process before this one, not written again yet
		for label := range l.live.lfib {
			if _, ok := l.lfib[label]; !ok {
				h.LFIB = append(h.LFIB, label)
			}
		}
	}
	for id, st := range l.protSt {
		h.Protected = append(h.Protected, liveLDPProt{id, st.transport, st.since.Unix(), liveUnix(st.lostAt)})
	}
	for _, p := range l.pws {
		pw := liveLDPPW{Spec: p.spec, Label: p.label, Adv: p.adv, AdvCW: p.advCW, AdvStatus: p.advStatus, Withdrawn: p.withdrawn,
			Released: p.released, Acks: p.acks, Since: p.since.Unix(), Up: p.up}
		if p.session != nil && !p.session.closed {
			pw.Session = &p.session.peer
		}
		h.PWs = append(h.PWs, pw)
	}
	return h
}

// handOverLDP is LDP's part of liveSwitch: it adds the connections to keep.
func (r *Router) handOverLDP(h *liveHandover, keep map[int]bool) {
	if r.ldp == nil {
		return
	}
	h.LDP = r.ldp.handOver()
	h.LDP.Sessions = slices.DeleteFunc(h.LDP.Sessions, func(s liveLDPSession) bool {
		return s.conn == nil
	})
	for i := range h.LDP.Sessions {
		s := &h.LDP.Sessions[i]
		fd, err := liveFDOf(s.conn)
		if err != nil {
			slog.Warn("live upgrade: a session is lost", "proto", "ldp", "neighbor", s.Peer, "err", err)
			fd = -1
		} else {
			keep[fd] = true
		}
		s.FD = fd
	}
}

// ---- the new process

// liveLDPBox holds what the previous process handed over until LDP starts.
var liveLDPBox struct {
	sync.Mutex
	h   *liveLDP
	rib *MainRIB // it has the labels of h
}

// setLiveLDP opens the connections of a handover.
func setLiveLDP(h *liveLDP) {
	if h != nil {
		h.Sessions = slices.DeleteFunc(h.Sessions, func(s liveLDPSession) bool { return s.FD < 0 })
		for i := range h.Sessions {
			s := &h.Sessions[i]
			c, err := liveConnOf(s.FD)
			if err != nil {
				slog.Warn("live upgrade: a session was lost", "proto", "ldp", "neighbor", s.Peer, "err", err)
				continue
			}
			s.conn = c
		}
		h.Sessions = slices.DeleteFunc(h.Sessions, func(s liveLDPSession) bool { return s.conn == nil })
		slog.Info("live upgrade: LDP goes on", "sessions", len(h.Sessions), "bindings", len(h.Local))
	}
	liveLDPBox.Lock()
	liveLDPBox.h, liveLDPBox.rib = h, nil
	liveLDPBox.Unlock()
}

// liveLDPLabels gives m the labels that the previous process pushed: static routes and BGP
// start before LDP, and would write their routes without them.
func liveLDPLabels(c *Config, m *MainRIB) {
	liveLDPBox.Lock()
	defer liveLDPBox.Unlock()
	h := liveLDPBox.h
	if h == nil || !h.Kernel || c.MPLS == nil || len(c.MPLS.Interfaces) == 0 {
		return
	}
	labels := h.tables(nil).remoteLabels()
	liveLDPBox.rib = m
	m.SetLabeler(func(fec netip.Prefix, nh netip.Addr) (uint32, bool) {
		v, ok := labels[fec][nh]
		return v, ok
	})
}

// liveLDPBound are the labels LDP starts with: until adopt is called, a route must not
// lose the label it has.
func liveLDPBound() *ldpLabels {
	liveLDPBox.Lock()
	defer liveLDPBox.Unlock()
	if liveLDPBox.h == nil {
		return &ldpLabels{}
	}
	labels := liveLDPBox.h.tables(nil).remoteLabels()
	return &labels
}

// takeLiveLDP returns the handover, once.
func takeLiveLDP() *liveLDP {
	liveLDPBox.Lock()
	defer liveLDPBox.Unlock()
	h := liveLDPBox.h
	liveLDPBox.h, liveLDPBox.rib = nil, nil
	return h
}

// dropLiveLDP ends what LDP has not taken: it is not configured any more, or cannot start.
func dropLiveLDP() {
	liveLDPBox.Lock()
	h, m := liveLDPBox.h, liveLDPBox.rib
	liveLDPBox.h, liveLDPBox.rib = nil, nil
	liveLDPBox.Unlock()
	if h == nil {
		return
	}
	for i := range h.Sessions {
		h.Sessions[i].refuse(h.ID)
	}
	if m != nil {
		m.SetLabeler(nil)
		m.Relabel()
	}
}

// refuse ends a session that does not go on.
func (s *liveLDPSession) refuse(id ldpID) {
	_ = s.conn.SetDeadline(time.Now().Add(time.Second))
	if len(s.Unsent) == 0 { // else the neighbor is in the middle of a message
		_, _ = s.conn.Write(ldpPDU(id, ldpNotification(1, ldpStatusFatal|ldpStatusShutdown, 0, 0)))
	}
	s.conn.Close()
}

// tables are the sessions and adjacencies of the handover. keep says which adjacencies are
// still wanted (nil: all); a session needs one. The sessions have no goroutines yet.
func (h *liveLDP) tables(keep func(a *liveLDPAdj) bool) *LDP {
	t := &LDP{adjs: map[ldpAdjKey]*ldpAdj{}, sessions: map[ldpID]*ldpSession{}}
	now := time.Now()
	for i := range h.Adjs {
		a := &h.Adjs[i]
		if keep != nil && !keep(a) {
			continue
		}
		k := ldpAdjKey{a.Iface, a.Peer}
		t.adjs[k] = &ldpAdj{key: k, source: a.Source, transport: a.Transport, hold: a.Hold, theirs: a.Theirs,
			expires: now.Add(a.Hold), since: liveFromUnix(a.Since)}
	}
	for i := range h.Sessions {
		ls := &h.Sessions[i]
		if t.adjacency(ls.Peer) == nil {
			continue
		}
		s := &ldpSession{peer: ls.Peer, conn: ls.conn, active: ls.Active, out: make(chan []byte, ldpQueue), state: ls.State,
			hold: ls.Hold, keepalive: ls.Keepalive, maxPDU: ls.MaxPDU, lastRx: now, since: liveFromUnix(ls.Since),
			addrs: map[netip.Addr]bool{}, bindings: maps.Clone(ls.Bindings), live: newLDPSessionLive(ls.conn)}
		if s.bindings == nil {
			s.bindings = map[netip.Prefix]uint32{}
		}
		for _, a := range ls.Addrs {
			s.addrs[a] = true
		}
		for _, r := range ls.PWs {
			if s.pwRemote == nil {
				s.pwRemote = map[string]*pwRemote{}
			}
			s.pwRemote[r.Key] = &pwRemote{r.FEC, r.Params, r.Label, r.Status, r.HasStatus}
		}
		t.sessions[ls.Peer] = s
	}
	return t
}

// ldpLive is what LDP still has to confirm after a takeover.
type ldpLive struct {
	start, calm time.Time
	proto       map[netip.Prefix]string // bindings whose routes are not back: the protocol they had
	lfib        map[uint32]bool         // the kernel's entries of the previous process
	pws         bool                    // L2VPN has said which pseudowires there are
}

// adopt goes on with what the previous process handed over. It is called before Run, and
// before anybody else knows l. prot is the session protection, which is set up after LDP.
func (l *LDP) adopt(h *liveLDP, prot *ldpProtConf) {
	if h == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if h.ID != l.id || h.Transport != l.transport {
		l.log.Warn("live upgrade: LDP sessions start again", "reason", "another router ID or transport address")
		l.labels.Store(&ldpLabels{})
		for i := range h.Sessions {
			h.Sessions[i].refuse(h.ID)
		}
		return
	}
	now := time.Now()
	v := &ldpLive{start: now, calm: now, proto: map[netip.Prefix]string{}, lfib: map[uint32]bool{}}
	for _, label := range h.LFIB {
		v.lfib[label] = true
	}
	l.live, l.msgID, l.addrs = v, h.MsgID, h.Addrs
	l.prot.Store(prot)
	for _, b := range h.Local {
		// a label that cannot be kept is replaced: the new mapping takes the old one's place
		if !b.Egress && !l.labelsp.Reserve(labelOwnerLDP, b.Label) || b.Egress && b.Label != l.egressLabel() {
			continue
		}
		l.local[b.Prefix] = &ldpLocal{label: b.Label, egress: b.Egress, proto: b.Proto}
		v.proto[b.Prefix] = b.Proto
	}
	if l.protSt == nil {
		l.protSt = map[ldpID]*ldpProtState{}
	}
	for _, p := range h.Protected {
		l.protSt[p.Peer] = &ldpProtState{transport: p.Transport, since: liveFromUnix(p.Since), lostAt: liveFromUnix(p.Lost)}
	}
	t := h.tables(func(a *liveLDPAdj) bool { return a.Iface == "" || slices.Contains(l.cfg.Interfaces, a.Iface) })
	l.adjs = t.adjs
	for i := range h.Sessions {
		ls := &h.Sessions[i]
		s := t.sessions[ls.Peer]
		if s == nil {
			l.log.Warn("live upgrade: LDP session does not go on", "neighbor", ls.Peer, "reason", "no interface or targeted neighbor for it is configured")
			ls.refuse(h.ID)
			continue
		}
		_ = ls.conn.SetDeadline(time.Time{})
		if len(ls.Partial) > 0 {
			s.live.in = io.MultiReader(bytes.NewReader(ls.Partial), ls.conn)
		}
		if len(ls.Unsent) > 0 {
			s.out <- ls.Unsent
		}
		l.sessions[ls.Peer] = s
		l.startSession(s)
		l.wg.Add(1)
		go l.read(s)
	}
	if len(h.PWs) > 0 && l.pws == nil {
		l.pws, l.pwPeers = map[string]*pwLocal{}, map[netip.Addr]bool{}
	}
	for _, p := range h.PWs {
		if !l.labelsp.Reserve(labelOwnerLDP, p.Label) {
			continue
		}
		loc := &pwLocal{spec: p.Spec, label: p.Label, advCW: p.AdvCW, advStatus: p.AdvStatus, withdrawn: p.Withdrawn,
			released: p.Released, since: liveFromUnix(p.Since), up: p.Up}
		if p.Session != nil && l.sessions[*p.Session] != nil {
			loc.session, loc.adv, loc.acks = l.sessions[*p.Session], p.Adv, p.Acks
		}
		l.pws[pwID(p.Spec.Peer, &p.Spec.FEC)] = loc
		l.pwPeers[p.Spec.Peer] = true
	}
	labels := l.remoteLabels()
	l.labels.Store(&labels)
	l.publishSync() // the IGPs start after LDP: they must not see a link that waits for it
}

// liveHeld returns the bindings that wait for their routes. Caller holds mu.
func (l *LDP) liveHeld(want map[netip.Prefix]ForwardingRoute) map[netip.Prefix]string {
	if l.live == nil {
		return nil
	}
	for p, proto := range l.live.proto {
		if r, ok := want[p]; ok && r.Proto == proto || l.local[p] == nil {
			delete(l.live.proto, p)
		}
	}
	return l.live.proto
}

// liveTick gives up waiting for routes that do not come back. Caller holds mu.
func (l *LDP) liveTick(now time.Time) {
	v := l.live
	if v == nil {
		return
	}
	if igpRestarting() {
		v.calm = now
	}
	age := now.Sub(v.start)
	n := len(v.proto)
	maps.DeleteFunc(v.proto, func(_ netip.Prefix, proto string) bool {
		switch {
		case age >= ldpLiveMax:
			return true
		case proto == "rip" || proto == "eigrp" || proto == "babel":
			return age >= ldpLiveOther
		}
		return age >= ldpLiveWait && now.Sub(v.calm) >= ldpLiveCalm
	})
	if n != len(v.proto) {
		l.log.Info("live upgrade: routes did not come back, their labels are withdrawn", "routes", n-len(v.proto))
	}
	if len(v.proto) > 0 {
		return
	}
	if v.lfib != nil {
		l.kick() // recompute corrects what is left, and calls liveSettled
	}
	if age < ldpLiveOther && len(l.pws) > 0 && !v.pws {
		return
	}
	if !v.pws {
		l.setPseudowires(nil) // nobody signals them any more
	}
	if v.lfib == nil {
		l.live = nil
	}
}

// liveSettled removes the entries of the previous process that are not wanted any more, when
// all routes are back. Caller holds mu, after syncLFIB.
func (l *LDP) liveSettled() {
	v := l.live
	if v == nil || v.lfib == nil || len(v.proto) > 0 {
		return
	}
	n := 0
	for label := range v.lfib {
		if _, ok := l.lfibWant[label]; ok || l.dp == nil {
			continue
		}
		n++
		if err := l.dpw.do(label, false, func() error { return l.liveDelete(label) }); err != nil {
			l.log.Warn("lfib delete", "label", label, "err", err)
		}
	}
	l.log.Info("live upgrade: labels confirmed", "bindings", len(l.local), "entries", len(l.lfib), "removed", n,
		"took", time.Since(v.start).Round(time.Millisecond))
	v.lfib = nil
}

// liveDelete deletes the entry unless the label belongs to somebody else by now.
func (l *LDP) liveDelete(label uint32) error {
	ours := func() bool {
		o, held := l.labelsp.Owner(label)
		return !held || o == labelOwnerLDP
	}
	if d, ok := l.dp.(labelDeleter); ok {
		return d.DeleteIf(label, ours)
	}
	if !ours() {
		return nil
	}
	return l.dp.Delete(label)
}

// endAdopted closes the sessions of a takeover when LDP ends before it has sockets.
func (l *LDP) endAdopted() {
	l.mu.Lock()
	for _, s := range l.sessions {
		l.closeSession(s, ldpStatusShutdown, "shutting down")
	}
	l.mu.Unlock()
	l.wg.Wait()
}

// liveLabelsLeft is the label space of the previous process, until the router takes it.
var liveLabelsLeft atomic.Pointer[liveLabels]

// adoptLiveLabels gives the router what the previous process knew about labels, before
// anything of it runs.
func (r *Router) adoptLiveLabels(c *Config) {
	if h := liveLabelsLeft.Swap(nil); h != nil {
		r.labels.adoptLive(h)
		time.AfterFunc(liveLabelsKept(c), r.labels.dropLive)
	}
	liveLDPLabels(c, r.mrib)
}
