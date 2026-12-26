package main

// The session reflector of TWAMP and STAMP: it returns the test packets of the sessions it
// knows with its time stamps and a sequence number of its own, which tells the sender on
// which way a packet was lost.
//
// What keeps it harmless to others: an answer has exactly the size of the question and goes
// only to where the question came from; only configured peers and the clients of the control
// server, each with the port it named, get one; answers of other reflectors are recognised
// and never answered, so that two reflectors cannot be made to talk to each other.

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	twampMaxPeers    = 128 // of one light session: ports and SSIDs of its host
	twampPeerRestart = 500 * time.Millisecond
	twampPeerIdle    = 10 * time.Minute
)

// twampMeta is what came with a test packet.
type twampMeta struct {
	from net.Addr  // *svcAddr where there are VRFs
	at   time.Time // when the kernel got it; zero: unknown
	ttl  int       // 0: unknown
	tos  int
}

// twampConn is a socket for test packets.
type twampConn interface {
	read(b []byte) (int, twampMeta, error)
	write(b []byte, to net.Addr, tos int) error
	Close() error
}

// twampKey finds the session of a control client.
type twampKey struct {
	vrf  string
	peer netip.AddrPort
}

// twampFlow is one numbered stream of a session.
type twampFlow struct {
	port uint16
	ssid uint16
}

type twampCount struct {
	next     uint32 // the next sequence number
	rx       uint32
	last     time.Time
	lastSent ntpTime
}

type twampSession struct {
	light *TWAMPLight // nil: of a control client
	conn  *twampCtl
	key   twampKey
	local netip.Addr // of the control connection
	sid   [16]byte
	dscp  uint8
	pad   uint32

	started  time.Time // zero: not yet
	stopped  time.Time // Stop-Sessions came
	linger   time.Duration
	created  time.Time
	last     time.Time
	received uint64
	sent     uint64
	flows    map[twampFlow]*twampCount
}

// twampPlan is the configuration as the engine uses it.
type twampPlan struct {
	server    *TWAMPServer // nil: no control server
	responder TWAMPResponder
	light     []TWAMPLight
	acl       *dnsACL // nil: everybody
	why       string  // what is wrong with the configuration
}

func newTWAMPPlan(c *Config) *twampPlan {
	t := c.TWAMP
	if t == nil {
		return &twampPlan{}
	}
	p := &twampPlan{light: t.Light, why: t.idle()}
	if t.served() {
		p.server, p.responder = t.Server, *t.Responder
		p.acl, p.why = twampACL(c)
	}
	return p
}

// twampEngine is the server and the reflector.
type twampEngine struct {
	mu     sync.Mutex
	plan   *twampPlan
	tests  map[twampKey]*twampSession
	light  []*twampSession
	conns  map[uint32]*twampCtl
	lastID uint32
	closed bool
	wg     sync.WaitGroup
	now    func() time.Time

	refused atomic.Uint64 // connections
	dropped atomic.Uint64 // test packets
}

func newTWAMPEngine(p *twampPlan) *twampEngine {
	e := &twampEngine{plan: &twampPlan{}, tests: map[twampKey]*twampSession{}, conns: map[uint32]*twampCtl{}, now: time.Now}
	e.configure(p)
	return e
}

// configure takes a new configuration. Sessions that it still allows go on.
func (e *twampEngine) configure(p *twampPlan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.plan = p
	old := map[TWAMPLight]*twampSession{}
	for _, s := range e.light {
		old[*s.light] = s
	}
	e.light = nil
	for _, l := range p.light {
		s := old[l]
		if s == nil {
			s = &twampSession{light: &l, flows: map[twampFlow]*twampCount{}, created: e.now()}
		}
		e.light = append(e.light, s)
	}
	for _, c := range e.conns {
		if p.server == nil || !p.server.bind().has(c.vrf) || p.acl != nil && !p.acl.permits(c.peer.Addr()) {
			c.conn.Close()
		}
	}
}

// find is the session a packet belongs to. Caller holds e.mu.
func (e *twampEngine) find(port uint16, src netip.AddrPort, local netip.Addr, vrf string, now time.Time) *twampSession {
	if port == twampPort {
		if s := e.tests[twampKey{vrf, src}]; s != nil && s.live(now) {
			return s
		}
	}
	var any *twampSession
	for _, s := range e.light {
		l := s.light
		if l.LocalPort != int(port) || l.VRF != vrf || l.RemoteIP != src.Addr().String() || local.IsValid() && l.LocalIP != local.Unmap().String() {
			continue
		}
		if l.RemotePort == int(src.Port()) {
			return s
		}
		if l.RemotePort == 0 {
			any = s
		}
	}
	return any
}

// live reports whether the packets of a control client's session are answered.
func (s *twampSession) live(now time.Time) bool {
	return !s.started.IsZero() && (s.stopped.IsZero() || now.Before(s.stopped.Add(s.linger)))
}

// flow is the counter of a stream. A sender that starts again gets a new count.
func (s *twampSession) flow(k twampFlow, seq uint32, now time.Time) *twampCount {
	f := s.flows[k]
	if f != nil && (seq != 0 || now.Sub(f.last) < twampPeerRestart) {
		return f
	}
	if f == nil && len(s.flows) >= twampMaxPeers {
		var oldest twampFlow
		at := now
		for k, x := range s.flows {
			if !x.last.After(at) {
				oldest, at = k, x.last
			}
		}
		delete(s.flows, oldest)
	}
	f = &twampCount{}
	s.flows[k] = f
	return f
}

// reflect turns a test packet that arrived on a port into its answer, in place, and says
// with which TOS it goes back; false drops it.
func (e *twampEngine) reflect(b []byte, port uint16, m twampMeta) (tos int, ok bool) {
	now := e.now()
	src, isUDP := udpSource(m.from)
	if !isUDP || len(b) < twampReflectMin || twampLooksReflected(b) {
		e.dropped.Add(1)
		return 0, false
	}
	at := m.at
	if d := now.Sub(at); at.IsZero() || d < 0 || d > time.Second { // the clock was set in between
		at = now
	}
	who := netip.AddrPortFrom(src.AddrPort().Addr().Unmap(), src.AddrPort().Port())
	var local netip.Addr
	vrf := ""
	if a, is := m.from.(*svcAddr); is {
		local, vrf = a.local, a.vrf
	}
	in, _ := parseTWAMPReflected(b) // the sender's fields have the same places
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.find(port, who, local, vrf, now)
	if s == nil {
		e.dropped.Add(1)
		return 0, false
	}
	stamp := s.light != nil && stampIsBase(b)
	k := twampFlow{port: who.Port()}
	if stamp {
		k.ssid = in.SSID
	}
	f := s.flow(k, in.Seq, now)
	f.rx++
	s.received++
	s.last, f.last = now, now
	synced, est := slaClock()
	out := twampReflected{Seq: f.next, Error: twampError(synced, est), Received: uint64(toNTP(at)),
		SenderSeq: in.Seq, SenderSent: ntpTime(in.Sent), SenderErr: in.Error, SenderTTL: uint8(m.ttl)}
	tos = int(s.dscp) << 2
	if s.light != nil {
		tos = m.tos &^ 3
	}
	if stamp {
		out.SSID = in.SSID
		x := &stampInfo{Src: who, Dst: netip.AddrPortFrom(local, port), TOS: uint8(m.tos), Synced: synced,
			Rx: f.rx, Tx: f.next + 1, LastSeq: f.next - 1, LastSent: f.lastSent}
		if !local.IsValid() {
			x.Dst = netip.AddrPortFrom(netip.MustParseAddr(s.light.LocalIP), port)
		}
		stampReflect(b[stampLen:], x)
		if x.CoS {
			tos = int(x.ReplyTOS)
		}
	}
	f.next++
	s.sent++
	f.lastSent = toNTP(e.now())
	out.Sent = uint64(f.lastSent)
	out.put(b)
	return tos, true
}

// serve answers the test packets of a socket until it closes.
func (e *twampEngine) serve(c twampConn, port uint16) error {
	buf := make([]byte, 65535)
	for {
		n, m, err := c.read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return err
		}
		func() {
			defer recoverInput("twamp test packet", nil)
			if tos, ok := e.reflect(buf[:n], port, m); ok {
				if err := c.write(buf[:n], m.from, tos); err != nil {
					slog.Debug("twamp: cannot reflect", "to", m.from.String(), "err", err)
				}
			}
		}()
	}
}

// sweep forgets sessions that are over: stopped and lingered, or without a packet for the
// responder's timeout.
func (e *twampEngine) sweep() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k, s := range e.tests {
		idle := s.last
		if s.started.After(idle) {
			idle = s.started
		}
		if !s.stopped.IsZero() && !s.live(now) || !idle.IsZero() && now.Sub(idle) > e.plan.responder.timeout() {
			delete(e.tests, k)
			s.conn.forget(s)
		}
	}
	for _, s := range e.light {
		for k, f := range s.flows {
			if now.Sub(f.last) > twampPeerIdle {
				delete(s.flows, k)
			}
		}
	}
}
