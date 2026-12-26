package main

// The TWAMP control server (RFC 5357, unauthenticated mode): a client connects, asks for
// test sessions, starts them and stops them. Test packets always go to UDP port 862, which
// the answer to a request names, as RFC 5357 section 3.5 allows: one port is easy to open
// in every firewall on the way.
//
// Only unauthenticated mode is offered, as on IOS XE. A client that wants another one is
// refused with a Server-Start that says so.

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

const (
	twampMaxConns    = 64
	twampMaxPerHost  = 8
	twampMaxSessions = 32 // of a connection
	twampMaxTests    = 4096
	twampMaxLinger   = 60 * time.Second
	twampMinPort     = 1024 // of a sender: never a well-known service of the client's host
	twampCount1024   = 1024 // the smallest Count RFC 5357 allows
)

// twampMessageWait is how long a peer may take for a message it has begun.
var twampMessageWait = 30 * time.Second

// twampCtl is a control connection.
type twampCtl struct {
	id       uint32
	conn     net.Conn
	peer     netip.AddrPort
	local    netip.AddrPort
	vrf      string
	since    time.Time
	up       bool // the mode is agreed
	active   bool // between Start-Sessions and Stop-Sessions
	last     time.Time
	requests uint32
	refused  bool // a request was, and the log says so
	sessions []*twampSession
}

func (c *twampCtl) forget(s *twampSession) {
	c.sessions = slices.DeleteFunc(c.sessions, func(x *twampSession) bool { return x == s })
}

// accept serves the connections of a listener until it closes.
func (e *twampEngine) accept(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if !errors.Is(err, net.ErrClosed) && (errors.As(err, &ne) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ECONNABORTED)) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer c.Close()
			defer recoverInput("twamp control", nil)
			e.control(c, connVRF(c))
		}()
	}
}

func addrPortOf(a net.Addr) netip.AddrPort {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// enter admits a connection; busy asks to send the client away politely.
func (e *twampEngine) enter(conn net.Conn, vrf string) (c *twampCtl, busy bool) {
	c = &twampCtl{conn: conn, peer: addrPortOf(conn.RemoteAddr()), local: addrPortOf(conn.LocalAddr()), vrf: vrf}
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.plan
	if e.closed || p.server == nil || !p.server.bind().has(vrf) || p.acl != nil && !p.acl.permits(c.peer.Addr()) {
		return nil, false
	}
	same := 0
	for _, x := range e.conns {
		if x.peer.Addr() == c.peer.Addr() && x.vrf == vrf {
			same++
		}
	}
	if same >= twampMaxPerHost || len(e.conns) >= twampMaxConns {
		return nil, true
	}
	e.lastID++
	c.id, c.since, c.last = e.lastID, e.now(), e.now()
	e.conns[c.id] = c
	return c, false
}

// leave ends a connection and the sessions that run. Those that were stopped still answer
// what is on its way.
func (e *twampEngine) leave(c *twampCtl) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.conns, c.id)
	for _, s := range c.sessions {
		if e.tests[s.key] == s && s.stopped.IsZero() {
			delete(e.tests, s.key)
		}
	}
	c.sessions = nil
}

// control talks to one client until it goes.
func (e *twampEngine) control(conn net.Conn, vrf string) {
	c, busy := e.enter(conn, vrf)
	if c == nil {
		e.refused.Add(1)
		slog.Debug("twamp: connection refused", "from", conn.RemoteAddr().String(), "vrf", vrf, "busy", busy)
		if busy { // no modes: come back later (RFC 4656, 3.1)
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write(twampGreeting{Count: twampCount1024}.pack())
		}
		return
	}
	defer e.leave(c)
	err := e.converse(c)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		slog.Debug("twamp: control connection closed", "client", c.peer, "vrf", vrf, "why", err)
	}
}

func (c *twampCtl) send(b []byte) error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(twampMessageWait))
	_, err := c.conn.Write(b)
	return err
}

func (e *twampEngine) converse(c *twampCtl) error {
	g := twampGreeting{Modes: twampModeOpen, Count: twampCount1024}
	_, _ = rand.Read(g.Challenge[:])
	_, _ = rand.Read(g.Salt[:])
	if err := c.send(g.pack()); err != nil {
		return err
	}
	b := make([]byte, twampSetupLen)
	_ = c.conn.SetReadDeadline(time.Now().Add(twampMessageWait))
	if _, err := io.ReadFull(c.conn, b); err != nil {
		return err
	}
	mode, _ := parseTWAMPSetup(b)
	if mode == 0 {
		return errors.New("the client accepts none of the offered modes")
	}
	if mode != twampModeOpen {
		_ = c.send(packTWAMPStart(twampUnsupported, 0))
		return errors.New("only unauthenticated mode is supported")
	}
	e.mu.Lock()
	c.up, c.last = true, e.now()
	since := c.since
	e.mu.Unlock()
	if err := c.send(packTWAMPStart(twampOK, toNTP(since))); err != nil {
		return err
	}
	for {
		if err := e.await(c, b[:1]); err != nil {
			return err
		}
		n := twampShortLen
		if b[0] == twampCmdRequest {
			n = twampRequestLen
		} else if b[0] != twampCmdStart && b[0] != twampCmdStop {
			_ = c.send(twampAccept{Accept: twampUnsupported}.pack())
			return errors.New("unknown command")
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(twampMessageWait))
		if _, err := io.ReadFull(c.conn, b[1:n]); err != nil {
			return err
		}
		out, err := e.command(c, b[:n])
		if out != nil {
			if serr := c.send(out); serr != nil {
				return serr
			}
		}
		if err != nil {
			return err
		}
	}
}

// await waits for the first octet of a command, for as long as the inactivity timer allows.
// Test packets count as activity.
func (e *twampEngine) await(c *twampCtl, b []byte) error {
	for {
		e.mu.Lock()
		wait := time.Duration(0)
		if e.plan.server != nil {
			last := c.last
			for _, s := range c.sessions {
				if s.last.After(last) {
					last = s.last
				}
			}
			wait = e.plan.server.inactivity() - e.now().Sub(last)
		}
		e.mu.Unlock()
		if wait <= 0 {
			return errors.New("inactivity timer expired")
		}
		// a shorter timer may be configured meanwhile
		_ = c.conn.SetReadDeadline(time.Now().Add(min(wait, 10*time.Second)))
		n, err := c.conn.Read(b)
		if n > 0 {
			return nil
		}
		var ne net.Error
		if err != nil && (!errors.As(err, &ne) || !ne.Timeout()) {
			return err
		}
	}
}

// command handles one command; an error ends the connection after the answer.
func (e *twampEngine) command(c *twampCtl, b []byte) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	c.last = now
	switch b[0] {
	case twampCmdRequest:
		if c.active {
			return twampAccept{Accept: twampFail}.pack(), errors.New("a request while the tests run")
		}
		c.requests++
		r, err := parseTWAMPRequest(b)
		if err != nil {
			return twampAccept{Accept: twampUnsupported}.pack(), nil
		}
		a, why := e.request(c, r, now)
		if why != "" {
			level := slog.LevelInfo
			if c.refused { // once per connection: a client must not fill the log
				level = slog.LevelDebug
			}
			c.refused = true
			slog.Log(context.Background(), level, "twamp: test session refused", "client", c.peer, "vrf", c.vrf, "why", why)
		}
		return a.pack(), nil
	case twampCmdStart:
		if c.active {
			return packTWAMPStartAck(twampFail), errors.New("started twice")
		}
		n := 0
		for _, s := range c.sessions {
			if s.started.IsZero() {
				s.started = now
				n++
			}
		}
		if n == 0 {
			return packTWAMPStartAck(twampFail), nil
		}
		c.active = true
		return packTWAMPStartAck(twampOK), nil
	default: // Stop-Sessions
		_, n, err := parseTWAMPStop(b)
		if err != nil || !c.active {
			return nil, errors.New("stopped without a start")
		}
		run := uint32(0)
		for _, s := range c.sessions {
			if !s.started.IsZero() && s.stopped.IsZero() {
				s.stopped = now
				run++
			}
		}
		c.active = false
		if run != n { // RFC 4656, 3.8: the message is invalid
			return nil, errors.New("Stop-Sessions names another number of sessions")
		}
		return nil, nil
	}
}

// request decides on a test session. Caller holds e.mu.
func (e *twampEngine) request(c *twampCtl, r twampRequest, now time.Time) (twampAccept, string) {
	no := func(v byte, why string) (twampAccept, string) { return twampAccept{Accept: v}, why }
	switch {
	case r.V6 != c.peer.Addr().Is6():
		return no(twampUnsupported, "another IP version than the control connection")
	case r.ConfSender != 0 || r.ConfRecv != 0 || r.Slots != 0 || r.Packets != 0:
		return no(twampUnsupported, "not a two-way session")
	case r.Sender.IsValid() && r.Sender != c.peer.Addr():
		// else anybody could have packets sent to a third party
		return no(twampUnsupported, "the sender is not the client")
	case c.peer.Addr().Is6() && c.peer.Addr().IsLinkLocalUnicast():
		return no(twampUnsupported, "link-local addresses are not supported")
	case r.SendPort < twampMinPort:
		return no(twampUnsupported, "a sender port under 1024")
	case r.Padding < twampPadMin:
		// the answer would be longer than the question
		return no(twampUnsupported, "less than 27 octets of padding")
	}
	k := twampKey{c.vrf, netip.AddrPortFrom(c.peer.Addr(), r.SendPort)}
	if s := e.tests[k]; s != nil {
		if s.stopped.IsZero() || s.conn != c && s.live(now) {
			return no(twampFail, "the sender's port has a session already")
		}
		delete(e.tests, k)
		s.conn.forget(s)
	}
	if len(c.sessions) >= twampMaxSessions || len(e.tests) >= twampMaxTests {
		return no(twampTemporary, "too many sessions")
	}
	s := &twampSession{conn: c, key: k, local: c.local.Addr(), dscp: r.DSCP, pad: r.Padding, created: now,
		linger: min(r.Timeout, twampMaxLinger), flows: map[twampFlow]*twampCount{}}
	// RFC 4656, 3.5: an address of this host, the time and a random number
	if a := c.local.Addr().AsSlice(); len(a) > 0 {
		copy(s.sid[:4], a[len(a)-4:])
	}
	t := toNTP(now)
	for i := range 8 {
		s.sid[4+i] = byte(t >> (56 - 8*i))
	}
	_, _ = rand.Read(s.sid[12:])
	e.tests[k] = s
	c.sessions = append(c.sessions, s)
	return twampAccept{Accept: twampOK, Port: twampPort, SID: s.sid}, ""
}

// close ends every connection.
func (e *twampEngine) close() {
	e.mu.Lock()
	e.closed = true
	for _, c := range e.conns {
		c.conn.Close()
	}
	e.mu.Unlock()
	e.wg.Wait()
}
