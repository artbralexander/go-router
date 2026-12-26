package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// NETCONF (RFC 6241) over SSH (RFC 6242), see docs/netconf.md: "netconf-yang".
//
// sshd starts "bgprouter cli -c netconf-session" as the user who logged in, for the
// subsystem "netconf" and on the NETCONF port. That process only carries bytes to the
// daemon's API socket, where serveNetconf takes the connection over. So the daemon knows
// the user from the socket's peer, and AAA, privilege levels and parser views are those
// of the CLI; they are looked at again for every request.
//
// The data are RESTCONF's (yang_*.go). A change goes through changeConfig, a confirmed
// commit is the router's own trial ("configure confirm" ends it too), and a lock of the
// running configuration is that of "configure terminal lock". The candidate is shared by
// all NETCONF sessions, as RFC 6241 section 8.3 has it, and is a configuration that was
// checked: an edit that would leave it invalid is refused at once.
//
// The runtime outlives a Router: an in-process restart that a commit causes must not end
// the session that has to confirm it.
// ============================================================================

const (
	ncMaxSessions   = 16
	ncMaxQueue      = 64 // notifications that wait for a client
	ncConfirmTime   = 600 * time.Second
	ncShellCommand  = "netconf-session" // what sshd asks the login shell to run
	ncDefaultPort   = 830
	ncSessionPath   = "/api/netconf/session"
	ncSessionPrefix = "netconf-"
)

var (
	ncHelloTime = time.Minute
	ncMsgTime   = 2 * time.Minute // for one message to arrive, or to be taken
)

// NetconfConfig is "netconf-yang".
type NetconfConfig struct {
	Enabled bool `json:"enabled,omitempty"`
	Port    int  `json:"ssh_port,omitempty"` // default 830; the subsystem is also on the SSH port
	// Candidate offers the candidate datastore, and then the running one is not writable.
	Candidate bool `json:"candidate_datastore,omitempty"`
}

func (c *NetconfConfig) on() bool { return c != nil && c.Enabled }

func (c *NetconfConfig) port() int {
	if c == nil {
		return ncDefaultPort
	}
	return orInt(c.Port, ncDefaultPort)
}

func (c *NetconfConfig) validate() error {
	if c != nil && (c.Port < 0 || c.Port > 65535) {
		return fmt.Errorf("netconf-yang ssh port %d: must be 1 to 65535", c.Port)
	}
	return nil
}

// ncCounters are what ietf-netconf-monitoring counts per session and for all.
type ncCounters struct {
	InRPCs           uint32 `json:"in_rpcs"`
	InBadRPCs        uint32 `json:"in_bad_rpcs"`
	OutErrors        uint32 `json:"out_rpc_errors"`
	OutNotifications uint32 `json:"out_notifications"`
}

func (c *ncCounters) add(o ncCounters) {
	c.InRPCs += o.InRPCs
	c.InBadRPCs += o.InBadRPCs
	c.OutErrors += o.OutErrors
	c.OutNotifications += o.OutNotifications
}

type ncLock struct {
	ID    uint32
	Since time.Time
}

type ncRuntime struct {
	router atomic.Pointer[Router] // nil during an in-process restart
	busy   chan struct{}          // bounds how many trees are built at once

	mu       sync.Mutex
	api      http.Handler // the endpoints behind the state data
	lost     time.Time    // since when router is nil
	sessions map[uint32]*ncSession
	next     uint32
	started  time.Time
	locks    map[string]ncLock // candidate, running, startup
	total    ncCounters        // of sessions that ended
	in       uint32
	dropped  uint32
	badHello uint32

	// the candidate: nil while it is the running configuration
	candMu   sync.Mutex // one edit or commit at a time
	cand     *Config
	candBase string // hash of the running configuration it began as
}

var netconfRT = &ncRuntime{busy: make(chan struct{}, 4), sessions: map[uint32]*ncSession{}, locks: map[string]ncLock{}}

type ncSession struct {
	rt      *ncRuntime
	ID      uint32
	User    string
	From    string
	Since   time.Time
	uid     int
	role    atomic.Pointer[privInfo] // level and view, as of the last check
	sshUser bool                     // was in the configuration: its session ends when it no longer is
	aaa     *aaaSession
	conn    net.Conn
	frames  *ncFrames
	cm      *cfgManager
	ctx     context.Context
	cancel  context.CancelFunc
	freed   chan struct{} // closed when the session holds nothing any more

	wmu    sync.Mutex // replies and notifications do not mix
	stat   ncCounters // atomic
	cfg    *cfgSessionInfo
	why    atomic.Pointer[string]
	killer atomic.Uint32
	notify atomic.Pointer[ncSubscription]
}

func (s *ncSession) cfgID() string { return ncSessionPrefix + strconv.Itoa(int(s.ID)) }

// end stops a session; its own goroutine cleans up.
func (s *ncSession) end(why string) {
	s.why.CompareAndSwap(nil, &why)
	s.cancel()
	_ = s.conn.Close()
}

// ---------------------------------------------------------------- a session

// ncRefuse answers a session that cannot start. sshd throws away what a subsystem writes
// to standard error, so the client only sees the connection close: the log has the reason.
func ncRefuse(w http.ResponseWriter, req *http.Request, why string, code int) {
	_, user := requestPrivilege(req)
	slog.Warn("netconf: session refused", "user", user, "reason", why)
	http.Error(w, why, code)
}

// serveNetconf takes over the connection of "bgprouter cli -c netconf-session".
func (r *Router) serveNetconf(w http.ResponseWriter, req *http.Request) {
	rt := netconfRT
	c := r.config()
	switch {
	case !c.Netconf.on():
		ncRefuse(w, req, "NETCONF is off (netconf-yang)", http.StatusNotFound)
		return
	case !strings.EqualFold(req.Header.Get("Upgrade"), "netconf"):
		http.Error(w, "use the SSH subsystem netconf", http.StatusBadRequest)
		return
	}
	s := &ncSession{rt: rt, freed: make(chan struct{}), cm: cfgMgr(r.cfgPath), Since: time.Now(), uid: ctxInt(req, peerUIDKey{}), From: "local"}
	level, view := roleOf(req)
	s.role.Store(&privInfo{level: level, view: view})
	_, s.User = requestPrivilege(req)
	s.sshUser = c.hasSSHUser(s.User)
	if a := aaaRT.byID(req.Header.Get(aaaSessionHeader)); a != nil && a.pid == ctxInt(req, peerPIDKey{}) && a.uid == s.uid {
		s.aaa = a
		s.From = orStr(a.Remote, s.From)
	} else if s.uid > 0 {
		ncRefuse(w, req, "this request does not belong to a session", http.StatusForbidden)
		return
	}
	rt.mu.Lock()
	if len(rt.sessions) >= ncMaxSessions {
		rt.mu.Unlock()
		ncRefuse(w, req, fmt.Sprintf("%d NETCONF sessions are open, no more are possible", ncMaxSessions), http.StatusServiceUnavailable)
		return
	}
	rt.next++
	if rt.next == 0 {
		rt.next = 1
	}
	s.ID = rt.next
	s.ctx, s.cancel = context.WithCancel(context.Background())
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		rt.mu.Unlock()
		http.Error(w, "the connection cannot be taken over", http.StatusInternalServerError)
		return
	}
	s.conn = conn
	rt.sessions[s.ID] = s
	rt.in++
	rt.mu.Unlock()
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: netconf\r\n\r\n"); err != nil {
		s.end("connection lost")
	}
	s.run(buf.Reader)
}

func (c *Config) hasSSHUser(name string) bool {
	return c.SSH != nil && slices.ContainsFunc(c.SSH.Users, func(u SSHUser) bool { return u.Name == name })
}

func (s *ncSession) run(r *bufio.Reader) {
	rt := s.rt
	hello := false
	defer func() {
		if p := recover(); p != nil {
			slog.Error("netconf: session failed", "session", s.ID, "panic", p)
			s.end("error in the router")
		}
		s.close(hello)
	}()
	stop := make(chan struct{})
	defer close(stop)
	go func() { // a session whose rights end does not wait for its next request
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-s.ctx.Done():
				return
			case <-t.C:
				if err := s.check(); err != nil {
					s.end(err.Error())
					return
				}
			}
		}
	}()
	s.frames = &ncFrames{r: r, w: s.conn}
	if err := s.send(s.hello()); err != nil {
		s.end("connection lost")
		return
	}
	_ = s.conn.SetReadDeadline(time.Now().Add(ncHelloTime))
	msg, err := s.frames.read(ncMaxHello)
	var caps []string
	if err == nil {
		caps, err = parseNCHello(msg)
	}
	v10, v11 := slices.Contains(caps, ncBase10), slices.Contains(caps, ncBase11)
	if err == nil && !v10 && !v11 {
		err = errors.New("no common version of NETCONF")
	}
	if err != nil {
		rt.mu.Lock()
		rt.badHello++
		rt.mu.Unlock()
		slog.Warn("netconf: bad hello", "session", s.ID, "user", s.User, "from", s.From, "err", err)
		s.end("bad hello")
		return
	}
	hello = true
	s.wmu.Lock()
	s.frames.chunked = v11
	s.wmu.Unlock()
	slog.Info("netconf: session started", "session", s.ID, "user", s.User, "from", s.From)
	rt.event("netconf-session-start", s, nil)
	s.frames.began = func() { _ = s.conn.SetReadDeadline(time.Now().Add(ncMsgTime)) }
	for s.ctx.Err() == nil {
		_ = s.conn.SetReadDeadline(time.Time{})
		msg, err := s.frames.read(ncMaxMessage)
		if err != nil {
			why := "connection lost"
			switch {
			case errors.Is(err, errNCTooBig):
				atomic.AddUint32(&s.stat.InBadRPCs, 1)
				_ = s.reply("", ncErrors(yErr(413, "too-big", "", "the message is larger than %d bytes", ncMaxMessage)))
				why = "message too large"
			case errors.Is(err, errNCFraming):
				why = "bad framing"
			case errors.Is(err, io.EOF):
				why = "closed by the client"
			case errors.Is(err, os.ErrDeadlineExceeded):
				why = "message not completed in time"
			}
			s.end(why)
			return
		}
		if !s.handle(msg) {
			return
		}
	}
}

// close releases what the session holds.
func (s *ncSession) close(hello bool) {
	rt := s.rt
	defer close(s.freed)
	s.end("closed")
	rt.mu.Lock()
	delete(rt.sessions, s.ID)
	rt.total.add(s.stat.load())
	why := *s.why.Load()
	if hello && why != "close-session" && why != "closed by the client" {
		rt.dropped++
	}
	held := false
	for ds, l := range rt.locks {
		if l.ID == s.ID {
			delete(rt.locks, ds)
			held = held || ds == "candidate"
		}
	}
	rt.mu.Unlock()
	if held { // RFC 6241 section 8.3.5.2: what a lock protected is not left to others
		rt.candMu.Lock()
		rt.cand = nil
		rt.candMu.Unlock()
	}
	cm := s.cm
	cm.unlockStartup(s.cfgID())
	if s.cfg != nil {
		cm.closeSession(s.cfg)
	}
	mine := func() bool { t := cm.trialInfo(); return t != nil && t.Session == s.cfgID() }
	if mine() {
		// a confirmed commit without "persist" ends with its session
		for i := 0; rt.router.Load() == nil && i < 300; i++ { // an in-process restart
			time.Sleep(100 * time.Millisecond)
		}
		if mine() { // else it was confirmed or its time ran out
			if err := cm.revertNow(0); err != nil {
				slog.Error("netconf: rolling back the confirmed commit of a session that ended", "session", s.ID, "err", err)
			}
			rt.event("netconf-confirmed-commit", s, map[string]string{"confirm-event": "cancel"})
		}
	}
	if hello {
		slog.Info("netconf: session ended", "session", s.ID, "user", s.User, "reason", why)
		x := map[string]string{"termination-reason": "other"}
		switch {
		case s.killer.Load() != 0:
			x = map[string]string{"termination-reason": "killed", "killed-by": strconv.Itoa(int(s.killer.Load()))}
		case why == "close-session":
			x["termination-reason"] = "closed"
		case why == "closed by the client" || why == "connection lost":
			x["termination-reason"] = "dropped"
		}
		rt.event("netconf-session-end", s, x)
	}
}

func (c *ncCounters) load() ncCounters {
	return ncCounters{atomic.LoadUint32(&c.InRPCs), atomic.LoadUint32(&c.InBadRPCs), atomic.LoadUint32(&c.OutErrors), atomic.LoadUint32(&c.OutNotifications)}
}

// check looks up what the user may do now, and whether the session may go on at all.
func (s *ncSession) check() error {
	r := s.rt.router.Load()
	if r == nil {
		s.rt.mu.Lock()
		defer s.rt.mu.Unlock()
		if time.Since(s.rt.lost) > time.Minute {
			return errors.New("the router did not come back")
		}
		return nil // between two routers
	}
	c := r.config()
	if !c.Netconf.on() {
		return errors.New("NETCONF was turned off")
	}
	if s.aaa != nil {
		aaaRT.mu.Lock()
		gone := s.aaa.closed
		s.aaa.Last = aaaRT.now()
		aaaRT.mu.Unlock()
		if gone {
			return errors.New("the login's session was ended")
		}
	}
	if s.uid <= 0 {
		return nil
	}
	if s.sshUser {
		if !c.hasSSHUser(s.User) {
			return errors.New("the user was removed")
		}
		if s.aaa == nil || s.aaa.eng == nil {
			s.role.Store(&privInfo{level: c.sshPrivilege(s.User), view: roleRT.Load().sshView(s.User)})
		}
	}
	if p := s.role.Load(); roleRT.Load().closesAPI(p.level, p.view) {
		return errors.New("the user is limited to CLI commands")
	}
	return nil
}

func (s *ncSession) send(msg string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(ncMsgTime))
	return s.frames.write(msg)
}

func (s *ncSession) reply(attrs, body string) error {
	return s.send(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<rpc-reply xmlns=\"" + ncBase + "\"" + attrs + ">\n" + body + "</rpc-reply>\n")
}

func ncErrors(err error) string {
	var b strings.Builder
	ncErrorXML(&b, err)
	return b.String()
}

// hello lists the capabilities.
func (s *ncSession) hello() string {
	c := s.rt.router.Load().config()
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<hello xmlns=\"" + ncBase + "\">\n<capabilities>\n")
	for _, cap := range ncCapabilities(c) {
		b.WriteString("<capability>")
		yXMLText(&b, cap)
		b.WriteString("</capability>\n")
	}
	b.WriteString("</capabilities>\n<session-id>" + strconv.Itoa(int(s.ID)) + "</session-id>\n</hello>\n")
	return b.String()
}

func ncCapabilities(c *Config) []string {
	const p = "urn:ietf:params:netconf:capability:"
	out := []string{ncBase10, ncBase11}
	if c.Netconf != nil && c.Netconf.Candidate {
		out = append(out, p+"candidate:1.0", p+"confirmed-commit:1.0", p+"confirmed-commit:1.1")
	} else {
		out = append(out, p+"writable-running:1.0")
	}
	out = append(out, p+"rollback-on-error:1.0", p+"validate:1.0", p+"validate:1.1", p+"startup:1.0", p+"notification:1.0", p+"interleave:1.0")
	sch := yangSchemaOf()
	id := sch.libraryID(c.Netconf)
	out = append(out, p+"yang-library:1.0?revision=2016-06-21&module-set-id="+id, p+"yang-library:1.1?revision=2019-01-04&content-id="+id)
	dev := sch.deviated()
	for _, m := range sch.modules(c.Netconf) {
		if m.ImportOnly {
			continue
		}
		q := m.NS + "?module=" + m.Name + "&revision=" + m.Rev
		if len(m.Features) > 0 {
			q += "&features=" + strings.Join(m.Features, ",")
		}
		if slices.Contains(dev, m.Name) {
			q += "&deviations=" + yDevMod
		}
		out = append(out, q)
	}
	return out
}

// ---------------------------------------------------------------- requests

// handle answers one message; false ends the session.
func (s *ncSession) handle(msg string) bool {
	atomic.AddUint32(&s.stat.InRPCs, 1)
	bad := func(attrs string, err error) bool {
		atomic.AddUint32(&s.stat.OutErrors, 1)
		if s.reply(attrs, ncErrors(err)) != nil {
			s.end("connection lost")
			return false
		}
		return true
	}
	if err := s.check(); err != nil {
		s.end(err.Error())
		return false
	}
	rpc, err := parseNCRPC(msg, yangSchemaOf())
	if err != nil {
		atomic.AddUint32(&s.stat.InRPCs, ^uint32(0))
		atomic.AddUint32(&s.stat.InBadRPCs, 1)
		return bad("", err)
	}
	if !rpc.id {
		atomic.AddUint32(&s.stat.InBadRPCs, 1)
		e := yErr(400, "missing-attribute", "", "<rpc> needs the attribute message-id")
		e.Type, e.Attr, e.Elem = "rpc", "message-id", "rpc"
		return bad(rpc.attrs, e)
	}
	if rpc.bad != nil {
		return bad(rpc.attrs, rpc.bad)
	}
	if rpc.NS == ncBase && rpc.Op == "close-session" {
		_ = s.reply(rpc.attrs, "<ok/>\n")
		s.end("close-session")
		return false
	}
	out, err := s.do(rpc)
	if err != nil {
		return bad(rpc.attrs, err)
	}
	if out == "" {
		out = "<ok/>\n"
	}
	if s.reply(rpc.attrs, out) != nil {
		s.end("connection lost")
		return false
	}
	return true
}

// ncOperation is an operation this router knows.
type ncOperation struct {
	change bool     // needs privilege 15 and command authorization
	params []string // others are refused
	cand   bool     // only with the candidate datastore
	f      func(s *ncSession, r *Router, rpc *ncRPC) (string, error)
}

var ncOperations map[string]ncOperation

func init() {
	ncOperations = map[string]ncOperation{
		ncBase + " get":             {params: []string{"filter"}, f: (*ncSession).get},
		ncBase + " get-config":      {params: []string{"source", "filter"}, f: (*ncSession).get},
		ncBase + " edit-config":     {change: true, params: []string{"target", "default-operation", "test-option", "error-option", "config"}, f: (*ncSession).editConfig},
		ncBase + " copy-config":     {change: true, params: []string{"target", "source"}, f: (*ncSession).copyConfig},
		ncBase + " delete-config":   {change: true, params: []string{"target"}, f: (*ncSession).deleteConfig},
		ncBase + " lock":            {change: true, params: []string{"target"}, f: (*ncSession).lock},
		ncBase + " unlock":          {change: true, params: []string{"target"}, f: (*ncSession).unlock},
		ncBase + " kill-session":    {change: true, params: []string{"session-id"}, f: (*ncSession).kill},
		ncBase + " validate":        {change: true, params: []string{"source"}, f: (*ncSession).validate},
		ncBase + " commit":          {change: true, cand: true, params: []string{"confirmed", "confirm-timeout", "persist", "persist-id"}, f: (*ncSession).commit},
		ncBase + " cancel-commit":   {change: true, cand: true, params: []string{"persist-id"}, f: (*ncSession).cancelCommit},
		ncBase + " discard-changes": {change: true, cand: true, f: (*ncSession).discard},
		ncMonNS + " get-schema":     {params: []string{"identifier", "version", "format"}, f: (*ncSession).getSchema},
		ncNotifNS + " create-subscription": {params: []string{"stream", "filter", "startTime", "stopTime"},
			f: (*ncSession).subscribe},
		"urn:bgprouter:yang:operations save-config": {change: true, f: func(s *ncSession, r *Router, _ *ncRPC) (string, error) { return s.save(r) }},
	}
}

func (s *ncSession) do(rpc *ncRPC) (string, error) {
	r := s.rt.router.Load()
	for i := 0; r == nil && i < 300; i++ { // an in-process restart
		select {
		case <-time.After(100 * time.Millisecond):
		case <-s.ctx.Done():
			return "", s.ctx.Err()
		}
		r = s.rt.router.Load()
	}
	if r == nil {
		return "", yErr(503, "resource-denied", "", "the router is restarting")
	}
	op, ok := ncOperations[rpc.NS+" "+rpc.Op]
	if !ok || op.cand && !r.config().Netconf.Candidate {
		e := yErr(400, "operation-not-supported", "", "there is no operation <%.60s xmlns=%.120q>", rpc.Op, rpc.NS)
		if ok {
			e.Msg = "<" + rpc.Op + "> needs the candidate datastore (netconf-yang feature candidate-datastore)"
		} else if _, base := ncOperations[ncBase+" "+rpc.Op]; base {
			e.Msg = fmt.Sprintf("<%s> belongs in the namespace %s", rpc.Op, ncBase)
		}
		return "", e
	}
	for _, k := range rpc.params.Kids {
		if !slices.Contains(op.params, k.Name) || k.NS != rpc.NS {
			e := yErr(400, "unknown-element", "", "<%s> has no parameter <%.60s>", rpc.Op, k.Name)
			e.Elem = k.Name
			return "", e
		}
	}
	if op.change {
		if s.role.Load().level < privAdmin {
			e := yErr(403, "access-denied", "", "privilege level 15 is required for <%s>", rpc.Op)
			e.App = true
			return "", e
		}
		if s.aaa != nil && s.aaa.eng != nil {
			ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
			ok := s.aaa.authorizeCommand(ctx, "netconf "+rpc.Op, "config", 0).Permitted
			cancel()
			if !ok {
				e := yErr(403, "access-denied", "", "command authorization failed")
				e.App = true
				return "", e
			}
		}
	}
	select {
	case s.rt.busy <- struct{}{}:
	case <-s.ctx.Done():
		return "", s.ctx.Err()
	}
	defer func() { <-s.rt.busy }()
	return op.f(s, r, rpc)
}

// datastore reads <target> or <source>.
func ncDatastore(rpc *ncRPC, param string) (string, error) {
	p := rpc.params.kid(param)
	miss := func(f string, a ...any) error {
		e := yErr(400, "missing-element", "", f, a...)
		e.Elem = param
		return e
	}
	if p == nil {
		return "", miss("<%s> needs <%s>", rpc.Op, param)
	}
	if len(p.Kids) != 1 {
		return "", miss("<%s> must hold one datastore", param)
	}
	ds := p.Kids[0].Name
	c := netconfRT.router.Load().config()
	switch {
	case ds == "config" && param == "source" && (rpc.Op == "copy-config" || rpc.Op == "validate"):
	case p.Kids[0].NS != ncBase, !slices.Contains([]string{"running", "startup", "candidate"}, ds), ds == "candidate" && !c.Netconf.Candidate:
		e := yErr(400, "operation-not-supported", "", "<%s>: this router has no datastore <%.60s>", param, ds)
		e.Elem = ds
		return "", e
	}
	return ds, nil
}

// config is the configuration in a datastore.
func (rt *ncRuntime) config(r *Router, ds string) (*Config, error) {
	switch ds {
	case "candidate":
		rt.candMu.Lock()
		defer rt.candMu.Unlock()
		if rt.cand != nil {
			return rt.cand, nil
		}
	case "startup":
		b, err := os.ReadFile(r.cfgPath)
		if err != nil {
			return nil, yErr(500, "operation-failed", "", "the startup configuration cannot be read: %v", err)
		}
		c, err := configFromBytes(b)
		if err != nil {
			return nil, yErr(500, "operation-failed", "", "the startup configuration does not load: %v", err)
		}
		return c, nil
	}
	return r.config(), nil
}

func (s *ncSession) get(r *Router, rpc *ncRPC) (string, error) {
	cfg, state := r.config(), rpc.Op == "get"
	if !state {
		ds, err := ncDatastore(rpc, "source")
		if err != nil {
			return "", err
		}
		if cfg, err = s.rt.config(r, ds); err != nil {
			return "", err
		}
	}
	var filter []*ncElem
	f := rpc.params.kid("filter")
	if f != nil {
		if t := f.attr("type"); t != "" && t != "subtree" {
			e := yErr(400, "operation-not-supported", "", "filter: type=%.40q is not supported, use a subtree filter", t)
			e.Elem, e.Attr = "filter", "type"
			return "", e
		}
		if strings.TrimSpace(f.Text) != "" {
			return "", yErr(400, "bad-element", "", "<filter> holds text: a subtree filter is made of elements")
		}
		filter = f.Kids
	}
	secrets := yMasked15
	if s.role.Load().level >= privAdmin {
		secrets = yRedacted
	}
	s.rt.mu.Lock()
	y := &yangData{r: r, api: s.rt.api}
	s.rt.mu.Unlock()
	sch := yangSchemaOf()
	out := &yData{N: sch.root}
	add := func(want []string) error {
		root, err := y.build(cfg, state, secrets, want, "")
		if err != nil {
			return err
		}
		if !state {
			root = root.configOnly()
		}
		if f != nil {
			root = ncFilter(filter, root, sch.mods)
		}
		have := map[*yNode]bool{}
		for _, k := range out.Kids {
			have[k.N] = true
		}
		for _, k := range root.Kids {
			if !have[k.N] {
				out.Kids = append(out.Kids, k)
			}
		}
		return nil
	}
	var err error
	if f == nil {
		err = add(nil)
	} else {
		done := map[string]bool{}
		for _, e := range filter { // only what is asked for is built
			if done[e.Name] {
				continue
			}
			done[e.Name] = true
			want := []string{e.Name}
			same := 0
			for _, o := range filter {
				if o.Name == e.Name {
					same++
				}
			}
			for k := e; same == 1 && len(k.Kids) == 1 && !k.Kids[0].matches(); {
				k = k.Kids[0]
				want = append(want, k.Name)
			}
			if err = add(want); err != nil {
				break
			}
		}
	}
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("<data>\n")
	writeYXML(&b, out.Kids, "", sch.mods, "  ")
	b.WriteString("</data>\n")
	return b.String(), nil
}

// ---------------------------------------------------------------- locks

// guard refuses a change of a datastore that another session has locked.
func (s *ncSession) guard(ds string) error {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	if l, ok := s.rt.locks[ds]; ok && l.ID != s.ID {
		e := yErr(409, "in-use", "", "the %s configuration is locked by NETCONF session %d", ds, l.ID)
		e.App = true
		return e
	}
	return nil
}

func ncLockDenied(id uint32, f string, a ...any) error {
	e := yErr(409, "lock-denied", "", f, a...)
	e.Session, e.App = strconv.Itoa(int(id)), true // 0: not a NETCONF session
	return e
}

func (s *ncSession) lock(r *Router, rpc *ncRPC) (string, error) {
	ds, err := ncDatastore(rpc, "target")
	if err != nil {
		return "", err
	}
	rt, cm := s.rt, cfgMgr(r.cfgPath)
	if ds == "candidate" {
		rt.candMu.Lock()
		defer rt.candMu.Unlock()
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if l, ok := rt.locks[ds]; ok {
		return "", ncLockDenied(l.ID, "the %s configuration is locked by NETCONF session %d", ds, l.ID)
	}
	switch ds {
	case "candidate":
		if rt.cand != nil {
			return "", ncLockDenied(0, "the candidate has changes that are not committed: <commit> or <discard-changes> first")
		}
	case "startup":
		if by := cm.lockStartup(s.cfgID()); by != "" {
			return "", ncLockDenied(0, "the startup configuration is locked by %s", by)
		}
	case "running":
		if t := cm.trialInfo(); t != nil && t.Session != s.cfgID() {
			return "", ncLockDenied(0, "a confirmed commit by %s is on trial", orUnknown(t.User))
		}
		if s.cfg != nil { // "clear configuration lock" took the last one
			cm.closeSession(s.cfg)
			s.cfg = nil
		}
		cs, err := cm.openSession(s.cfgID(), "netconf:"+s.User, true)
		if err != nil {
			return "", ncLockDenied(0, "%v", err)
		}
		s.cfg = cs
	}
	rt.locks[ds] = ncLock{s.ID, time.Now()}
	return "", nil
}

func (s *ncSession) unlock(r *Router, rpc *ncRPC) (string, error) {
	ds, err := ncDatastore(rpc, "target")
	if err != nil {
		return "", err
	}
	rt, cm := s.rt, cfgMgr(r.cfgPath)
	if ds == "candidate" {
		rt.candMu.Lock()
		defer rt.candMu.Unlock()
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if l, ok := rt.locks[ds]; !ok || l.ID != s.ID {
		e := yErr(409, "operation-failed", "", "this session has not locked the %s configuration", ds)
		e.App = true
		return "", e
	}
	delete(rt.locks, ds)
	switch ds {
	case "candidate":
		rt.cand = nil // RFC 6241 section 8.3.5.2
	case "startup":
		cm.unlockStartup(s.cfgID())
	case "running":
		if s.cfg != nil {
			cm.closeSession(s.cfg)
			s.cfg = nil
		}
	}
	return "", nil
}

func (s *ncSession) kill(_ *Router, rpc *ncRPC) (string, error) {
	id, err := strconv.ParseUint(rpc.params.text("session-id"), 10, 32)
	bad := func(f string, a ...any) (string, error) {
		e := yErr(400, "invalid-value", "", f, a...)
		e.Elem = "session-id"
		return "", e
	}
	if err != nil {
		return bad("<session-id> must be the number of a session")
	}
	if uint32(id) == s.ID {
		return bad("a session cannot kill itself: use <close-session>")
	}
	if !s.rt.kill(uint32(id), s.ID, "killed by session "+strconv.Itoa(int(s.ID))) {
		return bad("there is no session %d", id)
	}
	return "", nil
}

// kill ends a session and waits for its locks to be free.
func (rt *ncRuntime) kill(id, by uint32, why string) bool {
	rt.mu.Lock()
	o := rt.sessions[id]
	rt.mu.Unlock()
	if o == nil {
		return false
	}
	o.killer.Store(by)
	o.end(why)
	select { // it leaves the list of sessions before its locks are free
	case <-o.freed:
	case <-time.After(2 * time.Second):
	}
	return true
}

// ---------------------------------------------------------------- edits

func (s *ncSession) meta() changeMeta {
	return changeMeta{Source: "netconf", User: "netconf:" + s.User, Session: s.cfgID()}
}

// ncChangeErr gives a refusal of the configuration manager its NETCONF form.
func ncChangeErr(err error) error {
	var ce *cfgError
	if errors.As(err, &ce) && ce.conflict {
		e := yErr(409, "operation-failed", "", "%s", ce.msg)
		e.App = true
		return e
	}
	return rcChangeError(err, false)
}

func (s *ncSession) editConfig(r *Router, rpc *ncRPC) (string, error) {
	ds, err := ncDatastore(rpc, "target")
	if err != nil {
		return "", err
	}
	bad := func(tag, elem, f string, a ...any) (string, error) {
		e := yErr(400, tag, "", f, a...)
		e.Elem = elem
		return "", e
	}
	candidate := r.config().Netconf.Candidate
	switch {
	case ds == "startup":
		return bad("operation-not-supported", "startup", "the startup configuration cannot be edited: change the running one and <copy-config> it")
	case ds == "running" && candidate:
		return bad("operation-not-supported", "running", "with the candidate datastore the running configuration changes by <commit> only")
	case rpc.config == nil:
		return bad("missing-element", "config", "<edit-config> needs <config>")
	}
	pick := func(name, def string, of ...string) (string, bool) {
		v := orStr(rpc.params.text(name), def)
		return v, slices.Contains(of, v)
	}
	def, ok := pick("default-operation", "merge", "merge", "replace", "none")
	if !ok {
		return bad("invalid-value", "default-operation", "default-operation must be merge, replace or none")
	}
	test, ok := pick("test-option", "test-then-set", "test-then-set", "set", "test-only")
	if !ok {
		return bad("invalid-value", "test-option", "test-option must be test-then-set, set or test-only")
	}
	if e, ok := pick("error-option", "stop-on-error", "stop-on-error", "rollback-on-error"); !ok {
		if e == "continue-on-error" {
			return bad("operation-not-supported", "error-option", "an edit is applied as a whole or not at all: continue-on-error is not possible")
		}
		return bad("invalid-value", "error-option", "error-option must be stop-on-error or rollback-on-error")
	}
	if err := s.guard(ds); err != nil {
		return "", err
	}
	edit := func(cfg *Config) (*Config, error) {
		y := &yangData{r: r}
		old, err := y.build(cfg, false, yPlain, nil, "")
		if err != nil {
			return nil, err
		}
		next := old.clone()
		ed := &ncEditor{ops: rpc.ops}
		if err := ed.apply(next, rpc.config, def); err != nil {
			return nil, err
		}
		return yConfigOf(r, cfg, old, next, rpc.deletes(def))
	}
	if ds == "candidate" {
		s.rt.candMu.Lock()
		defer s.rt.candMu.Unlock()
		cfg := s.rt.cand
		if cfg == nil {
			cfg = r.config()
		}
		base := configHash(runningText(r.config()))
		c, err := edit(cfg)
		if err != nil || test == "test-only" {
			return "", err
		}
		s.rt.setCandidate(c, base)
		return "", nil
	}
	for try := 0; ; try++ {
		cfg := r.config()
		c, err := edit(cfg)
		if err != nil || test == "test-only" {
			return "", err
		}
		err = s.change(r, cfg, c, s.meta())
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict && try < 3 {
			continue // somebody changed something else in the same moment
		}
		if err != nil {
			return "", ncChangeErr(err)
		}
		return "", nil
	}
}

// setCandidate is called with candMu held. base is only used for a candidate that begins.
func (rt *ncRuntime) setCandidate(c *Config, base string) {
	switch {
	case rt.cand == nil && configHash(runningText(c)) == base:
		return // nothing changed
	case rt.cand == nil:
		rt.candBase = base
	}
	rt.cand = c
}

// change makes c the running configuration if it is not.
func (s *ncSession) change(r *Router, from, c *Config, m changeMeta) error {
	text := runningText(c)
	if m.Base == "" {
		m.Base = configHash(runningText(from))
	}
	if text == runningText(from) && m.Confirm == 0 {
		return nil
	}
	_, err := r.changeConfig(c, []byte(text), m)
	return err
}

// inline is the configuration that <config> in <copy-config> or <validate> holds.
func (s *ncSession) inline(r *Router, rpc *ncRPC) (*Config, error) {
	if rpc.config == nil || rpc.where != "source" {
		return nil, yErr(400, "missing-element", "", "<source> needs <config>")
	}
	if len(rpc.ops) > 0 {
		return nil, yErr(400, "bad-attribute", "", "a whole configuration has no operations")
	}
	if !slices.ContainsFunc(rpc.config, func(d *yData) bool { return d.N.Name == "native" }) {
		return nil, yErr(400, "missing-element", "", "a whole configuration needs <native> of %s: the published models do not hold everything, and the rest would be deleted. Use <edit-config> to change them", yNativeMod)
	}
	cfg := r.config()
	y := &yangData{r: r}
	old, err := y.build(cfg, false, yPlain, nil, "")
	if err != nil {
		return nil, err
	}
	next := old.clone()
	for _, d := range rpc.config { // the published models only repeat what is in native
		if err := yNoState(d); err != nil {
			return nil, err
		}
		if d.N.Name == "native" {
			next.Kids = slices.DeleteFunc(next.Kids, func(o *yData) bool { return o.N == d.N })
			d.order()
			next.Kids = append(next.Kids, d)
		}
	}
	return yConfigOf(r, cfg, old, next, false)
}

func (s *ncSession) copyConfig(r *Router, rpc *ncRPC) (string, error) {
	to, err := ncDatastore(rpc, "target")
	if err != nil {
		return "", err
	}
	from, err := ncDatastore(rpc, "source")
	if err != nil {
		return "", err
	}
	if from == to {
		return "", yErr(400, "invalid-value", "", "source and target are the same")
	}
	if to == "running" && r.config().Netconf.Candidate {
		return "", yErr(400, "operation-not-supported", "", "with the candidate datastore the running configuration changes by <commit> only")
	}
	if err := s.guard(to); err != nil {
		return "", err
	}
	if from == "running" && to == "startup" {
		return s.save(r)
	}
	var c *Config
	if from == "config" {
		c, err = s.inline(r, rpc)
	} else {
		c, err = s.rt.config(r, from)
	}
	if err != nil {
		return "", err
	}
	switch to {
	case "candidate":
		s.rt.candMu.Lock()
		defer s.rt.candMu.Unlock()
		if from == "running" {
			s.rt.cand = nil
			return "", nil
		}
		s.rt.setCandidate(c, configHash(runningText(r.config())))
	case "startup":
		if err := r.saveStartup(c, []byte(runningText(c)), s.meta()); err != nil {
			return "", ncChangeErr(err)
		}
	default:
		if err := s.change(r, r.config(), c, s.meta()); err != nil {
			return "", ncChangeErr(err)
		}
	}
	return "", nil
}

func (s *ncSession) save(r *Router) (string, error) {
	if _, err := r.writeMemory(s.meta()); err != nil {
		return "", ncChangeErr(err)
	}
	return "", nil
}

// deleteConfig is "erase startup-config": the factory configuration is saved.
func (s *ncSession) deleteConfig(r *Router, rpc *ncRPC) (string, error) {
	ds, err := ncDatastore(rpc, "target")
	if err != nil {
		return "", err
	}
	if ds != "startup" {
		return "", yErr(400, "operation-not-supported", "", "only the startup configuration can be deleted")
	}
	if err := s.guard(ds); err != nil {
		return "", err
	}
	c, err := parseIOS(factoryConfig)
	if err != nil {
		return "", err
	}
	m := s.meta()
	m.Comment = "delete-config: factory default saved; the erased configuration is the revision before"
	if err := r.saveStartup(c, []byte(factoryConfig), m); err != nil {
		return "", ncChangeErr(err)
	}
	slog.Warn("startup configuration erased: the router starts with the factory default at its next restart", "user", m.User)
	return "", nil
}

func (s *ncSession) validate(r *Router, rpc *ncRPC) (string, error) {
	ds, err := ncDatastore(rpc, "source")
	if err != nil {
		return "", err
	}
	if ds == "config" {
		_, err := s.inline(r, rpc)
		return "", err
	}
	c, err := s.rt.config(r, ds)
	if err != nil {
		return "", err
	}
	if _, err := parseIOS(runningText(c)); err != nil {
		return "", &yError{Code: 400, Tag: "operation-failed", Msg: err.Error(), App: true}
	}
	return "", nil
}

// ---------------------------------------------------------------- candidate

func (s *ncSession) discard(_ *Router, _ *ncRPC) (string, error) {
	if err := s.guard("candidate"); err != nil {
		return "", err
	}
	s.rt.candMu.Lock()
	s.rt.cand = nil
	s.rt.candMu.Unlock()
	return "", nil
}

// ncPersist is the session name of a confirmed commit that outlives its session: whoever
// knows the token belongs to it.
func ncPersist(token string) string {
	h := sha256.Sum256([]byte(token))
	return ncSessionPrefix + "persist-" + hex.EncodeToString(h[:16])
}

func (s *ncSession) commit(r *Router, rpc *ncRPC) (string, error) {
	bad := func(tag, elem, f string, a ...any) (string, error) {
		e := yErr(400, tag, "", f, a...)
		e.Elem = elem
		return "", e
	}
	p := rpc.params
	confirmed, persist, id := p.kid("confirmed") != nil, p.text("persist"), p.text("persist-id")
	if !confirmed && (p.kid("persist") != nil || p.kid("confirm-timeout") != nil) {
		return bad("bad-element", "persist", "<persist> and <confirm-timeout> go with <confirmed/>")
	}
	if p.kid("persist") != nil && persist == "" || p.kid("persist-id") != nil && id == "" || len(persist)+len(id) > 1024 {
		return bad("invalid-value", "persist", "<persist> and <persist-id> must be a text of at most 1024 characters")
	}
	wait := ncConfirmTime
	if t := p.text("confirm-timeout"); t != "" {
		n, err := strconv.ParseUint(t, 10, 32)
		if err != nil || n == 0 || n > math.MaxInt32 {
			return bad("invalid-value", "confirm-timeout", "<confirm-timeout> must be a number of seconds")
		}
		wait = time.Duration(n) * time.Second
	}
	for _, ds := range []string{"candidate", "running"} {
		if err := s.guard(ds); err != nil {
			return "", err
		}
	}
	rt, cm := s.rt, cfgMgr(r.cfgPath)
	rt.candMu.Lock()
	defer rt.candMu.Unlock()

	m := s.meta()
	trial := cm.trialInfo()
	if id != "" {
		if trial == nil || trial.Session != ncPersist(id) {
			return bad("invalid-value", "persist-id", "no confirmed commit with this <persist-id> is waiting")
		}
		m.Session = trial.Session
	}
	if trial != nil && trial.Session != m.Session {
		e := yErr(409, "in-use", "", "a confirmed commit by %s is on trial until %s", orUnknown(trial.User), trial.Deadline.Format(time.TimeOnly))
		e.App = true
		return "", e
	}
	if confirmed {
		m.Confirm = wait
		if persist != "" {
			m.Session = ncPersist(persist)
		}
	}
	// the lock of this session must not stop a commit made under a persistent name
	if s.cfg != nil && m.Session != s.cfgID() {
		m.LockedBy = s.cfgID()
	}
	renamed := trial != nil && m.Session != trial.Session // a follow-up commit that names it anew
	if renamed {
		cm.renameTrial(trial.Session, m.Session)
	}
	run := r.config()
	c := rt.cand
	if c == nil {
		c = run
	} else {
		m.Base = rt.candBase
	}
	if err := s.change(r, run, c, m); err != nil {
		if renamed {
			cm.renameTrial(m.Session, trial.Session)
		}
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict {
			e := yErr(409, "operation-failed", "", "the running configuration was changed by somebody else since this candidate was begun: <discard-changes> and make the edits again")
			e.App = true
			return "", e
		}
		return "", ncChangeErr(err)
	}
	rt.cand = nil
	switch {
	case confirmed:
		ev := "start"
		if trial != nil {
			ev = "extend"
		}
		rt.event("netconf-confirmed-commit", s, map[string]string{"confirm-event": ev, "timeout": strconv.Itoa(int(wait / time.Second))})
	case trial != nil:
		if _, err := cm.confirm(m.User); err != nil {
			return "", ncChangeErr(err)
		}
		rt.event("netconf-confirmed-commit", s, map[string]string{"confirm-event": "complete"})
	}
	return "", nil
}

func (s *ncSession) cancelCommit(r *Router, rpc *ncRPC) (string, error) {
	cm := cfgMgr(r.cfgPath)
	id := rpc.params.text("persist-id")
	t := cm.trialInfo()
	want := s.cfgID()
	if id != "" {
		want = ncPersist(id)
	}
	if t == nil || t.Session != want {
		e := yErr(400, "invalid-value", "", "no confirmed commit of this session, or with this <persist-id>, is waiting")
		e.Elem = "persist-id"
		return "", e
	}
	if err := s.guard("running"); err != nil {
		return "", err
	}
	if err := cm.revertNow(0); err != nil {
		return "", ncChangeErr(err)
	}
	s.rt.event("netconf-confirmed-commit", s, map[string]string{"confirm-event": "cancel"})
	return "", nil
}

// ---------------------------------------------------------------- schemas

func (s *ncSession) getSchema(_ *Router, rpc *ncRPC) (string, error) {
	name, ver, format := rpc.params.text("identifier"), rpc.params.text("version"), orStr(rpc.params.text("format"), "yang")
	bad := func(elem, f string, a ...any) (string, error) {
		e := yErr(400, "invalid-value", "", f, a...)
		e.Elem, e.App = elem, true
		return "", e
	}
	if name == "" {
		e := yErr(400, "missing-element", "", "<get-schema> needs <identifier>")
		e.Elem = "identifier"
		return "", e
	}
	if _, f, ok := strings.Cut(format, ":"); ok {
		format = f
	}
	sch := yangSchemaOf()
	text := sch.text[name]
	switch {
	case text == "" && sch.mods[name] != nil:
		return bad("identifier", "%s is a published module: get it from the IETF or IANA. The router has only its own (netconf-state/schemas)", name)
	case text == "":
		return bad("identifier", "there is no module %.80q", name)
	case ver != "" && ver != sch.mods[name].Rev:
		return bad("version", "%s has the revision %s", name, sch.mods[name].Rev)
	case format != "yang":
		return bad("format", "modules are there as YANG only")
	}
	var b strings.Builder
	b.WriteString(`<data xmlns="` + ncMonNS + `">`)
	yXMLText(&b, text)
	b.WriteString("</data>\n")
	return b.String(), nil
}
