package main

// The AAA engine (docs/aaa.md): runs method lists against RADIUS and TACACS+ server
// groups and the local users. A method answers or is unavailable: the next method is
// tried only when every server of a group was unreachable (or answered with an error),
// never after a reject, as on IOS. The clients are in aaa_radius.go and aaa_tacacs.go,
// the sessions that use the engine in aaa_session.go.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// errAAAUnavailable: no server of a group answered; the next method may be tried.
var errAAAUnavailable = errors.New("no server answered")

// aaaRequest describes who is asking, for the servers' records.
type aaaRequest struct {
	User   string
	Pass   string
	Port   string // "vty3", "http"
	Remote string // the client's address
	Priv   int    // the session's privilege (authorization, accounting)
	// how the session was authenticated: "local", "ssh", "group NAME"; and what a RADIUS
	// server granted at login (RADIUS has no separate authorization)
	AuthMethod string
	RadiusPriv int
}

// aaaResult is a method list's answer.
type aaaResult struct {
	OK      bool
	Method  string // the method that answered: "local", "group NAME (server)", "none"
	Priv    int    // privilege granted, when HasPriv
	HasPriv bool
	View    string // parser view the server names (cli-view-name)
	Msg     string
}

// aaaServerStats are what "show aaa servers" prints per server.
type aaaServerStats struct {
	Requests, Accepts, Rejects, Timeouts, Errors uint64
	AcctRequests, AcctResponses                  uint64
	LastError                                    string
	LastRTT                                      time.Duration
	LastAnswer                                   time.Time
}

type localFail struct {
	n      int
	locked bool
	since  time.Time
}

type aaaEngine struct {
	cfg  *AAAConfig
	full *Config
	nas  string // NAS-Identifier: the host name
	now  func() time.Time

	// dial opens a connection to a server in a group's VRF from its source interface;
	// tests replace it
	dial func(ctx context.Context, network string, g AAAGroup, src string, to netip.AddrPort) (net.Conn, error)
	// localAuth checks a local user (web users for the web UI); priv is its level
	localAuth func(user, pass string) (priv int, known, ok bool)

	mu    *sync.Mutex                // shared with aaaRT: counters and lockouts outlive an engine
	stats map[string]*aaaServerStats // "radius NAME", "tacacs NAME"
	fails map[string]*localFail
	task  uint32
	acct  sync.WaitGroup
}

func newAAAEngine(c *Config, mu *sync.Mutex, stats map[string]*aaaServerStats, fails map[string]*localFail) *aaaEngine {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	if stats == nil {
		stats = map[string]*aaaServerStats{}
	}
	if fails == nil {
		fails = map[string]*localFail{}
	}
	e := &aaaEngine{cfg: c.AAA, full: c, nas: orStr(c.Hostname, "bgprouter"), now: time.Now, dial: aaaDial,
		mu: mu, stats: stats, fails: fails}
	e.localAuth = func(user, pass string) (int, bool, bool) {
		w := c.loginUsers()
		if w == nil {
			return 0, false, false
		}
		known := user == w.Username || func() bool {
			for _, u := range w.Users {
				if u.Name == user {
					return true
				}
			}
			return false
		}()
		return w.privilegeOf(user), known, known && webUserMatches(w, user, pass)
	}
	return e
}

// active reports whether AAA is on.
func (e *aaaEngine) active() bool { return e != nil && e.cfg != nil && e.cfg.NewModel }

// aaaDial is the real dialer: bound to the group's VRF, from its source interface.
func aaaDial(ctx context.Context, network string, g AAAGroup, src string, to netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{}
	if g.VRF != "" {
		d.Control = bindToDevice(g.VRF)
	}
	if src != "" {
		la, err := ifaceSourceAddr(src, to.Addr().Is6())
		if err != nil {
			return nil, err
		}
		if network == "tcp" {
			d.LocalAddr = &net.TCPAddr{IP: la.AsSlice()}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: la.AsSlice()}
		}
	}
	return d.DialContext(ctx, network, to.String())
}

func (e *aaaEngine) stat(key string) *aaaServerStats {
	s := e.stats[key]
	if s == nil {
		s = &aaaServerStats{}
		e.stats[key] = s
	}
	return s
}

func (e *aaaEngine) note(key string, f func(s *aaaServerStats)) {
	e.mu.Lock()
	f(e.stat(key))
	e.mu.Unlock()
}

// ---------------------------------------------------------------- authentication

// Authenticate runs a login method list.
func (e *aaaEngine) Authenticate(ctx context.Context, list string, q aaaRequest) aaaResult {
	l, ok := findAAAList(e.cfg.Authentication, list, 0)
	if !ok {
		return aaaResult{Msg: "no authentication list " + list}
	}
	for _, m := range l.Methods {
		if m == "local" {
			return e.localLogin(q)
		}
		g, _ := strings.CutPrefix(m, "group ")
		r, err := e.groupLogin(ctx, g, q)
		if errors.Is(err, errAAAUnavailable) {
			slog.Warn("aaa: authentication servers unavailable, trying the next method", "group", g, "user", q.User, "err", err)
			continue
		}
		return r
	}
	return aaaResult{Msg: "no authentication method could answer"}
}

func (e *aaaEngine) localLogin(q aaaRequest) aaaResult {
	e.mu.Lock()
	f := e.fails[q.User]
	locked := f != nil && f.locked
	e.mu.Unlock()
	if locked {
		slog.Warn("aaa: login refused, local user is locked out", "user", q.User)
		return aaaResult{Method: "local", Msg: "user is locked out (clear aaa local user lockout)"}
	}
	priv, known, ok := e.localAuth(q.User, q.Pass)
	e.mu.Lock()
	defer e.mu.Unlock()
	if ok {
		delete(e.fails, q.User)
		return aaaResult{OK: true, Method: "local", Priv: priv, HasPriv: true}
	}
	if known {
		e.countFail(q.User)
	}
	return aaaResult{Method: "local", Msg: "bad user name or password"}
}

// countFail counts a failed login of a local user, with e.mu held.
func (e *aaaEngine) countFail(user string) {
	if e.cfg.MaxFail <= 0 {
		return
	}
	f := e.fails[user]
	if f == nil {
		f = &localFail{since: e.now()}
		e.fails[user] = f
	}
	f.n++
	if f.n >= e.cfg.MaxFail && !f.locked {
		f.locked = true
		slog.Warn("aaa: local user locked out after failed logins", "user", user, "failures", f.n)
		callHome.note(chPoint{Group: "login", Object: "user", Severity: sevWarning,
			Text: fmt.Sprintf("User %s is locked out after %d failed logins", chPrintable(user), f.n)})
	}
}

// eapAdmits decides about a local VPN client whose password was right or wrong. It counts
// apart from logins to the router (as vpn/USER), so that nobody locks an administrator
// out through the VPN.
func (e *aaaEngine) eapAdmits(user string, right bool) error {
	return e.localAdmits("vpn/"+user, user, right)
}

// localAdmits counts the failures of a local user under a key, for VPN clients and PPP
// users, whose passwords are not those of logins.
func (e *aaaEngine) localAdmits(key, user string, right bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch f := e.fails[key]; {
	case f != nil && f.locked:
		return fmt.Errorf("user %q is locked out (clear aaa local user lockout username %s)", user, key)
	case right:
		delete(e.fails, key)
	default:
		e.countFail(key)
	}
	return nil
}

// groupLogin asks the group's servers in order until one answers.
func (e *aaaEngine) groupLogin(ctx context.Context, name string, q aaaRequest) (aaaResult, error) {
	g, _ := e.cfg.group(name)
	var last error = errAAAUnavailable
	for _, sn := range g.Servers {
		var r aaaResult
		var err error
		if g.Type == "radius" {
			s, ok := e.radiusServer(sn)
			if !ok {
				continue
			}
			r, err = e.radiusLogin(ctx, g, s, q)
		} else {
			s, ok := e.tacacsServer(sn)
			if !ok {
				continue
			}
			r, err = e.tacacsLogin(ctx, g, s, q)
		}
		if err != nil {
			last = fmt.Errorf("%w: %s %s: %v", errAAAUnavailable, g.Type, sn, err)
			continue
		}
		r.Method = fmt.Sprintf("group %s (%s)", name, sn)
		return r, nil
	}
	return aaaResult{}, last
}

// radiusServer finds a server that can be asked: one without an address or a key is as
// good as down, and the next one or the next method is used.
func (e *aaaEngine) radiusServer(n string) (RadiusServer, bool) {
	for _, s := range e.cfg.Radius {
		if s.Name == n {
			return s, s.lacks() == ""
		}
	}
	return RadiusServer{}, false
}

func (e *aaaEngine) tacacsServer(n string) (TacacsServer, bool) {
	for _, s := range e.cfg.Tacacs {
		if s.Name == n {
			return s, s.lacks() == ""
		}
	}
	return TacacsServer{}, false
}

// ---------------------------------------------------------------- authorization

// AuthorizeExec runs an exec authorization list: may the user start a session, and at
// which privilege.
func (e *aaaEngine) AuthorizeExec(ctx context.Context, list string, q aaaRequest, localPriv func(string) (int, bool)) aaaResult {
	l, ok := findAAAList(e.cfg.AuthorExec, list, 0)
	if !ok {
		return aaaResult{OK: true, Msg: "no authorization list"}
	}
	for _, m := range l.Methods {
		switch m {
		case "none", "if-authenticated":
			return aaaResult{OK: true, Method: m}
		case "local":
			p, ok := localPriv(q.User)
			if !ok {
				return aaaResult{Method: m, Msg: "not a local user"}
			}
			return aaaResult{OK: true, Method: m, Priv: p, HasPriv: true}
		}
		g, _ := strings.CutPrefix(m, "group ")
		grp, _ := e.cfg.group(g)
		if grp.Type == "radius" {
			// RADIUS authorizes at login: what the Access-Accept granted
			if q.AuthMethod != "" && strings.HasPrefix(q.AuthMethod, "group ") && e.isRadiusMethod(q.AuthMethod) {
				return aaaResult{OK: true, Method: m, Priv: orInt(q.RadiusPriv, 1), HasPriv: true}
			}
			continue // not authenticated by RADIUS: it cannot answer
		}
		r, err := e.tacacsAuthorize(ctx, grp, q, []string{"service=shell", "cmd="})
		if errors.Is(err, errAAAUnavailable) {
			slog.Warn("aaa: authorization servers unavailable, trying the next method", "group", g, "user", q.User, "err", err)
			continue
		}
		r.Method = m
		return r
	}
	return aaaResult{Msg: "no authorization method could answer"}
}

func (e *aaaEngine) isRadiusMethod(m string) bool {
	name, _, _ := strings.Cut(strings.TrimPrefix(m, "group "), " ")
	g, ok := e.cfg.group(name)
	return ok && g.Type == "radius"
}

// AuthorizeCommand runs a command authorization list for one command line.
func (e *aaaEngine) AuthorizeCommand(ctx context.Context, list string, level int, q aaaRequest, cmd []string) aaaResult {
	l, ok := findAAAList(e.cfg.AuthorCommands, list, level)
	if !ok {
		return aaaResult{OK: true}
	}
	args := tacCommandArgs(cmd)
	for _, m := range l.Methods {
		switch m {
		case "none", "if-authenticated":
			return aaaResult{OK: true, Method: m}
		case "local":
			return aaaResult{OK: q.Priv >= level, Method: m}
		}
		g, _ := strings.CutPrefix(m, "group ")
		grp, _ := e.cfg.group(g)
		r, err := e.tacacsAuthorize(ctx, grp, q, args)
		if errors.Is(err, errAAAUnavailable) {
			continue
		}
		r.Method = m
		return r
	}
	return aaaResult{Msg: "no authorization method could answer"}
}

// tacCommandArgs are the arguments of a shell command authorization (RFC 8907 8.2).
func tacCommandArgs(cmd []string) []string {
	args := []string{"service=shell"}
	if len(cmd) == 0 {
		return append(args, "cmd=")
	}
	args = append(args, "cmd="+cmd[0])
	for _, a := range cmd[1:] {
		args = append(args, "cmd-arg="+a)
	}
	return append(args, "cmd-arg=<cr>")
}

// tacacsAuthorize asks a TACACS+ group; only PASS and FAIL are answers.
func (e *aaaEngine) tacacsAuthorize(ctx context.Context, g AAAGroup, q aaaRequest, args []string) (aaaResult, error) {
	var last error = errAAAUnavailable
	for _, sn := range g.Servers {
		s, ok := e.tacacsServer(sn)
		if !ok {
			continue
		}
		resp, err := e.tacacsAuthor(ctx, g, s, q, args)
		if err != nil {
			last = fmt.Errorf("%w: tacacs+ %s: %v", errAAAUnavailable, sn, err)
			continue
		}
		switch resp.Status {
		case tacAuthorPassAdd, tacAuthorPassRepl:
			r := aaaResult{OK: true}
			for _, a := range resp.Args {
				if p, ok := avPrivLevel(a); ok {
					r.Priv, r.HasPriv = p, true
				}
				if v := avViewName(a); v != "" {
					r.View = v
				}
			}
			return r, nil
		case tacAuthorFail:
			return aaaResult{Msg: orStr(resp.Msg, "denied by "+sn)}, nil
		default:
			last = fmt.Errorf("%w: tacacs+ %s: error status %#x %s", errAAAUnavailable, sn, resp.Status, resp.Msg)
		}
	}
	return aaaResult{}, last
}

// ---------------------------------------------------------------- accounting

// aaaRecord is one accounting record.
type aaaRecord struct {
	Start     bool // start (else stop)
	SessionID string
	Task      uint32
	Begin     time.Time
	Cmd       string // command accounting: the command line
	Level     int
	Cause     byte // RADIUS Acct-Terminate-Cause on stop
}

// Account sends a record through a list in the background: to the first server of the
// first group that answers. Accounting never delays or refuses the session.
func (e *aaaEngine) Account(list []AAAList, name string, level int, q aaaRequest, rec aaaRecord) {
	l, ok := findAAAList(list, name, level)
	if !ok || rec.Start && l.Mode == "stop-only" {
		return
	}
	e.acct.Add(1)
	go func() {
		defer e.acct.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		for _, m := range l.Methods {
			g, _ := e.cfg.group(strings.TrimPrefix(m, "group "))
			for _, sn := range g.Servers {
				var err error
				if g.Type == "radius" {
					s, ok := e.radiusServer(sn)
					if !ok {
						continue
					}
					err = e.radiusAccount(ctx, g, s, q, rec)
				} else {
					s, ok := e.tacacsServer(sn)
					if !ok {
						continue
					}
					err = e.tacacsAccount(ctx, g, s, q, rec)
				}
				if err == nil {
					return
				}
				slog.Debug("aaa: accounting server did not answer", "server", sn, "err", err)
			}
		}
		slog.Warn("aaa: accounting record lost: no server answered", "list", name, "user", q.User)
	}()
}

func (e *aaaEngine) nextTask() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.task++
	return e.task
}
