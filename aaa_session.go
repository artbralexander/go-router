package main

// Management sessions and where AAA applies (docs/aaa.md). Every CLI session registers
// with the daemon when it starts (POST /api/aaa/session), and every web UI login is a
// session too, so "show users" lists them and "clear line" ends them. With "aaa
// new-model" the sessions carry what AAA decided:
//
//   - CLI sessions of SSH users (the API socket peer is not root): exec authorization
//     at the start, its privilege for every request, exec accounting, and command
//     authorization and accounting per line (POST /api/aaa/command). The daemon refuses
//     a change from a session whose current line was not authorized.
//   - Web UI logins with "ip http authentication aaa": login authentication, exec
//     authorization, exec accounting, and command authorization and accounting of every
//     change ("api METHOD PATH").
//   - root on the API socket (the console, "bgprouter cli" run by root) is never subject
//     to AAA: the recovery path when every server is down or a list locks everyone out.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// aaaSession is one CLI or web UI session.
type aaaSession struct {
	ID         string
	Line       int
	Kind       string // vty (SSH), con (local), http
	User       string
	uid, pid   int
	Remote     string
	Since      time.Time
	Last       time.Time
	Priv       int
	AuthMethod string // local, ssh, root, group NAME (server)
	radiusPriv int

	eng       *aaaEngine
	acctExec  string         // exec accounting list
	authorCmd map[int]string // command authorization list per level
	acctCmd   map[int]string // command accounting list per level
	acctID    string
	task      uint32
	permitted []uint64 // the last command sequence numbers authorized
	webKey    [32]byte
	closed    bool

	view      string // parser view (roles.go)
	hosted    atomic.Pointer[hostedCLI]
	shown     bool // the role now, after "enable": what "show users" and AAA are told
	shownPriv int
	shownView string
}

// fork is the session for one script of POST /api/cli/run: "enable" there must not change
// the role of the login.
func (s *aaaSession) fork() *aaaSession {
	aaaRT.mu.Lock()
	defer aaaRT.mu.Unlock()
	return &aaaSession{ID: s.ID, Line: s.Line, Kind: s.Kind, User: s.User, uid: s.uid, pid: s.pid, Remote: s.Remote, Since: s.Since, Last: s.Last,
		Priv: s.Priv, AuthMethod: s.AuthMethod, radiusPriv: s.radiusPriv, eng: s.eng, authorCmd: s.authorCmd, acctCmd: s.acctCmd,
		acctID: s.acctID, view: s.view}
}

func (s *aaaSession) privNow() int {
	if s.shown {
		return s.shownPriv
	}
	return s.Priv
}

func (s *aaaSession) request() aaaRequest {
	port := s.Kind + strconv.Itoa(s.Line)
	return aaaRequest{User: s.User, Port: port, Remote: s.Remote, Priv: s.privNow(), AuthMethod: s.AuthMethod, RadiusPriv: s.radiusPriv}
}

// aaaRuntime holds the engine in force and the sessions (aaaRT).
type aaaRuntime struct {
	eng      atomic.Pointer[aaaEngine]
	mu       sync.Mutex
	sessions map[string]*aaaSession
	revoked  map[[32]byte]time.Time // web credentials of cleared sessions: refused once
	smu      sync.Mutex             // the engines' counters and lockouts
	stats    map[string]*aaaServerStats
	fails    map[string]*localFail
	reaper   sync.Once
	now      func() time.Time
	gen      atomic.Uint64 // configurations installed: a remembered web login of another is checked again
}

var aaaRT = &aaaRuntime{sessions: map[string]*aaaSession{}, revoked: map[[32]byte]time.Time{},
	stats: map[string]*aaaServerStats{}, fails: map[string]*localFail{}, now: time.Now}

// engine is the AAA engine in force; nil without "aaa new-model".
func (rt *aaaRuntime) engine() *aaaEngine {
	if e := rt.eng.Load(); e.active() {
		return e
	}
	return nil
}

// aaaSpec is the aaa unit's slice of a configuration: the engine reads the host name
// (NAS-Identifier), the web users (local method) and the SSH users (local authorization).
func aaaSpec(c *Config) any {
	if c.AAA == nil || !c.AAA.NewModel {
		return nil
	}
	return struct {
		A    *AAAConfig
		Host string
		Web  *WebConfig
		SSH  *SSHConfig
	}{c.AAA, c.Hostname, c.loginUsers(), c.SSH}
}

// configure installs the engine of a configuration (the aaa unit). Server counters and
// lockouts survive a change of configuration.
func (rt *aaaRuntime) configure(c *Config) {
	rt.gen.Add(1)
	telemetryLogins.Add(1) // open event streams log in again (telemetry.go)
	if c == nil || c.AAA == nil || !c.AAA.NewModel {
		rt.eng.Store(nil)
		return
	}
	warn := func(kind, name, lacks string) {
		if lacks != "" {
			slog.Warn("aaa: server is not used", "server", kind+" "+name, "why", lacks)
		}
	}
	for _, s := range c.AAA.Radius {
		warn("radius", s.Name, s.lacks())
	}
	for _, s := range c.AAA.Tacacs {
		warn("tacacs", s.Name, s.lacks())
	}
	rt.eng.Store(newAAAEngine(c, &rt.smu, rt.stats, rt.fails))
}

func newSessionID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// open registers a session and gives it the lowest free line number of its kind.
func (rt *aaaRuntime) open(s *aaaSession) {
	rt.reaper.Do(func() { go rt.reap() })
	rt.mu.Lock()
	defer rt.mu.Unlock()
	used := map[int]bool{}
	for _, o := range rt.sessions {
		if o.Kind == s.Kind {
			used[o.Line] = true
		}
	}
	for used[s.Line] {
		s.Line++
	}
	s.ID = newSessionID()
	s.Since, s.Last = rt.now(), rt.now()
	rt.sessions[s.ID] = s
	if s.eng != nil && s.acctExec != "" {
		s.acctID = s.ID[:16]
		s.task = s.eng.nextTask()
		s.eng.Account(s.eng.cfg.AcctExec, s.acctExec, 0, s.request(), aaaRecord{Start: true, SessionID: s.acctID, Task: s.task, Begin: s.Since})
	}
	slog.Log(context.Background(), sessionLogLevel(s), "aaa: session started", "line", s.Kind+" "+strconv.Itoa(s.Line), "user", s.User, "from", s.Remote, "privilege", s.Priv, "by", s.AuthMethod)
}

// close ends a session: accounting stop, and for a cleared CLI session its process.
func (rt *aaaRuntime) close(s *aaaSession, cause byte, why string) {
	rt.mu.Lock()
	if s.closed {
		rt.mu.Unlock()
		return
	}
	s.closed = true
	delete(rt.sessions, s.ID)
	rt.mu.Unlock()
	if h := s.hosted.Load(); h != nil {
		h.close()
	}
	if s.eng != nil && s.acctExec != "" {
		s.eng.Account(s.eng.cfg.AcctExec, s.acctExec, 0, s.request(),
			aaaRecord{SessionID: s.acctID, Task: s.task, Begin: s.Since, Cause: cause})
	}
	slog.Log(context.Background(), sessionLogLevel(s), "aaa: session ended", "line", s.Kind+" "+strconv.Itoa(s.Line), "user", s.User, "reason", why)
}

// sessionLogLevel: SSH and web sessions are logged; the local CLI runs that scripts
// start by the hundred only at debug level.
func sessionLogLevel(s *aaaSession) slog.Level {
	if s.Kind == "con" {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// reap ends CLI sessions whose process is gone and web sessions left idle.
func (rt *aaaRuntime) reap() {
	for {
		time.Sleep(5 * time.Second)
		rt.reapOnce()
	}
}

func (rt *aaaRuntime) reapOnce() {
	var gone []*aaaSession
	rt.mu.Lock()
	for _, s := range rt.sessions {
		if s.Kind == "http" && rt.now().Sub(s.Last) > webOKCacheTTL || s.Kind != "http" && s.pid > 0 && !processAlive(s.pid) {
			gone = append(gone, s)
		}
	}
	for k, t := range rt.revoked {
		if rt.now().Sub(t) > time.Hour {
			delete(rt.revoked, k)
		}
	}
	rt.mu.Unlock()
	for _, s := range gone {
		cause := byte(radTermUserRequest)
		if s.Kind == "http" {
			cause = radTermIdleTimeout
		}
		rt.close(s, cause, "ended")
	}
}

func (rt *aaaRuntime) byID(id string) *aaaSession {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.sessions[id]
}

// commandLists picks the command authorization and accounting lists of a session.
func commandLists(e *aaaEngine, vty bool) (author, acct map[int]string) {
	author, acct = map[int]string{}, map[int]string{}
	if e == nil {
		return
	}
	for _, l := range e.cfg.AuthorCommands {
		if l.Name == "default" {
			author[l.Level] = l.Name
		}
	}
	for _, l := range e.cfg.AcctCommands {
		if l.Name == "default" {
			acct[l.Level] = l.Name
		}
	}
	if v := e.cfg.VTY; v != nil && vty {
		if v.AuthorCommands != "" {
			author[privAdmin] = v.AuthorCommands
		}
		if v.AcctCommands != "" {
			acct[privAdmin] = v.AcctCommands
		}
	}
	return
}

// ---------------------------------------------------------------- CLI sessions

type aaaStartReq struct {
	Remote string `json:"remote,omitempty"` // the SSH client's address
	TTY    string `json:"tty,omitempty"`
}

// AAASessionInfo answers POST /api/aaa/session.
type AAASessionInfo struct {
	ID        string `json:"id"`
	Line      string `json:"line"`
	Privilege int    `json:"privilege"`
	Check     bool   `json:"check,omitempty"`  // the CLI asks /api/aaa/command before each line
	Hosted    bool   `json:"hosted,omitempty"` // the daemon runs the CLI: POST /api/cli/open (cli_host.go)
}

func (r *Router) startCLISession(req *http.Request, body aaaStartReq) (*aaaSession, int, error) {
	uid, _ := req.Context().Value(peerUIDKey{}).(int)
	pid, _ := req.Context().Value(peerPIDKey{}).(int)
	lvl, name := socketLevel(req)
	s := &aaaSession{Kind: "con", User: orStr(name, "root"), uid: uid, pid: pid, Remote: body.Remote, Priv: lvl, AuthMethod: "local"}
	if body.Remote != "" {
		s.Kind = "vty"
		s.AuthMethod = "ssh"
	}
	if uid == 0 {
		s.AuthMethod = "root"
	} else {
		s.view = roleRT.Load().sshView(name)
	}
	if err := r.sessionLimit(s, uid); err != nil { // system area (login.go)
		return nil, http.StatusServiceUnavailable, err
	}
	e := aaaRT.engine()
	if e == nil || uid == 0 || !fromAPISocket(req) {
		aaaRT.open(s) // no AAA for root: the recovery path
		return s, 0, nil
	}
	s.eng = e
	c := r.config()
	vty := s.Kind == "vty"
	list := "default"
	if e.cfg.VTY != nil && vty && e.cfg.VTY.AuthorExec != "" {
		list = e.cfg.VTY.AuthorExec
	}
	ctx, cancel := context.WithTimeout(req.Context(), 2*time.Minute)
	defer cancel()
	if _, ok := findAAAList(e.cfg.AuthorExec, list, 0); ok {
		res := e.AuthorizeExec(ctx, list, s.request(), func(u string) (int, bool) {
			if c.SSH == nil || !slices.ContainsFunc(c.SSH.Users, func(x SSHUser) bool { return x.Name == u }) {
				return 0, false
			}
			return c.sshPrivilege(u), true
		})
		if !res.OK {
			slog.Warn("aaa: exec authorization failed", "user", s.User, "from", s.Remote, "msg", res.Msg)
			return nil, http.StatusForbidden, fmt.Errorf("authorization failed: %s", orStr(res.Msg, "denied"))
		}
		if res.HasPriv {
			s.Priv = res.Priv
		}
		if res.View != "" { // the server's word goes before the user's own line
			if !roleRT.Load().hasView(res.View) {
				slog.Warn("aaa: the server names a parser view that does not exist", "user", s.User, "view", res.View)
				return nil, http.StatusForbidden, errors.New("authorization failed: unknown parser view")
			}
			s.view = res.View
		}
	}
	s.acctExec = ""
	if _, ok := findAAAList(e.cfg.AcctExec, aaaLineList(e, vty, "exec"), 0); ok {
		s.acctExec = aaaLineList(e, vty, "exec")
	}
	s.authorCmd, s.acctCmd = commandLists(e, vty)
	aaaRT.open(s)
	return s, 0, nil
}

// aaaLineList is the accounting exec list of a line.
func aaaLineList(e *aaaEngine, vty bool, what string) string {
	if v := e.cfg.VTY; v != nil && vty && what == "exec" && v.AcctExec != "" {
		return v.AcctExec
	}
	return "default"
}

// aaaCommandLevel is the privilege level a command line needs: configuration lines and
// exec commands that change something are 15; show, ping, traceroute and leaving are 1.
func aaaCommandLevel(mode, line string) int {
	if mode == "config" {
		return privAdmin
	}
	f := strings.Fields(strings.ToLower(line))
	if len(f) == 0 {
		return 1
	}
	for _, w := range []string{"show", "ping", "traceroute", "exit", "quit", "logout", "terminal", "disable", "who"} {
		if strings.HasPrefix(w, f[0]) && len(f[0]) >= 2 || f[0] == w {
			if w == "show" && len(f) > 1 && strings.HasPrefix("running-config", f[1]) && len(f[1]) >= 2 {
				return privAdmin // as on IOS: the configuration is a level-15 command
			}
			return 1
		}
	}
	return privAdmin
}

type aaaCommandReq struct {
	Line string `json:"line"`
	Mode string `json:"mode"` // exec or config
	Seq  uint64 `json:"seq"`
}

// AAACommandResult answers POST /api/aaa/command.
type AAACommandResult struct {
	Permitted bool   `json:"permitted"`
	Message   string `json:"message,omitempty"`
}

// authorizeCommand authorizes and accounts one line of a session.
func (s *aaaSession) authorizeCommand(ctx context.Context, line, mode string, seq uint64) AAACommandResult {
	e := s.eng
	if e == nil {
		return AAACommandResult{Permitted: true}
	}
	level := aaaCommandLevel(mode, line)
	q := s.request()
	if list := s.authorCmd[level]; list != "" {
		res := e.AuthorizeCommand(ctx, list, level, q, strings.Fields(line))
		if !res.OK {
			slog.Info("aaa: command authorization failed", "user", s.User, "command", line, "msg", res.Msg)
			return AAACommandResult{Message: "Command authorization failed."}
		}
	}
	aaaRT.mu.Lock()
	s.permitted = append(s.permitted, seq)
	if len(s.permitted) > 64 {
		s.permitted = s.permitted[len(s.permitted)-64:]
	}
	aaaRT.mu.Unlock()
	if list := s.acctCmd[level]; list != "" {
		e.Account(e.cfg.AcctCommands, list, level, q, aaaRecord{SessionID: s.acctID, Task: e.nextTask(), Begin: e.now(), Cmd: line, Level: level})
	}
	return AAACommandResult{Permitted: true}
}

// ---------------------------------------------------------------- request guard

type peerPIDKey struct{}
type aaaSessKey struct{}

const (
	aaaSessionHeader = "X-Bgprouter-Session"
	aaaSeqHeader     = "X-Bgprouter-Seq"
)

// aaaSessionPost: the POSTs of a CLI session about itself, which any level may make.
func aaaSessionPost(req *http.Request) bool {
	switch req.URL.Path {
	case "/api/aaa/session", "/api/aaa/session/stop", "/api/aaa/command":
		return req.Method == http.MethodPost
	}
	return false
}

// withAAASession attaches a web login's session to its request.
func withAAASession(req *http.Request, s *aaaSession) *http.Request {
	if s == nil {
		return req
	}
	return req.WithContext(context.WithValue(req.Context(), aaaSessKey{}, s))
}

// aaaGuard runs after the request's privilege is known (secureHandlerWith). Without
// "aaa new-model" it changes nothing.
func aaaGuard(w http.ResponseWriter, req *http.Request) (*http.Request, bool) {
	e := aaaRT.engine()
	if e == nil {
		return req, true
	}
	mutating := req.Method != http.MethodGet && req.Method != http.MethodHead
	if s, ok := req.Context().Value(aaaSessKey{}).(*aaaSession); ok { // a web UI login
		if !mutating || s.eng == nil || cliHostPost(req) { // a CLI script: each line is authorized (cli_host.go)
			return req, true
		}
		cmd := "api " + req.Method + " " + req.URL.Path
		ctx, cancel := context.WithTimeout(req.Context(), time.Minute)
		defer cancel()
		if res := s.authorizeCommand(ctx, cmd, "config", 0); !res.Permitted {
			http.Error(w, "command authorization failed", http.StatusForbidden)
			return req, false
		}
		return req, true
	}
	if !fromAPISocket(req) {
		return req, true
	}
	uid, _ := req.Context().Value(peerUIDKey{}).(int)
	if uid <= 0 { // root, or a peer whose credentials are unknown: never subject to AAA
		return req, true
	}
	if req.URL.Path == "/api/aaa/session" && req.Method == http.MethodPost {
		return req, true
	}
	s := aaaRT.byID(req.Header.Get(aaaSessionHeader))
	pid, _ := req.Context().Value(peerPIDKey{}).(int)
	if s == nil || s.uid != uid || s.pid != pid || s.closed {
		http.Error(w, "AAA: this request does not belong to an authorized CLI session", http.StatusForbidden)
		return req, false
	}
	aaaRT.mu.Lock()
	s.Last = aaaRT.now()
	seq, _ := strconv.ParseUint(req.Header.Get(aaaSeqHeader), 10, 64)
	permitted := slices.Contains(s.permitted, seq)
	aaaRT.mu.Unlock()
	req = req.WithContext(withRole(req.Context(), s.Priv, s.User, orStr(s.view, roleRT.Load().sshView(s.User))))
	if mutating && s.authorCmd[privAdmin] != "" && !permitted && !strings.HasPrefix(req.URL.Path, "/api/aaa/") && !cliHostPost(req) && !netconfPost(req) {
		http.Error(w, "command authorization failed", http.StatusForbidden)
		return req, false
	}
	return req, true
}

// ---------------------------------------------------------------- web UI logins

// webLogin authenticates a web UI login through AAA ("ip http authentication aaa"):
// login list, then exec authorization. ok false is a failed login.
func (e *aaaEngine) webLogin(ctx context.Context, user, pass, remote string) (priv int, method string, radiusPriv int, view string, ok bool) {
	q := aaaRequest{User: user, Pass: pass, Port: "http", Remote: remote}
	res := e.Authenticate(ctx, orStr(e.cfg.HTTP.Login, "default"), q)
	if !res.OK {
		slog.Warn("aaa: web UI login failed", "user", user, "from", remote, "by", res.Method, "msg", res.Msg)
		return 0, res.Method, 0, "", false
	}
	priv, view = 1, res.View
	if res.HasPriv {
		priv = res.Priv
	}
	local := res.Method == "local"
	q.AuthMethod, q.Priv = res.Method, priv
	if strings.HasPrefix(res.Method, "group ") && e.isRadiusMethod(res.Method) {
		q.RadiusPriv = priv
	}
	exec := orStr(e.cfg.HTTP.Exec, "default")
	if _, found := findAAAList(e.cfg.AuthorExec, exec, 0); found {
		a := e.AuthorizeExec(ctx, exec, q, func(u string) (int, bool) {
			p, known, _ := e.localAuth(u, "")
			return p, known
		})
		if !a.OK {
			slog.Warn("aaa: web UI exec authorization failed", "user", user, "from", remote, "msg", a.Msg)
			return 0, res.Method, 0, "", false
		}
		if a.HasPriv {
			priv = a.Priv
		}
		if a.Method == "local" {
			local = true
		}
		view = orStr(a.View, view)
	}
	if view != "" && !roleRT.Load().hasView(view) {
		slog.Warn("aaa: the server names a parser view that does not exist", "user", user, "view", view)
		return 0, res.Method, 0, "", false
	}
	if w := e.full.loginUsers(); view == "" && local && w != nil {
		view = w.viewOf(user)
	}
	return priv, res.Method, q.RadiusPriv, view, true
}

// webSession finds or opens the session of a verified web login.
func (rt *aaaRuntime) webSession(key [32]byte, user, remote string, priv int, method string, radiusPriv int, view string) *aaaSession {
	rt.mu.Lock()
	for _, s := range rt.sessions {
		if s.Kind == "http" && s.webKey == key {
			s.Last = rt.now()
			s.Priv, s.view = priv, view
			rt.mu.Unlock()
			return s
		}
	}
	rt.mu.Unlock()
	s := &aaaSession{Kind: "http", User: user, Remote: remote, Priv: priv, AuthMethod: method, radiusPriv: radiusPriv, webKey: key, view: view}
	if e := rt.engine(); e != nil && method != "" {
		s.eng = e
		if _, ok := findAAAList(e.cfg.AcctExec, "default", 0); ok {
			s.acctExec = "default"
		}
		s.authorCmd, s.acctCmd = commandLists(e, false)
	}
	rt.open(s)
	return s
}

// touchWeb finds the session of remembered credentials (nil: cleared or none).
func (rt *aaaRuntime) touchWeb(key [32]byte) *aaaSession {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, s := range rt.sessions {
		if s.Kind == "http" && s.webKey == key {
			s.Last = rt.now()
			return s
		}
	}
	return nil
}

// locked reports whether a local user is locked out (max-fail).
func (rt *aaaRuntime) locked(user string) bool {
	rt.smu.Lock()
	defer rt.smu.Unlock()
	f := rt.fails[user]
	return f != nil && f.locked
}

// takeRevoked reports (once) that these credentials' session was cleared.
func (rt *aaaRuntime) takeRevoked(key [32]byte) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, ok := rt.revoked[key]; ok {
		delete(rt.revoked, key)
		return true
	}
	return false
}

// ---------------------------------------------------------------- show users, clear line

// UserSession is one row of "show users" (GET /api/aaa/sessions).
type UserSession struct {
	Line      string `json:"line"`
	User      string `json:"user"`
	From      string `json:"from,omitempty"`
	Since     string `json:"since"`
	IdleSec   int    `json:"idle_seconds"`
	Privilege int    `json:"privilege"`
	View      string `json:"view,omitempty"`
	Method    string `json:"method,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Self      bool   `json:"self,omitempty"`
}

func (rt *aaaRuntime) list(selfID string) []UserSession {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	var out []UserSession
	for _, s := range rt.sessions {
		out = append(out, UserSession{Line: s.Kind + " " + strconv.Itoa(s.Line), User: s.User, From: s.Remote,
			Since: s.Since.Format(time.RFC3339), IdleSec: int(rt.now().Sub(s.Last) / time.Second), Privilege: s.privNow(), View: orStr(s.shownView, s.view),
			Method: s.AuthMethod, PID: s.pid, Self: s.ID == selfID})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// clear ends the sessions on a line ("vty 2") or of a user; it returns how many.
func (rt *aaaRuntime) clear(line, user string) int {
	rt.mu.Lock()
	var hit []*aaaSession
	for _, s := range rt.sessions {
		if line != "" && s.Kind+" "+strconv.Itoa(s.Line) == line || user != "" && s.User == user {
			hit = append(hit, s)
			if s.Kind == "http" {
				rt.revoked[s.webKey] = rt.now()
			}
		}
	}
	rt.mu.Unlock()
	for _, s := range hit {
		if s.pid > 0 {
			killSession(s.pid)
		}
		rt.close(s, radTermAdminReset, "cleared")
	}
	return len(hit)
}

// ---------------------------------------------------------------- HTTP API

// AAAServerStatus is one row of "show aaa servers".
type AAAServerStatus struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Ports   string `json:"ports"`
	Lacks   string `json:"incomplete,omitempty"` // why it is not used: "no key"
	aaaServerStats
	RTTms int `json:"rtt_ms"`
}

func (r *Router) registerAAAAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.Handle("POST /api/aaa/session", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b aaaStartReq
		_ = json.NewDecoder(http.MaxBytesReader(w, req.Body, 4096)).Decode(&b)
		s, code, err := r.startCLISession(req, b)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		check := len(s.authorCmd) > 0 || len(s.acctCmd) > 0
		js(w, AAASessionInfo{ID: s.ID, Line: s.Kind + " " + strconv.Itoa(s.Line), Privilege: s.Priv, Check: check,
			Hosted: roleRT.Load().hosted(s.Priv, s.view)})
	}))
	mux.Handle("POST /api/aaa/session/stop", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if s := aaaRT.byID(req.Header.Get(aaaSessionHeader)); s != nil && s.pid == ctxInt(req, peerPIDKey{}) {
			aaaRT.close(s, radTermUserRequest, "logged out")
		}
		js(w, "ok")
	}))
	mux.Handle("POST /api/aaa/command", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b aaaCommandReq
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 65536)).Decode(&b); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s := aaaRT.byID(req.Header.Get(aaaSessionHeader))
		if s == nil || s.pid != ctxInt(req, peerPIDKey{}) {
			js(w, AAACommandResult{Permitted: true}) // root or no AAA: nothing to ask
			return
		}
		ctx, cancel := context.WithTimeout(req.Context(), time.Minute)
		defer cancel()
		js(w, s.authorizeCommand(ctx, b.Line, b.Mode, b.Seq))
	}))
	mux.HandleFunc("GET /api/aaa/sessions", func(w http.ResponseWriter, req *http.Request) {
		js(w, aaaRT.list(req.Header.Get(aaaSessionHeader)))
	})
	mux.HandleFunc("POST /api/aaa/clear", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if q.Get("line") == "" && q.Get("user") == "" {
			http.Error(w, "line or user is required", http.StatusBadRequest)
			return
		}
		_, by := requestPrivilege(req)
		n := aaaRT.clear(q.Get("line"), q.Get("user"))
		slog.Info("aaa: sessions cleared", "line", q.Get("line"), "user", q.Get("user"), "count", n, "by", by)
		js(w, map[string]int{"cleared": n})
	})
	mux.HandleFunc("GET /api/aaa/servers", func(w http.ResponseWriter, _ *http.Request) {
		js(w, aaaServerStatus(r.config()))
	})
	mux.HandleFunc("GET /api/aaa/lockout", func(w http.ResponseWriter, _ *http.Request) {
		aaaRT.smu.Lock()
		var out []map[string]any
		for u, f := range aaaRT.fails {
			out = append(out, map[string]any{"user": u, "failures": f.n, "locked": f.locked, "since": f.since.Format(time.RFC3339)})
		}
		aaaRT.smu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i]["user"].(string) < out[j]["user"].(string) })
		js(w, out)
	})
	mux.HandleFunc("POST /api/aaa/lockout/clear", func(w http.ResponseWriter, req *http.Request) {
		u := req.URL.Query().Get("user")
		aaaRT.smu.Lock()
		n := 0
		for name := range aaaRT.fails {
			if u == "" || name == u {
				delete(aaaRT.fails, name)
				n++
			}
		}
		aaaRT.smu.Unlock()
		js(w, map[string]int{"cleared": n})
	})
}

func ctxInt(req *http.Request, k any) int {
	v, _ := req.Context().Value(k).(int)
	return v
}

func aaaServerStatus(c *Config) []AAAServerStatus {
	var out []AAAServerStatus
	if c == nil || c.AAA == nil {
		return out
	}
	aaaRT.smu.Lock()
	defer aaaRT.smu.Unlock()
	add := func(typ, name, addr, ports, lacks string) {
		st := AAAServerStatus{Type: typ, Name: name, Address: addr, Ports: ports, Lacks: lacks}
		if s := aaaRT.stats[strings.TrimSuffix(typ, "+")+" "+name]; s != nil {
			st.aaaServerStats = *s
			st.RTTms = int(s.LastRTT / time.Millisecond)
		}
		out = append(out, st)
	}
	for _, s := range c.AAA.Radius {
		add("radius", s.Name, s.Address, fmt.Sprintf("auth %d, acct %d", s.authPort(), s.acctPort()), s.lacks())
	}
	for _, s := range c.AAA.Tacacs {
		add("tacacs+", s.Name, s.Address, strconv.Itoa(s.port()), s.lacks())
	}
	return out
}
