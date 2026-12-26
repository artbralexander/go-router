package main

// CLI sessions that run inside the daemon (docs/roles.md). For a user who is limited to a
// view or to some commands, the CLI program is only a terminal: it sends each line here,
// and this side parses it, decides on it, runs it with the same code as the CLI program,
// and sends back what it prints. The commands' API requests are made in the daemon's own
// process (hostedTransport).
//
// A session's commands run one after another in its goroutine. It waits for input with a
// prompt; a request with a line lets it go on and reads its output until the next prompt.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// CLIHostOpen is the body of POST /api/cli/open.
type CLIHostOpen struct {
	View string `json:"view,omitempty"` // start in this view ("enable view" of an unrestricted user)
}

// CLIHostLine is the body of the requests with a line.
type CLIHostLine struct {
	Line string `json:"line"`
	More bool   `json:"more,omitempty"` // further lines follow at once (a paste or a script)
	EOF  bool   `json:"eof,omitempty"`  // the input has ended
}

// CLIHostEvent is a line of the answer: output, or at the end what the session waits for.
type CLIHostEvent struct {
	Out    string `json:"out,omitempty"`
	Prompt string `json:"prompt,omitempty"`
	Wait   bool   `json:"wait,omitempty"`   // the session waits for a line
	Secret bool   `json:"secret,omitempty"` // which must not be shown
	Config bool   `json:"config,omitempty"` // in configuration mode
	Done   bool   `json:"done,omitempty"`   // the session has ended
	Failed bool   `json:"failed,omitempty"` // a command has failed
}

// CLIHostHelp answers POST /api/cli/help and /api/cli/complete.
type CLIHostHelp struct {
	Line  string   `json:"line,omitempty"`
	Lines []string `json:"lines"`
}

// CLIRun is the body of POST /api/cli/run.
type CLIRun struct {
	Lines []string `json:"lines"`
}

// CLIRunResult answers it.
type CLIRunResult struct {
	Output string `json:"output"`
	Failed bool   `json:"failed"`
}

const (
	hostedMaxLine = 64 << 10
	hostedMaxBuf  = 1 << 20 // output waiting for a slow terminal: the command waits too
	hostedMaxRun  = 4 << 20 // output of one /api/cli/run
	hostedMaxRuns = 1000    // lines of one
	hostedEOFs    = 10      // how often the end of the input is told to commands that ask on
)

type hostedCLI struct {
	r      *Router
	sess   *aaaSession // the management session it belongs to (nil in tests)
	user   string
	local  bool // on the API socket: local-only endpoints answer
	uid    int
	pid    int
	remote string
	c      *cliCtx

	mu       sync.Mutex
	cond     *sync.Cond
	level    int
	view     string
	elevated bool // the running command was granted by a rule
	out      []byte
	waiting  bool // for a line
	prompt   string
	secret   bool
	line     *CLIHostLine
	done     bool
	failed   bool
	deaf     bool // nobody reads the output of the running command
	closed   bool
	cmdCtx   context.Context // of the running command; cancelled by an interrupt
	cancel   context.CancelFunc
}

func newHostedCLI(r *Router, user string, level int, view string) *hostedCLI {
	h := &hostedCLI{r: r, user: user, level: level, view: view}
	h.cond = sync.NewCond(&h.mu)
	h.cmdCtx, h.cancel = context.WithCancel(context.Background())
	c := &cliCtx{api: "in the daemon", out: h, host: "router", hosted: h}
	c.mgmt.session = newSessionID()[:12]
	c.mgmt.user = user
	c.readLine = h.readLine
	c.pending = func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.line != nil && h.line.More
	}
	h.c = c
	return h
}

// policy is what the session may do now: the configuration can change under it.
func (h *hostedCLI) policy() *cliPolicy {
	h.mu.Lock()
	level, view := h.level, h.view
	h.mu.Unlock()
	return roleRT.Load().policy(level, view)
}

func (h *hostedCLI) role() (int, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.level, h.view
}

func (h *hostedCLI) setRole(level int, view string) {
	h.mu.Lock()
	h.level, h.view = level, view
	h.mu.Unlock()
	h.c.priv = level
	if s := h.sess; s != nil {
		aaaRT.mu.Lock()
		s.shown, s.shownPriv, s.shownView = true, level, view
		aaaRT.mu.Unlock()
	}
	slog.Info("cli: role changed", "user", h.user, "privilege", level, "view", orStr(view, rootView))
}

// ---------------------------------------------------------------- terminal side

// Write is the commands' output.
func (h *hostedCLI) Write(b []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.out) > hostedMaxBuf && !h.deaf && !h.closed {
		h.cond.Wait()
	}
	if !h.deaf && !h.closed {
		h.out = append(h.out, b...)
		h.cond.Broadcast()
	}
	return len(b), nil
}

// readLine waits for the next line of input.
func (h *hostedCLI) readLine(prompt string) (string, error) { return h.input(prompt, false) }

func (h *hostedCLI) input(prompt string, secret bool) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.renew() // an interrupt ends one command, not what comes after it
	h.waiting, h.prompt, h.secret, h.line, h.deaf = true, prompt, secret, nil, false
	h.cond.Broadcast()
	for h.line == nil && !h.closed {
		h.cond.Wait()
	}
	h.waiting = false
	if h.closed || h.line.EOF {
		return "", io.EOF
	}
	h.renew()
	return h.line.Line, nil
}

func (h *hostedCLI) renew() {
	h.cancel()
	h.cmdCtx, h.cancel = context.WithCancel(context.Background())
}

// run is the session: it ends with "exit", the end of the input or close.
func (h *hostedCLI) run() {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("cli: a command failed badly", "user", h.user, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			fmt.Fprintln(h, "% Internal error, the session is closed")
		}
		h.mu.Lock()
		h.done, h.waiting = true, false
		h.cancel()
		h.cond.Broadcast()
		h.mu.Unlock()
	}()
	c := h.c
	c.refreshNaming()
	if cfg := h.r.config(); cfg != nil && cfg.Hostname != "" {
		c.host = cfg.Hostname
	}
	for {
		line, err := c.readLine(c.host + c.promptChar() + " ")
		if err != nil {
			return
		}
		if strings.HasSuffix(line, "?") {
			for _, l := range h.help(strings.TrimSuffix(line, "?")) {
				fmt.Fprintln(c.out, l)
			}
			continue
		}
		err = c.exec(cliTree(), line)
		if errors.Is(err, errExit) {
			return
		}
		if err != nil {
			h.mu.Lock()
			h.failed = true
			h.mu.Unlock()
		}
		if cfg := h.r.config(); cfg != nil {
			c.host = orStr(cfg.Hostname, "router")
		}
	}
}

func (h *hostedCLI) close() {
	h.mu.Lock()
	h.closed = true
	h.cancel()
	h.cond.Broadcast()
	h.mu.Unlock()
}

// interrupt is Ctrl-C: it ends what the running command waits for.
func (h *hostedCLI) interrupt() {
	h.mu.Lock()
	if !h.waiting {
		h.cancel()
	}
	h.mu.Unlock()
}

func (h *hostedCLI) context() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cmdCtx
}

// interrupted is closed by Ctrl-C at the terminal of a session inside the daemon.
func (c *cliCtx) interrupted() <-chan struct{} {
	if c.hosted == nil {
		return nil
	}
	return c.hosted.context().Done()
}

// badLine refuses input that is not one line of text: a line break inside a line would be
// a second command that nobody decided on.
func badLine(l string) error {
	if len(l) > hostedMaxLine {
		return errors.New("the line is too long")
	}
	if strings.ContainsFunc(l, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
		return errors.New("a line must not contain control characters")
	}
	return nil
}

// feed hands the waiting session a line.
func (h *hostedCLI) feed(l CLIHostLine) error {
	if err := badLine(l.Line); err != nil {
		return err
	}
	l.Line = strings.ReplaceAll(l.Line, "\t", " ")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done || h.closed {
		return errors.New("the session has ended")
	}
	if !h.waiting || h.line != nil {
		return errors.New("a command is still running")
	}
	h.line = &l
	h.waiting = false
	h.cond.Broadcast()
	return nil
}

// follow passes the output on until the session waits again or ends. gone: the reader has
// left; the running command is interrupted and its output dropped.
func (h *hostedCLI) follow(gone <-chan struct{}, emit func(CLIHostEvent)) {
	stop := make(chan struct{})
	defer close(stop)
	// Under h.mu. A request's context ends with the request too, and the client may have sent
	// its next line by then: that command has a reader of its own. So ended is set before the
	// client hears that the session waits.
	ended := false
	drop := func() { // with h.mu
		if !ended && !h.waiting && !h.done {
			h.deaf = true
			h.out = nil
			h.cancel()
		}
		ended = true
	}
	go func() {
		select {
		case <-gone:
			h.mu.Lock()
			drop()
			h.cond.Broadcast()
			h.mu.Unlock()
		case <-stop:
		}
	}()
	left := func() bool {
		select {
		case <-gone:
			return true
		default:
			return false
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for {
		for len(h.out) == 0 && !(h.waiting && h.line == nil) && !h.done && !h.closed && !left() {
			h.cond.Wait()
		}
		if left() {
			drop()
			return
		}
		if len(h.out) > 0 {
			b := h.out
			h.out = nil
			h.cond.Broadcast()
			h.mu.Unlock()
			emit(CLIHostEvent{Out: string(b)})
			h.mu.Lock()
			continue
		}
		e := CLIHostEvent{Prompt: h.prompt, Wait: true, Secret: h.secret, Config: h.c.candidate != nil, Failed: h.failed}
		if h.done || h.closed {
			e = CLIHostEvent{Done: true, Failed: h.failed}
		}
		ended = true
		h.mu.Unlock()
		emit(e)
		h.mu.Lock()
		return
	}
}

// ---------------------------------------------------------------- deciding on a line

var errHidden = &cliError{"% Invalid input detected at '^' marker.", 0}

// admit decides on an exec command that parsed. done ends what it was granted: "do" runs
// one command inside another.
func (h *hostedCLI) admit(root *cliNode, canon []string) (done func(), err error) {
	ok, elevate := h.policy().allowExec(roleToks(root, canon))
	if !ok {
		return nil, errHidden
	}
	set := func(v bool) (was bool) {
		h.mu.Lock()
		defer h.mu.Unlock()
		was, h.elevated = h.elevated, v
		return was
	}
	was := set(elevate)
	return func() { set(was) }, nil
}

// permits decides on a line of a configuration session: modes are those of the lines
// above, then the line's own.
func (h *hostedCLI) permits(above []*cfgLine, modes []string, canon []string) bool {
	p := h.policy()
	if p == nil {
		return true
	}
	path, ok := cfgPath(above, modes)
	if !ok {
		return false
	}
	mode := modes[len(above)]
	return p.allowConfig(append(path, cfgStep{mode: mode, toks: roleToks(iosGrammar()[mode], canon)}))
}

func cfgPath(above []*cfgLine, modes []string) ([]cfgStep, bool) {
	var path []cfgStep
	for i, l := range above {
		s, _, ok := cfgLineStep(modes[i], l.text)
		if !ok {
			return nil, false
		}
		path = append(path, s)
	}
	return path, true
}

// visibleAlong copies a grammar as far as a typed line goes, without the words that may
// does not show: what the session cannot use is not offered, and "?" and abbreviations
// behave as if it did not exist.
func visibleAlong(root *cliNode, line string, may func([]roleTok) bool) *cliNode {
	out := *root
	cur := &out
	var path []roleTok
	narrow := func(n *cliNode) {
		var keep []*cliNode
		for _, ch := range n.children {
			t := roleTok{word: ch.word, param: ch.param, wild: ch.param}
			if may(append(path[:len(path):len(path)], t)) {
				keep = append(keep, ch)
			}
		}
		n.children = keep
	}
	narrow(cur)
	for _, t := range tokenize(line) {
		m := matchChildren(cur, t.s)
		if len(m) != 1 || m[0].param && m[0].word == "LINE" {
			break
		}
		next := *m[0]
		for i, ch := range cur.children {
			if ch == m[0] {
				cur.children[i] = &next
			}
		}
		w := next.word
		if next.param {
			w = mapIfaceText(t.s, linuxName)
		}
		path = append(path, roleTok{word: w, param: next.param})
		cur = &next
		narrow(cur)
	}
	return &out
}

// execTree is the exec grammar along a line, as this session sees it.
func (h *hostedCLI) execTree(root *cliNode, line string) *cliNode {
	p := h.policy()
	return visibleAlong(root, line, func(t []roleTok) bool {
		if len(t) > 0 && !t[0].param && t[0].word == "api" {
			return false // the session has no API of its own to call
		}
		return p == nil || p.execMay(t)
	})
}

// configTree is the grammar of the current configuration mode along a line.
func (h *hostedCLI) configTree(s *cfgSession, line string) *cliNode {
	root := *s.root()
	p := h.policy()
	if p == nil {
		return &root
	}
	mode := s.mode()
	above, known := cfgPath(s.stack, s.modes)
	may := func(t []roleTok) bool {
		return known && p.configMay(append(above[:len(above):len(above)], cfgStep{mode: mode, toks: t}))
	}
	first, rest, _ := strings.Cut(strings.TrimLeft(line, " "), " ")
	session := map[string]bool{"exit": true, "end": true, "exit-address-family": true, "exit-peer-session": true, "exit-peer-policy": true}
	for _, w := range lispExit[mode] { // ios_lisp.go
		session[w] = true
	}
	if s.deferred {
		for _, n := range commitNodes() {
			session[n.word] = true
		}
	}
	var keep, cmds []*cliNode
	for _, ch := range root.children {
		switch {
		case ch.word == "no" || ch.word == "default" || ch.word == "do":
			l := ""
			if strings.EqualFold(first, ch.word) {
				l = rest
			}
			n := *ch
			if ch.word == "do" {
				n.children = h.execTree(ch, l).children
			} else {
				n.children = visibleAlong(ch, l, may).children
			}
			keep = append(keep, &n)
		case session[ch.word]:
			keep = append(keep, ch)
		default:
			cmds = append(cmds, ch)
		}
	}
	root.children = append(visibleAlong(&cliNode{children: cmds}, line, may).children, keep...)
	return &root
}

// tree is what the session sees for "?" and Tab. It is asked while the session waits for
// a line, so nothing else uses the configuration session then.
func (h *hostedCLI) tree(line string) *cliNode {
	if s := h.c.candidate; s != nil {
		return h.configTree(s, line)
	}
	return h.execTree(cliTree(), line)
}

func (h *hostedCLI) help(line string) []string { return help(h.tree(line), line) }

// whileWaiting runs f if the session waits for a command.
func (h *hostedCLI) whileWaiting(f func()) bool {
	h.mu.Lock()
	ok := h.waiting && h.line == nil && !h.secret && !h.closed
	if ok {
		h.waiting = false // no line may arrive meanwhile
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	defer func() {
		h.mu.Lock()
		h.waiting = true
		h.cond.Broadcast()
		h.mu.Unlock()
	}()
	f()
	return true
}

// ---------------------------------------------------------------- the commands' API

// client is the HTTP client of a CLI: the daemon's API, or for a session inside the
// daemon the same handlers without a connection.
func (c *cliCtx) client(timeout time.Duration) (*http.Client, string) {
	if c.hosted != nil {
		return &http.Client{Timeout: timeout, Transport: hostedTransport{c.hosted}}, "http://bgprouter"
	}
	return apiClient(c.api, timeout)
}

type hostedTransport struct{ h *hostedCLI }

// RoundTrip runs the request's handler in a goroutine and streams its answer.
func (t hostedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h := t.h
	ctx, cancel := context.WithCancel(req.Context())
	stop := func() bool { return true }
	if req.URL.Path != "/api/config/session" { // open as long as configuration mode, not for one line
		stop = context.AfterFunc(h.context(), cancel) // Ctrl-C
	}
	h.mu.Lock()
	level, elevated := h.level, h.elevated
	view := h.view
	h.mu.Unlock()
	if view != "" || elevated {
		level = privAdmin // the command was decided on
	}
	ctx = withRole(ctx, level, h.user, view)
	ctx = context.WithValue(ctx, hostedKey{}, h)
	ctx = context.WithValue(ctx, apiSocketKey{}, h.local)
	ctx = context.WithValue(ctx, peerUIDKey{}, h.uid)
	ctx = context.WithValue(ctx, peerPIDKey{}, h.pid)
	in := req.Clone(ctx)
	if in.Body == nil {
		in.Body = http.NoBody
	}
	in.RequestURI = in.URL.RequestURI()
	in.RemoteAddr = "127.0.0.1:0"
	if h.sess != nil {
		in.Header.Set(aaaSessionHeader, h.sess.ID)
	}
	pr, pw := io.Pipe()
	w := &pipeWriter{h: http.Header{}, pw: pw, ready: make(chan struct{})}
	go func() {
		defer cancel()
		defer stop()
		defer func() {
			if p := recover(); p != nil {
				slog.Error("cli: request failed badly", "path", in.URL.Path, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
				w.start(http.StatusInternalServerError)
				_ = pw.CloseWithError(errors.New("internal error"))
				return
			}
			w.start(http.StatusOK)
			_ = pw.Close()
		}()
		h.r.socketHandler().ServeHTTP(w, in)
	}()
	select {
	case <-w.ready:
	case <-ctx.Done():
		select {
		case <-w.ready: // both: it has answered
		default:
			_ = pr.CloseWithError(ctx.Err())
			return nil, ctx.Err()
		}
	}
	return &http.Response{StatusCode: w.code, Status: http.StatusText(w.code), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: w.sent, Body: hostedBody{pr, cancel}, ContentLength: -1, Request: req}, nil
}

// hostedBody ends the request when the command has read enough.
type hostedBody struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (b hostedBody) Close() error {
	b.cancel()
	return b.PipeReader.Close()
}

type pipeWriter struct {
	h     http.Header
	sent  http.Header
	pw    *io.PipeWriter
	once  sync.Once
	code  int
	ready chan struct{}
}

func (w *pipeWriter) start(code int) {
	w.once.Do(func() {
		w.code, w.sent = code, w.h.Clone()
		close(w.ready)
	})
}
func (w *pipeWriter) Header() http.Header  { return w.h }
func (w *pipeWriter) WriteHeader(code int) { w.start(code) }
func (w *pipeWriter) Flush()               { w.start(http.StatusOK) }
func (w *pipeWriter) Write(b []byte) (int, error) {
	w.start(http.StatusOK)
	return w.pw.Write(b)
}

// socketHandler is what the API socket serves.
func (r *Router) socketHandler() http.Handler {
	if h := r.cliHandler.Load(); h != nil {
		return *h
	}
	h := r.webHandler(nil)
	r.cliHandler.CompareAndSwap(nil, &h)
	return *r.cliHandler.Load()
}

// ---------------------------------------------------------------- HTTP API

func (r *Router) registerCLIHostAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	body := func(w http.ResponseWriter, req *http.Request, v any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(v); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return false
		}
		return true
	}
	// session finds the caller's own session: the ID alone is not enough
	session := func(w http.ResponseWriter, req *http.Request) *aaaSession {
		s := aaaRT.byID(req.Header.Get(aaaSessionHeader))
		if s == nil || s.Kind == "http" || s.pid != ctxInt(req, peerPIDKey{}) || s.uid != ctxInt(req, peerUIDKey{}) {
			http.Error(w, "this request does not belong to a CLI session", http.StatusForbidden)
			return nil
		}
		return s
	}
	hosted := func(w http.ResponseWriter, req *http.Request) *hostedCLI {
		s := session(w, req)
		if s == nil {
			return nil
		}
		h := s.hosted.Load()
		if h == nil {
			http.Error(w, "the session has ended", http.StatusGone)
		}
		return h
	}
	stream := func(w http.ResponseWriter, req *http.Request, h *hostedCLI) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		h.follow(req.Context().Done(), func(e CLIHostEvent) {
			_ = enc.Encode(e)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		})
	}
	mux.Handle("POST /api/cli/open", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b CLIHostOpen
		if !body(w, req, &b) {
			return
		}
		s := session(w, req)
		if s == nil {
			return
		}
		level, view := roleOf(req)
		if b.View != "" && b.View != view {
			if view != "" || level < privAdmin {
				http.Error(w, "enter a view with enable view", http.StatusForbidden)
				return
			}
			if !roleRT.Load().hasView(b.View) {
				http.Error(w, "no parser view "+b.View, http.StatusNotFound)
				return
			}
			view = b.View
		}
		h := newHostedCLI(r, orStr(s.User, "cli"), level, view)
		h.sess, h.local, h.uid, h.pid, h.remote = s, true, s.uid, s.pid, s.Remote
		h.c.priv = level
		if s.Remote != "" {
			h.c.mgmt.user += "@" + s.Remote
		}
		if old := s.hosted.Swap(h); old != nil {
			old.close()
		}
		aaaRT.mu.Lock()
		s.shown, s.shownPriv, s.shownView = true, level, view
		gone := s.closed
		aaaRT.mu.Unlock()
		if gone {
			h.close()
		}
		go h.run()
		stream(w, req, h)
	}))
	mux.Handle("POST /api/cli/line", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b CLIHostLine
		if !body(w, req, &b) {
			return
		}
		h := hosted(w, req)
		if h == nil {
			return
		}
		if err := h.feed(b); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		stream(w, req, h)
	}))
	mux.Handle("POST /api/cli/interrupt", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if h := hosted(w, req); h != nil {
			h.interrupt()
			js(w, "ok")
		}
	}))
	mux.Handle("POST /api/cli/help", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b CLIHostLine
		if !body(w, req, &b) {
			return
		}
		if h := hosted(w, req); h != nil {
			a := CLIHostHelp{Lines: []string{}}
			h.whileWaiting(func() { a.Lines = append(a.Lines, h.help(b.Line)...) })
			js(w, a)
		}
	}))
	mux.Handle("POST /api/cli/complete", localOnly(func(w http.ResponseWriter, req *http.Request) {
		var b CLIHostLine
		if !body(w, req, &b) {
			return
		}
		if h := hosted(w, req); h != nil {
			a := CLIHostHelp{Line: b.Line}
			h.whileWaiting(func() {
				a.Line, a.Lines = completeWithInterfaces(h.tree(b.Line), b.Line, h.names(h.c.interfaceNames), h.names(h.c.vrfNames))
			})
			js(w, a)
		}
	}))
	mux.HandleFunc("POST /api/cli/run", func(w http.ResponseWriter, req *http.Request) {
		var b CLIRun
		if !body(w, req, &b) {
			return
		}
		if len(b.Lines) > hostedMaxRuns {
			http.Error(w, fmt.Sprintf("at most %d lines", hostedMaxRuns), http.StatusBadRequest)
			return
		}
		for _, l := range b.Lines {
			if err := badLine(l); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		level, view := roleOf(req)
		_, user := requestPrivilege(req)
		h := newHostedCLI(r, orStr(user, "api"), level, view)
		h.c.priv = level
		h.sess, _ = req.Context().Value(aaaSessKey{}).(*aaaSession)
		if h.sess != nil {
			h.c.mgmt.user = "web:" + user
			h.sess = h.sess.fork()
		} else if fromAPISocket(req) { // a local program; on the socket only through its session
			if h.sess = session(w, req); h.sess == nil {
				return
			}
			h.sess = h.sess.fork()
			h.local, h.uid, h.pid = true, ctxInt(req, peerUIDKey{}), ctxInt(req, peerPIDKey{})
		}
		js(w, h.runLines(req.Context(), b.Lines))
	})
	mux.HandleFunc("GET /api/roles", func(w http.ResponseWriter, req *http.Request) { js(w, rolesStatus(r.config())) })
}

// names keeps completion from offering names that the session could not have listed:
// in a view, only when it may show interfaces or VRFs.
func (h *hostedCLI) names(f func() []string) func() []string {
	return func() []string {
		p := h.policy()
		if p != nil && p.view != "" {
			ok, _ := p.allowExec([]roleTok{{word: "show"}, {word: "interfaces"}})
			if !ok {
				return nil
			}
		}
		return f()
	}
}

// runLines runs a script and returns all it printed.
func (h *hostedCLI) runLines(ctx context.Context, lines []string) CLIRunResult {
	defer h.close()
	go h.run()
	var out bytes.Buffer
	var last CLIHostEvent
	emit := func(e CLIHostEvent) {
		if out.Len()+len(e.Out) <= hostedMaxRun {
			out.WriteString(e.Out)
		} else if e.Out != "" {
			h.interrupt()
		}
		last = e
	}
	h.follow(ctx.Done(), emit)
	// the end of the input ends configuration mode or a question first, then the CLI
	for i := 0; i < len(lines)+hostedEOFs && !last.Done && ctx.Err() == nil; i++ {
		l := CLIHostLine{EOF: i >= len(lines), More: i < len(lines)-1}
		if !l.EOF {
			l.Line = lines[i]
		}
		if h.feed(l) != nil {
			break
		}
		h.follow(ctx.Done(), emit)
	}
	return CLIRunResult{Output: out.String(), Failed: last.Failed}
}
