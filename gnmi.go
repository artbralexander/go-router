package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// gNMI (gRPC Network Management Interface 0.8.0), see docs/gnmi.md: "gnxi".
//
// gRPC is HTTP/2 with a small frame around each message and the status in the trailers.
// net/http's server does the HTTP/2; the messages are in gnmi_msg.go, paths, differences
// and edits in gnmi_data.go, listeners and commands in gnmi_unit.go.
//
// The data are RESTCONF's (yang_*.go), and so are the rights: the users of the web UI, AAA,
// privilege levels and parser views. A Set edits one copy of the configuration tree and
// hands the result to changeConfig: all of it, or nothing.
//
// What a client without a login can use up is bounded: connections, all together and per
// address, their time until a login succeeds, headers, streams, and the logins that are
// checked at once. Nothing of a request is read before the login is good.
//
// A client's password is in the request headers ("username", "password"), a secret may be
// in a Set and in a path. So nothing here logs a header, a value, a path as the client
// wrote it, or an error of a Set, and the status has the names of paths without their keys.
// ============================================================================

const (
	gnmiVersion       = "0.8.0"
	gnmiDefaultPort   = 50052
	gnmiDefaultSecure = 9339
	gnmiMaxConns      = 64
	gnmiMaxConnsFrom  = 16 // from one address
	gnmiMaxStreams    = 16 // calls at once on a connection
	gnmiMaxCalls      = 32 // all together, logged in
	gnmiMaxSubs       = 8  // Subscribe calls, all together
	gnmiMaxRequest    = 256 << 10
	gnmiMaxSet        = 4 << 20
	gnmiMaxAnswer     = 32 << 20 // of one message
	gnmiChunk         = 512 << 10
	gnmiMinInterval   = time.Second
	gnmiDefInterval   = 10 * time.Second // for TARGET_DEFINED
)

var (
	gnmiReadTime = 30 * time.Second // for one message to arrive
	gnmiSendTime = 30 * time.Second // for one message to be taken
)

// GNMIConfig is "gnxi".
type GNMIConfig struct {
	Enabled      bool     `json:"enabled,omitempty"`
	Server       bool     `json:"server,omitempty"` // without TLS, on the loopback addresses only
	Port         int      `json:"port,omitempty"`
	Secure       bool     `json:"secure_server,omitempty"`
	SecurePort   int      `json:"secure_port,omitempty"`
	TrustPoint   string   `json:"secure_trustpoint,omitempty"` // "": the web UI's self-signed certificate
	AccessClass  string   `json:"access_class,omitempty"`
	AccessClass6 string   `json:"ipv6_access_class,omitempty"`
	VRF          string   `json:"vrf,omitempty"`
	VRFs         []string `json:"vrfs,omitempty"`
}

func (g *GNMIConfig) on() bool      { return g != nil && g.Enabled && (g.Server || g.Secure) }
func (g *GNMIConfig) secure() bool  { return g.on() && g.Secure }
func (g *GNMIConfig) local() bool   { return g.on() && g.Server }
func (g *GNMIConfig) bind() svcVRFs { return svcVRFsOf(g.VRF, g.VRFs) }
func (g *GNMIConfig) port() int     { return orInt(g.Port, gnmiDefaultPort) }
func (g *GNMIConfig) tlsPort() int  { return orInt(g.SecurePort, gnmiDefaultSecure) }

func (c *Config) validateGNMI() error {
	g := c.GNMI
	if g == nil {
		return nil
	}
	if g.Port < 0 || g.Port > 65535 || g.SecurePort < 0 || g.SecurePort > 65535 {
		return errors.New("gnxi: a port must be 1 to 65535")
	}
	if g.Server && g.Secure && g.port() == g.tlsPort() {
		return fmt.Errorf("gnxi: port and secure-port are both %d", g.port())
	}
	if strings.ContainsAny(g.TrustPoint, " \t\r\n") {
		return fmt.Errorf("gnxi secure-trustpoint %q", g.TrustPoint)
	}
	for _, x := range []struct {
		name string
		v6   bool
	}{{g.AccessClass, false}, {g.AccessClass6, true}} {
		if x.name != "" {
			if _, err := compileMgmtACL(c, x.name, x.v6); err != nil {
				return fmt.Errorf("gnxi access-class: %w", err)
			}
		}
	}
	return settleSvcVRFs("gnxi", &g.VRF, &g.VRFs)
}

// loginUsers are the users of the web UI, who may also use gNMI. They exist without a web
// server too (web_users.go), but only gNMI lets them in then. nil: nobody.
func (c *Config) loginUsers() *WebConfig {
	if c.Web != nil || !c.GNMI.on() {
		return c.Web
	}
	return c.idleWeb()
}

// ---------------------------------------------------------------- connections

// gnmiConn is a connection; it is closed when no login succeeds on it in time.
type gnmiConn struct {
	net.Conn
	l     *gnmiListener
	from  netip.Addr
	timer *time.Timer
	once  sync.Once
}

func (c *gnmiConn) Close() error {
	c.once.Do(func() {
		c.timer.Stop()
		c.l.s.release(c.from)
	})
	return c.Conn.Close()
}

type gnmiListener struct {
	net.Listener
	s *gnmiServer
}

func (l *gnmiListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var from netip.Addr
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			from = ap.Addr().Unmap().WithZone("")
		}
		if !l.s.admit(from) {
			c.Close()
			continue
		}
		g := &gnmiConn{Conn: c, l: l, from: from}
		g.timer = time.AfterFunc(time.Hour, func() { g.Close() })
		g.timer.Reset(l.s.loginTime)
		return g, nil
	}
}

func (s *gnmiServer) admit(from netip.Addr) bool {
	ok := true
	if f := s.auth.allow.Load(); f != nil && *f != nil {
		ok = (*f)(from)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok || s.conns >= gnmiMaxConns || s.from[from] >= gnmiMaxConnsFrom {
		s.refused++
		return false
	}
	s.conns++
	s.from[from]++
	return true
}

func (s *gnmiServer) release(from netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.from[from]--; s.from[from] <= 0 {
		delete(s.from, from)
	}
}

type gnmiConnKey struct{}

// gnmiConnContext gives requests their connection.
func gnmiConnContext(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = t.NetConn()
	}
	return context.WithValue(ctx, gnmiConnKey{}, c)
}

// ---------------------------------------------------------------- server

type gnmiServer struct {
	r      *Router
	data   *yangData
	auth   *webAuth
	ctx    context.Context
	stop   context.CancelFunc
	busy   chan struct{} // trees that are built at once
	calls  chan struct{}
	logins chan struct{}
	gen    atomic.Uint64 // changes with the users: open streams have to log in again
	bind   *vrfBinder    // the listeners with TLS
	// loginTime is what a client has from the connection to a good login
	loginTime time.Duration

	mu      sync.Mutex
	conns   int
	from    map[netip.Addr]int
	refused uint64
	count   map[string]*gnmiCount
	subs    map[*gnmiCall]bool
}

type gnmiCount struct{ calls, errors uint64 }

func newGNMIServer(r *Router, api http.Handler, users *WebConfig) *gnmiServer {
	if users == nil {
		users = &WebConfig{}
	}
	s := &gnmiServer{r: r, data: &yangData{r: r, api: api}, auth: newWebAuth(users), busy: make(chan struct{}, 4), calls: make(chan struct{}, gnmiMaxCalls),
		logins: make(chan struct{}, 4), loginTime: 30 * time.Second, from: map[netip.Addr]int{}, subs: map[*gnmiCall]bool{}, count: map[string]*gnmiCount{}}
	for name := range gnmiMethods {
		s.count[name] = &gnmiCount{}
	}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s
}

// gnmiCall is one call of a client that is logged in.
type gnmiCall struct {
	s    *gnmiServer
	w    http.ResponseWriter
	rc   *http.ResponseController
	body io.Reader
	enc  string // grpc-encoding
	ctx  context.Context
	who  privInfo
	from string
	gen  [2]uint64 // users and AAA, at the login
	sent bool

	// a Subscribe, for the status; under s.mu
	since   time.Time
	mode    int
	format  int
	paths   []string
	updates uint64
	bytes   uint64
}

var gnmiMethods map[string]func(*gnmiCall) error

func init() {
	gnmiMethods = map[string]func(*gnmiCall) error{"Capabilities": (*gnmiCall).capabilities, "Get": (*gnmiCall).get, "Set": (*gnmiCall).set, "Subscribe": (*gnmiCall).subscribe}
}

func (s *gnmiServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h := w.Header()
	if req.ProtoMajor != 2 || req.Method != http.MethodPost || !strings.HasPrefix(req.Header.Get("Content-Type"), "application/grpc") {
		http.Error(w, "this port speaks gRPC (gNMI)", http.StatusUnsupportedMediaType)
		return
	}
	h.Set("Content-Type", "application/grpc")
	h.Set("Grpc-Accept-Encoding", "identity,gzip")
	name, known := strings.CutPrefix(req.URL.Path, "/gnmi.gNMI/")
	f := gnmiMethods[name]
	call := &gnmiCall{s: s, w: w, rc: http.NewResponseController(w), body: req.Body, enc: req.Header.Get("Grpc-Encoding"), from: remoteAddr(req).String()}
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				call.panicked(name, p)
				err = grpcErr(grpcInternal, "internal error")
			}
		}()
		d, err := grpcTimeout(req.Header.Get("Grpc-Timeout"))
		if err != nil {
			return err
		}
		ctx := req.Context()
		if d > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, d)
			defer cancel()
		}
		call.ctx = ctx
		defer func() { // runs before cancel, after which every error would look canceled
			if e := call.dead(); err != nil && e != nil {
				err = e
			}
		}()
		if err := call.login(req); err != nil {
			return err
		}
		if err := call.dead(); err != nil { // its time is over: do not begin
			return err
		}
		if !known || f == nil {
			return grpcErr(grpcUnimpl, "there is no such method: the service is gnmi.gNMI with Capabilities, Get, Set and Subscribe")
		}
		if call.enc != "" && call.enc != "identity" && call.enc != "gzip" {
			return grpcErr(grpcUnimpl, "compression must be gzip or none")
		}
		select {
		case s.calls <- struct{}{}:
			defer func() { <-s.calls }()
		default:
			return grpcErr(grpcExhausted, "%d calls are running, which is the most", gnmiMaxCalls)
		}
		return f(call)
	}()
	if c := s.count[name]; known && c != nil {
		s.mu.Lock()
		c.calls++
		if err != nil {
			c.errors++
		}
		s.mu.Unlock()
	}
	st := &grpcError{}
	if err != nil {
		st = grpcStatus(err)
	}
	prefix := ""
	if call.sent {
		prefix = http.TrailerPrefix
	}
	h.Set(prefix+"Grpc-Status", fmt.Sprint(st.Code))
	if st.Msg != "" {
		h.Set(prefix+"Grpc-Message", grpcText(st.Msg))
	}
}

// panicked logs a bug without what may be somebody's data.
func (c *gnmiCall) panicked(name string, p any) {
	what := fmt.Sprintf("%T", p)
	if e, ok := p.(runtime.Error); ok {
		what = e.Error()
	}
	buf := make([]byte, 4096)
	slog.Error("gnmi: a call failed", "method", name, "panic", what, "stack", string(buf[:runtime.Stack(buf, false)]))
}

// dead says why a call ends whose context did.
func (c *gnmiCall) dead() error {
	switch {
	case c.ctx == nil:
		return nil
	case errors.Is(c.ctx.Err(), context.DeadlineExceeded):
		return grpcErr(grpcDeadline, "the time of the call is over")
	case c.ctx.Err() != nil:
		return grpcErr(grpcCanceled, "canceled")
	}
	return nil
}

// login checks who calls, exactly as the web UI does (web_auth.go): access class, limit of
// failures per address, local users or AAA. The credentials leave the request here.
func (c *gnmiCall) login(req *http.Request) error {
	s := c.s
	ctx, cancel := context.WithTimeout(c.ctx, s.loginTime)
	defer cancel()
	user, pass := req.Header.Values("Username"), req.Header.Values("Password")
	probe := &http.Request{Method: req.Method, URL: req.URL, RemoteAddr: req.RemoteAddr, Header: http.Header{}}
	if len(user) == 1 && len(pass) == 1 {
		probe.SetBasicAuth(user[0], pass[0])
	} else if a := req.Header.Values("Authorization"); len(a) == 1 && len(user)+len(pass) == 0 {
		probe.Header.Set("Authorization", a[0])
	}
	for _, h := range []string{"Username", "Password", "Authorization"} {
		req.Header.Del(h)
	}
	select {
	case s.logins <- struct{}{}:
	case <-ctx.Done():
		return grpcErr(grpcUnavailable, "too many logins are being checked: try again")
	}
	c.gen = s.generation()
	res := heldResponse{head: http.Header{}, code: http.StatusOK}
	who, ok := s.auth.checkUser(&res, probe.WithContext(ctx))
	<-s.logins
	if !ok {
		msg := strings.TrimSpace(strings.ReplaceAll(res.body.String(), " (ip http access-class)", ""))
		switch res.code {
		case http.StatusForbidden:
			return grpcErr(grpcDenied, "%s", strings.ReplaceAll(msg, "the web UI needs a password", "gNMI needs a user"))
		case http.StatusTooManyRequests:
			return grpcErr(grpcExhausted, "%s", msg)
		}
		return grpcErr(grpcUnauthenticated, "login failed: send the metadata \"username\" and \"password\" of a user of the router")
	}
	if roleRT.Load().closesAPI(who.level, who.view) {
		return grpcErr(grpcDenied, "this user is limited to CLI commands")
	}
	c.who = who
	if g, ok := req.Context().Value(gnmiConnKey{}).(*gnmiConn); ok {
		g.timer.Stop()
	}
	return nil
}

func (s *gnmiServer) generation() [2]uint64 { return [2]uint64{s.gen.Load(), aaaRT.gen.Load()} }

// check ends a long call whose login is no longer good.
func (c *gnmiCall) check() error {
	if c.gen != c.s.generation() || c.who.sess != nil && aaaRT.ended(c.who.sess) {
		return grpcErr(grpcUnauthenticated, "the users changed or the login was ended: log in again")
	}
	return nil
}

func (c *gnmiCall) read(limit int) ([]byte, error) {
	_ = c.rc.SetReadDeadline(time.Now().Add(gnmiReadTime))
	b, err := grpcRead(c.body, c.enc, limit)
	_ = c.rc.SetReadDeadline(time.Time{})
	if err == io.EOF {
		return nil, grpcErr(grpcInvalid, "the call has no message")
	}
	return b, err
}

func (c *gnmiCall) send(msg []byte) error {
	if len(msg) > gnmiMaxAnswer {
		return grpcErr(grpcExhausted, "the answer is larger than %d MB: ask for less", gnmiMaxAnswer>>20)
	}
	c.sent = true
	_ = c.rc.SetWriteDeadline(time.Now().Add(gnmiSendTime))
	if _, err := c.w.Write(grpcFrame(msg)); err != nil {
		return grpcErr(grpcUnavailable, "the client does not read")
	}
	if err := c.rc.Flush(); err != nil {
		return grpcErr(grpcUnavailable, "the client does not read")
	}
	return nil
}

// work waits for a place to build trees in; the place must not be kept while sending.
func (c *gnmiCall) work(f func() error) error {
	select {
	case c.s.busy <- struct{}{}:
	case <-c.ctx.Done():
		return c.dead()
	}
	defer func() { <-c.s.busy }()
	return f()
}

func (c *gnmiCall) secrets() ySecrets {
	if c.who.level >= privAdmin {
		return yRedacted
	}
	return yMasked15
}

// ---------------------------------------------------------------- Capabilities

func (c *gnmiCall) capabilities() error {
	b, err := c.read(gnmiMaxRequest)
	if err == nil {
		err = decodeGNMICapabilities(b)
	}
	if err != nil {
		return err
	}
	var w pbWriter
	for _, m := range yangSchemaOf().modules(c.s.r.config().Netconf) {
		if m.ImportOnly {
			continue
		}
		org := "IETF"
		if m.Own {
			org = "bgprouter"
		} else if strings.HasPrefix(m.Name, "iana-") {
			org = "IANA"
		}
		var x pbWriter
		x.string(1, m.Name)
		x.string(2, org)
		x.string(3, m.Rev)
		w.bytes(1, x.b)
	}
	for _, e := range []uint64{gnmiJSON, gnmiProto, gnmiIETF} {
		w.uint(2, e)
	}
	w.string(3, gnmiVersion)
	return c.send(w.b)
}

// ---------------------------------------------------------------- Get

// gnmiOwnPrefix is what an answer keeps of the client's prefix: the paths in it are whole.
func gnmiOwnPrefix(p gnmiPath) []byte { return gnmiPath{Origin: p.Origin, Target: p.Target}.encode() }

func (c *gnmiCall) get() error {
	b, err := c.read(gnmiMaxRequest)
	if err != nil {
		return err
	}
	g, err := decodeGNMIGet(b)
	if err != nil {
		return err
	}
	if len(g.Paths) == 0 {
		g.Paths = []gnmiPath{{}} // the prefix, or everything
	}
	sels := make([]*gnmiSub, len(g.Paths))
	for i, p := range g.Paths {
		if p, err = gnmiJoin(g.Prefix, p); err != nil {
			return err
		}
		sels[i] = &gnmiSub{path: p}
		if sels[i].steps, err = gnmiResolve(p, true); err != nil {
			return err
		}
	}
	var out pbWriter
	err = c.work(func() error {
		roots, err := c.build(sels, g.Type != 1)
		if err != nil {
			return err
		}
		for i, sel := range sels {
			root := roots[i]
			if g.Type == 1 {
				root = root.configOnly()
			} else if g.Type >= 2 {
				if root = root.stateOnly(); root == nil {
					root = &yData{N: yangSchemaOf().root}
				}
			}
			var n pbWriter
			n.uint(1, uint64(time.Now().UnixNano()))
			n.bytes(2, gnmiOwnPrefix(g.Prefix))
			found := false
			add := func(path, ds []*yData) {
				found = true
				if len(out.b)+len(n.b) <= gnmiMaxAnswer { // else refused below
					n.bytes(4, encodeGNMIUpdate(path, ds, g.Encoding))
				}
			}
			if g.Encoding == gnmiProto {
				gnmiSelect(root, sel.steps, nil).leaves(nil, func(u gnmiUnit) { add(u.path, u.ds) })
			} else {
				var last gnmiUnit // values of one leaf-list, entries without keys: one update
				flush := func() {
					if last.ds != nil {
						add(last.path, last.ds)
					}
					last = gnmiUnit{}
				}
				gnmiSelect(root, sel.steps, func(path []*yData) {
					if len(path) == 0 {
						add(nil, []*yData{root})
						return
					}
					k := len(path) - 1
					if last.ds != nil && gnmiGrouped(path[k].N) && len(last.path) == len(path) && last.path[k].N == path[k].N && slices.Equal(last.path[:k], path[:k]) {
						last.ds = append(last.ds, path[k])
						return
					}
					flush()
					last = gnmiUnit{path, []*yData{path[k]}}
				})
				flush()
			}
			if len(out.b)+len(n.b) > gnmiMaxAnswer {
				return grpcErr(grpcExhausted, "the answer is larger than %d MB: ask for less", gnmiMaxAnswer>>20)
			}
			if !found && !sel.path.open() {
				return grpcErr(grpcNotFound, "path %d: there is no such data", i+1)
			}
			out.bytes(1, n.b)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.send(out.b)
}

// open reports whether a path may select nothing without that being an error.
func (p gnmiPath) open() bool {
	return len(p.Elem) == 0 || slices.ContainsFunc(p.Elem, func(e gnmiElem) bool {
		if e.Name == "*" || e.Name == "..." {
			return true
		}
		for _, v := range e.Keys {
			if v == "*" {
				return true
			}
		}
		return false
	})
}

// gnmiSub is a path that is read once or again and again.
type gnmiSub struct {
	path     gnmiPath
	steps    []gnmiStep
	onChange bool
	suppress bool
	every    time.Duration // of a sample
	beat     time.Duration
	last     *gnmiSel
	due      time.Time // the next sample
	beatDue  time.Time
}

// build makes the trees the subscriptions need, one for all that begin with the same
// element, and returns each one's.
func (c *gnmiCall) build(subs []*gnmiSub, state bool) ([]*yData, error) {
	wants := map[string][]string{}
	for _, s := range subs {
		w := gnmiWant(s.steps)
		if len(w) == 0 {
			wants = map[string][]string{"": nil} // everything serves all
			break
		}
		have, ok := wants[w[0]]
		if !ok {
			wants[w[0]] = w
			continue
		}
		i := 0
		for i < len(w) && i < len(have) && w[i] == have[i] {
			i++
		}
		wants[w[0]] = have[:i]
	}
	cfg := c.s.r.config()
	trees := map[string]*yData{}
	for k, w := range wants {
		root, err := c.s.data.build(cfg, state, c.secrets(), w, "")
		if err != nil {
			return nil, err
		}
		trees[k] = root
	}
	out := make([]*yData, len(subs))
	for i, s := range subs {
		if t, ok := trees[""]; ok {
			out[i] = t
		} else {
			out[i] = trees[gnmiWant(s.steps)[0]]
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- Set

func (c *gnmiCall) set() error {
	if c.who.level < privAdmin {
		return grpcErr(grpcDenied, "privilege level 15 is required to change the router")
	}
	if s := c.who.sess; s != nil && s.eng != nil {
		ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
		ok := s.authorizeCommand(ctx, "gnmi set", "config", 0).Permitted
		cancel()
		if !ok {
			return grpcErr(grpcDenied, "command authorization failed")
		}
	}
	b, err := c.read(gnmiMaxSet)
	if err != nil {
		return err
	}
	set, err := decodeGNMISet(b)
	if err != nil {
		return err
	}
	if err := c.work(func() error { return c.change(&set) }); err != nil {
		return err
	}
	var w pbWriter
	if p := set.Prefix.encode(); len(p) > 0 {
		w.bytes(1, p)
	}
	for _, ops := range [][]gnmiOp{set.Delete, set.Replace, set.Update} {
		for _, o := range ops {
			var x pbWriter
			x.bytes(2, o.Path.encode())
			x.uint(4, uint64(o.Op))
			w.bytes(2, x.b)
		}
	}
	w.uint(4, uint64(time.Now().UnixNano()))
	return c.send(w.b)
}

func (c *gnmiCall) change(set *gnmiSet) error {
	r := c.s.r
	m := changeMeta{Source: "gnmi", User: "gnmi:" + c.who.user, Save: true}
	for try := 0; ; try++ {
		cfg := r.config()
		old, err := (&yangData{r: r}).build(cfg, false, yPlain, nil, "")
		if err != nil {
			return err
		}
		next, err := set.edit(old)
		if err != nil {
			return err
		}
		n, err := yConfigOf(r, cfg, old, next, len(set.Delete)+len(set.Replace) > 0)
		if err != nil {
			return err
		}
		text := runningText(n)
		if text == runningText(cfg) {
			return nil
		}
		if c.ctx.Err() != nil { // the client has given up: do not surprise it
			return c.dead()
		}
		m.Base = configHash(runningText(cfg))
		_, err = r.changeConfig(n, []byte(text), m)
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict && try < 3 {
			continue // somebody changed something else in the same moment
		}
		if err != nil {
			return ncChangeErr(err)
		}
		return nil
	}
}
