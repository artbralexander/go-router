package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// webUserMatches checks a login against the first user and the further ones.
func webUserMatches(cfg *WebConfig, user, pass string) bool {
	if subtle.ConstantTimeCompare([]byte(user), []byte(cfg.Username)) == 1 {
		return webPasswordMatches(cfg.Password, pass)
	}
	for _, u := range cfg.Users {
		if subtle.ConstantTimeCompare([]byte(user), []byte(u.Name)) == 1 {
			return webPasswordMatches(u.Password, pass)
		}
	}
	return false
}

// Logins to the web UI. The password is kept as a SHA-512 crypt hash ($6$, as SSH
// users' are): parseConfig hashes a plaintext one. Checking a hash costs milliseconds
// and the page sends a request per panel, so a verified login is remembered for a
// while, by a hash of what the browser sent. Failed logins are limited per source
// address: a few a minute, then the address waits.

const (
	webMaxFailures = 5           // per source address and window
	webFailWindow  = time.Minute // also how long an address that hit the limit waits
	webOKCacheTTL  = 10 * time.Minute
)

type webFailures struct {
	n       int
	since   time.Time
	blocked time.Time // until when ("login block-for", login.go)
}

type webAuth struct {
	cfg *WebConfig
	now func() time.Time
	// system area (mgmt.go): the configuration can change in place, and the access
	// classes decide who may even ask
	live  atomic.Pointer[WebConfig]
	allow atomic.Pointer[func(netip.Addr) bool]

	mu    sync.Mutex
	fails map[netip.Addr]*webFailures
	ok    map[[32]byte]webOK // verified credentials -> until when, at which level
}

// webOK is a remembered login (AAA area: its level may come from a server).
type webOK struct {
	until time.Time
	priv  int
	view  string // parser view (roles.go)
	gen   uint64 // the AAA configuration it was verified with
}

func newWebAuth(cfg *WebConfig) *webAuth {
	a := &webAuth{cfg: cfg, now: time.Now, fails: map[netip.Addr]*webFailures{}, ok: map[[32]byte]webOK{}}
	a.live.Store(cfg)
	return a
}

// config is the web configuration in force (it changes in place, see Router.updateWeb).
func (a *webAuth) config() *WebConfig { return a.live.Load() }

// setConfig takes a new user list; remembered logins are forgotten.
func (a *webAuth) setConfig(c *WebConfig, allow func(netip.Addr) bool) {
	a.live.Store(c)
	a.allow.Store(&allow)
	a.mu.Lock()
	clear(a.ok)
	a.mu.Unlock()
}

// webPasswordMatches compares a password with the stored one: a $6$ hash, or (only in
// a configuration that never went through parseConfig) plain text.
func webPasswordMatches(stored, given string) bool {
	if rest, ok := strings.CutPrefix(stored, "$6$"); ok {
		salt, _, found := strings.Cut(rest, "$")
		if !found {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(sha512Crypt(given, salt)), []byte(stored)) == 1
	}
	return subtle.ConstantTimeCompare([]byte(given), []byte(stored)) == 1
}

func remoteAddr(req *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

// check answers whether the request may go on, and writes the refusal when not.
func (a *webAuth) check(w http.ResponseWriter, req *http.Request) bool {
	_, ok := a.checkUser(w, req)
	return ok
}

// checkUser is check that also says who logged in, with which privilege.
func (a *webAuth) checkUser(w http.ResponseWriter, req *http.Request) (privInfo, bool) {
	cfg := a.config()
	if f := a.allow.Load(); f != nil && *f != nil && !(*f)(remoteAddr(req)) {
		http.Error(w, "access from this address is not permitted (ip http access-class)", http.StatusForbidden)
		return privInfo{}, false
	}
	if cfg.Password == "" {
		// a configuration from before a password was required everywhere: it still
		// loads, but the web UI does not serve it
		http.Error(w, "the web UI needs a password: configure \"username NAME secret PASSWORD\"", http.StatusForbidden)
		return privInfo{}, false
	}
	src, now := remoteAddr(req), a.now()
	a.mu.Lock()
	f := a.fails[src]
	lb := loginBlockNow()
	if f != nil && now.Before(f.blocked) {
		wait := f.blocked.Sub(now)
		a.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		http.Error(w, fmt.Sprintf("too many failed logins: wait %s", wait.Round(time.Second)), http.StatusTooManyRequests)
		return privInfo{}, false
	}
	if f != nil && (now.Sub(f.since) >= lb.within() || !f.blocked.IsZero()) {
		delete(a.fails, src)
	}
	a.mu.Unlock()
	u, p, ok := req.BasicAuth()
	if ok {
		// AAA area (aaa_session.go): a login is a session; "clear line" ends it, and the
		// browser is asked for the password again
		key := sha256.Sum256([]byte(u + "\x00" + p))
		if aaaRT.takeRevoked(key) {
			a.mu.Lock()
			delete(a.ok, key)
			a.mu.Unlock()
		} else if lvl, view, sess, good := a.verifyLevel(req, u, p, now); good {
			return privInfo{level: lvl, user: u, view: view, sess: sess}, true
		} else { // no credentials at all is the browser asking for the dialog, not a failure
			a.failed(src, u, now)
		}
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="bgprouter", charset="UTF-8"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
	return privInfo{}, false
}

func (a *webAuth) verify(user, pass string, now time.Time) bool {
	_, _, _, ok := a.verifyLevel(nil, user, pass, now)
	return ok
}

// verifyLevel checks a login: locally, or through AAA with "ip http authentication
// aaa" (AAA area, aaa_session.go). It returns the login's level, view and session.
func (a *webAuth) verifyLevel(req *http.Request, user, pass string, now time.Time) (int, string, *aaaSession, bool) {
	key := sha256.Sum256([]byte(user + "\x00" + pass))
	remote := ""
	if req != nil {
		remote = remoteAddr(req).String()
	}
	a.mu.Lock()
	ok, cached := a.ok[key]
	a.mu.Unlock()
	if cached && now.Before(ok.until) && ok.gen == aaaRT.gen.Load() && !aaaRT.locked(user) {
		if s := aaaRT.touchWeb(key); s != nil || req == nil {
			return ok.priv, ok.view, s, true
		}
		return ok.priv, ok.view, aaaRT.webSession(key, user, remote, ok.priv, "local", 0, ok.view), true
	}
	priv, method, rpriv, view := a.config().privilegeOf(user), "local", 0, a.config().viewOf(user)
	if e := aaaRT.engine(); e != nil && e.cfg.HTTP != nil {
		ctx := context.Background()
		if req != nil {
			ctx = req.Context()
		}
		var good bool
		if priv, method, rpriv, view, good = e.webLogin(ctx, user, pass, remote); !good {
			return 0, "", nil, false
		}
	} else if !webUserMatches(a.config(), user, pass) {
		return 0, "", nil, false
	}
	a.mu.Lock()
	if len(a.ok) >= 64 {
		clear(a.ok)
	}
	a.ok[key] = webOK{until: now.Add(webOKCacheTTL), priv: priv, view: view, gen: aaaRT.gen.Load()}
	a.mu.Unlock()
	if req == nil {
		return priv, view, nil, true
	}
	return priv, view, aaaRT.webSession(key, user, remote, priv, method, rpriv, view), true
}

func (a *webAuth) failed(src netip.Addr, user string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.fails) >= 10000 { // a spoofed flood: forget, rather than grow without end
		clear(a.fails)
	}
	f := a.fails[src]
	if f == nil {
		f = &webFailures{since: now}
		a.fails[src] = f
	}
	f.n++
	lb := loginBlockNow()
	if f.n >= lb.Attempts {
		f.blocked = now.Add(lb.blockFor())
		loginBlocked(src, user, lb)
	}
}
