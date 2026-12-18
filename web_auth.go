package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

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
	n     int
	since time.Time
}

type webAuth struct {
	cfg *WebConfig
	now func() time.Time

	mu    sync.Mutex
	fails map[netip.Addr]*webFailures
	ok    map[[32]byte]time.Time // verified credentials -> until when
}

func newWebAuth(cfg *WebConfig) *webAuth {
	return &webAuth{cfg: cfg, now: time.Now, fails: map[netip.Addr]*webFailures{}, ok: map[[32]byte]time.Time{}}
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
	if a.cfg.Password == "" {
		// a configuration from before a password was required everywhere: it still
		// loads, but the web UI does not serve it
		http.Error(w, "the web UI needs a password: configure \"username NAME secret PASSWORD\"", http.StatusForbidden)
		return false
	}
	src, now := remoteAddr(req), a.now()
	a.mu.Lock()
	f := a.fails[src]
	if f != nil && now.Sub(f.since) >= webFailWindow {
		delete(a.fails, src)
		f = nil
	}
	blocked := f != nil && f.n >= webMaxFailures
	a.mu.Unlock()
	if blocked {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many failed logins: wait a minute", http.StatusTooManyRequests)
		return false
	}
	u, p, ok := req.BasicAuth()
	if ok && a.verify(u, p, now) {
		return true
	}
	if ok { // no credentials at all is the browser asking for the dialog, not a failure
		a.failed(src, u, now)
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="bgprouter", charset="UTF-8"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
	return false
}

func (a *webAuth) verify(user, pass string, now time.Time) bool {
	key := sha256.Sum256([]byte(user + "\x00" + pass))
	a.mu.Lock()
	until, cached := a.ok[key]
	a.mu.Unlock()
	if cached && now.Before(until) {
		return true
	}
	if subtle.ConstantTimeCompare([]byte(user), []byte(a.cfg.Username)) != 1 || !webPasswordMatches(a.cfg.Password, pass) {
		return false
	}
	a.mu.Lock()
	if len(a.ok) >= 64 {
		clear(a.ok)
	}
	a.ok[key] = now.Add(webOKCacheTTL)
	a.mu.Unlock()
	return true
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
	if f.n == webMaxFailures {
		slog.Warn("web UI: too many failed logins, source blocked for a minute", "remote", src, "user", user)
	}
}
