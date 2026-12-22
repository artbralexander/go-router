package main

// Login policy (docs/system.md#login-policy):
//
//	security passwords min-length 12
//	login block-for 120 attempts 3 within 60
//	line vty 0 4
//	 session-limit 4
//
// "security passwords min-length" refuses new plaintext secrets (web users, SSH users)
// shorter than N; hashes ($6$) and secrets already configured are not checked again,
// as on IOS. "login block-for" limits failed web UI logins per source address: after
// ATTEMPTS failures within WITHIN seconds the address is refused for BLOCK-FOR seconds
// (IOS blocks every source, "quiet mode"; per source an attacker cannot lock the
// operators out). Without it the web UI already allows 5 failures a minute per address.
// SSH password logins are sshd's own (it allows 6 per connection). "session-limit" on
// line vty refuses a new SSH user's CLI session when that many are open; root (the
// console, the API socket) is never refused, so recovery always works.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

// LoginBlock is "login block-for SECONDS attempts N within SECONDS".
type LoginBlock struct {
	BlockFor int `json:"block_for"`
	Attempts int `json:"attempts"`
	Within   int `json:"within"`
}

// defaultLoginBlock is the web UI's limit without "login block-for".
var defaultLoginBlock = LoginBlock{BlockFor: int(webFailWindow / time.Second), Attempts: webMaxFailures, Within: int(webFailWindow / time.Second)}

var loginBlockCfg atomic.Pointer[LoginBlock]

func loginBlockNow() LoginBlock {
	if l := loginBlockCfg.Load(); l != nil {
		return *l
	}
	return defaultLoginBlock
}

func (l LoginBlock) within() time.Duration   { return time.Duration(l.Within) * time.Second }
func (l LoginBlock) blockFor() time.Duration { return time.Duration(l.BlockFor) * time.Second }

func (l *LoginBlock) validate() error {
	if l == nil {
		return nil
	}
	if l.BlockFor < 1 || l.BlockFor > 65535 || l.Attempts < 1 || l.Attempts > 65535 || l.Within < 1 || l.Within > 65535 {
		return fmt.Errorf("login block-for: block-for, attempts and within must be 1-65535")
	}
	return nil
}

func loginBlocked(src netip.Addr, user string, l LoginBlock) {
	slog.Warn("web UI: too many failed logins, source blocked", "remote", src, "user", user,
		"attempts", l.Attempts, "within", l.Within, "block_for", l.BlockFor)
	callHome.note(chPoint{Group: "login", Object: "web", Severity: sevWarning,
		Text: fmt.Sprintf("Web UI: %s is blocked for %d s after %d failed logins, last as user %s", src, l.BlockFor, l.Attempts, chPrintable(user))})
}

// passwordPolicy checks a new plaintext secret against "security passwords min-length".
func (c *Config) passwordPolicy(who, pw string) error {
	if c.System == nil || c.System.PasswordMinLength == 0 || pw == redacted {
		return nil
	}
	if n := len([]rune(pw)); n < c.System.PasswordMinLength {
		return fmt.Errorf("%s: the secret has %d characters, security passwords min-length is %d", who, n, c.System.PasswordMinLength)
	}
	return nil
}

func (c *Config) sshPasswordPolicy() error {
	if c.SSH == nil {
		return nil
	}
	for _, u := range c.SSH.Users {
		if u.Secret != "" && !isCryptHash(u.Secret) {
			if err := c.passwordPolicy("username "+u.Name+" ssh", u.Secret); err != nil {
				return err
			}
		}
	}
	return nil
}

func isCryptHash(s string) bool { return len(s) > 3 && s[0] == '$' && s[2] == '$' }

// sessionLimit refuses a new vty session beyond "session-limit"; root is never refused.
func (r *Router) sessionLimit(s *aaaSession, uid int) error {
	if s.Kind != "vty" || uid == 0 {
		return nil
	}
	c := r.config()
	if c == nil || c.System == nil || c.System.Lines == nil || c.System.Lines.VTY == nil || c.System.Lines.VTY.SessionLimit == 0 {
		return nil
	}
	limit := c.System.Lines.VTY.SessionLimit
	n := 0
	aaaRT.mu.Lock()
	for _, o := range aaaRT.sessions {
		if o.Kind == "vty" {
			n++
		}
	}
	aaaRT.mu.Unlock()
	if n >= limit {
		slog.Warn("CLI session refused: session-limit reached", "user", s.User, "from", s.Remote, "limit", limit)
		return fmt.Errorf("%d CLI sessions are open (line vty session-limit %d): try again later", n, limit)
	}
	return nil
}

// LoginStatus is "show login".
type LoginStatus struct {
	Configured bool       `json:"configured"` // login block-for is set
	Block      LoginBlock `json:"block"`
	MinLength  int        `json:"password_min_length,omitempty"`
	Blocked    []string   `json:"blocked,omitempty"` // web sources refused now, with until when
}

func (r *Router) loginStatus() LoginStatus {
	st := LoginStatus{Block: loginBlockNow(), Configured: loginBlockCfg.Load() != nil}
	if c := r.config(); c != nil && c.System != nil {
		st.MinLength = c.System.PasswordMinLength
	}
	if a := r.sys.webAuth.Load(); a != nil {
		now := a.now()
		a.mu.Lock()
		for src, f := range a.fails {
			if now.Before(f.blocked) {
				st.Blocked = append(st.Blocked, fmt.Sprintf("%s for %s", src, f.blocked.Sub(now).Round(time.Second)))
			}
		}
		a.mu.Unlock()
	}
	return st
}

func (r *Router) registerLoginAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/system/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.loginStatus())
	})
}
