package main

// Where roles are enforced (docs/roles.md): the HTTP API. A session that a view or a
// "privilege" line restricts cannot use the API itself; it hands its command lines to the
// daemon (cli_host.go), which decides on each and makes the requests of the permitted ones
// in its own process. Such a request carries the hosted session in its context, which
// nobody outside the daemon can set.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

type hostedKey struct{}

// hostedOf is the hosted CLI session that makes a request, nil for one from outside.
func hostedOf(req *http.Request) *hostedCLI {
	h, _ := req.Context().Value(hostedKey{}).(*hostedCLI)
	return h
}

// cliHostPost: the requests with which a CLI hands its lines to the daemon; any level may
// make them, each line is decided on by itself.
func cliHostPost(req *http.Request) bool {
	return req.Method == http.MethodPost && strings.HasPrefix(req.URL.Path, "/api/cli/")
}

// roleOf is the level and view a request's user has.
func roleOf(req *http.Request) (level int, view string) {
	if v, ok := req.Context().Value(privKey{}).(privInfo); ok {
		return v.level, v.view
	}
	return privAdmin, ""
}

// roleGuard runs after the request's user and level are known (secureHandlerWith).
func roleGuard(w http.ResponseWriter, req *http.Request) bool {
	level, view := roleOf(req)
	if !roleRT.Load().closesAPI(level, view) {
		return true
	}
	p := req.URL.Path
	switch {
	case cliHostPost(req), aaaSessionPost(req), p == "/api/system/session" && req.Method == http.MethodGet:
		return true
	case p != "/metrics" && !strings.HasPrefix(p, "/api") && !restconfPath(req): // the files of the web page
		return true
	}
	what := fmt.Sprintf("privilege level %d", level)
	if view != "" {
		what = "parser view " + view
	}
	why := "this user is limited to the commands of " + what + ": use the CLI, or POST /api/cli/run"
	if netconfPost(req) {
		ncRefuse(w, req, why, http.StatusForbidden)
		return false
	}
	http.Error(w, why, http.StatusForbidden)
	return false
}

// hostedConfigAPI are the configuration endpoints a restricted session's commands may
// use. The others show or replace the configuration as a whole: revisions, differences,
// files, rollback.
var hostedConfigAPI = []string{
	"GET /api/config", "GET /api/config/ios", "GET /api/config/startup", "GET /api/config/lock",
	"POST /api/config", "POST /api/config/save", "POST /api/config/session", "POST /api/config/session/close",
	"POST /api/config/confirm",
}

// hdrCandidate marks the read that a configuration session starts from: the text stays in
// the daemon, so it is whole. It has a meaning only from a hosted session.
const hdrCandidate = "X-Config-Candidate"

// serveHosted answers a request that a hosted session's command makes.
func serveHosted(h *hostedCLI, w http.ResponseWriter, req *http.Request, next http.Handler) {
	level, _ := requestPrivilege(req)
	if level < privAdmin && !readOnlyAllowed(req) {
		http.Error(w, "privilege level 15 is required to change the router", http.StatusForbidden)
		return
	}
	pol := h.policy()
	if pol == nil {
		next.ServeHTTP(w, req)
		return
	}
	p := req.URL.Path
	if strings.HasPrefix(p, "/api/cli/") || strings.HasPrefix(p, "/api/diag/tech") {
		http.Error(w, "not available to a restricted session", http.StatusForbidden)
		return
	}
	if p != "/api/config" && !strings.HasPrefix(p, "/api/config/") {
		next.ServeHTTP(w, req)
		return
	}
	read := req.Method == http.MethodGet
	if !slices.Contains(hostedConfigAPI, req.Method+" "+p) && (pol.view != "" || !read) {
		http.Error(w, "not available to a restricted session: use configure terminal", http.StatusForbidden)
		return
	}
	if read && req.Header.Get(hdrCandidate) != "" || p == "/api/config/session" { // the latter lasts as long as the session
		next.ServeHTTP(w, req)
		return
	}
	// GET /api/config is for commands such as "show route-map" that print their part of
	// it; no command prints it whole, and "api" is not for restricted sessions
	if !read || pol.view == "" || p == "/api/config/lock" || p == "/api/config" {
		serveLowPriv(w, req, next)
		return
	}
	// in a view: only the lines the view may configure
	m := &maskWriter{ResponseWriter: w, code: http.StatusOK}
	next.ServeHTTP(m, req)
	b := m.buf.Bytes()
	if m.code == http.StatusOK {
		b = []byte(maskLowPriv(pol.visibleConfig(string(b))))
	}
	w.WriteHeader(m.code)
	_, _ = w.Write(b)
}

// roleAllow is the check a restricted session's change must pass (changeMeta.Allow).
func roleAllow(req *http.Request) func(before, after string) error {
	h := hostedOf(req)
	if h == nil {
		return nil
	}
	if p := h.policy(); p != nil {
		return p.permitChange
	}
	return nil
}

// socketView is the parser view of the user behind a request on the API socket; root is
// never limited: the way back when a view locks everyone out.
func socketView(req *http.Request, user string) string {
	if uid, ok := req.Context().Value(peerUIDKey{}).(int); !ok || uid <= 0 {
		return ""
	}
	return roleRT.Load().sshView(user)
}

// withRole puts the user's level and view into a request's context.
func withRole(ctx context.Context, level int, user, view string) context.Context {
	return context.WithValue(ctx, privKey{}, privInfo{level: level, user: user, view: view})
}
