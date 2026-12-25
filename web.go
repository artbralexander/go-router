package main

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
)

// ============================================================================
// Web UI: a small static single-page app (embedded, no external assets) on top
// of the JSON API, plus configuration endpoints. Saving a configuration
// validates it, keeps the previous file as <config>.bak and reloads the router;
// if the new configuration fails to start, the previous one is restored.
//
// Security: HTTP basic auth on the web listener, always, with a hashed password and
// failed logins limited per address (web_auth.go); HTTPS with "ip http secure-server"
// (web_tls.go); state-changing requests must carry "X-Requested-With: bgprouter"
// (blocks cross-site form posts), strict CSP, no framing.
// ============================================================================

//go:embed webui
var webFiles embed.FS

const redacted = "********"

func (r *Router) webHandler(auth *WebConfig) http.Handler {
	next := r.restconfHandler(r.webMux()) // RESTCONF is answered from the same endpoints (restconf.go)
	if auth != nil {                      // system area: logins and access classes change in place (mgmt.go)
		login := newWebAuth(auth)
		r.sys.webAuth.Store(login)
		return secureHandlerWith(next, login)
	}
	return secureHandler(next, auth)
}

// webMux are the endpoints and the web page, without the login and its checks.
func (r *Router) webMux() http.Handler {
	mux := newAPIMux()
	mux.Handle("/api/", r.apiHandler())
	static, _ := fs.Sub(webFiles, "webui")
	mux.Handle("/", http.FileServerFS(static))

	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	status := func(path string, f func() any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, req *http.Request) {
			r.serveLocked(w, req, func(w http.ResponseWriter, _ *http.Request) {
				v := f()
				if v == nil {
					http.Error(w, "not configured", http.StatusNotFound)
					return
				}
				js(w, 200, v)
			})
		})
	}
	status("/api/wan", func() any {
		if r.wan == nil {
			return nil
		}
		return r.wan.Status()
	})
	status("/api/dns", func() any {
		if r.dns == nil {
			return nil
		}
		return r.dns.Status()
	})
	status("/api/ra", func() any {
		if r.ra == nil {
			return nil
		}
		return r.ra.Status()
	})
	// monitoring: ip http metrics (metrics.go)
	mux.HandleFunc("GET /metrics", r.handleMetrics)
	r.registerConfigAPI(mux)    // configuration management: cfgmgmt_api.go
	r.registerPKIChangeAPI(mux) // PKI: enroll and import change the configuration (pki_api.go)
	r.registerCfgSyncAPI(mux)   // HA: push and pull change the configuration (cfgsync_unit.go)
	r.registerCLIHostAPI(mux)   // roles: the CLI of restricted users (cli_host.go)
	r.registerNetconfAPI(mux)   // NETCONF: status, and the session behind sshd (netconf_unit.go)
	r.registerGNMIAPI(mux)      // gNMI: status (gnmi_unit.go)
	r.registerAAAAPI(mux)       // AAA area: sessions, servers, lockouts (aaa_session.go)
	registerOpenAPI(mux)        // the description of all of them (openapi.go)
	return mux
}

func secureHandler(next http.Handler, auth *WebConfig) http.Handler {
	var login *webAuth
	if auth != nil {
		login = newWebAuth(auth)
	}
	return secureHandlerWith(next, login)
}

// secureHandlerWith is secureHandler with the login state given (nil: the socket).
func secureHandlerWith(next http.Handler, login *webAuth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if restconfPath(req) { // its clients expect errors in their format (restconf.go)
			w = newRestconfErrors(w, req)
		}
		// the web listener always asks for the password; the local API socket (auth nil)
		// is guarded by its file permissions
		if hc := hostedOf(req); hc != nil { // roles: a command of a session inside the daemon (role_guard.go)
			serveHosted(hc, w, req, next)
			return
		}
		if login != nil {
			who, ok := login.checkUser(w, req)
			if !ok {
				return
			}
			req = req.WithContext(withRole(req.Context(), who.level, who.user, who.view))
			req = withAAASession(req, who.sess) // AAA area (aaa_session.go)
		} else if fromAPISocket(req) {
			lvl, user := socketLevel(req)
			req = req.WithContext(withRole(req.Context(), lvl, user, socketView(req, user)))
		}
		var ok bool // AAA area: sessions, their privilege and command authorization (aaa_session.go)
		if req, ok = aaaGuard(w, req); !ok {
			return
		}
		if !roleGuard(w, req) { // roles: a restricted user has only the CLI (role_guard.go)
			return
		}
		// privilege 0-14: read only (system area, mgmt.go)
		if lvl, _ := requestPrivilege(req); lvl < privAdmin && !readOnlyAllowed(req) {
			http.Error(w, "privilege level 15 is required to change the router", http.StatusForbidden)
			return
		}
		if restconfPath(req) {
			if restconfForged(req) {
				http.Error(w, "request from another site", http.StatusForbidden)
				return
			}
		} else if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Header.Get("X-Requested-With") != "bgprouter" {
			http.Error(w, "missing X-Requested-With header", http.StatusForbidden)
			return
		}
		// "api get|post" of the CLI (cli_api.go) asks for what the web listener gives, no
		// more: no local-only endpoint, no secret, no file. The header only takes away.
		if login == nil && req.Header.Get(hdrRemote) == "1" {
			req = req.WithContext(context.WithValue(req.Context(), apiSocketKey{}, false))
		}
		if !privileged(req) { // api_lowpriv.go
			serveLowPriv(w, req, next)
			return
		}
		next.ServeHTTP(w, req)
	})
}
