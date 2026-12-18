package main

import (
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
	mux := http.NewServeMux()
	mux.Handle("/api/", r.apiHandler())
	static, _ := fs.Sub(webFiles, "webui")
	mux.Handle("/", http.FileServerFS(static))

	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	status := func(path string, f func() any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			r.stateMu.RLock()
			defer r.stateMu.RUnlock()
			v := f()
			if v == nil {
				http.Error(w, "not configured", http.StatusNotFound)
				return
			}
			js(w, 200, v)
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
		return r.dns.Status(r.dnsAddr)
	})
	status("/api/ra", func() any {
		if r.ra == nil {
			return nil
		}
		return r.ra.Status()
	})
	r.registerConfigAPI(mux) // configuration management: cfgmgmt_api.go
	return secureHandler(mux, auth)
}

func secureHandler(next http.Handler, auth *WebConfig) http.Handler {
	var login *webAuth
	if auth != nil {
		login = newWebAuth(auth)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// the web listener always asks for the password; the local API socket (auth nil)
		// is guarded by its file permissions
		if login != nil && !login.check(w, req) {
			return
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Header.Get("X-Requested-With") != "bgprouter" {
			http.Error(w, "missing X-Requested-With header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, req)
	})
}
