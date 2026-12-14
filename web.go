package main

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

// ============================================================================
// Web UI: a small static single-page app (embedded, no external assets) on top
// of the JSON API, plus configuration endpoints. Saving a configuration
// validates it, keeps the previous file as <config>.bak and reloads the router;
// if the new configuration fails to start, the previous one is restored.
//
// Security: HTTP basic auth on the web listener (required unless loopback),
// state-changing requests must carry "X-Requested-With: bgprouter" (blocks
// cross-site form posts), strict CSP, no framing.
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
	mux.HandleFunc("GET /api/config/raw", func(w http.ResponseWriter, _ *http.Request) {
		b, err := os.ReadFile(r.cfgPath)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(redactConfig(b))
	})
	mux.HandleFunc("POST /api/config/save", func(w http.ResponseWriter, req *http.Request) {
		if err := r.saveConfig([]byte(r.runningIOS())); err != nil {
			js(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		setPending(nil)
		slog.Info("running configuration saved to startup", "remote", req.RemoteAddr, "file", r.cfgPath)
		js(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/config/startup", func(w http.ResponseWriter, _ *http.Request) {
		cfg, err := loadConfig(r.cfgPath)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, redactIOS(renderIOS(cfg)))
	})
	mux.HandleFunc("GET /api/config/ios", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, redactIOS(r.runningIOS()))
	})
	mux.HandleFunc("POST /api/config/validate", func(w http.ResponseWriter, req *http.Request) {
		body, err := r.readConfigBody(req)
		if err == nil {
			var c *Config
			if c, err = configFromBytes(body); err == nil {
				err = checkWireGuardKeys(c, keyStoreFor(r.cfgPath))
			}
		}
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		js(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/config", func(w http.ResponseWriter, req *http.Request) {
		body, err := r.readConfigBody(req)
		var cfg *Config
		if err == nil {
			cfg, err = configFromBytes(body)
		}
		if err == nil {
			err = checkWireGuardKeys(cfg, keyStoreFor(r.cfgPath))
		}
		if err == nil && !isJSONConfig(body) {
			body = []byte(renderIOS(cfg)) // store IOS text in canonical form
		}
		// ?save=0 (the CLI) applies the configuration without writing it to the file:
		// like IOS, it is saved only by "write memory", so a bad change is undone by a restart.
		save := req.URL.Query().Get("save") != "0"
		// Routing policy and the firewall change on the running router; anything else
		// restarts it. A new ruleset is loaded first, so one the kernel rejects is never saved.
		var old *Config
		firewall, policyOnly, unchanged := false, false, false
		if err == nil {
			old = r.config()
			was, now := old, cfg
			if !isJSONConfig(body) {
				was, now = canonicalConfig(old), canonicalConfig(cfg)
			}
			unchanged = sameConfig(was, now)
			if firewall, policyOnly = liveChange(was, now, r.bgp != nil); firewall {
				if e := syncFirewall(cfg); e != nil {
					err = fmt.Errorf("firewall: %w", e)
				}
			}
		}
		if err == nil && save {
			if err = r.saveConfig(body); err != nil && firewall {
				_ = syncFirewall(old)
			}
		}
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		live := firewall || policyOnly || unchanged
		switch {
		case save:
			setPending(nil)
			slog.Info("configuration saved from web UI", "remote", req.RemoteAddr)
		case live:
			setPending(cfg)
			slog.Info("configuration applied, not saved", "remote", req.RemoteAddr)
		default:
			applyPending(cfg)
			slog.Info("configuration applied, not saved", "remote", req.RemoteAddr)
		}
		if live {
			applied := "firewall"
			if unchanged {
				applied = "nothing"
			}
			if policyOnly {
				// apply to the running sessions (soft reset)
				applied = "policy"
				r.bgp.ApplyPolicy(cfg.BGP, cfg.policy)
				if r.vrfs != nil {
					r.vrfs.ApplyPolicy(cfg)
				}
			}
			r.cfgMu.Lock()
			r.cfg = cfg
			r.cfgMu.Unlock()
			slog.Info(applied + " applied without restart")
			js(w, 200, map[string]any{"ok": true, "reloading": false, "applied": applied})
			return
		}
		js(w, 200, map[string]any{"ok": true, "reloading": true})
		go func() {
			time.Sleep(200 * time.Millisecond)
			select {
			case r.reload <- struct{}{}:
			default:
			}
		}()
	})
	return secureHandler(mux, auth)
}

// readConfigBody reads a posted configuration, restoring a redacted password.
func (r *Router) readConfigBody(req *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	old := ""
	if r.config().Web != nil {
		old = r.config().Web.Password
	}
	if !isJSONConfig(body) { // IOS text: restore a redacted secret
		lines := strings.Split(string(body), "\n")
		for i, l := range lines {
			if f := strings.Fields(l); len(f) == 4 && f[0] == "username" && f[2] == "secret" && f[3] == redacted {
				lines[i] = strings.TrimSuffix(l, redacted) + old
			}
		}
		return []byte(strings.Join(lines, "\n")), nil
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	if web, ok := m["web"].(map[string]any); ok && web["password"] == redacted {
		web["password"] = old
		return json.MarshalIndent(m, "", "  ")
	}
	var out bytes.Buffer
	if json.Indent(&out, body, "", "  ") != nil {
		return body, nil
	}
	return out.Bytes(), nil
}

// saveConfig writes the file atomically and keeps the old one as .bak.
func (r *Router) saveConfig(body []byte) error {
	if old, err := os.ReadFile(r.cfgPath); err == nil {
		if err := os.WriteFile(r.cfgPath+".bak", old, 0o600); err != nil {
			return err
		}
	}
	tmp := r.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.cfgPath)
}

func redactConfig(b []byte) []byte {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	web, ok := m["web"].(map[string]any)
	if !ok || web["password"] == nil || web["password"] == "" {
		return b
	}
	web["password"] = redacted
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return b
	}
	return out
}

func secureHandler(next http.Handler, auth *WebConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if auth != nil && auth.Password != "" {
			u, p, ok := req.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(auth.Username)) != 1 ||
				subtle.ConstantTimeCompare([]byte(p), []byte(auth.Password)) != 1 {
				h.Set("WWW-Authenticate", `Basic realm="bgprouter", charset="UTF-8"`)
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead && req.Header.Get("X-Requested-With") != "bgprouter" {
			http.Error(w, "missing X-Requested-With header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, req)
	})
}
