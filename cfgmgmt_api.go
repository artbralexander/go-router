package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// The configuration API: reading, changing, saving, archiving, rolling back and
// locking the configuration. See docs/config-management.md.
// ============================================================================

// factoryConfig is what "erase startup-config" leaves: the configuration the VM image
// ships with (vm/config.json, checked by a test).
const factoryConfig = "hostname bgprouter\nservice interface-naming cisco\nrouter-id 10.255.255.1\n"

// Headers a configuration client sends.
const (
	hdrSession = "X-Bgprouter-Session" // a random ID per CLI process
	hdrUser    = "X-Bgprouter-User"    // who is typing, as the CLI knows it
	hdrBase    = "X-Config-Base"       // hash of the running configuration the change is based on
	hdrHash    = "X-Config-Hash"       // hash of the running configuration, on every read
	hdrSource  = "X-Config-Source"     // how the change is recorded (cli, commit, merge)
	hdrTrial   = "X-Config-Trial"      // revision of a confirmed commit waiting for confirmation
)

// requestIdentity says who made a request: the web login on the web listener, what the
// CLI reports on the local socket (whose file permissions are the access control).
func requestIdentity(req *http.Request) (user, session string) {
	session = req.Header.Get(hdrSession)
	if u, _, ok := req.BasicAuth(); ok && !fromAPISocket(req) {
		return "web:" + u, session
	}
	user = req.Header.Get(hdrUser)
	if user == "" {
		if fromAPISocket(req) {
			user = "api"
		} else {
			user = "web"
		}
	}
	return user, session
}

// cleanPath checks a file name given to the API: absolute and clean.
func cleanPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%q: give an absolute path", p)
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return "", fmt.Errorf("%q: not a usable file name", p)
	}
	return filepath.Clean(p), nil
}

// configSource reads a configuration named by the API: running, startup, a revision
// number or (from the local socket only) a file.
func (r *Router) configSource(name string, req *http.Request) (string, error) {
	cm := cfgMgr(r.cfgPath)
	switch name {
	case "running", "running-config", "":
		return runningText(r.config()), nil
	case "startup", "startup-config":
		b, err := os.ReadFile(r.cfgPath)
		if err != nil {
			return "", err
		}
		c, err := configFromFile(b)
		if err != nil {
			return "", fmt.Errorf("the startup configuration does not load: %v", err)
		}
		return runningText(c), nil
	case "factory", "factory-default":
		return factoryConfig, nil
	}
	if n, ok := strings.CutPrefix(name, "archive:"); ok {
		name = n
	}
	if id, err := strconv.Atoi(name); err == nil {
		_, text, err := cm.arch.get(id)
		return text, err
	}
	if !fromAPISocket(req) {
		return "", errors.New("files are read on the router's local API socket only")
	}
	if !privileged(req) { // the daemon would read any file for them
		return "", errors.New("privilege level 15 is required to read files")
	}
	p, err := cleanPath(name)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	c, err := configFromFile(b)
	if err != nil {
		return "", fmt.Errorf("%s: %v", p, err)
	}
	return runningText(c), nil
}

func (r *Router) registerConfigAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) {
		var ce *cfgError
		conflict := errors.As(err, &ce) && ce.conflict
		js(w, cfgErrorCode(err), map[string]any{"ok": false, "error": err.Error(), "conflict": conflict})
	}
	local := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, localOnly(h)) }
	text := func(w http.ResponseWriter, s string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, s)
	}
	secrets := func(req *http.Request) bool {
		return req.URL.Query().Get("secrets") == "1" && fromAPISocket(req) && privileged(req)
	}
	meta := func(req *http.Request, source string) changeMeta {
		q := req.URL.Query()
		m := changeMeta{Source: source, Comment: q.Get("comment"), Base: req.Header.Get(hdrBase), Allow: roleAllow(req)}
		m.User, m.Session = requestIdentity(req)
		if s := q.Get("confirm"); s != "" {
			n, err := strconv.Atoi(s)
			if err == nil && n > 0 {
				m.Confirm = time.Duration(n) * time.Second
			}
		}
		return m
	}

	// confirmGood refuses a ?confirm= that is not a number of seconds: a client that asks
	// for a trial must not get a change that stays.
	confirmGood := func(w http.ResponseWriter, req *http.Request) bool {
		if s := req.URL.Query().Get("confirm"); s != "" {
			if _, err := confirmSeconds(s); err != nil {
				js(w, 400, map[string]any{"ok": false, "error": err.Error()})
				return false
			}
		}
		return true
	}

	mux.HandleFunc("GET /api/config/raw", func(w http.ResponseWriter, req *http.Request) {
		// the running configuration as JSON: what the web UI edits and posts back
		c := r.config()
		if !secrets(req) {
			c = redactedConfig(c)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(hdrHash, configHash(runningText(r.config())))
		w.Write(configJSON(c))
	})
	mux.HandleFunc("GET /api/config/ios", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set(hdrHash, configHash(runningText(r.config())))
		if t := cfgMgr(r.cfgPath).trialInfo(); t != nil {
			w.Header().Set(hdrTrial, strconv.Itoa(t.Revision))
		}
		s := r.runningIOS()
		if !secrets(req) {
			s = redactIOS(s)
		}
		text(w, s)
	})
	mux.HandleFunc("GET /api/config/startup", func(w http.ResponseWriter, req *http.Request) {
		b, err := os.ReadFile(r.cfgPath)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		s := string(b)
		if cfg, err := configFromFile(b); err == nil {
			s = renderIOS(cfg)
		} else {
			w.Header().Set("X-Config-Error", strings.ReplaceAll(err.Error(), "\n", " "))
		}
		if !secrets(req) {
			s = redactIOS(s)
		}
		text(w, s)
	})
	mux.HandleFunc("POST /api/config/save", func(w http.ResponseWriter, req *http.Request) {
		m := meta(req, "write-memory")
		rev, err := r.writeMemory(m)
		if err != nil {
			fail(w, err)
			return
		}
		slog.Info("running configuration saved to startup", "user", m.User, "file", r.cfgPath, "revision", rev.ID)
		js(w, 200, map[string]any{"ok": true, "revision": rev.ID})
	})
	mux.HandleFunc("POST /api/config/validate", func(w http.ResponseWriter, req *http.Request) {
		_, _, err := r.readConfig(req)
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		js(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/config", func(w http.ResponseWriter, req *http.Request) {
		cfg, body, err := r.readConfig(req)
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		q := req.URL.Query()
		// ?plan=1 only reports what the change would disrupt.
		if q.Get("plan") == "1" {
			js(w, 200, map[string]any{"ok": true, "changes": r.planConfig(cfg)})
			return
		}
		if !confirmGood(w, req) {
			return
		}
		source := q.Get("source")
		if source == "" {
			source = req.Header.Get(hdrSource)
		}
		if source == "" {
			source = "web"
			if fromAPISocket(req) {
				source = "api"
			}
		}
		m := meta(req, source)
		// ?save=0 (the CLI) applies the configuration without writing it to the file:
		// like IOS, it is saved only by "write memory", so a bad change is undone by a restart.
		m.Save = q.Get("save") != "0" && m.Confirm == 0
		if q.Get("check") == "1" {
			js(w, 200, r.checkConfig(cfg, m))
			return
		}
		before := runningText(r.config())
		out, err := r.changeConfig(cfg, body, m)
		if err != nil {
			fail(w, err)
			return
		}
		a := answerOf(out, before, runningText(cfg))
		a.Saved = r.saved()
		js(w, 200, a)
	})
	mux.HandleFunc("POST /api/config/merge", func(w http.ResponseWriter, req *http.Request) { // cfgmerge.go
		if !confirmGood(w, req) {
			return
		}
		m := meta(req, "merge")
		m.Save = req.URL.Query().Get("save") == "1"
		r.serveMerge(w, req, m)
	})

	// archive and rollback
	mux.HandleFunc("GET /api/config/archive", func(w http.ResponseWriter, _ *http.Request) {
		cm := cfgMgr(r.cfgPath)
		cm.arch.mu.Lock()
		dir, max := cm.arch.dir, cm.arch.max
		cm.arch.mu.Unlock()
		revs := cm.arch.list()
		if revs == nil {
			revs = []revision{}
		}
		js(w, 200, map[string]any{"backup": cm.backup.status(), "path": dir, "maximum": max, "next": cm.arch.nextID(), "revisions": revs,
			"running": configHash(runningText(r.config())), "trial": cm.trialInfo(), "boot": cm.bootInfo()})
	})
	mux.HandleFunc("POST /api/config/archive/backup", func(w http.ResponseWriter, req *http.Request) {
		cm := cfgMgr(r.cfgPath)
		cm.router.Store(r)
		file, err := cm.backup.run("manual", true)
		if err != nil {
			fail(w, &cfgError{code: http.StatusBadGateway, msg: err.Error()})
			return
		}
		js(w, 200, map[string]any{"ok": true, "file": file})
	})
	mux.HandleFunc("GET /api/config/archive/{id}", func(w http.ResponseWriter, req *http.Request) {
		id, err := strconv.Atoi(req.PathValue("id"))
		if err != nil {
			http.Error(w, "revision must be a number", 400)
			return
		}
		rev, s, err := cfgMgr(r.cfgPath).arch.get(id)
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		if !secrets(req) {
			s = redactIOS(s)
		}
		w.Header().Set("X-Config-Revision", strconv.Itoa(rev.ID))
		text(w, s)
	})
	mux.HandleFunc("GET /api/config/diff", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		from, to := q.Get("from"), q.Get("to")
		if from == "" && to == "" {
			from, to = "startup", "running"
		}
		a, err := r.configSource(from, req)
		if err == nil {
			var b string
			if b, err = r.configSource(to, req); err == nil {
				text(w, strings.Join(append(contextualDiff(a, b, secrets(req)), ""), "\n"))
				return
			}
		}
		http.Error(w, err.Error(), 400)
	})
	// replace with another configuration: a revision (rollback), the startup or factory
	// configuration, a file (local socket) or the body (import)
	replace := func(w http.ResponseWriter, req *http.Request, source, from string, body []byte) {
		if !confirmGood(w, req) {
			return
		}
		var cfg *Config
		var err error
		if body != nil {
			if body, err = r.restoreSecrets(body); err == nil {
				cfg, err = configFromFile(body)
			}
		} else {
			var s string
			if s, err = r.configSource(from, req); err == nil {
				var b []byte
				if b, err = r.restoreSecrets([]byte(s)); err == nil {
					cfg, err = configFromFile(b)
				}
			}
		}
		if err == nil {
			err = checkWireGuardKeys(cfg, keyStoreFor(r.cfgPath))
		}
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		m := meta(req, source)
		if m.Comment == "" && from != "" {
			m.Comment = source + " to " + from
		}
		if req.URL.Query().Get("check") == "1" {
			js(w, 200, r.checkConfig(cfg, m))
			return
		}
		before := runningText(r.config())
		out, err := r.changeConfig(cfg, nil, m)
		if err != nil {
			fail(w, err)
			return
		}
		a := answerOf(out, before, runningText(cfg))
		a.Saved = r.saved()
		js(w, 200, a)
	}
	mux.HandleFunc("POST /api/config/rollback", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		cm := cfgMgr(r.cfgPath)
		target := q.Get("to")
		if n := q.Get("last"); n != "" {
			k, err := strconv.Atoi(n)
			revs := cm.arch.list()
			if err != nil || k < 1 || k >= len(revs) {
				js(w, 400, map[string]any{"ok": false, "error": fmt.Sprintf("last %s: the archive holds %d earlier revisions", n, max(len(revs)-1, 0))})
				return
			}
			target = strconv.Itoa(revs[len(revs)-1-k].ID)
		}
		if _, err := strconv.Atoi(target); err != nil {
			js(w, 400, map[string]any{"ok": false, "error": "give a revision: to=ID or last=N"})
			return
		}
		replace(w, req, "rollback", target, nil)
	})
	mux.HandleFunc("POST /api/config/replace", func(w http.ResponseWriter, req *http.Request) {
		from := req.URL.Query().Get("source")
		if from == "" {
			b, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, 1<<20))
			if err != nil || len(strings.TrimSpace(string(b))) == 0 {
				js(w, 400, map[string]any{"ok": false, "error": "give a source or a configuration in the body"})
				return
			}
			replace(w, req, "replace", "", b)
			return
		}
		replace(w, req, "replace", from, nil)
	})
	mux.HandleFunc("POST /api/config/confirm", func(w http.ResponseWriter, req *http.Request) {
		user, _ := requestIdentity(req)
		t, err := cfgMgr(r.cfgPath).confirm(user)
		if err != nil {
			fail(w, err)
			return
		}
		js(w, 200, map[string]any{"ok": true, "revision": t.Revision})
	})
	mux.HandleFunc("POST /api/config/revert", func(w http.ResponseWriter, req *http.Request) {
		secs, _ := strconv.Atoi(req.URL.Query().Get("timer"))
		if err := cfgMgr(r.cfgPath).revertNow(time.Duration(secs) * time.Second); err != nil {
			fail(w, err)
			return
		}
		js(w, 200, map[string]any{"ok": true, "trial": cfgMgr(r.cfgPath).trialInfo()})
	})

	// sessions and the lock
	mux.HandleFunc("GET /api/config/lock", func(w http.ResponseWriter, _ *http.Request) {
		js(w, 200, cfgMgr(r.cfgPath).lockStatus())
	})
	mux.HandleFunc("POST /api/config/lock/clear", func(w http.ResponseWriter, req *http.Request) {
		user, _ := requestIdentity(req)
		holder, err := cfgMgr(r.cfgPath).clearLock(user)
		if err != nil {
			fail(w, err)
			return
		}
		js(w, 200, map[string]any{"ok": true, "holder": holder})
	})
	local("POST /api/config/session", r.serveConfigSession)

	// import, export, files and factory reset
	mux.HandleFunc("GET /api/config/export", func(w http.ResponseWriter, req *http.Request) {
		c := r.config()
		name := "bgprouter-config-" + time.Now().Format("20060102-150405")
		if req.URL.Query().Get("format") == "json" {
			if !secrets(req) {
				c = redactedConfig(c)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
			w.Write(configJSON(c))
			return
		}
		s := renderIOS(c)
		if !secrets(req) {
			s = redactIOS(s)
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.cfg"`)
		text(w, s)
	})
	local("GET /api/config/file", func(w http.ResponseWriter, req *http.Request) {
		if !privileged(req) { // the daemon would read any file for them
			http.Error(w, "privilege level 15 is required to read files", http.StatusForbidden)
			return
		}
		p, err := cleanPath(req.URL.Query().Get("path"))
		if err == nil {
			var b []byte
			if b, err = os.ReadFile(p); err == nil {
				text(w, string(b))
				return
			}
		}
		http.Error(w, err.Error(), 400)
	})
	local("POST /api/config/file", func(w http.ResponseWriter, req *http.Request) {
		// copy running-config|startup-config FILE: with the secrets, it is a backup
		q := req.URL.Query()
		p, err := cleanPath(q.Get("path"))
		var s string
		if err == nil {
			s, err = r.configSource(q.Get("from"), req)
		}
		if err == nil {
			if fi, serr := os.Stat(p); serr == nil && fi.IsDir() {
				err = fmt.Errorf("%s is a directory", p)
			} else {
				err = atomicWriteFile(p, []byte(s), 0o600)
			}
		}
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		slog.Info("configuration copied to a file", "from", q.Get("from"), "file", p)
		js(w, 200, map[string]any{"ok": true, "bytes": len(s)})
	})
	local("POST /api/config/startup", func(w http.ResponseWriter, req *http.Request) {
		// copy FILE startup-config: validated, saved, not applied
		cfg, body, err := r.readConfig(req)
		if p := req.URL.Query().Get("path"); err == nil && p != "" {
			var s string
			if s, err = r.configSource(p, req); err == nil {
				cfg, err = configFromFile([]byte(s))
				body = []byte(s)
			}
		}
		if err != nil {
			js(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := r.saveStartup(cfg, body, meta(req, "copy")); err != nil {
			fail(w, err)
			return
		}
		js(w, 200, map[string]any{"ok": true})
	})
	local("POST /api/config/erase", func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("confirm") != "yes" {
			js(w, 400, map[string]any{"ok": false, "error": "erasing the startup configuration needs confirm=yes"})
			return
		}
		cfg, _ := parseIOS(factoryConfig)
		m := meta(req, "erase")
		m.Comment = "erase startup-config: factory default saved; the erased configuration is the revision before"
		if err := r.saveStartup(cfg, []byte(factoryConfig), m); err != nil {
			fail(w, err)
			return
		}
		slog.Warn("startup configuration erased: the router starts with the factory default at its next restart", "user", m.User)
		js(w, 200, map[string]any{"ok": true})
	})
}

// readConfig reads a posted configuration, puts back the secrets an earlier read hid,
// and validates it. body is what to store: JSON as posted (indented), IOS text in its
// canonical form.
func (r *Router) readConfig(req *http.Request) (*Config, []byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	if len(strings.TrimSpace(string(body))) == 0 && req.URL.Path == "/api/config/startup" {
		return nil, nil, nil
	}
	if body, err = r.restoreSecrets(body); err != nil {
		return nil, nil, err
	}
	cfg, err := configFromBytes(body)
	if err == nil {
		err = checkWireGuardKeys(cfg, keyStoreFor(r.cfgPath))
	}
	if err == nil {
		err = admitConfig(cfg)
	}
	if err != nil {
		return nil, nil, err
	}
	if !isJSONConfig(body) {
		body = []byte(renderIOS(cfg)) // store IOS text in canonical form
	} else if b, err := json.MarshalIndent(json.RawMessage(body), "", "  "); err == nil {
		body = b
	}
	return cfg, body, nil
}

// saveStartup writes a configuration to the startup file without running it ("copy
// FILE startup-config", "erase startup-config"). The startup configuration it replaces
// is archived first, so that nothing is lost.
func (r *Router) saveStartup(cfg *Config, body []byte, m changeMeta) error {
	if cfg == nil {
		return errors.New("give a configuration: a file or the body")
	}
	if err := admitConfig(cfg); err != nil {
		return err
	}
	cm := cfgMgr(r.cfgPath)
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if t := cm.trialInfo(); t != nil {
		return &cfgError{code: http.StatusConflict, msg: "a confirmed commit is on trial: confirm it (configure confirm) first"}
	}
	cm.stateMu.Lock()
	locked := cm.saveLocked(m)
	cm.stateMu.Unlock()
	if locked != nil {
		return locked
	}
	if old := cm.startupText(); old != "" {
		if l, ok := cm.arch.latest(); !ok || l.Hash != configHash(old) {
			cm.record(old, changeMeta{Source: m.Source, User: m.User, Session: m.Session, Save: true,
				Comment: "the startup configuration before " + m.Source})
		}
	}
	if err := cm.save(body); err != nil {
		return err
	}
	// the running configuration no longer matches the saved one
	if runningText(r.config()) != runningText(cfg) {
		setPending(r.config())
	} else {
		setPending(nil)
	}
	netconfRT.changed("startup", m) // NETCONF: notifications (netconf_notif.go)
	m.Save = true
	cm.record(runningText(cfg), m)
	return nil
}

// serveConfigSession holds a configuration session open for as long as the client keeps
// the request open: a CLI in "configure terminal". The session, and the lock if it took
// one, end when the connection does, so a CLI that dies or loses its terminal does not
// leave the configuration locked.
func (r *Router) serveConfigSession(w http.ResponseWriter, req *http.Request) {
	cm := cfgMgr(r.cfgPath)
	user, id := requestIdentity(req)
	lock := req.URL.Query().Get("lock") == "1"
	if c := r.config(); c != nil && c.ConfigMgmt != nil && c.ConfigMgmt.Exclusive {
		lock = true
	}
	s, err := cm.openSession(id, user, lock)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(cfgErrorCode(err))
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer cm.closeSession(s)
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	_ = enc.Encode(map[string]any{"ok": true, "locked": s.Locked})
	flush := func() {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	flush()
	var stop <-chan struct{}
	if r.ctx != nil {
		stop = r.ctx.Done()
	}
	for {
		select {
		case <-req.Context().Done():
			return
		case <-stop:
			return
		case by := <-s.cleared:
			_ = enc.Encode(map[string]any{"cleared": by})
			flush()
		}
	}
}
