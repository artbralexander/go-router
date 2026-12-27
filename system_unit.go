package main

// The system area's units and HTTP API (docs/system.md). Every unit takes back what
// it changed when it stops: the original system files are restored, the NTP and
// syslog goroutines end, the nftables table is deleted.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// systemRuntime is what the system units keep (Router.sys).
type systemRuntime struct {
	mu        sync.Mutex
	ntp       *ntpEngine
	ntpServer atomic.Pointer[ntpServer]
	webAuth   atomic.Pointer[webAuth]
	clockOnce sync.Once
	clock     *sysClock // who sets the system clock (sysclock.go)
}

// sshPrivileges are the SSH users' levels for the local API socket (mgmt.go), set
// by the ssh unit; nil means everyone is 15.
var sshPrivileges atomic.Pointer[map[string]int]

func setSSHPrivileges(c *SSHConfig) {
	m := map[string]int{}
	if c != nil {
		for _, u := range c.Users {
			if u.Privilege != 0 {
				m[u.Name] = u.Privilege
			}
		}
	}
	sshPrivileges.Store(&m)
}

// systemUnits are added to the router's units after the services, before the web UI.
func (r *Router) systemUnits(old, target *Config, add func(*unit) *unit) {
	sys := func(c *Config) *SystemConfig {
		if c.System == nil {
			return &SystemConfig{}
		}
		return c.System
	}
	vrfDeps := func(c *Config) []string {
		var out []string
		if c == nil || c.System == nil {
			return nil
		}
		if n := c.System.NTP; n != nil {
			for _, s := range n.Servers {
				if s.VRF != "" {
					out = appendUnique(out, "vrf "+s.VRF)
				}
			}
		}
		if l := c.System.Logging; l != nil {
			for _, h := range l.Hosts {
				if h.VRF != "" {
					out = appendUnique(out, "vrf "+h.VRF)
				}
			}
		}
		return out
	}
	same := func(u *unit) *unit {
		u.update = func(_, c *Config) error { return u.start(c) }
		return add(u)
	}
	same(&unit{name: "system-monitor", class: classResource, // always on: CPU history, scheduled reloads
		spec: func(*Config) any { return struct{}{} },
		start: func(*Config) error {
			if r.super == nil || r.ctx == nil {
				return nil
			}
			if r.st.stops["system-monitor"] == nil {
				r.launch("system-monitor", "system-monitor", cpuStats.run)
				reloads.trial = func() bool { return cfgMgr(r.cfgPath).trialInfo() != nil }
				reloads.restore()
			}
			return nil
		}})
	same(&unit{name: "hostname", class: classUpdate,
		spec: func(c *Config) any {
			if c.Hostname == "" {
				return nil
			}
			return c.Hostname
		},
		start: func(c *Config) error {
			if err := applyHostname(c.Hostname); err != nil {
				slog.Warn("hostname not set in the system", "hostname", c.Hostname, "err", err)
			}
			r.onStop("hostname", restoreHostname)
			return nil
		}})
	same(&unit{name: "clock", class: classUpdate,
		spec: func(c *Config) any { return sys(c).Timezone },
		start: func(c *Config) error {
			tz := c.System.Timezone
			loc, err := tz.location()
			if err != nil {
				return err
			}
			systemZone.Store(loc)
			var fixed *ClockTimezone
			if tz.Fixed {
				fixed = tz
			}
			if err := writeSysFile("/etc/localtime", tzif(loc, fixed), 0o644); err != nil {
				slog.Warn("time zone not written to /etc/localtime", "err", err)
			}
			r.onStop("clock", func() {
				systemZone.Store(nil)
				if err := restoreSysFile("/etc/localtime"); err != nil {
					slog.Warn("cannot restore /etc/localtime", "err", err)
				}
			})
			return nil
		}})
	same(&unit{name: "banners", class: classUpdate,
		spec: func(c *Config) any { return sys(c).Banners },
		start: func(c *Config) error {
			b := c.System.Banners
			for _, f := range []struct{ path, text string }{{"/etc/motd", b.MOTD}, {"/etc/issue", b.Login}} {
				var err error
				if f.text == "" {
					err = restoreSysFile(f.path)
				} else {
					err = writeSysFile(f.path, []byte(bannerText(f.text)), 0o644)
				}
				if err != nil {
					slog.Warn("banner not written", "file", f.path, "err", err)
				}
			}
			r.onStop("banners", func() {
				_ = restoreSysFile("/etc/motd")
				_ = restoreSysFile("/etc/issue")
			})
			return nil
		}})
	add(&unit{name: "resolver", class: classUpdate, deps: []string{"dns", "wan"}, resync: true,
		spec: func(c *Config) any {
			if !sys(c).DomainLookup {
				return nil
			}
			return struct {
				Resolv, Hosts string
			}{resolvConf(c, nil), hostsBlock(c)}
		},
		start:  func(c *Config) error { return r.startResolver(c) },
		update: func(_, c *Config) error { r.stopUnit("resolver"); return r.startResolver(c) }})
	ntp := add(&unit{name: "ntp", class: classResource, deps: append(vrfDeps(old), vrfDeps(target)...),
		spec: func(c *Config) any {
			n := sys(c).NTP
			if n == nil {
				return nil
			}
			x := *n
			x.ServeACL, x.VRFs = "", nil // the server's, below
			return &x
		},
		start: func(c *Config) error {
			return r.startNTP(c, r.newNTP(c.System.NTP))
		}})
	ntp.update = func(_, c *Config) error {
		r.sys.mu.Lock()
		e := r.sys.ntp
		r.sys.mu.Unlock()
		r.stopUnit("ntp")
		if e == nil {
			e = r.newNTP(c.System.NTP)
		} else {
			e.setConfig(c.System.NTP) // servers that stay keep their samples
		}
		return r.startNTP(c, e)
	}
	// the server has its own sockets: changing the client side does not close them
	srv := add(&unit{name: "ntp-server", class: classResource, deps: []string{"ntp", "service-vrfs"},
		spec: func(c *Config) any {
			n := sys(c).NTP
			if n == nil || n.ServeACL == "" {
				return nil
			}
			var lists []any // their entries decide who is served
			if c.Firewall != nil {
				for _, l := range c.Firewall.AccessLists {
					if l.Name == n.ServeACL {
						lists = append(lists, l)
					}
				}
				for _, l := range c.Firewall.IPv6AccessLists {
					if l.Name == n.ServeACL {
						lists = append(lists, l)
					}
				}
			}
			return struct {
				ACL   string
				VRFs  []string
				Lists []any
			}{n.ServeACL, n.VRFs, lists}
		},
		start: func(c *Config) error {
			if r.super == nil || r.ctx == nil {
				return nil
			}
			s := newNTPServer(r.ntpEngine, c.System.NTP.bind(), ntpPermit(c))
			r.sys.ntpServer.Store(s)
			r.onStop("ntp-server", func() { r.sys.ntpServer.Store(nil) })
			err := s.bind.sync()
			r.onStop("ntp-server", s.bind.closeAll)
			if err != nil {
				if err = r.optional("ntp-server", fmt.Errorf("ntp server: %w", err)); err != nil {
					return err
				}
			}
			r.launch("ntp-server", "ntp-server", s.run)
			return nil
		}})
	srv.update = func(_, c *Config) error {
		s := r.sys.ntpServer.Load()
		if s == nil {
			return srv.start(c)
		}
		s.set(c.System.NTP.bind(), ntpPermit(c))
		return nil
	}
	same(&unit{name: "logging", class: classUpdate, deps: append(vrfDeps(old), vrfDeps(target)...),
		spec: func(c *Config) any {
			if c.System == nil || c.System.Logging == nil {
				return nil
			}
			return struct {
				L    *LoggingConfig
				Host string
			}{c.System.Logging, c.Hostname}
		},
		start: func(c *Config) error {
			l := c.System.Logging
			logs.configure(l, c.Hostname)
			logs.setRemotes(r.baseCtx(), l.Hosts, l.Source)
			if err := logs.setPersistent(l.Persistent); err != nil {
				slog.Warn("persistent logging not started", "err", err)
			}
			r.onStop("logging", func() {
				logs.configure(nil, "")
				logs.setRemotes(context.Background(), nil, "")
				_ = logs.setPersistent(nil)
			})
			return nil
		}})
	same(&unit{name: "mgmt-access", class: classUpdate,
		spec: func(c *Config) any {
			rules, err := mgmtRules(c)
			if err != nil || len(rules) == 0 {
				return nil
			}
			return rules
		},
		start: func(c *Config) error {
			rules, err := mgmtRules(c)
			if err != nil {
				return err
			}
			if err := applyMgmtRules(rules); err != nil {
				return r.optional("mgmt-access", err)
			}
			r.onStop("mgmt-access", func() {
				if err := applyMgmtRules(nil); err != nil {
					slog.Warn("cannot remove the management access rules", "err", err)
				}
			})
			return nil
		}})
	r.system2Units(add) // wave B: watchdog, kron (system2.go)
}

func (r *Router) baseCtx() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return context.Background()
}

// applyMgmtRules loads (or with no rules removes) table inet bgprouter_mgmt.
var applyMgmtRules = func(rules []string) error {
	if _, err := exec.LookPath("nft"); err != nil {
		if len(rules) == 0 {
			return nil
		}
		return fmt.Errorf("access-class needs nftables: %w", err)
	}
	return applyFirewall(mgmtScript(rules))
}

// ---------------------------------------------------------------- host name

func applyHostname(h string) error {
	var errs []error
	if err := setKernelHostname(h); err != nil {
		errs = append(errs, err)
	}
	if err := writeSysFile("/etc/hostname", []byte(h+"\n"), 0o644); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func restoreHostname() {
	if b, err := os.ReadFile(origPath("/etc/hostname")); err == nil {
		if h := strings.TrimSpace(string(b)); h != "" {
			_ = setKernelHostname(h)
		}
	}
	_ = restoreSysFile("/etc/hostname")
}

// ---------------------------------------------------------------- resolver

func (r *Router) startResolver(c *Config) error {
	write := func(learned []netip.Addr) {
		if err := writeSysFile("/etc/resolv.conf", []byte(resolvConf(c, learned)), 0o644); err != nil {
			slog.Warn("cannot write /etc/resolv.conf", "err", err)
		}
		old, _ := os.ReadFile(sysPath("/etc/hosts"))
		if err := writeSysFile("/etc/hosts", []byte(mergeHosts(string(old), hostsBlock(c))), 0o644); err != nil {
			slog.Warn("cannot write /etc/hosts", "err", err)
		}
	}
	write(r.wanDNS())
	if r.super != nil && r.ctx != nil && c.DNS == nil && c.WAN != nil && len(c.WAN.DNS) == 0 {
		// the servers come from the WAN's lease: follow it
		r.launch("resolver", "resolver", func(ctx context.Context) error {
			last := r.wanDNS()
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					if now := r.wanDNS(); !slices.Equal(now, last) {
						last = now
						write(now)
					}
				}
			}
		})
	}
	r.onStop("resolver", func() {
		_ = restoreSysFile("/etc/resolv.conf")
		if old, err := os.ReadFile(sysPath("/etc/hosts")); err == nil {
			if merged := mergeHosts(string(old), ""); merged != string(old) {
				_ = os.WriteFile(sysPath("/etc/hosts"), []byte(merged), 0o644)
			}
		}
		_ = os.Remove(origPath("/etc/hosts")) // the block is gone; the rest was never ours
	})
	return nil
}

// wanDNS lists the DNS servers the WAN learned.
func (r *Router) wanDNS() []netip.Addr {
	r.svcMu.Lock()
	w := r.wan
	r.svcMu.Unlock()
	if w == nil {
		return nil
	}
	var out []netip.Addr
	for _, s := range w.Status().DNS {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// ---------------------------------------------------------------- NTP

func (r *Router) startNTP(_ *Config, e *ntpEngine) error {
	r.sys.mu.Lock()
	r.sys.ntp = e
	r.sys.mu.Unlock()
	r.onStop("ntp", func() {
		r.sys.mu.Lock()
		r.sys.ntp = nil
		r.sys.mu.Unlock()
	})
	if r.super == nil || r.ctx == nil {
		return nil
	}
	r.launch("ntp", "ntp", e.run)
	return nil
}

// ntpPermit is "ntp access-group serve-only" as a function.
func ntpPermit(c *Config) func(netip.Addr) bool {
	v4, _ := compileMgmtACL(c, c.System.NTP.ServeACL, false)
	v6, _ := compileMgmtACL(c, c.System.NTP.ServeACL, true)
	return func(a netip.Addr) bool {
		if a.Is4() || a.Is4In6() {
			return v4 != nil && v4.permits(a)
		}
		return v6 != nil && v6.permits(a)
	}
}

func (r *Router) ntpEngine() *ntpEngine {
	r.sys.mu.Lock()
	defer r.sys.mu.Unlock()
	return r.sys.ntp
}

// ---------------------------------------------------------------- HTTP API

// ClockStatus is GET /api/system/clock.
type ClockStatus struct {
	Time          string `json:"time"`
	Zone          string `json:"zone"`
	OffsetSeconds int    `json:"utc_offset"`
	Source        string `json:"source"` // ptp, ntp, kernel, none
	Synchronized  bool   `json:"synchronized"`
}

func (r *Router) clockStatus() ClockStatus {
	now := time.Now().In(sysLocation())
	name, off := now.Zone()
	st := ClockStatus{Time: now.Format(time.RFC3339Nano), Zone: name, OffsetSeconds: off, Source: "none"}
	if r.sysClock().ownedByPTP() {
		st.Source, st.Synchronized = "ptp", r.sysClock().ref.Load() != nil
		return st
	}
	if e := r.ntpEngine(); e != nil {
		s := e.status()
		if s.Synchronized {
			st.Source, st.Synchronized = "ntp", true
			return st
		}
	}
	if synced, _, ok := kernelClockState(); ok && synced {
		st.Source, st.Synchronized = "kernel", true // another NTP client keeps it
	}
	return st
}

// SessionInfo is GET /api/system/session: what the CLI needs at login.
type SessionInfo struct {
	User                string `json:"user,omitempty"`
	Privilege           int    `json:"privilege"`
	View                string `json:"view,omitempty"`
	ExecBanner          string `json:"exec_banner,omitempty"`
	ExecTimeoutVTY      int    `json:"exec_timeout_vty,omitempty"`
	ExecTimeoutConsole  int    `json:"exec_timeout_console,omitempty"`
	ReloadScheduledAt   string `json:"reload_scheduled_at,omitempty"`
	ConfirmedCommitOpen bool   `json:"trial,omitempty"`
}

func (r *Router) registerSystemAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	bad := func(w http.ResponseWriter, err error) { http.Error(w, err.Error(), http.StatusBadRequest) }
	r.registerMacroAPI(mux)   // climacro.go
	r.registerSystem2API(mux) // wave B: watchdog, kron (system2.go)
	mux.HandleFunc("GET /api/system/clock", func(w http.ResponseWriter, _ *http.Request) { js(w, r.clockStatus()) })
	mux.Handle("POST /api/system/clock", localOnly(func(w http.ResponseWriter, req *http.Request) {
		t, err := time.Parse(time.RFC3339, req.URL.Query().Get("time"))
		if err != nil {
			bad(w, fmt.Errorf("time must be RFC 3339"))
			return
		}
		if r.sysClock().ownedByPTP() {
			bad(w, errors.New("the clock is set by PTP; use \"clock protocol ntp\" first"))
			return
		}
		if e := r.ntpEngine(); e != nil && e.status().Synchronized {
			bad(w, errors.New("the clock is synchronised by NTP; remove the ntp servers first"))
			return
		}
		if err := setSystemClock(t); err != nil {
			bad(w, err)
			return
		}
		slog.Warn("clock set by hand", "time", t.Format(time.RFC3339))
		js(w, r.clockStatus())
	}))
	mux.HandleFunc("GET /api/ntp", func(w http.ResponseWriter, _ *http.Request) {
		e := r.ntpEngine()
		if e == nil {
			http.Error(w, "ntp is not configured", http.StatusNotFound)
			return
		}
		st := e.status()
		if s := r.sys.ntpServer.Load(); s != nil {
			s.fill(&st)
		}
		js(w, st)
	})
	mux.HandleFunc("GET /api/logging", func(w http.ResponseWriter, _ *http.Request) { js(w, logs.status()) })
	mux.HandleFunc("POST /api/logs/clear", func(w http.ResponseWriter, req *http.Request) {
		logs.clear()
		_, user := requestPrivilege(req)
		slog.Info("logging buffer cleared", "by", user)
		js(w, "ok")
	})
	mux.HandleFunc("GET /api/logs/persistent", func(w http.ResponseWriter, req *http.Request) {
		n, _ := strconv.Atoi(req.URL.Query().Get("n"))
		lines, err := logs.persistentLines(n)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		js(w, lines)
	})
	mux.HandleFunc("GET /api/system/resources", func(w http.ResponseWriter, req *http.Request) {
		n, _ := strconv.Atoi(req.URL.Query().Get("top"))
		js(w, systemResources(n))
	})
	mux.HandleFunc("GET /api/system/session", func(w http.ResponseWriter, req *http.Request) {
		priv, user := requestPrivilege(req)
		c := r.config()
		s := SessionInfo{User: user, Privilege: priv}
		if h := hostedOf(req); h != nil { // roles: the session's own, not what the command was granted
			s.Privilege, s.View = h.role()
		} else {
			_, s.View = roleOf(req)
		}
		if sc := c.System; sc != nil {
			if sc.Banners != nil {
				s.ExecBanner = bannerText(sc.Banners.Exec)
			}
			if l := sc.Lines; l != nil {
				if l.VTY != nil {
					s.ExecTimeoutVTY = l.VTY.ExecTimeout
				}
				if l.Console != nil {
					s.ExecTimeoutConsole = l.Console.ExecTimeout
				}
			}
		}
		if st := reloads.status(); st.Scheduled != nil {
			s.ReloadScheduledAt = st.Scheduled.At.In(sysLocation()).Format(time.RFC3339)
		}
		s.ConfirmedCommitOpen = cfgMgr(r.cfgPath).trialInfo() != nil
		js(w, s)
	})
	mux.HandleFunc("GET /api/system/reload/schedule", func(w http.ResponseWriter, _ *http.Request) { js(w, reloads.status()) })
	mux.Handle("POST /api/system/reload/schedule", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		_, user := requestPrivilege(req)
		var at time.Time
		var err error
		switch {
		case q.Get("in") != "":
			var d time.Duration
			if d, err = parseReloadIn(q.Get("in")); err == nil {
				at = time.Now().Add(d)
			}
		case q.Get("at") != "":
			var date []string
			if q.Get("date") != "" {
				date = strings.Fields(q.Get("date"))
			}
			at, err = parseReloadAt(time.Now(), q.Get("at"), date)
		default:
			err = errors.New("give in=MINUTES or at=HH:MM")
		}
		if err != nil {
			bad(w, err)
			return
		}
		if _, err := reloads.schedule(at, q.Get("reason"), user); err != nil {
			bad(w, err)
			return
		}
		js(w, reloads.status())
	}))
	mux.Handle("POST /api/system/reload/cancel", localOnly(func(w http.ResponseWriter, req *http.Request) {
		_, user := requestPrivilege(req)
		if err := reloads.cancel(user); err != nil {
			bad(w, err)
			return
		}
		js(w, reloads.status())
	}))
}

// ---------------------------------------------------------------- firewall

// systemAllow opens the router's own NTP server when it serves (firewall_allow.go).
func (a *allowList) system() {
	if a.c.System == nil || a.c.System.NTP == nil || a.c.System.NTP.ServeACL == "" {
		return
	}
	for _, in := range a.boundMatches(a.c.System.NTP.bind()) {
		a.add("ntp server", "%sudp dport 123", in)
	}
}
