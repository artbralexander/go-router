package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NETCONF's unit, its data in ietf-netconf-monitoring, endpoints, show commands, and the
// program that sshd starts (netconf.go).

// attach makes r the router that the sessions work on.
func (rt *ncRuntime) attach(r *Router) {
	api := r.webMux()
	rt.mu.Lock()
	rt.api = api
	if rt.started.IsZero() {
		rt.started = time.Now()
	}
	rt.mu.Unlock()
	rt.router.Store(r)
}

func (rt *ncRuntime) detach() {
	if restarting.Load() { // the next router takes the sessions over
		rt.router.Store(nil)
		rt.mu.Lock()
		rt.lost = time.Now()
		rt.mu.Unlock()
		return
	}
	rt.mu.Lock()
	rt.started = time.Time{}
	rt.mu.Unlock()
	rt.endAll("NETCONF was turned off")
}

func (r *Router) netconfUnit() *unit {
	u := &unit{name: "netconf", class: classUpdate,
		spec: func(c *Config) any {
			if !c.Netconf.on() {
				return nil
			}
			return *c.Netconf
		},
		start: func(*Config) error { netconfRT.attach(r); return nil },
		stop:  netconfRT.detach}
	u.update = func(old, c *Config) error {
		if old.Netconf.on() && c.Netconf.on() && old.Netconf.Candidate != c.Netconf.Candidate {
			// the capabilities of open sessions are no longer true
			netconfRT.endAll("the datastores changed")
		}
		return nil
	}
	return u
}

func (rt *ncRuntime) endAll(why string) {
	rt.mu.Lock()
	var all []*ncSession
	for _, s := range rt.sessions {
		all = append(all, s)
	}
	rt.mu.Unlock()
	for _, s := range all {
		s.end(why)
	}
	rt.dropCandidate()
}

// dropCandidate forgets the candidate. A commit that causes this holds candMu until it is
// done, so it must not be waited for.
func (rt *ncRuntime) dropCandidate() {
	go func() {
		rt.candMu.Lock()
		rt.cand = nil
		rt.candMu.Unlock()
	}()
}

// ---------------------------------------------------------------- status

// NetconfStatus is GET /api/netconf.
type NetconfStatus struct {
	Enabled      bool             `json:"enabled"`
	Port         int              `json:"ssh_port"`
	SSH          bool             `json:"ssh_server"` // there is an SSH server with users
	Candidate    bool             `json:"candidate_datastore"`
	Modified     bool             `json:"candidate_modified"`
	Started      *time.Time       `json:"started,omitempty"`
	InSessions   uint32           `json:"in_sessions"`
	BadHellos    uint32           `json:"in_bad_hellos"`
	Dropped      uint32           `json:"dropped_sessions"`
	Counters     ncCounters       `json:"counters"`
	Sessions     []NetconfSession `json:"sessions"`
	Locks        []NetconfLock    `json:"locks"`
	Capabilities []string         `json:"capabilities"`
}

type NetconfSession struct {
	ID         uint32     `json:"id"`
	User       string     `json:"user"`
	From       string     `json:"from"`
	Since      time.Time  `json:"since"`
	Counters   ncCounters `json:"counters"`
	Subscribed bool       `json:"subscribed"`
}

type NetconfLock struct {
	Datastore string    `json:"datastore"`
	Session   uint32    `json:"session"` // 0: not a NETCONF session
	Since     time.Time `json:"since"`
	Holder    string    `json:"holder,omitempty"`
}

func (rt *ncRuntime) status(r *Router) NetconfStatus {
	c := r.config()
	st := NetconfStatus{Enabled: c.Netconf.on(), Port: c.Netconf.port(), SSH: c.SSH != nil && len(c.SSH.Users) > 0,
		Candidate: c.Netconf != nil && c.Netconf.Candidate, Sessions: []NetconfSession{}, Locks: []NetconfLock{}, Capabilities: []string{}}
	if st.Enabled {
		st.Capabilities = ncCapabilities(c)
	}
	if rt.candMu.TryLock() { // a commit may take a while
		st.Modified = rt.cand != nil
		rt.candMu.Unlock()
	} else {
		st.Modified = true
	}
	ls := cfgMgr(r.cfgPath).lockStatus()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !rt.started.IsZero() {
		t := rt.started
		st.Started = &t
	}
	st.InSessions, st.BadHellos, st.Dropped, st.Counters = rt.in, rt.badHello, rt.dropped, rt.total
	for _, s := range rt.sessions {
		n := s.stat.load()
		st.Counters.add(n)
		st.Sessions = append(st.Sessions, NetconfSession{ID: s.ID, User: s.User, From: s.From, Since: s.Since, Counters: n, Subscribed: s.notify.Load() != nil})
	}
	slices.SortFunc(st.Sessions, func(a, b NetconfSession) int { return int(a.ID) - int(b.ID) })
	for _, ds := range []string{"running", "candidate", "startup"} {
		if l, ok := rt.locks[ds]; ok {
			st.Locks = append(st.Locks, NetconfLock{Datastore: ds, Session: l.ID, Since: l.Since})
		} else if ds == "running" && ls.Holder != nil {
			st.Locks = append(st.Locks, NetconfLock{Datastore: ds, Since: ls.Holder.Since, Holder: ls.Holder.User})
		}
	}
	return st
}

// monitoring fills in ietf-netconf-monitoring.
func (rt *ncRuntime) monitoring(r *Router, root *yData) {
	st := rt.status(r)
	if !st.Enabled {
		return
	}
	d := root.new("netconf-state")
	caps := d.new("capabilities")
	for _, c := range st.Capabilities {
		caps.set("capability", c)
	}
	stores := d.new("datastores")
	for _, ds := range []string{"running", "candidate", "startup"} {
		if ds == "candidate" && !st.Candidate {
			continue
		}
		e := stores.new("datastore").set("name", ds)
		for _, l := range st.Locks {
			if l.Datastore == ds {
				e.new("locks").new("global-lock").set("locked-by-session", l.Session).set("locked-time", l.Since)
			}
		}
	}
	sch := yangSchemaOf()
	list := d.new("schemas")
	for _, name := range []string{yDevMod, yNativeMod, yOpsMod, yStateMod} {
		list.new("schema").set("identifier", name).set("version", sch.mods[name].Rev).set("format", "ietf-netconf-monitoring:yang").
			set("namespace", sch.mods[name].NS).set("location", "NETCONF")
	}
	count := func(e *yData, c ncCounters) {
		e.set("in-rpcs", c.InRPCs).set("in-bad-rpcs", c.InBadRPCs).set("out-rpc-errors", c.OutErrors).set("out-notifications", c.OutNotifications)
	}
	if len(st.Sessions) > 0 {
		list = d.new("sessions")
	}
	for _, s := range st.Sessions {
		e := list.new("session").set("session-id", s.ID).set("transport", "ietf-netconf-monitoring:netconf-ssh").set("username", s.User).
			set("source-host", ncHost(s.From)).set("login-time", s.Since)
		count(e, s.Counters)
	}
	e := d.new("statistics")
	if st.Started != nil {
		e.set("netconf-start-time", *st.Started)
	}
	e.set("in-bad-hellos", st.BadHellos).set("in-sessions", st.InSessions).set("dropped-sessions", st.Dropped)
	count(e, st.Counters)
}

func (r *Router) registerNetconfAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/netconf", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(netconfRT.status(r))
	})
	mux.HandleFunc("POST /api/netconf/clear", func(w http.ResponseWriter, req *http.Request) {
		id, err := strconv.ParseUint(req.URL.Query().Get("session"), 10, 32)
		if err != nil {
			http.Error(w, "session=N is missing", http.StatusBadRequest)
			return
		}
		_, user := requestPrivilege(req)
		if !netconfRT.kill(uint32(id), 0, "cleared by "+orStr(user, "the API")) {
			http.Error(w, fmt.Sprintf("there is no NETCONF session %d", id), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok": true}`+"\n")
	})
	mux.Handle("POST "+ncSessionPath, localOnly(r.serveNetconf))
}

// netconfPost: the request that starts a session. Any level may; each operation is
// decided on by itself (netconf.go).
func netconfPost(req *http.Request) bool {
	return req.Method == http.MethodPost && req.URL.Path == ncSessionPath
}

// ---------------------------------------------------------------- the program behind sshd

// runNetconfSession carries NETCONF between sshd and the daemon.
func (c *cliCtx) runNetconfSession(stdin io.Reader, stdout io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "%% %v\n", err)
		return 1
	}
	cl, base := c.client(0)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+ncSessionPath, nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "netconf")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return fail(apiUnreachable(c.api, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fail(errors.New(strings.TrimSpace(string(b))))
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return fail(errors.New("the daemon does not speak NETCONF"))
	}
	go func() {
		_, _ = io.Copy(conn, stdin)
		conn.Close() // the client is gone
	}()
	_, _ = io.Copy(stdout, conn)
	return 0
}

// ---------------------------------------------------------------- commands

func netconfShowNode() *cliNode {
	show := func(f func(c *cliCtx, st NetconfStatus)) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var st NetconfStatus
			if err := c.get("/api/netconf", &st); err != nil {
				return err
			}
			if !st.Enabled {
				fmt.Fprintln(c.out, "NETCONF is off (netconf-yang).")
				return nil
			}
			f(c, st)
			return nil
		}
	}
	return kw("netconf-yang", "NETCONF server",
		kw("status", "Whether it answers, port and datastores").do(show(func(c *cliCtx, st NetconfStatus) {
			fmt.Fprintf(c.out, "netconf-yang: enabled\nnetconf-yang ssh port: %d (also the subsystem \"netconf\" on the SSH port)\nnetconf-yang candidate-datastore: %s\n",
				st.Port, map[bool]string{true: "enabled", false: "disabled"}[st.Candidate])
			if !st.SSH {
				fmt.Fprintln(c.out, "% It does not answer: it needs the SSH server with a user (ip ssh server, username NAME secret ...)")
			}
		})),
		kw("sessions", "Open sessions").do(show(func(c *cliCtx, st NetconfStatus) {
			if len(st.Sessions) == 0 {
				fmt.Fprintln(c.out, "There are no active sessions")
				return
			}
			fmt.Fprintf(c.out, "Number of sessions : %d\n\n", len(st.Sessions))
			tw := c.tab()
			fmt.Fprintln(tw, "session-id\ttransport\tusername\tsource-host\tsince\tglobal-lock")
			for _, s := range st.Sessions {
				lock := ""
				for _, l := range st.Locks {
					if l.Session == s.ID {
						lock += " " + l.Datastore
					}
				}
				fmt.Fprintf(tw, "%d\tnetconf-ssh\t%s\t%s\t%s\t%s\n", s.ID, s.User, s.From, s.Since.Local().Format(time.DateTime), orStr(strings.TrimSpace(lock), "None"))
			}
			tw.Flush()
		})),
		kw("statistics", "Counters").do(show(func(c *cliCtx, st NetconfStatus) {
			start := "-"
			if st.Started != nil {
				start = st.Started.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(c.out, "netconf-start-time  : %s\nin-rpcs             : %d\nin-bad-rpcs         : %d\nout-rpc-errors      : %d\nout-notifications   : %d\nin-sessions         : %d\ndropped-sessions    : %d\nin-bad-hellos       : %d\n",
				start, st.Counters.InRPCs, st.Counters.InBadRPCs, st.Counters.OutErrors, st.Counters.OutNotifications, st.InSessions, st.Dropped, st.BadHellos)
		})),
		kw("datastores", "Datastores and their locks").do(show(func(c *cliCtx, st NetconfStatus) {
			for _, ds := range []string{"running", "candidate", "startup"} {
				if ds == "candidate" && !st.Candidate {
					continue
				}
				fmt.Fprintf(c.out, "Datastore Name : %s\n", ds)
				if ds == "candidate" && st.Modified {
					fmt.Fprintln(c.out, "  Changes that are not committed")
				}
				for _, l := range st.Locks {
					if l.Datastore == ds {
						by := "session " + strconv.Itoa(int(l.Session))
						if l.Session == 0 {
							by = orStr(l.Holder, "a CLI session")
						}
						fmt.Fprintf(c.out, "  Globally Locked By %s since %s\n", by, l.Since.Local().Format(time.DateTime))
					}
				}
			}
		})))
}

func netconfClearNode() *cliNode {
	return kw("netconf-yang", "NETCONF server",
		kw("session", "End a session, with its locks and an unconfirmed commit of it",
			param("<1-4294967295>", "Session number (show netconf-yang sessions)").do(func(c *cliCtx, a []string) error {
				return c.post("/api/netconf/clear?" + url.Values{"session": {a[len(a)-1]}}.Encode())
			})))
}
