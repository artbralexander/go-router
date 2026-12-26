package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// aaaTestProcess is a process that a CLI session can belong to until the test ends: the
// daemon looks every few seconds whether it is still there, and "clear line" hangs it up.
func aaaTestProcess(t *testing.T) int64 {
	t.Helper()
	c := exec.Command("sleep", "3600")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return int64(c.Process.Pid)
}

// aaaSocketRig is the daemon's API as the socket serves it, with every connection's
// peer set to uid/pid (SO_PEERCRED in the real daemon).
func aaaSocketRig(t *testing.T, c *Config, uid, pid *atomic.Int64) *httptest.Server {
	r := &Router{cfg: c, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	srv := httptest.NewUnstartedServer(r.webHandler(nil))
	srv.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		ctx = context.WithValue(markAPISocket(ctx, conn), peerUIDKey{}, int(uid.Load()))
		return context.WithValue(ctx, peerPIDKey{}, int(pid.Load()))
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func aaaDo(t *testing.T, srv *httptest.Server, method, path, session string, seq uint64, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("X-Requested-With", "bgprouter")
	if session != "" {
		req.Header.Set(aaaSessionHeader, session)
		req.Header.Set(aaaSeqHeader, itoaU(seq))
	}
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req) // a new peer each time
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String()
}

// The CLI session of an SSH user under AAA: exec authorization and its privilege,
// command authorization enforced by the daemon, accounting, show users, clear line.
// Root is never subject to AAA. Not parallel: it installs the daemon's AAA engine.
func TestAAACLISession(t *testing.T) {
	f := newAAAFakeServers(t, "127.0.0.1:0")
	defer f.close()
	c := aaaTestConfig(f, "127.0.0.1")
	c.RouterID = "1.1.1.1"
	c.AAA.AcctExec = []AAAList{{Name: "default", Mode: "start-stop", Methods: []string{"group TAC"}}}
	user := "1000" // the socket peer's name: no such account on the test machine
	f.users[user], f.priv[user] = "x", 7
	f.denyCmd = "reload"
	aaaRT.configure(c)
	defer aaaRT.configure(nil)
	var uid, pid atomic.Int64
	uid.Store(1000)
	cli := aaaTestProcess(t)
	pid.Store(cli)
	srv := aaaSocketRig(t, c, &uid, &pid)

	// no session: refused
	if code, _ := aaaDo(t, srv, "GET", "/api/system/session", "", 0, ""); code != http.StatusForbidden {
		t.Fatalf("request outside a session: %d", code)
	}
	code, body := aaaDo(t, srv, "POST", "/api/aaa/session", "", 0, `{"remote":"192.0.2.9"}`)
	if code != 200 {
		t.Fatalf("session start: %d %s", code, body)
	}
	var s AAASessionInfo
	_ = json.Unmarshal([]byte(body), &s)
	if s.Privilege != 7 || !s.Check || !strings.HasPrefix(s.Line, "vty ") {
		t.Fatalf("session: %+v", s)
	}
	aaaRT.reapOnce() // its process is there: the session stays
	// its privilege applies: 7 is read only
	if code, body := aaaDo(t, srv, "GET", "/api/system/session", s.ID, 0, ""); code != 200 || !strings.Contains(body, `"privilege":7`) && !strings.Contains(body, `"privilege": 7`) {
		t.Fatalf("session privilege: %d %s", code, body)
	}
	// another process of the same user cannot use the session
	pid.Store(int64(os.Getpid()))
	if code, _ := aaaDo(t, srv, "GET", "/api/system/session", s.ID, 0, ""); code != http.StatusForbidden {
		t.Fatalf("session used from another process: %d", code)
	}
	pid.Store(cli)
	// command authorization: reload denied, show permitted
	var r AAACommandResult
	_, body = aaaDo(t, srv, "POST", "/api/aaa/command", s.ID, 0, `{"line":"reload","mode":"exec","seq":1}`)
	_ = json.Unmarshal([]byte(body), &r)
	if r.Permitted {
		t.Fatal("reload permitted")
	}
	_, body = aaaDo(t, srv, "POST", "/api/aaa/command", s.ID, 0, `{"line":"show version","mode":"exec","seq":2}`)
	_ = json.Unmarshal([]byte(body), &r)
	if !r.Permitted {
		t.Fatalf("show version denied: %s", body)
	}
	// a change carrying a line that was not authorized is refused by the daemon
	f.priv[user] = 15
	code, body = aaaDo(t, srv, "POST", "/api/aaa/session", "", 0, `{"remote":"192.0.2.9"}`)
	var s15 AAASessionInfo
	_ = json.Unmarshal([]byte(body), &s15)
	if code != 200 || s15.Privilege != 15 {
		t.Fatalf("second session: %d %s", code, body)
	}
	if code, body := aaaDo(t, srv, "POST", "/api/logs/clear", s15.ID, 99, ""); code != http.StatusForbidden || !strings.Contains(body, "authorization") {
		t.Fatalf("unauthorized change: %d %s", code, body)
	}
	_, _ = aaaDo(t, srv, "POST", "/api/aaa/command", s15.ID, 0, `{"line":"clear logging","mode":"exec","seq":3}`)
	if code, body := aaaDo(t, srv, "POST", "/api/logs/clear", s15.ID, 3, ""); code != 200 {
		t.Fatalf("authorized change: %d %s", code, body)
	}
	// show users lists both; clear line ends one
	var us []UserSession
	_, body = aaaDo(t, srv, "GET", "/api/aaa/sessions", s.ID, 0, "")
	_ = json.Unmarshal([]byte(body), &us)
	if len(us) < 2 {
		t.Fatalf("show users: %s", body)
	}
	uid.Store(0) // root: the recovery path, no session needed
	if code, body := aaaDo(t, srv, "POST", "/api/aaa/clear?line="+strings.ReplaceAll(s.Line, " ", "+"), "", 0, ""); code != 200 || !strings.Contains(body, `"cleared":1`) {
		t.Fatalf("clear line: %d %s", code, body)
	}
	uid.Store(1000)
	if code, _ := aaaDo(t, srv, "GET", "/api/system/session", s.ID, 0, ""); code != http.StatusForbidden {
		t.Fatal("cleared session still works")
	}
	aaaRT.clear("", user)
	aaaRT.eng.Load().acct.Wait()
	rec := strings.Join(f.records(), "\n")
	if !strings.Contains(rec, "tacacs start 1000") || !strings.Contains(rec, "tacacs stop 1000") {
		t.Fatalf("exec accounting:\n%s", rec)
	}
	if !strings.Contains(rec, "cmd=clear logging <cr>") {
		t.Fatalf("command accounting:\n%s", rec)
	}
	// exec authorization refused: no session
	delete(f.users, user)
	if code, _ := aaaDo(t, srv, "POST", "/api/aaa/session", "", 0, `{"remote":"192.0.2.9"}`); code != http.StatusForbidden {
		t.Fatalf("exec authorization of an unknown user: %d", code)
	}
}

// Web UI logins through AAA: RADIUS privilege, sessions, clear, fallback to local.
func TestAAAWebLogin(t *testing.T) {
	f := newAAAFakeServers(t, "127.0.0.1:0")
	defer f.close()
	c := aaaTestConfig(f, "127.0.0.1")
	c.AAA.HTTP = &AAAHTTP{}
	c.AAA.AuthorExec = nil
	if err := c.AAA.validate(c); err != nil {
		t.Fatal(err)
	}
	aaaRT.configure(c)
	defer aaaRT.configure(nil)
	a := newWebAuth(c.Web)
	get := func(u, p string) (int, privInfo) {
		req := httptest.NewRequest("GET", "/api/system", nil)
		req.RemoteAddr = "192.0.2.50:1234"
		req.SetBasicAuth(u, p)
		w := httptest.NewRecorder()
		who, _ := a.checkUser(w, req)
		return w.Code, who
	}
	if code, who := get("bob", "builder"); code != 200 || who.level != 1 || who.sess == nil {
		t.Fatalf("radius login: %d %+v", code, who)
	}
	if code, _ := get("bob", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("radius reject: %d", code)
	}
	if n := aaaRT.clear("", "bob"); n != 1 {
		t.Fatalf("clear users bob: %d", n)
	}
	if code, _ := get("bob", "builder"); code != http.StatusUnauthorized {
		t.Fatal("cleared web session is not asked to log in again")
	}
	if code, _ := get("bob", "builder"); code != 200 {
		t.Fatal("login after clear")
	}
	// servers down: the local web user still logs in (default list: group RAD local).
	// Nothing answers from here on, so there is no need to wait long for it.
	f.mu.Lock()
	f.silent = true
	f.mu.Unlock()
	aaaSecond.Store(int64(100 * time.Millisecond / aaaTestWait))
	defer aaaSecond.Store(int64(time.Second))
	if code, who := get("admin", "localpw"); code != 200 || who.level != 15 {
		t.Fatalf("fallback to local: %d %+v", code, who)
	}
	// lockout also ends a remembered login
	for range 3 {
		get("admin", "bad")
	}
	if code, _ := get("admin", "localpw"); code != http.StatusUnauthorized {
		t.Fatalf("locked-out user still logged in: %d", code)
	}
	aaaRT.smu.Lock()
	clear(aaaRT.fails)
	aaaRT.smu.Unlock()
	aaaRT.clear("", "bob")
	aaaRT.clear("", "admin")
}
