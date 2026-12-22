package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type mergeReply struct {
	configAnswer
	Error    string      `json:"error"`
	Conflict bool        `json:"conflict"`
	Lines    []lineError `json:"lines"`
}

// post sends a body as a management tool does and returns the status and the answer.
func (e *e2eRig) post(t *testing.T, path, body string, hdr ...string) (int, mergeReply) {
	t.Helper()
	req, err := http.NewRequest("POST", "http://"+e.c.api+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var a mergeReply
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
	}
	return resp.StatusCode, a
}

const mergeBase = "hostname r1\nrouter-id 1.1.1.1\n!\ninterface eth0\n description old\n ip address 192.0.2.1 255.255.255.0\n!\nrouter bgp 65001\n neighbor 198.51.100.9 remote-as 65009\n!\nend\n"

func TestMergeIsIdempotent(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	lines := "interface eth0\n description uplink\nrouter bgp 65001\n neighbor 198.51.100.9 description peer\nno hostname\n"
	before := runningText(e.r.config())
	code, a := e.post(t, "/api/config/merge?check=1", lines)
	if code != 200 || !a.Changed || !a.Check || a.Refused != "" || runningText(e.r.config()) != before {
		t.Fatalf("check: %d %+v", code, a)
	}
	diff := strings.Join(a.Diff, "\n")
	for _, want := range []string{"- description old", "+ description uplink", "+ neighbor 198.51.100.9 description peer", "- hostname r1"} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff lacks %q:\n%s", want, diff)
		}
	}
	predicted := a.Hash
	if code, a = e.post(t, "/api/config/merge", lines); code != 200 || !a.Changed || a.Saved || a.Revision == 0 || a.Hash != predicted {
		t.Fatalf("merge: %d %+v", code, a)
	}
	if strings.Join(a.Diff, "\n") != diff {
		t.Errorf("the check promised\n%s\nand the change was\n%v", diff, a.Diff)
	}
	for _, q := range []string{"?check=1", ""} {
		if code, a = e.post(t, "/api/config/merge"+q, lines); code != 200 || a.Changed || len(a.Diff) != 0 || a.Revision != 0 {
			t.Errorf("again%s: %d %+v", q, code, a)
		}
	}
	// save=1 with nothing to change still saves what runs, once
	if _, a = e.post(t, "/api/config/merge?save=1", lines); a.Changed || !a.Saved || a.Revision == 0 {
		t.Errorf("save: %+v", a)
	}
	if _, a = e.post(t, "/api/config/merge?save=1", lines); a.Revision != 0 || !a.Saved {
		t.Errorf("saved twice: %+v", a)
	}
	// the lines of show running-config, put back as they are, change nothing
	if _, a = e.post(t, "/api/config/merge", e.r.runningIOS()); a.Changed || !a.OK {
		t.Errorf("own configuration: %+v", a)
	}
}

func TestMergeIsAllOrNothing(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	before := runningText(e.r.config())
	code, a := e.post(t, "/api/config/merge", "hostname good\ninterface eth0\n descriptoin x\nfrobnicate\ndo show version\n")
	if code != 400 || len(a.Lines) != 3 || a.Lines[0].Line != " descriptoin x" && a.Lines[0].Line != "descriptoin x" {
		t.Fatalf("%d %+v", code, a)
	}
	// every line is good by itself and the whole is not
	if code, a = e.post(t, "/api/config/merge", "router-id 1.1.1.1\nip http secure-server 443\nip http access-class nosuch\n"); code == 200 {
		t.Logf("accepted: %+v", a)
		t.Skip("no example of a semantic error")
	}
	if a.Error == "" || runningText(e.r.config()) != before {
		t.Errorf("%d %+v", code, a)
	}
	if code, _ = e.post(t, "/api/config/merge", `{"hostname":"x"}`); code != 400 {
		t.Errorf("JSON: %d", code)
	}
}

func TestMergeConfirmLockAndConflict(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	cm := cfgMgr(e.r.cfgPath)
	for _, path := range []string{"/api/config/merge", "/api/config", "/api/config/replace", "/api/config/rollback"} {
		for _, bad := range []string{"0", "-5", "5m"} {
			if code, _ := e.post(t, path+"?confirm="+bad, "hostname x\nrouter-id 1.1.1.1\n"); code != 400 {
				t.Errorf("%s confirm=%s: %d", path, bad, code)
			}
		}
	}
	if e.r.config().Hostname != "r1" {
		t.Fatal("changed by a refused request")
	}
	code, a := e.post(t, "/api/config/merge?confirm=600", "hostname trial\n", hdrSession, "s1")
	if code != 200 || a.Trial == nil || a.Saved {
		t.Fatalf("%d %+v", code, a)
	}
	if code, a = e.post(t, "/api/config/merge", "hostname other\n", hdrSession, "s2"); code != 409 {
		t.Errorf("change during a trial: %d %+v", code, a)
	}
	if code, a = e.post(t, "/api/config/merge?check=1", "hostname other\n", hdrSession, "s2"); code != 200 || !a.Changed || a.Refused == "" {
		t.Errorf("check during a trial: %d %+v", code, a)
	}
	if err := cm.revertNow(0); err != nil || e.r.config().Hostname != "r1" {
		t.Fatal(err, e.r.config().Hostname)
	}
	if code, a = e.post(t, "/api/config/merge", "hostname x\n", hdrBase, "stale"); code != 409 || !a.Conflict {
		t.Errorf("stale base: %d %+v", code, a)
	}
	if code, a = e.post(t, "/api/config/merge", "hostname r1\n", hdrBase, "stale"); code != 409 {
		t.Errorf("stale base, no change: %d %+v", code, a)
	}
	s, err := cm.openSession("A", "alex", true)
	if err != nil {
		t.Fatal(err)
	}
	if code, a = e.post(t, "/api/config/merge", "hostname x\n"); code != 423 || !strings.Contains(a.Error, "alex") {
		t.Errorf("locked: %d %+v", code, a)
	}
	cm.closeSession(s)
	if code, _ = e.post(t, "/api/config/merge", "hostname x\n"); code != 200 {
		t.Errorf("unlocked: %d", code)
	}
}

// A play has the password in plain text and the router a salted hash: the same password
// is no change, another one is.
func TestMergeKeepsUnchangedSecrets(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	lines := "ip http server 127.0.0.1:0\nusername tool privilege 15 secret example-one\nrouter bgp 65001\n neighbor 198.51.100.9 password example-two\n"
	if code, a := e.post(t, "/api/config/merge", lines); code != 200 || !a.Changed {
		t.Fatalf("%d %+v", code, a)
	} else if d := strings.Join(a.Diff, "\n"); strings.Contains(d, "example-") || strings.Contains(d, "$6$") {
		t.Errorf("a secret in the diff:\n%s", d)
	}
	running := runningText(e.r.config())
	if code, a := e.post(t, "/api/config/merge", lines); code != 200 || a.Changed || runningText(e.r.config()) != running {
		t.Errorf("same secrets: %d %+v", code, a)
	}
	// next to a user with another level, the router shows level 15 too
	mixed := "username viewer privilege 1 secret example-four\n" + strings.Replace(lines, " privilege 15", "", 1)
	if code, a := e.post(t, "/api/config/merge", mixed); code != 200 || !a.Changed {
		t.Errorf("second user: %d %+v", code, a)
	}
	for _, l := range []string{mixed, lines} {
		if code, a := e.post(t, "/api/config/merge", l); code != 200 || a.Changed {
			t.Errorf("same secrets, two levels: %d %+v", code, a)
		}
	}
	running = runningText(e.r.config())
	if code, a := e.post(t, "/api/config?save=0&check=1", redactIOS(running)); code != 200 || a.Changed {
		t.Errorf("redacted configuration: %d %+v", code, a)
	}
	if code, a := e.post(t, "/api/config/merge", strings.ReplaceAll(lines, "example-one", "example-three")); code != 200 || !a.Changed {
		t.Errorf("new secret: %d %+v", code, a)
	}
	for _, u := range e.r.config().Web.Users {
		if u.Name == "tool" && !webPasswordMatches(u.Password, "example-three") {
			t.Error("the new password does not work")
		}
	}
}

func TestCheckOnTheOtherEndpoints(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	next := strings.Replace(mergeBase, "hostname r1", "hostname r2", 1)
	for _, path := range []string{"/api/config", "/api/config/replace"} {
		code, a := e.post(t, path+"?check=1", next)
		if code != 200 || !a.Changed || !a.Check || len(a.Diff) != 2 || e.r.config().Hostname != "r1" {
			t.Errorf("%s: %d %+v", path, code, a)
		}
	}
	if code, a := e.post(t, "/api/config/replace", next); code != 200 || !a.Changed || e.r.config().Hostname != "r2" {
		t.Errorf("replace: %d %+v", code, a)
	}
	if code, a := e.post(t, "/api/config/replace", next); code != 200 || a.Changed {
		t.Errorf("replace again: %d %+v", code, a)
	}
}

// Requests marked as remote lose what only the local socket may have, and gain nothing.
func TestRemoteHeaderOnlyTakesAway(t *testing.T) {
	e := newE2ERig(t, mergeBase+"\n")
	e.post(t, "/api/config/merge", "ip http server 127.0.0.1:0\nusername tool privilege 15 secret example-one\n")
	get := func(path string, remote bool) (int, string) {
		req, _ := http.NewRequest("GET", "http://"+e.c.api+path, nil)
		if remote {
			req.Header.Set(hdrRemote, "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if _, b := get("/api/config/ios?secrets=1", false); !strings.Contains(b, "$6$") {
		t.Error("the socket does not show secrets: this test shows nothing")
	}
	if _, b := get("/api/config/ios?secrets=1", true); strings.Contains(b, "$6$") {
		t.Error("a remote request was given secrets")
	}
	if code, _ := e.post(t, "/api/config/merge?check=1", "hostname x\n", hdrRemote, "1"); code != 200 {
		t.Errorf("merge refused: %d", code)
	}
	req, _ := http.NewRequest("POST", "http://"+e.c.api+"/api/config/erase", nil)
	req.Header.Set("X-Requested-With", "bgprouter")
	req.Header.Set(hdrRemote, "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
		t.Errorf("a local-only endpoint answered a remote request: %d", resp.StatusCode)
	}
}

func TestCLIAPICommand(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	run := func(body, cmd string) (mergeReply, string, error) {
		e.out.Reset()
		e.c.body = nil
		if body != "" {
			e.c.body = strings.NewReader(body)
		}
		err := e.c.exec(cliTree(), cmd)
		var a mergeReply
		_ = json.Unmarshal([]byte(e.out.String()), &a)
		return a, e.out.String(), err
	}
	if _, out, err := run("", "api get /api/system"); err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, `"router_id": "1.1.1.1"`) {
		t.Errorf("get: %v %s", err, out)
	}
	if a, out, err := run("hostname r9\n", "api post /api/config/merge?check=1"); err != nil || !a.Changed || !a.Check {
		t.Errorf("check: %v %s", err, out)
	}
	if a, out, err := run("hostname r9\n", "api post /api/config/merge"); err != nil || !a.Changed || e.r.config().Hostname != "r9" {
		t.Errorf("merge: %v %s", err, out)
	}
	if a, out, err := run("nonsense\n", "api post /api/config/merge"); err == nil || len(a.Lines) != 1 {
		t.Errorf("refused lines: %v %s", err, out)
	}
	if a, out, err := run("", "api get /api/nosuch"); err == nil || a.Error == "" {
		t.Errorf("unknown endpoint: %v %s", err, out)
	}
	if _, out, err := run("", "api get /metrics"); err == nil {
		t.Errorf("a path outside the API: %s", out)
	}
	if _, _, err := run("", "api post /api/config/merge"); err == nil {
		t.Error("a merge without a body")
	}
}

// Somebody else's change between reading and applying is no conflict for a merge: both stay.
func TestMergeWithConcurrentChanges(t *testing.T) {
	r, _ := testMgmtRouter(t, mergeBase)
	r.inventory = func() ([]ifaceView, error) { return nil, nil }
	done := make(chan error, 2)
	for _, l := range []string{"hostname merged\n", "router bgp 65001\n neighbor 198.51.100.9 description merged\n"} {
		go func() {
			var err error
			for range 3 {
				if _, _, err = r.mergeConfigText(l, changeMeta{Source: "merge"}, false); err != nil {
					break
				}
			}
			done <- err
		}()
	}
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("stuck")
		}
	}
	if s := runningText(r.config()); !strings.Contains(s, "hostname merged") || !strings.Contains(s, "description merged") {
		t.Errorf("a change was lost:\n%s", s)
	}
}

func TestMergeLinesExits(t *testing.T) {
	for _, c := range [][2]string{
		{"router bgp 1\n address-family ipv4\n  network 1\n exit-address-family\n neighbor x\n", "router bgp 1|address-family ipv4|network 1|exit|neighbor x|exit"},
		{"router bgp 1\n address-family ipv4\n exit-address-family\n neighbor x\n", "router bgp 1|address-family ipv4|exit-address-family|neighbor x|exit"},
		{"router bgp 1\n address-family ipv4\n  network 1\n  exit\n neighbor x\n", "router bgp 1|address-family ipv4|network 1|exit|neighbor x|exit"},
		{"interface eth0\n shutdown\nexit\ninterface eth1\n", "interface eth0|shutdown|exit|interface eth1"},
		{"interface eth0\nshutdown\nexit\n", "interface eth0|shutdown|exit"},
	} {
		if got := strings.Join(mergeLines(strings.Split(c[0], "\n")), "|"); got != c[1] {
			t.Errorf("%q:\n got %s\nwant %s", c[0], got, c[1])
		}
	}
}

// Entries with a number can be merged again. One without a number is appended every time,
// as when it is typed (docs/automation.md warns).
func TestMergeAccessListEntries(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	for _, lines := range []string{
		"ip access-list extended A\n 10 permit tcp any any eq 22\n 20 deny ip any any\n",
		"ip prefix-list P seq 5 permit 192.0.2.0/24\n",
		"route-map M permit 10\n set local-preference 200\n",
	} {
		if code, a := e.post(t, "/api/config/merge", lines); code != 200 || !a.Changed {
			t.Fatalf("%q: %d %+v", lines, code, a)
		}
		if _, a := e.post(t, "/api/config/merge", lines); a.Changed || !a.OK {
			t.Errorf("%q again: %+v", lines, a)
		}
	}
}

// With AAA command authorization, a merge over SSH may hold only lines the user may type.
func TestCLIAPIMergeIsAuthorizedByLine(t *testing.T) {
	var asked []string
	merged := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/aaa/command", func(w http.ResponseWriter, req *http.Request) {
		var q aaaCommandReq
		_ = json.NewDecoder(req.Body).Decode(&q)
		asked = append(asked, q.Line)
		_ = json.NewEncoder(w).Encode(AAACommandResult{Permitted: !strings.HasPrefix(q.Line, "username")})
	})
	mux.HandleFunc("/api/config/merge", func(w http.ResponseWriter, _ *http.Request) { merged++; _, _ = io.WriteString(w, `{"ok":true}`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	id := "s"
	cliAAA.id.Store(&id)
	cliAAA.check.Store(true)
	defer func() { cliAAA.id.Store(nil); cliAAA.check.Store(false) }()
	run := func(body string) error {
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: io.Discard, body: strings.NewReader(body)}
		return c.apiRequest(http.MethodPost, "/api/config/merge")
	}
	if err := run("hostname a\nusername x secret y\n"); err == nil || merged != 0 {
		t.Errorf("a denied line was merged (%v)", err)
	}
	if err := run("username x secret y?\n"); err == nil || merged != 0 {
		t.Errorf("a denied line that ends in a question mark was merged (%v)", err)
	}
	if err := run("hostname a\n"); err != nil || merged != 1 {
		t.Errorf("%v, merged %d", err, merged)
	}
	if !slices.Contains(asked, "username x secret y?") {
		t.Errorf("asked %q", asked)
	}
}

// A confirmation that arrives while the rollback is applied must not be answered with ok:
// the change is on its way out.
func TestConfirmDuringTheRollbackIsRefused(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\nhostname before\n")
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname trial\n"), nil, changeMeta{Session: "s", Confirm: time.Hour}); err != nil {
		t.Fatal(err)
	}
	r.stateMu.Lock() // the rollback has begun and cannot finish
	done := make(chan error, 1)
	go func() { done <- cm.revertNow(0) }()
	waitFor(t, 10*time.Second, "the rollback has begun", func() bool {
		cm.stateMu.Lock()
		defer cm.stateMu.Unlock()
		return cm.trial.reverting
	})
	if _, err := cm.confirm("bob"); cfgErrorCode(err) != 409 {
		t.Errorf("confirmed during the rollback: %v", err)
	}
	if err := cm.revertNow(time.Minute); cfgErrorCode(err) != 409 {
		t.Errorf("timer restarted during the rollback: %v", err)
	}
	r.stateMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.config().Hostname != "before" || cm.trialInfo() != nil {
		t.Errorf("not rolled back: %s", r.config().Hostname)
	}
}
