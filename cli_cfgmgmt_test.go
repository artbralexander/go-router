package main

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// secondCLI is another operator on the same router.
func (e *e2eRig) secondCLI() (*cliCtx, *strings.Builder) {
	out := &strings.Builder{}
	return &cliCtx{api: e.c.api, out: out, host: "r"}, out
}

func runLines(t *testing.T, c *cliCtx, out *strings.Builder, lines ...string) string {
	t.Helper()
	out.Reset()
	c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", os.ErrClosed
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	if err := c.configure(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestCLIArchiveHistoryAndRollback(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\nservice commit-mode\n")
	e.session(t, "hostname r1", "commit comment first change", "end")
	e.session(t, "hostname r2", "interface eth1", "description uplink", "commit", "end")
	if e.r.config().Hostname != "r2" {
		t.Fatal(e.r.config().Hostname)
	}
	got := cliRun(t, e.c, e.out, "show archive")
	wantLines(t, got, "The maximum archive configurations allowed is 100", "running", "first change", "<- running")
	got = cliRun(t, e.c, e.out, "show configuration commit list detail")
	if strings.Index(got, "first change") < strings.Index(got, "<- running") {
		t.Fatalf("not newest first:\n%s", got)
	}
	v, _ := e.c.archive()
	last := v.Revisions[len(v.Revisions)-1]
	if last.Source != "commit" || last.User == "" || last.Session == "" {
		t.Fatalf("%+v", last)
	}
	got = cliRun(t, e.c, e.out, "show configuration commit changes "+strconv.Itoa(last.ID))
	wantLines(t, got, "- hostname r1", "+ hostname r2", "interface eth1", " + description uplink")
	got = cliRun(t, e.c, e.out, "show configuration rollback changes last 1")
	wantLines(t, got, "- hostname r2", "+ hostname r1")
	// the rollback goes through the reconciler: the router keeps running
	got = cliRun(t, e.c, e.out, "rollback configuration last 1")
	wantLines(t, got, "Configuration replaced")
	if c := e.r.config(); c.Hostname != "r1" || strings.Contains(renderIOS(c), "uplink") {
		t.Fatalf("rollback: %s", renderIOS(c))
	}
	cliRun(t, e.c, e.out, "rollback configuration to "+strconv.Itoa(last.ID))
	if e.r.config().Hostname != "r2" {
		t.Fatal("rollback to a revision")
	}
	if got = cliRun(t, e.c, e.out, "rollback configuration to 9999"); !strings.Contains(got, "no configuration revision 9999") {
		t.Fatal(got)
	}
	got = cliRun(t, e.c, e.out, "show archive config differences")
	wantLines(t, got, "Contextual Config Diffs", "- hostname r0", "+ hostname r2")
	got = cliRun(t, e.c, e.out, "show archive revision "+strconv.Itoa(v.Revisions[0].ID))
	wantLines(t, got, "hostname r0")
}

func TestCLICopyReplaceAndErase(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65001\n neighbor 10.0.0.2 password topsecret\n")
	dir := t.TempDir()
	backup := filepath.Join(dir, "backup.cfg")
	// show hides the secret, the backup keeps it
	if got := cliRun(t, e.c, e.out, "show running-config"); strings.Contains(got, "topsecret") || !strings.Contains(got, "password "+redacted) {
		t.Fatalf("show running-config:\n%s", got)
	}
	if got := cliRun(t, e.c, e.out, "more system:running-config"); !strings.Contains(got, "topsecret") {
		t.Fatal(got)
	}
	cliRun(t, e.c, e.out, "copy running-config "+backup)
	if b, _ := os.ReadFile(backup); !strings.Contains(string(b), "password topsecret") {
		t.Fatalf("backup: %s", b)
	}
	// a change through configure terminal keeps the hidden secret
	e.mustApply(t, "hostname r1", "end")
	if !strings.Contains(renderIOS(e.r.config()), "password topsecret") {
		t.Fatal("secret lost by an edit")
	}
	// merge: lines from a file are added to what runs
	snippet := filepath.Join(dir, "snippet.cfg")
	os.WriteFile(snippet, []byte("interface eth1\n description merged\nip route 10.9.0.0 255.255.0.0 10.0.0.2\n"), 0o600)
	got := cliRun(t, e.c, e.out, "copy "+snippet+" running-config")
	c := renderIOS(e.r.config())
	if !strings.Contains(c, "description merged") || !strings.Contains(c, "hostname r1") || !strings.Contains(c, "ip route 10.9.0.0") {
		t.Fatalf("merge:\n%s\n%s", got, c)
	}
	// replace: back to the backup, with a prompt
	e.c.readLine = func(string) (string, error) { return "y", nil }
	got = cliRun(t, e.c, e.out, "configure replace "+backup+" list")
	wantLines(t, got, "Enter Y if you are sure", "- hostname r1", "+ hostname r0", "Configuration replaced")
	if c := renderIOS(e.r.config()); strings.Contains(c, "merged") || !strings.Contains(c, "hostname r0") || !strings.Contains(c, "topsecret") {
		t.Fatalf("replace:\n%s", c)
	}
	e.c.readLine = func(string) (string, error) { return "n", nil }
	if got = cliRun(t, e.c, e.out, "configure replace startup-config"); !strings.Contains(got, "cancelled") {
		t.Fatal(got)
	}
	// a broken file changes nothing
	os.WriteFile(snippet, []byte("router-id nope\n"), 0o600)
	if got = cliRun(t, e.c, e.out, "configure replace "+snippet+" force"); !strings.Contains(got, "%") || e.r.config().Hostname != "r0" {
		t.Fatal(got)
	}
	// copy FILE startup-config saves without applying
	os.WriteFile(snippet, []byte("router-id 1.1.1.1\nhostname fromfile\n"), 0o600)
	cliRun(t, e.c, e.out, "copy "+snippet+" startup-config")
	if s, _ := loadConfig(e.path); s.Hostname != "fromfile" || e.r.config().Hostname != "r0" {
		t.Fatal("copy to startup")
	}
	// erase asks, keeps the old startup in the archive, leaves the running config alone
	e.c.readLine = func(string) (string, error) { return "", nil }
	got = cliRun(t, e.c, e.out, "erase startup-config")
	wantLines(t, got, "Erase of the startup configuration: complete")
	if b, _ := os.ReadFile(e.path); strings.TrimSpace(string(b)) != strings.TrimSpace(factoryConfig) || e.r.config().Hostname != "r0" {
		t.Fatalf("erase: %s", b)
	}
	v, _ := e.c.archive()
	found := false
	for _, r := range v.Revisions {
		if r.Hash == configHash(renderIOS(mustParse(t, "router-id 1.1.1.1\nhostname fromfile\n"))) {
			found = true
		}
	}
	if !found {
		t.Fatal("the erased startup configuration is not in the archive")
	}
}

func TestCLIConcurrentSessions(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\n")
	c2, out2 := e.secondCLI()
	// session 1 starts, session 2 changes the router meanwhile, session 1's next line
	// must not undo it
	lines := []string{"interface eth1", "description one"}
	step := 0
	e.out.Reset()
	e.c.readLine = func(string) (string, error) {
		if step == 1 {
			runLines(t, c2, out2, "hostname changed-by-2", "end")
		}
		if step >= len(lines) {
			return "", os.ErrClosed
		}
		step++
		return lines[step-1], nil
	}
	if err := e.c.configure(); err != nil {
		t.Fatal(err)
	}
	c := renderIOS(e.r.config())
	if !strings.Contains(c, "hostname changed-by-2") || !strings.Contains(c, "description one") {
		t.Fatalf("a concurrent change was lost:\n%s\n%s", c, e.out.String())
	}

	// commit mode: the commit is refused and the candidate moved on top
	e.mustApply(t, "service commit-mode", "end")
	lines = []string{"hostname from-1", "commit", "show configuration", "commit", "end"}
	step = 0
	e.out.Reset()
	e.c.readLine = func(string) (string, error) {
		if step == 1 {
			runLines(t, c2, out2, "interface eth1", "description two", "commit", "end")
		}
		if step >= len(lines) {
			return "", os.ErrClosed
		}
		step++
		return lines[step-1], nil
	}
	if err := e.c.configure(); err != nil {
		t.Fatal(err)
	}
	got := e.out.String()
	wantLines(t, got, "Commit refused", "entered again on top", "+ hostname from-1", "Commit complete")
	c = renderIOS(e.r.config())
	if !strings.Contains(c, "description two") || !strings.Contains(c, "hostname from-1") {
		t.Fatalf("commit after a conflict:\n%s\n%s", c, got)
	}
}

func TestCLILockedConfiguration(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\n")
	c2, out2 := e.secondCLI()
	closeLock, err := c2.openConfigSession(true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out2.String(), "locked for exclusive access") {
		t.Fatal(out2.String())
	}
	got := cliRun(t, e.c, e.out, "show configuration lock")
	wantLines(t, got, "Owner session : "+c2.mgmt.session, "State         : LOCKED")
	// another lock request is refused; a plain session may enter but not change
	if _, err := e.c.openConfigSession(true); err == nil || !strings.Contains(err.Error(), "locked by") {
		t.Fatalf("second lock: %v", err)
	}
	got = e.session(t, "hostname blocked", "end")
	if e.r.config().Hostname != "r0" || !strings.Contains(got, "locked by") {
		t.Fatalf("change through a lock:\n%s", got)
	}
	got = cliRun(t, e.c, e.out, "show configuration sessions")
	wantLines(t, got, c2.mgmt.session, "*")
	got = cliRun(t, e.c, e.out, "clear configuration lock")
	wantLines(t, got, "released")
	waitFor(t, 2*time.Second, "cleared notice", func() bool { s, _ := c2.mgmt.cleared.Load().(string); return s != "" })
	e.mustApply(t, "hostname free", "end")
	if e.r.config().Hostname != "free" {
		t.Fatal("not released")
	}
	closeLock()
	waitFor(t, 2*time.Second, "session closed", func() bool { return len(cfgMgr(e.path).lockStatus().Sessions) == 0 })
	// a session that disappears takes its lock with it
	closeLock, err = c2.openConfigSession(true)
	if err != nil {
		t.Fatal(err)
	}
	closeLock()
	waitFor(t, 2*time.Second, "lock released by disconnect", func() bool { return !cfgMgr(e.path).lockStatus().Locked })
	// configuration mode exclusive: every session locks
	e.mustApply(t, "configuration mode exclusive", "end")
	got = e.session(t, "hostname x", "do show configuration lock", "end")
	wantLines(t, got, "Configuration locked for exclusive access", "State         : LOCKED")
}

func TestCLICommitConfirmed(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\nservice commit-mode\n")
	got := e.session(t, "hostname trial", "commit confirmed 30 comment try it", "end")
	wantLines(t, got, "rolled back in 30s", "rolled back at")
	if e.r.config().Hostname != "trial" {
		t.Fatal("not applied")
	}
	got = cliRun(t, e.c, e.out, "show archive")
	wantLines(t, got, "on trial", "try it")
	// another operator cannot change it or save it meanwhile
	c2, out2 := e.secondCLI()
	got = runLines(t, c2, out2, "hostname other", "commit", "end")
	wantLines(t, got, "on trial")
	if err := c2.writeMemory(); err == nil {
		t.Fatal("saved during a trial")
	}
	got = cliRun(t, c2, out2, "configure confirm")
	wantLines(t, got, "confirmed")
	if cfgMgr(e.path).trialInfo() != nil || e.r.config().Hostname != "trial" {
		t.Fatal("confirm")
	}
	// a plain commit with nothing to commit, from a session that did not start the
	// trial, confirms it too (IOS XR, Junos)
	_ = e.session(t, "hostname trial2", "commit confirmed 30", "end")
	c3, out3 := e.secondCLI()
	got = runLines(t, c3, out3, "commit confirmed ?", "commit", "end")
	wantLines(t, got, "minutes", "Seconds", "revision 3 confirmed") // "?" answers in piped input too
	if cfgMgr(e.path).trialInfo() != nil || e.r.config().Hostname != "trial2" {
		t.Fatal("plain commit did not confirm")
	}
	// immediate mode with a revert timer, then revert now
	e.mustApply(t, "no service commit-mode", "commit", "end")
	e.c.mgmt.revert = time.Minute
	got = e.session(t, "hostname timed", "end")
	e.c.mgmt.revert = 0
	wantLines(t, got, "rolled back at")
	got = cliRun(t, e.c, e.out, "configure revert now")
	wantLines(t, got, "Rollback done")
	if e.r.config().Hostname != "trial2" {
		t.Fatalf("revert now: %s", e.r.config().Hostname)
	}
}

func TestMergeLines(t *testing.T) {
	in := []string{"hostname a", "interface eth1", " description x", " ip address 10.0.0.1/24", "router bgp 1", " address-family ipv4 unicast", "  network 10.0.0.0/8", " neighbor 1.1.1.1 remote-as 2", "!", "ip route 0.0.0.0 0.0.0.0 10.0.0.2", "end"}
	want := "hostname a|interface eth1|description x|ip address 10.0.0.1/24|exit|router bgp 1|address-family ipv4 unicast|network 10.0.0.0/8|exit|neighbor 1.1.1.1 remote-as 2|exit|ip route 0.0.0.0 0.0.0.0 10.0.0.2"
	if got := strings.Join(mergeLines(in), "|"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// Turning on commit mode takes effect in the same session: the scenario's probe
// ("service commit-mode", "commit confirmed ?", "abort") must not meet an error.
func TestCLICommitModeStartsInTheSession(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r0\n")
	got := e.session(t, "service commit-mode", "commit confirmed ?", "hostname later", "abort")
	wantLines(t, got, `Commit mode: changes take effect on "commit".`, "minutes")
	if strings.Contains(got, "% Invalid") || strings.Contains(got, "Unrecognized") {
		t.Fatalf("an error:\n%s", got)
	}
	if c := e.r.config(); c.Hostname != "r0" || !c.CommitMode {
		t.Fatalf("hostname %q, commit mode %v", c.Hostname, c.CommitMode)
	}
	// the same as piped input (bgprouter cli -c ...), where lines are applied together
	e.mustApply(t, "no service commit-mode", "commit", "end")
	lines := []string{"service commit-mode", "commit confirmed ?", "hostname later", "abort"}
	e.out.Reset()
	e.c.pending = func() bool { return len(lines) > 0 }
	e.c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	if err := e.c.configure(); err != nil {
		t.Fatal(err)
	}
	e.c.pending = nil
	got = e.out.String()
	wantLines(t, got, `Commit mode: changes take effect on "commit".`, "minutes")
	if strings.Contains(got, "% Invalid") || strings.Contains(got, "Unrecognized") {
		t.Fatalf("piped, an error:\n%s", got)
	}
	if c := e.r.config(); c.Hostname != "r0" || !c.CommitMode {
		t.Fatalf("piped: hostname %q, commit mode %v", c.Hostname, c.CommitMode)
	}
}
