package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ============================================================================
// CLI commands of configuration management: the archive, rollback, configure replace,
// confirmed commits, locks, copying and erasing the configuration. See
// docs/config-management.md.
// ============================================================================

// cliMgmt is a CLI's configuration management state.
type cliMgmt struct {
	session string // random, one per CLI process
	source  string // how the next configuration post is recorded
	user    string
	base    string // hash of the running configuration the candidate is built on
	// query is added to the next configuration post (comment, confirm, source)
	query url.Values
	// revert asks the first change of a "configure terminal revert timer" session to
	// start a confirmed commit of this length
	revert  time.Duration
	trial   bool         // this CLI started a confirmed commit that is waiting
	waiting bool         // a confirmed commit (anyone's) was waiting at the last read
	lock    bool         // "configure terminal lock"
	cleared atomic.Value // who cleared this session's lock
}

func (c *cliCtx) sessionID() string {
	if c.mgmt.session == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		c.mgmt.session = hex.EncodeToString(b)
		c.mgmt.user = cliUser()
	}
	return c.mgmt.session
}

// cliUser names the person at the CLI, for the commit history. It is what the process
// knows, not an authenticated identity: the API socket's permissions are the access
// control.
func cliUser() string {
	u := os.Getenv("SUDO_USER")
	for _, v := range []string{"USER", "LOGNAME"} {
		if u == "" {
			u = os.Getenv(v)
		}
	}
	if u == "" {
		if cur, err := user.Current(); err == nil {
			u = cur.Username
		}
	}
	if ssh := strings.Fields(os.Getenv("SSH_CLIENT")); len(ssh) > 0 {
		u += "@" + ssh[0]
	}
	return u
}

// identify marks a request with the session and user.
func (c *cliCtx) identify(req *http.Request) {
	req.Header.Set(hdrSession, c.sessionID())
	if c.mgmt.user != "" {
		req.Header.Set(hdrUser, c.mgmt.user)
	}
	if c.mgmt.source != "" && strings.HasPrefix(req.URL.Path, "/api/config") {
		req.Header.Set(hdrSource, c.mgmt.source)
	}
}

// readRunning reads the running configuration and remembers its hash as the base of
// the candidate.
func (c *cliCtx) readRunning() (string, error) {
	cl, base := c.client(cliGetTimeout)
	req, err := http.NewRequest(http.MethodGet, base+"/api/config/ios", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(hdrCandidate, "1") // role_guard.go
	resp, err := cl.Do(req)
	if err != nil {
		return "", apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", errors.New(strings.TrimSpace(string(b)))
	}
	c.mgmt.base = resp.Header.Get(hdrHash)
	c.mgmt.waiting = resp.Header.Get(hdrTrial) != ""
	return string(b), nil
}

// errConflict: the running configuration changed under the candidate.
type errConflict struct{ msg string }

func (e errConflict) Error() string { return e.msg }

// configPath is where a configuration session posts: never saved, with the session's
// source, comment and confirm settings.
func (c *cliCtx) configPath(source string) string {
	c.mgmt.source = source // sent as a header: the query says only what changes the result
	q := url.Values{}
	for k, v := range c.mgmt.query {
		q[k] = v
	}
	if c.mgmt.revert > 0 {
		q.Set("confirm", strconv.Itoa(int(c.mgmt.revert/time.Second)))
	}
	if len(q) == 0 {
		return "/api/config?save=0"
	}
	return "/api/config?save=0&" + q.Encode()
}

// sent records what a configuration post answered.
func (c *cliCtx) sent(answer []byte) {
	var ok struct {
		Hash  string          `json:"hash"`
		Trial json.RawMessage `json:"trial"`
	}
	if jsonUnmarshal(answer, &ok) == nil {
		if ok.Hash != "" {
			c.mgmt.base = ok.Hash
		}
		if len(ok.Trial) > 0 && string(ok.Trial) != "null" {
			c.mgmt.trial = true
			c.mgmt.revert = 0 // the trial runs; later changes join it
		}
	}
}

// openConfigSession registers "configure terminal" with the router for as long as it
// lasts, taking the configuration lock if asked or if the router wants exclusive
// sessions. An older router without sessions is fine, unless a lock was asked for.
func (c *cliCtx) openConfigSession(lock bool) (func(), error) {
	cl, base := c.client(0)
	path := "/api/config/session"
	if lock {
		path += "?lock=1"
	}
	req, err := http.NewRequest(http.MethodPost, base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	c.identify(req)
	ctx, cancel := context.WithCancel(context.Background())
	req = req.WithContext(ctx)
	type answer struct {
		resp *http.Response
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		resp, err := cl.Do(req)
		got <- answer{resp, err}
	}()
	var a answer
	select {
	case a = <-got:
	case <-time.After(sessionWait):
		// something between us and the router holds the answer back: go on without a
		// session, unless a lock was asked for
		if lock {
			cancel()
			return nil, errors.New("the router did not grant the configuration lock")
		}
		return cancel, nil
	}
	resp, err := a.resp, a.err
	if err != nil {
		cancel()
		if lock {
			return nil, apiUnreachable(c.api, err)
		}
		return func() {}, nil
	}
	if resp.StatusCode != 200 {
		defer cancel()
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var e struct{ Error string }
		if jsonUnmarshal(b, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		if lock {
			return nil, errors.New("the router cannot lock its configuration")
		}
		return func() {}, nil
	}
	dec := json.NewDecoder(resp.Body)
	var first struct {
		Locked bool `json:"locked"`
	}
	if dec.Decode(&first) != nil {
		resp.Body.Close()
		cancel()
		return func() {}, nil
	}
	if first.Locked {
		fmt.Fprintln(c.out, "Configuration locked for exclusive access.")
	}
	go func() {
		for {
			var ev struct {
				Cleared string `json:"cleared"`
			}
			if dec.Decode(&ev) != nil {
				return
			}
			if ev.Cleared != "" {
				c.mgmt.cleared.Store(ev.Cleared)
			}
		}
	}()
	return func() { resp.Body.Close(); cancel() }, nil
}

// sessionWait is how long "configure terminal" waits for the router to register it.
var sessionWait = 3 * time.Second

// noteCleared tells the operator once that someone took the lock away.
func (c *cliCtx) noteCleared() {
	if by, _ := c.mgmt.cleared.Swap("").(string); by != "" {
		fmt.Fprintf(c.out, "%% The configuration lock of this session was cleared by %s\n", by)
	}
}

// ---------------------------------------------------------------- commands

func cfgMgmtShowNodes() []*cliNode {
	src := func(help string, children ...*cliNode) *cliNode {
		return param("WORD", help, children...)
	}
	diff := func(c *cliCtx, a []string) error { return c.showArchiveDiff(a) }
	commitID := param("<1-2147483647>", "Revision ID")
	return []*cliNode{
		kw("archive", "Configuration archive",
			kw("config", "Configuration files",
				kw("differences", "Contextual differences between two configurations (default: startup-config and running-config)",
					src("running-config, startup-config, a revision number or a file path",
						src("running-config, startup-config, a revision number or a file path").do(diff)).do(diff)).do(diff)),
			kw("revision", "One archived configuration",
				param("<1-2147483647>", "Revision ID").do(func(c *cliCtx, a []string) error { return c.showRevision(a[0]) })),
		).do(func(c *cliCtx, _ []string) error { return c.showArchive() }),
		kw("configuration", "Configuration management",
			kw("commit", "Commit history",
				kw("list", "The revisions, newest first",
					kw("detail", "With every field").do(func(c *cliCtx, _ []string) error { return c.showCommitList(true) }),
				).do(func(c *cliCtx, _ []string) error { return c.showCommitList(false) }),
				kw("changes", "What a commit changed",
					commitID.do(func(c *cliCtx, a []string) error { return c.showCommitChanges(a[0]) }))),
			kw("rollback", "Rollback preview",
				kw("changes", "What a rollback would change",
					kw("last", "Undo the last N changes", param("<1-1000>", "Number of changes").do(func(c *cliCtx, a []string) error {
						return c.showRollbackChanges("last", a[0])
					})),
					kw("to", "Go back to a revision", param("<1-2147483647>", "Revision ID").do(func(c *cliCtx, a []string) error {
						return c.showRollbackChanges("to", a[0])
					})))),
			kw("lock", "Configuration lock").do(func(c *cliCtx, _ []string) error { return c.showConfigLock() }),
			kw("sessions", "Configuration sessions").do(func(c *cliCtx, _ []string) error { return c.showConfigSessions() }),
		),
	}
}

// configureNodes are the "configure ..." commands besides "configure terminal".
func configureNodes() []*cliNode {
	// the run functions see parameters only, so each option has its own
	replaceOpts := func() *cliNode {
		run := func(list, force, timed bool) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error {
				o := replaceOptions{list: list, force: force}
				if timed {
					o.minutes, _ = strconv.Atoi(a[len(a)-1])
				}
				return c.configureReplace(a[0], o)
			}
		}
		minutes := func(list, force bool) *cliNode {
			return kw("time", "Roll back unless confirmed within this time", param("<1-120>", "Minutes").do(run(list, force, true)))
		}
		force := func(list bool) *cliNode {
			return kw("force", "Do not ask for confirmation", minutes(list, true)).do(run(list, true, false))
		}
		list := kw("list", "Show the lines that change", force(true), minutes(true, false)).do(run(true, false, false))
		return param("WORD", "Configuration to load: startup-config, a file path, or a revision number",
			list, force(false), minutes(false, false)).do(run(false, false, false))
	}
	return []*cliNode{
		kw("replace", "Replace the running configuration with another one", replaceOpts()),
		kw("confirm", "Keep the configuration of a confirmed commit").do(func(c *cliCtx, _ []string) error { return c.configureConfirm() }),
		kw("revert", "Roll back a confirmed commit, or change its timer",
			kw("now", "Roll back at once").do(func(c *cliCtx, _ []string) error { return c.configureRevert(0) }),
			kw("timer", "Restart the rollback timer", param("<1-120>", "Minutes").do(func(c *cliCtx, a []string) error {
				n, _ := strconv.Atoi(a[0])
				return c.configureRevert(time.Duration(n) * time.Minute)
			}))),
	}
}

// configureTerminalNodes are the options of "configure terminal".
func configureTerminalNodes() []*cliNode {
	return []*cliNode{
		kw("lock", "Lock the configuration for this session").do(func(c *cliCtx, _ []string) error {
			c.mgmt.lock = true
			defer func() { c.mgmt.lock = false }()
			return c.configure()
		}),
		kw("revert", "Roll the session's changes back unless confirmed",
			kw("timer", "Time to confirm with \"configure confirm\"", param("<1-120>", "Minutes").do(func(c *cliCtx, a []string) error {
				n, _ := strconv.Atoi(a[0])
				c.mgmt.revert = time.Duration(n) * time.Minute
				defer func() { c.mgmt.revert = 0 }()
				return c.configure()
			}))),
	}
}

func rollbackNode() *cliNode {
	return kw("rollback", "Roll back the configuration",
		kw("configuration", "The running configuration",
			kw("last", "Undo the last N changes", param("<1-1000>", "Number of changes").do(func(c *cliCtx, a []string) error {
				return c.rollback(url.Values{"last": {a[0]}})
			})),
			kw("to", "Go back to a revision", param("<1-2147483647>", "Revision ID").do(func(c *cliCtx, a []string) error {
				return c.rollback(url.Values{"to": {a[0]}})
			}))))
}

func eraseNode() *cliNode {
	return kw("erase", "Erase a file system",
		kw("startup-config", "Erase the startup configuration (back to the factory default at the next restart)").
			do(func(c *cliCtx, _ []string) error { return c.eraseStartup() }))
}

func moreNode() *cliNode {
	return kw("more", "Display the contents of a file",
		kw("system:running-config", "The running configuration with its secrets").do(func(c *cliCtx, _ []string) error {
			text, err := c.getText("/api/config/ios?secrets=1")
			if err != nil {
				return err
			}
			fmt.Fprint(c.out, text)
			return nil
		}))
}

func clearConfigLockNode() *cliNode {
	return kw("configuration", "Configuration", kw("lock", "Release the configuration lock").do(func(c *cliCtx, _ []string) error {
		var res struct {
			Holder string `json:"holder"`
		}
		if err := c.cfgPost("/api/config/lock/clear", nil, &res); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "Configuration lock of %s released.\n", orUnknown(res.Holder))
		return nil
	}))
}

// copyConfigNodes extend "copy": copy running-config FILE, copy startup-config
// running-config|FILE.
func copyRunningFile() *cliNode {
	return param("WORD", "File (absolute path) to write, with the secrets").do(func(c *cliCtx, a []string) error {
		return c.copyConfig("running-config", a[0])
	})
}

func copyStartupNode() *cliNode {
	return kw("startup-config", "Copy from startup configuration",
		kw("running-config", "Merge into the running configuration").do(func(c *cliCtx, _ []string) error {
			return c.copyConfig("startup-config", "running-config")
		}),
		param("WORD", "File (absolute path) to write, with the secrets").do(func(c *cliCtx, a []string) error {
			return c.copyConfig("startup-config", a[0])
		}))
}

// copyAny is "copy SOURCE DEST" for a source that is not a keyword: a configuration
// file into the running or startup configuration, or else a system image into flash:.
func (c *cliCtx) copyAny(a []string) error {
	switch a[1] {
	case "running-config", "startup-config":
		return c.copyConfig(a[0], a[1])
	}
	return c.copyFile(a)
}

// cfgPost posts to the configuration API and decodes the answer.
func (c *cliCtx) cfgPost(path string, body io.Reader, out any) error {
	cl, base := c.client(cliPostTimeout)
	req, err := http.NewRequest(http.MethodPost, base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Requested-With", "bgprouter")
	c.identify(req)
	resp, err := cl.Do(req)
	if err != nil {
		if isTimeout(err) {
			return errNoAnswer{cliPostTimeout}
		}
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct {
			Error    string
			Conflict bool
		}
		if jsonUnmarshal(b, &e) == nil && e.Error != "" {
			if e.Conflict {
				return errConflict{e.Error}
			}
			return errors.New(e.Error)
		}
		return errors.New(strings.TrimSpace(string(b)))
	}
	if out != nil {
		return jsonUnmarshal(b, out)
	}
	return nil
}

type archiveView struct {
	Backup    *BackupStatus `json:"backup"`
	Path      string        `json:"path"`
	Maximum   int           `json:"maximum"`
	Next      int           `json:"next"`
	Revisions []revision    `json:"revisions"`
	Running   string        `json:"running"`
	Trial     *cfgTrial     `json:"trial"`
	Boot      bootReport    `json:"boot"`
}

func (c *cliCtx) archive() (archiveView, error) {
	var v archiveView
	err := c.get("/api/config/archive", &v)
	return v, err
}

func (c *cliCtx) showArchive() error {
	v, err := c.archive()
	if err != nil {
		return err
	}
	where := v.Path
	if where == "" {
		where = "memory (no configuration file)"
	}
	fmt.Fprintf(c.out, "The maximum archive configurations allowed is %d.\n", v.Maximum)
	fmt.Fprintf(c.out, "Archive directory: %s\n", where)
	fmt.Fprintf(c.out, "The next archive revision will be %d\n", v.Next)
	c.revisionTable(v, false, false)
	c.showBackup(v.Backup)
	c.archiveNotes(v)
	return nil
}

// showBackup prints the remote backup state (cfgmgmt_backup.go).
func (c *cliCtx) showBackup(b *BackupStatus) {
	if b == nil {
		return
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Local().Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(c.out, "\nRemote backup: %s", b.URL)
	if b.VRF != "" {
		fmt.Fprintf(c.out, " (vrf %s)", b.VRF)
	}
	if b.Secrets {
		fmt.Fprint(c.out, ", with secrets")
	} else {
		fmt.Fprint(c.out, ", secrets hidden")
	}
	fmt.Fprintln(c.out)
	var when []string
	if b.WriteMemory {
		when = append(when, "write memory")
	}
	if b.Period > 0 {
		when = append(when, fmt.Sprintf("every %d minutes when changed (next %s)", b.Period, at(b.NextPeriod)))
	}
	when = append(when, "archive config")
	fmt.Fprintf(c.out, "  Copies at: %s\n", strings.Join(when, ", "))
	fmt.Fprintf(c.out, "  Uploads: %d, failures: %d, last success: %s\n", b.OK, b.Failed, at(b.LastOK))
	if !b.LastTry.IsZero() {
		fmt.Fprintf(c.out, "  Last attempt: %s (%s) %s", at(b.LastTry), b.LastTrigger, b.LastFile)
		if b.LastError != "" {
			fmt.Fprintf(c.out, ": FAILED: %s", b.LastError)
		}
		fmt.Fprintln(c.out)
	}
}

// archiveExecNode is "archive config": copy the running configuration to the remote
// archive path now.
func archiveExecNode() *cliNode {
	return kw("archive", "Configuration archive",
		kw("config", "Copy the running configuration to the remote archive path now").do(func(c *cliCtx, _ []string) error {
			var res struct {
				File string `json:"file"`
			}
			if err := c.cfgPost("/api/config/archive/backup", nil, &res); err != nil {
				return err
			}
			fmt.Fprintf(c.out, "Configuration copied to %s\n", res.File)
			return nil
		}))
}

func (c *cliCtx) archiveNotes(v archiveView) {
	if t := v.Trial; t != nil {
		fmt.Fprintf(c.out, "\nConfirmed commit %d by %s is on trial: it is rolled back to revision %d at %s (in %s) unless \"configure confirm\".\n",
			t.Revision, orUnknown(t.User), t.Checkpoint, t.Deadline.Local().Format(time.TimeOnly), time.Until(t.Deadline).Round(time.Second))
	}
	if b := v.Boot; b.StartupError != "" {
		fmt.Fprintf(c.out, "\nWARNING: the startup configuration did not load at boot (%s); the router runs %s.\n", b.StartupError, b.Recovered)
	}
	if b := v.Boot; b.Unconfirmed != "" {
		fmt.Fprintf(c.out, "\nWARNING: %s.\n", b.Unconfirmed)
	}
}

// revisionTable lists revisions, oldest first or newest first.
func (c *cliCtx) revisionTable(v archiveView, newestFirst, detail bool) {
	revs := v.Revisions
	if len(revs) == 0 {
		fmt.Fprintln(c.out, "No configuration revisions.")
		return
	}
	w := c.tab()
	if detail {
		fmt.Fprintln(w, "Rev\tTime\tUser\tSession\tSource\tSaved\tBytes\tHash\tComment")
	} else {
		fmt.Fprintln(w, "Rev\tTime\tUser\tSource\tSaved\tComment")
	}
	for i := range revs {
		r := revs[i]
		if newestFirst {
			r = revs[len(revs)-1-i]
		}
		saved := ""
		if r.Saved {
			saved = "yes"
		}
		comment := r.Comment
		if r.Hash == v.Running && (newestFirst && i == 0 || !newestFirst && i == len(revs)-1) {
			comment = strings.TrimSpace("<- running " + comment)
		}
		if detail {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.Time.Local().Format(time.DateTime), orUnknown(r.User), r.Session, r.Source, saved, r.Size, r.Hash, comment)
		} else {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Time.Local().Format(time.DateTime), orUnknown(r.User), r.Source, saved, comment)
		}
	}
	_ = w.Flush()
}

func (c *cliCtx) showCommitList(detail bool) error {
	v, err := c.archive()
	if err != nil {
		return err
	}
	c.revisionTable(v, true, detail)
	c.archiveNotes(v)
	return nil
}

// cfgSourceName turns what the operator typed into a name the API knows.
func cfgSourceName(s string) string {
	switch strings.ToLower(s) {
	case "running-config", "running", "system:running-config":
		return "running"
	case "startup-config", "startup", "nvram:startup-config":
		return "startup"
	}
	if n, ok := strings.CutPrefix(strings.ToLower(s), "archive:"); ok {
		return n // archive:N is revision N
	}
	return s
}

func (c *cliCtx) printDiff(from, to string) error {
	text, err := c.getText("/api/config/diff?" + url.Values{"from": {from}, "to": {to}}.Encode())
	if err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" {
		fmt.Fprintln(c.out, "!No changes were found")
		return nil
	}
	fmt.Fprintf(c.out, "!Contextual Config Diffs:\n%s", text)
	return nil
}

func (c *cliCtx) showArchiveDiff(a []string) error {
	from, to := "startup", "running"
	switch len(a) {
	case 1:
		from = cfgSourceName(a[0])
	case 2:
		from, to = cfgSourceName(a[0]), cfgSourceName(a[1])
	}
	return c.printDiff(from, to)
}

func (c *cliCtx) showRevision(id string) error {
	text, err := c.getText("/api/config/archive/" + id)
	if err != nil {
		return err
	}
	fmt.Fprint(c.out, text)
	return nil
}

// showCommitChanges shows what one revision changed from the one before it.
func (c *cliCtx) showCommitChanges(id string) error {
	v, err := c.archive()
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(id)
	for i, r := range v.Revisions {
		if r.ID != n {
			continue
		}
		if i == 0 {
			return fmt.Errorf("revision %d is the oldest in the archive: nothing to compare it with", n)
		}
		fmt.Fprintf(c.out, "Revision %d (%s by %s at %s), from revision %d:\n", r.ID, r.Source, orUnknown(r.User), r.Time.Local().Format(time.DateTime), v.Revisions[i-1].ID)
		return c.printDiff(strconv.Itoa(v.Revisions[i-1].ID), id)
	}
	return fmt.Errorf("no revision %d in the archive", n)
}

func (c *cliCtx) rollbackTarget(how, n string) (string, error) {
	if how == "to" {
		return n, nil
	}
	v, err := c.archive()
	if err != nil {
		return "", err
	}
	k, _ := strconv.Atoi(n)
	if k < 1 || k >= len(v.Revisions) {
		return "", fmt.Errorf("the archive holds %d earlier revisions", max(len(v.Revisions)-1, 0))
	}
	return strconv.Itoa(v.Revisions[len(v.Revisions)-1-k].ID), nil
}

func (c *cliCtx) showRollbackChanges(how, n string) error {
	target, err := c.rollbackTarget(how, n)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Rolling back to revision %s would change:\n", target)
	return c.printDiff("running", target)
}

type replaceAnswer struct {
	Revision  int      `json:"revision"`
	Reloading bool     `json:"reloading"`
	Diff      []string `json:"diff"`
	Trial     *cfgTrial
}

func (c *cliCtx) rollback(q url.Values) error {
	var res replaceAnswer
	if err := c.cfgPost("/api/config/rollback?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	c.reportReplace(res, true)
	return nil
}

func (c *cliCtx) reportReplace(res replaceAnswer, list bool) {
	if list {
		for _, l := range res.Diff {
			fmt.Fprintln(c.out, l)
		}
	}
	switch {
	case len(res.Diff) == 0:
		fmt.Fprintln(c.out, "The running configuration already is that configuration.")
	case res.Reloading:
		fmt.Fprintf(c.out, "Configuration replaced (revision %d); the router restarts to apply it.\n", res.Revision)
	default:
		fmt.Fprintf(c.out, "Configuration replaced (revision %d).\n", res.Revision)
	}
	if res.Trial != nil {
		fmt.Fprintf(c.out, "It is rolled back at %s unless confirmed with \"configure confirm\".\n", res.Trial.Deadline.Local().Format(time.TimeOnly))
	}
	run, e1 := c.getText("/api/config/ios")
	saved, e2 := c.getText("/api/config/startup")
	if res.Trial != nil || e1 != nil || e2 != nil || configuredText(run) != configuredText(saved) {
		fmt.Fprintln(c.out, `Use "write memory" to keep it across restarts.`)
	}
}

type replaceOptions struct {
	list, force bool
	minutes     int
}

// configureReplace is "configure replace SOURCE [list] [force] [time MINUTES]".
func (c *cliCtx) configureReplace(source string, o replaceOptions) error {
	q := url.Values{"source": {cfgSourceName(source)}}
	if o.minutes > 0 {
		q.Set("confirm", strconv.Itoa(o.minutes*60))
	}
	if !o.force {
		fmt.Fprintln(c.out, "This will apply all necessary additions and deletions to replace the current running configuration with the contents of the specified configuration, which is assumed to be a complete configuration, not a partial one.")
		ans, ok := c.ask("Enter Y if you are sure you want to proceed. ? [no]: ")
		if !ok || !strings.HasPrefix(ans, "y") {
			return errors.New("configure replace cancelled")
		}
	}
	var res replaceAnswer
	if err := c.cfgPost("/api/config/replace?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	c.reportReplace(res, o.list)
	return nil
}

func (c *cliCtx) configureConfirm() error {
	var res struct {
		Revision int `json:"revision"`
	}
	if err := c.cfgPost("/api/config/confirm", nil, &res); err != nil {
		return err
	}
	c.mgmt.trial, c.mgmt.waiting = false, false
	fmt.Fprintf(c.out, "Configuration revision %d confirmed: it is no longer rolled back. Use \"write memory\" to keep it across restarts.\n", res.Revision)
	return nil
}

func (c *cliCtx) configureRevert(timer time.Duration) error {
	q := url.Values{"timer": {strconv.Itoa(int(timer / time.Second))}}
	var res struct {
		Trial *cfgTrial `json:"trial"`
	}
	if err := c.cfgPost("/api/config/revert?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	if timer == 0 {
		c.mgmt.trial = false
		fmt.Fprintln(c.out, "Rollback done: the configuration from before the confirmed commit runs again.")
	} else if res.Trial != nil {
		fmt.Fprintf(c.out, "The configuration is rolled back at %s unless confirmed.\n", res.Trial.Deadline.Local().Format(time.TimeOnly))
	}
	return nil
}

// copyConfig copies between the running and startup configurations and files.
func (c *cliCtx) copyConfig(from, to string) error {
	switch {
	case to == "running-config":
		// merge, as IOS does: the lines are entered as in configure terminal
		var text string
		var err error
		if from == "startup-config" {
			text, err = c.getText("/api/config/startup?secrets=1")
		} else {
			text, err = c.getText("/api/config/file?" + url.Values{"path": {from}}.Encode())
			if err == nil && isJSONConfig([]byte(text)) {
				var cfg *Config
				if cfg, err = configFromFile([]byte(text)); err == nil {
					text = renderIOS(cfg)
				}
			}
		}
		if err != nil {
			return err
		}
		return c.mergeConfig(text)
	case to == "startup-config":
		if err := c.cfgPost("/api/config/startup?"+url.Values{"path": {from}}.Encode(), nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%s copied to the startup configuration; the running configuration is unchanged.\n", from)
		return nil
	}
	src := map[string]string{"running-config": "running", "startup-config": "startup"}[from]
	var res struct {
		Bytes int `json:"bytes"`
	}
	if err := c.cfgPost("/api/config/file?"+url.Values{"path": {to}, "from": {src}}.Encode(), nil, &res); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d bytes copied to %s (with the secrets: keep it safe)\n", res.Bytes, to)
	return nil
}

// mergeConfig enters configuration lines as if they were typed in one paste, so they
// are applied as one change and a refused line is found and reported.
func (c *cliCtx) mergeConfig(text string) error {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	// a merge is entered at the top level, with the nesting of the file
	lines = mergeLines(lines)
	readLine, pending := c.readLine, c.pending
	defer func() { c.readLine, c.pending = readLine, pending }()
	c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	c.pending = func() bool { return len(lines) > 0 }
	query := c.mgmt.query
	c.mgmt.query = url.Values{"comment": {"merged with copy"}}
	defer func() { c.mgmt.query = query }()
	return c.configureAs("merge")
}

// mergeLines turns an indented configuration into the lines an operator would type:
// each block is entered, its lines follow, and "exit" leaves it.
func mergeLines(lines []string) []string {
	var out []string
	var blocks []int // indentation of the blocks entered
	last := -1       // indentation of the previous line, which a deeper one enters
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "!") || t == "end" {
			continue
		}
		ind := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if last >= 0 && ind > last {
			blocks = append(blocks, last)
		}
		left := false // the indentation has left a block
		for len(blocks) > 0 && ind <= blocks[len(blocks)-1] {
			blocks, left = blocks[:len(blocks)-1], true
			out = append(out, "exit")
		}
		// an exit that is written out is not a second one
		if t == "exit" || strings.HasPrefix(t, "exit-") {
			last = ind
			if left {
				continue
			}
			if t == "exit" && len(blocks) > 0 { // written inside the block it ends
				blocks = blocks[:len(blocks)-1]
			}
		}
		out = append(out, t)
		last = ind
		if strings.HasPrefix(t, macroHead) && len(blocks) == 0 { // its lines are text (climacro.go)
			body, n := macroBlock(lines[i+1:], ind)
			out = append(append(out, body...), macroEnd)
			i += n
		}
	}
	for range blocks {
		out = append(out, "exit")
	}
	return out
}

func (c *cliCtx) eraseStartup() error {
	ans, ok := c.ask("Erasing the startup configuration returns the router to its factory default at the next restart. The erased configuration is kept in the archive. Continue? [confirm]")
	fmt.Fprintln(c.out)
	if !ok || ans != "" && !strings.HasPrefix(ans, "y") {
		return errors.New("erase cancelled")
	}
	if err := c.cfgPost("/api/config/erase?confirm=yes", nil, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "[OK]\nErase of the startup configuration: complete. The running configuration is unchanged until the next restart.")
	return nil
}

func (c *cliCtx) showConfigLock() error {
	var st lockStatus
	if err := c.get("/api/config/lock", &st); err != nil {
		return err
	}
	if h := st.Holder; h != nil {
		fmt.Fprintf(c.out, "Parser Configure Lock\n---------------------\nOwner session : %s\nUser          : %s\nSince         : %s\nType          : EXCLUSIVE\nState         : LOCKED\n",
			h.ID, orUnknown(h.User), h.Since.Local().Format(time.DateTime))
	} else {
		fmt.Fprintln(c.out, "The configuration is not locked.")
	}
	if t := st.Trial; t != nil {
		fmt.Fprintf(c.out, "Confirmed commit %d by %s on trial until %s: only its session may change the configuration.\n",
			t.Revision, orUnknown(t.User), t.Deadline.Local().Format(time.TimeOnly))
	}
	return nil
}

func (c *cliCtx) showConfigSessions() error {
	var st lockStatus
	if err := c.get("/api/config/lock", &st); err != nil {
		return err
	}
	if len(st.Sessions) == 0 {
		fmt.Fprintln(c.out, "No configuration sessions.")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Session\tUser\tSince\tLock")
	for _, s := range st.Sessions {
		lock, me := "", ""
		if s.Locked {
			lock = "*"
		}
		if s.ID == c.mgmt.session {
			me = " (this one)"
		}
		fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\n", s.ID, me, orUnknown(s.User), s.Since.Local().Format(time.DateTime), lock)
	}
	return w.Flush()
}
