package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Configuration management: every change to the running configuration goes through
// changeConfig, which
//
//   - refuses a change from anyone but the holder of the exclusive configuration lock,
//     and from anyone but its owner while a confirmed commit is on trial;
//   - refuses a change made against a running configuration that has changed since
//     the client read it (the client sends the hash it read);
//   - applies it through the reconciler (or a restart, for the few settings that need
//     one), saves it if asked, and records it as a revision in the archive;
//   - for "commit confirmed", arms a timer in the daemon that goes back to the
//     configuration from before the trial unless "configure confirm" comes first.
//
// The timer belongs to the daemon, not to the CLI session that armed it, so a session
// that drops (because the change cut it off) does not stop it. A trial is never saved,
// and a marker file next to the configuration records it: if the router restarts
// during the trial, it starts the saved configuration, which is the one from before.
// ============================================================================

// CfgMgmtConfig is the configuration management settings ("archive" and "configuration
// mode exclusive").
type CfgMgmtConfig struct {
	// ArchivePath is the directory of the revisions (default: "archive" next to the
	// configuration file).
	ArchivePath string `json:"archive_path,omitempty"`
	// ArchiveMaximum is how many revisions are kept (default 100).
	ArchiveMaximum int `json:"archive_maximum,omitempty"`
	// Exclusive makes every "configure terminal" session take the configuration lock.
	Exclusive bool `json:"exclusive,omitempty"`
	// Remote backups (cfgmgmt_backup.go): "path URL [vrf V] [include-secrets]",
	// "write-memory", "time-period MINUTES". The URL carries no password; an HTTP
	// password is BackupPassword (a secret).
	BackupURL      string `json:"backup_url,omitempty"`
	BackupPassword string `json:"backup_password,omitempty"`
	BackupVRF      string `json:"backup_vrf,omitempty"`
	BackupSecrets  bool   `json:"backup_include_secrets,omitempty"`
	WriteMemory    bool   `json:"write_memory,omitempty"`
	TimePeriod     int    `json:"time_period,omitempty"`
}

func (m *CfgMgmtConfig) validate() error {
	if m == nil {
		return nil
	}
	if m.ArchivePath != "" && (!strings.HasPrefix(m.ArchivePath, "/") || strings.ContainsAny(m.ArchivePath, " \t\r\n\"") || path.Clean(m.ArchivePath) != m.ArchivePath || m.ArchivePath == "/") {
		return fmt.Errorf("archive path %q: must be an absolute, clean directory path", m.ArchivePath)
	}
	if m.ArchiveMaximum < 0 || m.ArchiveMaximum > maxArchiveMaximum {
		return fmt.Errorf("archive maximum %d: must be 1 to %d", m.ArchiveMaximum, maxArchiveMaximum)
	}
	return m.validateBackup()
}

// cfgTrial is a confirmed commit waiting for "configure confirm".
type cfgTrial struct {
	Checkpoint int       `json:"checkpoint"` // the revision restored if it is not confirmed
	Revision   int       `json:"revision"`   // the newest revision of the trial
	Started    time.Time `json:"started"`
	Deadline   time.Time `json:"deadline"`
	Session    string    `json:"session,omitempty"`
	User       string    `json:"user,omitempty"`
	prev       *Config
	timer      *time.Timer
	reverting  bool // the rollback has begun: too late to confirm
}

// cfgSessionInfo is a configuration session (a CLI in "configure terminal").
type cfgSessionInfo struct {
	ID      string    `json:"id"`
	User    string    `json:"user,omitempty"`
	Since   time.Time `json:"since"`
	Locked  bool      `json:"locked"`
	cleared chan string
}

// bootReport is what happened to the configuration when the daemon started.
type bootReport struct {
	// StartupError: the startup configuration did not load; Recovered names what ran
	// instead.
	StartupError string `json:"startup_error,omitempty"`
	Recovered    string `json:"recovered_from,omitempty"`
	// Unconfirmed: a confirmed commit was on trial when the router stopped; it started
	// the saved configuration instead.
	Unconfirmed string `json:"unconfirmed,omitempty"`
}

type cfgManager struct {
	memArchive bool // keep revisions in memory although there is a file (tests)
	path       string
	// mu makes a change one step: the checks, the apply and the record.
	mu   sync.Mutex
	arch *archive
	// archErr is the last archive write error, logged once rather than on every
	// change (a read-only configuration directory fails every write the same way)
	archErr string

	stateMu  sync.Mutex // trial, sessions, lock, boot
	trial    *cfgTrial
	sessions map[string]*cfgSessionInfo
	lock     string // the session holding the exclusive lock
	saveLock string // the NETCONF session that locked the startup configuration (netconf.go)
	boot     bootReport

	router atomic.Pointer[Router]
	backup *backupper // remote copies (cfgmgmt_backup.go)
	// what HA configuration synchronisation remembers (cfgsync_store.go)
	syncOnce sync.Once
	syncSt   *csStore
}

var cfgManagers sync.Map // configuration file -> *cfgManager

// cfgMgr returns the manager of a configuration file. It outlives a Router, which an
// in-process restart replaces, so that a trial and the locks survive one.
func cfgMgr(path string) *cfgManager {
	if m, ok := cfgManagers.Load(path); ok {
		return m.(*cfgManager)
	}
	cm := &cfgManager{path: path, sessions: map[string]*cfgSessionInfo{}}
	cm.arch = newArchive(cm.defaultArchiveDir(), defaultArchiveMaximum)
	cm.arch.keep = cm.protected
	cm.backup = newBackupper(func() (string, string) {
		r := cm.router.Load()
		if r == nil {
			return "", ""
		}
		c := r.config()
		return c.Hostname, runningText(c)
	})
	m, _ := cfgManagers.LoadOrStore(path, cm)
	return m.(*cfgManager)
}

func (cm *cfgManager) defaultArchiveDir() string {
	if cm.path == "" || cm.memArchive {
		return ""
	}
	return filepath.Join(filepath.Dir(cm.path), "archive")
}

// configure follows the archive settings of a configuration.
func (cm *cfgManager) configure(c *Config) {
	dir, max := cm.defaultArchiveDir(), defaultArchiveMaximum
	if m := c.ConfigMgmt; m != nil {
		if m.ArchivePath != "" && cm.path != "" {
			dir = m.ArchivePath
		}
		if m.ArchiveMaximum > 0 {
			max = m.ArchiveMaximum
		}
	}
	cm.arch.mu.Lock()
	if dir != cm.arch.dir {
		slog.Info("configuration archive moved", "from", cm.arch.dir, "to", dir)
		cm.arch.setDir(dir)
	}
	cm.arch.mu.Unlock()
	cm.arch.setMax(max)
	cm.backup.configure(c.ConfigMgmt)
}

func (cm *cfgManager) protected() []int {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.trial != nil {
		return []int{cm.trial.Checkpoint}
	}
	return nil
}

func (cm *cfgManager) trialMarker() string {
	if cm.path == "" {
		return ""
	}
	return cm.path + ".confirm-pending"
}

// changeMeta says who makes a change and how.
type changeMeta struct {
	Source  string
	User    string
	Session string
	Comment string
	// Base is the hash of the running configuration the change was made against; a
	// different running configuration refuses it. "" skips the check.
	Base string
	// Confirm > 0 makes it a confirmed commit: it is rolled back after that long
	// unless confirmed.
	Confirm time.Duration
	Save    bool
	// Internal changes are the router's own (a rollback when a trial runs out): no lock
	// or trial stops them.
	Internal bool
	// LockedBy is the session whose lock does not stop the change although it is made
	// under another name (a NETCONF commit with "persist").
	LockedBy string
	// Allow refuses a change that a restricted session may not make (roleAllow).
	Allow func(before, after string) error
}

// changeOutcome is what a change did.
type changeOutcome struct {
	Changes   []unitChange `json:"changes"`
	Reloading bool         `json:"reloading"`
	Reason    string       `json:"reason,omitempty"`
	Revision  int          `json:"revision,omitempty"`
	Hash      string       `json:"hash"`
	Trial     *cfgTrial    `json:"trial,omitempty"`
}

// cfgError carries an HTTP status: 409 for a conflict, 423 for a lock.
type cfgError struct {
	code     int
	msg      string
	conflict bool
}

func (e *cfgError) Error() string { return e.msg }

func cfgErrorCode(err error) int {
	var ce *cfgError
	if errors.As(err, &ce) {
		return ce.code
	}
	return http.StatusBadRequest
}

// changeConfig makes cfg the running configuration. body is what to save when m.Save
// is set (the posted text, so that a JSON file stays JSON).
func (r *Router) changeConfig(cfg *Config, body []byte, m changeMeta) (changeOutcome, error) {
	cm := cfgMgr(r.cfgPath)
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.change(r, cfg, body, m)
}

// runningText is the configuration a router runs, as its revisions store it.
func runningText(c *Config) string {
	if c == nil {
		return ""
	}
	return renderIOS(c)
}

func (cm *cfgManager) change(r *Router, cfg *Config, body []byte, m changeMeta) (changeOutcome, error) {
	cm.router.Store(r)
	if err := admitConfig(cfg); err != nil {
		return changeOutcome{}, err
	}
	old := r.config()
	oldText := runningText(old)
	if err := cm.admit(m, oldText); err != nil {
		return changeOutcome{}, err
	}
	if m.Allow != nil {
		if err := m.Allow(oldText, runningText(cfg)); err != nil {
			return changeOutcome{}, err
		}
	}
	// the revision a trial goes back to, and the predecessor of this change in the list
	checkpoint := cm.ensureRecorded(old, oldText)
	newText := runningText(cfg)
	out := changeOutcome{Hash: configHash(newText)}
	if why := needsFullRestart(old, cfg); why != "" {
		if m.Save {
			if err := cm.save(body); err != nil {
				return out, err
			}
			setPending(nil)
		} else {
			applyPending(cfg)
		}
		slog.Warn("configuration change needs a full restart", "reason", why, "user", m.User, "source", m.Source)
		out.Reloading, out.Reason = true, why
		go func() {
			time.Sleep(200 * time.Millisecond)
			select {
			case r.reload <- struct{}{}:
			default:
			}
		}()
	} else {
		res, err := r.applyConfig(cfg)
		out.Changes = res.Changes
		if err != nil {
			return out, err
		}
		if m.Save {
			if err := cm.save(body); err != nil {
				_, _ = r.applyConfig(old)
				return out, err
			}
			setPending(nil)
		} else if cm.startupText() == newText {
			setPending(nil) // back to what is saved: a restart loses nothing
		} else {
			setPending(cfg)
		}
	}
	cm.configure(cfg)
	if newText != oldText || m.Save {
		rev := cm.record(newText, m)
		out.Revision = rev.ID
	} else if l, ok := cm.arch.latest(); ok {
		out.Revision = l.ID
	}
	slog.Info("configuration changed", "source", m.Source, "user", m.User, "revision", out.Revision, "saved", m.Save, "comment", m.Comment)
	if newText != oldText {
		netconfRT.changed("running", m) // NETCONF: notifications (netconf_notif.go)
		callHome.note(chPoint{Group: "configuration", Object: "running-config", Severity: sevNotice,
			Text: fmt.Sprintf("The configuration was changed by %s from %s, revision %d", orStr(m.User, "unknown"), orStr(m.Source, "the API"), out.Revision)})
	}
	if m.Save {
		netconfRT.changed("startup", m)
	}
	if m.Confirm > 0 {
		out.Trial = cm.arm(cfgTrialFrom(old, checkpoint, out.Revision, m))
	} else {
		cm.stateMu.Lock()
		if t := cm.trial; t != nil && !m.Internal && t.Session == m.Session {
			t.Revision = out.Revision // a further change in the trial: still goes back to the checkpoint
		}
		cm.stateMu.Unlock()
	}
	cm.noteSync(r) // HA: config sync (cfgsync_unit.go)
	return out, nil
}

// admit applies the lock, the trial and the conflict check.
func (cm *cfgManager) admit(m changeMeta, oldText string) error {
	if m.Save && m.Confirm > 0 {
		return &cfgError{code: 400, msg: "a confirmed commit is not saved: confirm it first, then save it (write memory)"}
	}
	if m.Internal {
		return nil
	}
	latest, haveLatest := cm.arch.latest()
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.lock != "" && cm.lock != m.Session && cm.lock != m.LockedBy {
		s := cm.sessions[cm.lock]
		return &cfgError{code: http.StatusLocked, msg: fmt.Sprintf("the configuration is locked by %s (session %s, since %s); \"clear configuration lock\" releases it",
			orUnknown(s.User), s.ID, s.Since.Format(time.DateTime))}
	}
	if m.Save {
		if err := cm.saveLocked(m); err != nil {
			return err
		}
	}
	if t := cm.trial; t != nil {
		if t.Session != m.Session {
			return &cfgError{code: http.StatusConflict, msg: fmt.Sprintf("a confirmed commit by %s is on trial until %s: \"configure confirm\" keeps it, \"configure revert now\" rolls it back",
				orUnknown(t.User), t.Deadline.Format(time.TimeOnly))}
		}
		if m.Save {
			return &cfgError{code: http.StatusConflict, msg: "a confirmed commit is on trial: confirm it (configure confirm) before saving"}
		}
	}
	if m.Base != "" && m.Base != configHash(oldText) {
		msg := "the running configuration was changed by another session since this one read it"
		if l := latest; haveLatest {
			msg += fmt.Sprintf(" (revision %d, %s by %s at %s)", l.ID, l.Source, orUnknown(l.User), l.Time.Format(time.TimeOnly))
		}
		return &cfgError{code: http.StatusConflict, msg: msg, conflict: true}
	}
	return nil
}

// saveLocked refuses to write the startup configuration while a NETCONF session has locked
// it. Called with stateMu held.
func (cm *cfgManager) saveLocked(m changeMeta) error {
	if cm.saveLock == "" || cm.saveLock == m.Session {
		return nil
	}
	return &cfgError{code: http.StatusLocked, msg: fmt.Sprintf("the startup configuration is locked by session %s (show netconf-yang sessions); \"clear netconf-yang session\" ends it", cm.saveLock)}
}

// lockStartup takes the lock of the startup configuration, or says who has it.
func (cm *cfgManager) lockStartup(session string) (holder string) {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.saveLock != "" && cm.saveLock != session {
		return cm.saveLock
	}
	cm.saveLock = session
	return ""
}

func (cm *cfgManager) unlockStartup(session string) {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.saveLock == session {
		cm.saveLock = ""
	}
}

// renameTrial gives a confirmed commit on trial to another session.
func (cm *cfgManager) renameTrial(from, to string) {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.trial != nil && cm.trial.Session == from {
		cm.trial.Session = to
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ensureRecorded makes sure the archive's newest revision is the given running
// configuration, recording it if not, and returns its ID.
func (cm *cfgManager) ensureRecorded(c *Config, text string) int {
	if c == nil {
		return 0
	}
	if l, ok := cm.arch.latest(); ok && l.Hash == configHash(text) {
		return l.ID
	}
	cm.configure(c)
	return cm.record(text, changeMeta{Source: "running", Comment: "the running configuration before a change"}).ID
}

// record adds a revision. The change it describes has been made, so a failure to write
// it is logged, not returned.
func (cm *cfgManager) record(text string, m changeMeta) revision {
	rev, err := cm.arch.add(revision{User: m.User, Session: m.Session, Source: m.Source, Comment: m.Comment,
		Saved: m.Save && cm.startupText() == text}, text)
	switch {
	case err != nil && err.Error() != cm.archErr:
		slog.Warn("configuration archive: revisions are not being written; changes still apply", "err", err)
		cm.archErr = err.Error()
	case err == nil && cm.archErr != "":
		slog.Info("configuration archive: revisions are written again")
		cm.archErr = ""
	}
	return rev
}

// startupText is the startup configuration as revisions store it, "" if it does not load.
func (cm *cfgManager) startupText() string {
	if cm.path == "" {
		return ""
	}
	c, err := loadConfig(cm.path)
	if err != nil {
		return ""
	}
	return runningText(c)
}

// save writes the startup configuration: the previous file is kept as .bak, and both
// writes are atomic.
func (cm *cfgManager) save(body []byte) error {
	if cm.path == "" {
		return errors.New("the router has no configuration file")
	}
	if old, err := os.ReadFile(cm.path); err == nil {
		if err := atomicWriteFile(cm.path+".bak", old, 0o600); err != nil {
			return err
		}
	}
	return atomicWriteFile(cm.path, append(slices.Clip(body), '\n'), 0o600)
}

// writeMemory saves the running configuration ("write memory").
func (r *Router) writeMemory(m changeMeta) (revision, error) {
	cm := cfgMgr(r.cfgPath)
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.stateMu.Lock()
	t, locked := cm.trial, cm.saveLocked(m)
	cm.stateMu.Unlock()
	if locked != nil {
		return revision{}, locked
	}
	if t != nil {
		return revision{}, &cfgError{code: http.StatusConflict, msg: "a confirmed commit is on trial: confirm it (configure confirm) before saving it"}
	}
	text := runningText(r.config())
	if err := cm.save([]byte(r.runningIOS())); err != nil {
		return revision{}, err
	}
	setPending(nil)
	netconfRT.changed("startup", m) // NETCONF: notifications (netconf_notif.go)
	cm.configure(r.config())
	cm.router.Store(r)
	go cm.backup.run("write-memory", true)
	defer cm.noteSync(r) // HA: config sync (cfgsync_unit.go)
	if l, ok := cm.arch.latest(); ok && l.Hash == configHash(text) {
		if err := cm.arch.markSaved(l.ID); err != nil {
			slog.Warn("configuration archive: cannot mark the saved revision", "err", err)
		}
		l.Saved = true
		return l, nil
	}
	m.Source, m.Save = "write-memory", true
	return cm.record(text, m), nil
}

// ---------------------------------------------------------------- confirmed commits

func cfgTrialFrom(prev *Config, checkpoint, rev int, m changeMeta) *cfgTrial {
	now := time.Now()
	return &cfgTrial{Checkpoint: checkpoint, Revision: rev, Started: now, Deadline: now.Add(m.Confirm),
		Session: m.Session, User: m.User, prev: prev}
}

// arm starts a trial, or, for a further confirmed commit in the same trial, moves its
// deadline: it still goes back to where the trial began.
func (cm *cfgManager) arm(t *cfgTrial) *cfgTrial {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cur := cm.trial; cur != nil {
		cur.timer.Stop()
		cur.Deadline, cur.Revision = t.Deadline, t.Revision
		t = cur
	} else {
		cm.trial = t
	}
	d := time.Until(t.Deadline)
	t.timer = time.AfterFunc(d, func() { cm.expire(t) })
	cm.writeMarker(t)
	slog.Warn("confirmed commit on trial: it is rolled back unless confirmed", "revision", t.Revision,
		"checkpoint", t.Checkpoint, "deadline", t.Deadline.Format(time.DateTime), "user", t.User)
	cp := *t
	return &cp
}

func (cm *cfgManager) writeMarker(t *cfgTrial) {
	p := cm.trialMarker()
	if p == "" {
		return
	}
	b, _ := json.Marshal(t)
	if err := atomicWriteFile(p, b, 0o600); err != nil {
		slog.Error("cannot record the confirmed commit on disk: a restart during the trial will not report it", "err", err)
	}
}

func (cm *cfgManager) clearMarker() {
	if p := cm.trialMarker(); p != "" {
		if err := os.Remove(p); err == nil {
			syncDir(filepath.Dir(p))
		}
	}
}

// expire rolls a trial back when its time is up.
func (cm *cfgManager) expire(t *cfgTrial) {
	cm.stateMu.Lock()
	live := cm.trial == t
	cm.stateMu.Unlock()
	if !live {
		return
	}
	slog.Warn("confirmed commit not confirmed in time: rolling back", "revision", t.Revision, "to", t.Checkpoint)
	if err := cm.revert(t, "not confirmed in time"); err != nil {
		slog.Error("rolling back the unconfirmed commit failed; retrying in 10 s", "err", err)
		cm.stateMu.Lock()
		if cm.trial == t {
			t.timer = time.AfterFunc(10*time.Second, func() { cm.expire(t) })
		}
		cm.stateMu.Unlock()
		return
	}
	netconfRT.trialTimeout(t) // NETCONF: notifications (netconf_notif.go)
}

// revert goes back to a trial's checkpoint.
func (cm *cfgManager) revert(t *cfgTrial, why string) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.stateMu.Lock()
	live := cm.trial == t
	r := cm.router.Load()
	t.reverting = live && r != nil
	cm.stateMu.Unlock()
	if !live {
		return nil
	}
	if r == nil {
		return errors.New("the router is restarting")
	}
	_, err := cm.change(r, t.prev, nil, changeMeta{Source: "revert", Internal: true,
		Comment: fmt.Sprintf("confirmed commit %d rolled back to %d: %s", t.Revision, t.Checkpoint, why)})
	if err != nil {
		cm.stateMu.Lock()
		t.reverting = false
		cm.stateMu.Unlock()
		return err
	}
	cm.stateMu.Lock()
	if cm.trial == t {
		t.timer.Stop()
		cm.trial = nil
	}
	cm.stateMu.Unlock()
	cm.clearMarker()
	slog.Warn("configuration rolled back", "to_revision", t.Checkpoint, "reason", why)
	callHome.note(chPoint{Group: "configuration", Object: "rollback", Severity: sevWarning,
		Text: fmt.Sprintf("The configuration was rolled back to revision %d: %s", t.Checkpoint, chClip(why))})
	return nil
}

// confirm keeps the configuration of a trial.
func (cm *cfgManager) confirm(user string) (*cfgTrial, error) {
	cm.stateMu.Lock()
	t := cm.trial
	if t != nil && t.reverting {
		// the router is reachable again because the old configuration is coming back
		cm.stateMu.Unlock()
		return nil, &cfgError{code: http.StatusConflict, msg: "too late: the change is being rolled back"}
	}
	if t != nil {
		t.timer.Stop()
		cm.trial = nil
	}
	cm.stateMu.Unlock()
	if t == nil {
		return nil, &cfgError{code: http.StatusConflict, msg: "no confirmed commit is waiting for confirmation"}
	}
	cm.clearMarker()
	slog.Info("confirmed commit confirmed", "revision", t.Revision, "by", user)
	if r := cm.router.Load(); r != nil {
		cm.noteSync(r) // HA: config sync copies it now (cfgsync_unit.go)
	}
	return t, nil
}

// revertNow ends a trial at once, or restarts its timer ("configure revert").
func (cm *cfgManager) revertNow(timer time.Duration) error {
	cm.stateMu.Lock()
	t := cm.trial
	cm.stateMu.Unlock()
	if t == nil {
		return &cfgError{code: http.StatusConflict, msg: "no confirmed commit is waiting for confirmation"}
	}
	if timer > 0 {
		cm.stateMu.Lock()
		defer cm.stateMu.Unlock()
		if cm.trial != t {
			return nil
		}
		if t.reverting {
			return &cfgError{code: http.StatusConflict, msg: "too late: the change is being rolled back"}
		}
		t.timer.Stop()
		t.Deadline = time.Now().Add(timer)
		t.timer = time.AfterFunc(timer, func() { cm.expire(t) })
		cm.writeMarker(t)
		return nil
	}
	return cm.revert(t, "configure revert now")
}

func (cm *cfgManager) trialInfo() *cfgTrial {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.trial == nil {
		return nil
	}
	cp := *cm.trial
	return &cp
}

// checkUnconfirmed runs before the daemon loads its configuration: a marker means the
// router stopped during a trial. The trial was never saved, so the saved configuration
// it now loads is the one from before; this only reports it.
func (cm *cfgManager) checkUnconfirmed() {
	p := cm.trialMarker()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var t cfgTrial
	_ = json.Unmarshal(b, &t)
	msg := fmt.Sprintf("confirmed commit %d by %s was not confirmed before the router restarted at %s: the saved configuration is running instead",
		t.Revision, orUnknown(t.User), time.Now().Format(time.DateTime))
	slog.Error("UNCONFIRMED CONFIGURATION ROLLED BACK BY RESTART", "detail", msg)
	cm.stateMu.Lock()
	cm.boot.Unconfirmed = msg
	cm.stateMu.Unlock()
	cm.clearMarker()
}

// ---------------------------------------------------------------- sessions and locks

var errNoSession = errors.New("a configuration session needs an ID")

// openSession registers a configuration session; lock asks for the exclusive lock.
func (cm *cfgManager) openSession(id, user string, lock bool) (*cfgSessionInfo, error) {
	if id == "" {
		return nil, errNoSession
	}
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if lock && cm.lock != "" && cm.lock != id {
		h := cm.sessions[cm.lock]
		return nil, &cfgError{code: http.StatusLocked, msg: fmt.Sprintf("configuration mode is locked by %s (session %s, since %s)",
			orUnknown(h.User), h.ID, h.Since.Format(time.DateTime))}
	}
	// a new registration replaces one the same CLI made before, whose connection the
	// router may not have seen close yet
	s := &cfgSessionInfo{ID: id, User: user, Since: time.Now(), cleared: make(chan string, 1)}
	if old := cm.sessions[id]; old != nil && cm.lock == id {
		s.Locked = true
	}
	cm.sessions[id] = s
	if lock {
		s.Locked, cm.lock = true, id
		slog.Info("configuration locked", "session", id, "user", user)
	}
	return s, nil
}

func (cm *cfgManager) closeSession(s *cfgSessionInfo) {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.sessions[s.ID] != s {
		return // replaced by a newer registration of the same CLI
	}
	if cm.lock == s.ID {
		cm.lock = ""
		slog.Info("configuration lock released", "session", s.ID)
	}
	delete(cm.sessions, s.ID)
}

// clearLock takes the lock from whoever holds it ("clear configuration lock").
func (cm *cfgManager) clearLock(by string) (string, error) {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	if cm.lock == "" {
		return "", &cfgError{code: http.StatusConflict, msg: "the configuration is not locked"}
	}
	s := cm.sessions[cm.lock]
	cm.lock = ""
	if s != nil {
		s.Locked = false
		select {
		case s.cleared <- by:
		default:
		}
	}
	slog.Warn("configuration lock cleared", "holder", s.User, "session", s.ID, "by", by)
	return s.User, nil
}

// lockStatus is "show configuration lock" and "show configuration sessions".
type lockStatus struct {
	Locked   bool             `json:"locked"`
	Holder   *cfgSessionInfo  `json:"holder,omitempty"`
	Sessions []cfgSessionInfo `json:"sessions"`
	Trial    *cfgTrial        `json:"trial,omitempty"`
}

func (cm *cfgManager) lockStatus() lockStatus {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	st := lockStatus{Locked: cm.lock != "", Sessions: []cfgSessionInfo{}}
	for _, s := range cm.sessions {
		st.Sessions = append(st.Sessions, *s)
		if s.ID == cm.lock {
			h := *s
			st.Holder = &h
		}
	}
	slices.SortFunc(st.Sessions, func(a, b cfgSessionInfo) int { return a.Since.Compare(b.Since) })
	if cm.trial != nil {
		t := *cm.trial
		st.Trial = &t
	}
	return st
}

// ---------------------------------------------------------------- startup

// started records the configuration a router came up with, if the archive does not
// end with it already, and lets a trial's timer reach the new router.
func (cm *cfgManager) started(r *Router, source string) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.router.Store(r)
	c := r.config()
	cm.configure(c)
	cm.noteSync(r) // HA: config sync (cfgsync_unit.go)
	text := runningText(c)
	if l, ok := cm.arch.latest(); ok && l.Hash == configHash(text) {
		return
	}
	cm.stateMu.Lock()
	comment := cm.boot.Unconfirmed
	if cm.boot.StartupError != "" {
		comment = "startup configuration failed; running " + cm.boot.Recovered
	}
	cm.stateMu.Unlock()
	cm.record(text, changeMeta{Source: source, Comment: comment, Save: true})
}

func (cm *cfgManager) bootInfo() bootReport {
	cm.stateMu.Lock()
	defer cm.stateMu.Unlock()
	return cm.boot
}

// loadStartup loads the startup configuration. If it does not load, the router starts
// with the last configuration known to work instead of not at all: the newest archived
// revision that was saved, then the previous saved file (.bak), then the newest revision
// that loads. It says so loudly; the broken file is kept as <config>.failed and left in
// place, so nothing is lost and "write memory" replaces it.
func loadStartup(path string) (*Config, error) {
	cfg, err := loadConfig(path)
	if err == nil {
		return cfg, nil
	}
	cm := cfgMgr(path)
	type cand struct {
		what string
		load func() (*Config, error)
	}
	var cands []cand
	revs := cm.arch.list()
	fromRev := func(id int) func() (*Config, error) {
		return func() (*Config, error) {
			_, text, err := cm.arch.get(id)
			if err != nil {
				return nil, err
			}
			return configFromFile([]byte(text))
		}
	}
	for i := len(revs) - 1; i >= 0; i-- {
		if revs[i].Saved {
			cands = append(cands, cand{fmt.Sprintf("archived revision %d (saved %s)", revs[i].ID, revs[i].Time.Format(time.DateTime)), fromRev(revs[i].ID)})
		}
	}
	cands = append(cands, cand{"the previous saved configuration " + path + ".bak", func() (*Config, error) { return loadConfig(path + ".bak") }})
	for i := len(revs) - 1; i >= 0; i-- {
		if !revs[i].Saved {
			cands = append(cands, cand{fmt.Sprintf("archived revision %d (%s)", revs[i].ID, revs[i].Time.Format(time.DateTime)), fromRev(revs[i].ID)})
		}
	}
	for _, c := range cands {
		got, cerr := c.load()
		if cerr != nil {
			continue
		}
		if b, rerr := os.ReadFile(path); rerr == nil {
			_ = atomicWriteFile(path+".failed", b, 0o600)
		}
		slog.Error("STARTUP CONFIGURATION FAILED TO LOAD: running the last known good configuration instead",
			"err", err, "running", c.what, "broken_file_kept_as", path+".failed")
		cm.stateMu.Lock()
		cm.boot.StartupError, cm.boot.Recovered = err.Error(), c.what
		cm.stateMu.Unlock()
		return got, nil
	}
	return nil, err
}
