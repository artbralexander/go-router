package main

// Remote configuration backups (docs/config-management.md#remote-backups):
//
//	archive
//	 path https://backup.example.net/cfg/$h-$t.cfg [vrf mgmt] [include-secrets]
//	 path scp://backup@192.0.2.10/srv/cfg/$h [vrf mgmt]
//	 write-memory
//	 time-period 1440
//
// "path" with a URL names where copies go; "path" with a directory stays the local
// revision store. A copy is uploaded at "write memory" (write-memory), every time-period
// minutes when the running configuration changed since the last copy, and on "archive
// config". HTTP and HTTPS use PUT from the standard library (basic authentication from
// the URL, server certificates checked against the system roots); scp and sftp run the
// system's OpenSSH client in batch mode with root's keys, so no password is ever
// handed to it, and no SSH is implemented here. Copies are redacted unless
// include-secrets is given: a backup server is a weaker place for secrets than the
// router's own disk, where the revisions keep them in 0600 files.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
	"time"
)

// maxBackupPeriod is IOS's time-period limit in minutes (one year).
const maxBackupPeriod = 525600

var backupSchemes = map[string]bool{"http": true, "https": true, "scp": true, "sftp": true}

// backupHTTPTimeout bounds one upload.
var backupHTTPTimeout = 30 * time.Second

// isBackupURL reports whether an archive path is a URL rather than a directory.
func isBackupURL(s string) bool {
	i := strings.Index(s, "://")
	return i > 0 && backupSchemes[strings.ToLower(s[:i])]
}

// validateBackup checks the remote backup settings.
func (m *CfgMgmtConfig) validateBackup() error {
	if m.BackupURL == "" {
		switch {
		case m.WriteMemory:
			return errors.New("archive write-memory: needs a remote path (path scp://, sftp://, http:// or https://)")
		case m.TimePeriod != 0:
			return errors.New("archive time-period: needs a remote path (path scp://, sftp://, http:// or https://)")
		case m.BackupPassword != "", m.BackupVRF != "", m.BackupSecrets:
			return errors.New("archive: remote backup options without a remote path")
		}
		return nil
	}
	u, err := url.Parse(m.BackupURL)
	if err != nil || !backupSchemes[u.Scheme] || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("archive path %q: must be scp://, sftp://, http:// or https:// with a host", m.BackupURL)
	}
	if strings.ContainsAny(m.BackupURL, " \t\r\n\"'`;|&<>\\") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("archive path %q: no spaces, quotes, shell characters, query or fragment", m.BackupURL)
	}
	if _, set := u.User.Password(); set {
		return fmt.Errorf("archive path %q: the password is a separate field (backup_password)", m.BackupURL)
	}
	if u.Path == "" || u.Path == "/" || strings.HasSuffix(u.Path, "/") {
		return fmt.Errorf("archive path %q: must name a file (use $h for the host name, $t for the time)", m.BackupURL)
	}
	if strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") {
		return fmt.Errorf("archive path %q: no .. in the path", m.BackupURL)
	}
	if (u.Scheme == "scp" || u.Scheme == "sftp") && m.BackupPassword != "" {
		return fmt.Errorf("archive path %q: scp and sftp use the router's SSH keys, not a password", m.BackupURL)
	}
	if (u.Scheme == "scp" || u.Scheme == "sftp") && strings.HasPrefix(u.User.Username(), "-") {
		return fmt.Errorf("archive path %q: bad user name", m.BackupURL)
	}
	if strings.HasPrefix(u.Hostname(), "-") {
		return fmt.Errorf("archive path %q: bad host name", m.BackupURL)
	}
	if m.TimePeriod < 0 || m.TimePeriod > maxBackupPeriod {
		return fmt.Errorf("archive time-period %d: must be 1 to %d minutes", m.TimePeriod, maxBackupPeriod)
	}
	if m.BackupVRF != "" && validName(m.BackupVRF) != nil {
		return fmt.Errorf("archive path vrf %q: bad VRF name", m.BackupVRF)
	}
	return nil
}

// backupFileName fills in $h (host name) and $t (time) in the last path element; a
// name without either gets "-$t" appended, so that copies do not overwrite each other.
func backupFileName(p, host string, now time.Time) string {
	dir, name := path.Split(p)
	if !strings.Contains(name, "$h") && !strings.Contains(name, "$t") {
		name += "-$t"
	}
	if host == "" {
		host = "router"
	}
	r := strings.NewReplacer("$h", host, "$t", now.UTC().Format("20060102-150405"))
	return dir + r.Replace(name)
}

// BackupStatus is the state of the remote backups, for "show archive".
type BackupStatus struct {
	URL         string    `json:"url"` // without the password
	VRF         string    `json:"vrf,omitempty"`
	Secrets     bool      `json:"include_secrets,omitempty"`
	WriteMemory bool      `json:"write_memory,omitempty"`
	Period      int       `json:"time_period_minutes,omitempty"`
	LastTry     time.Time `json:"last_attempt,omitzero"`
	LastOK      time.Time `json:"last_success,omitzero"`
	LastFile    string    `json:"last_file,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastTrigger string    `json:"last_trigger,omitempty"`
	OK          uint64    `json:"uploads"`
	Failed      uint64    `json:"failures"`
	NextPeriod  time.Time `json:"next_periodic,omitzero"`
}

// backupper uploads configuration copies. It belongs to a cfgManager, so it outlives
// a Router.
type backupper struct {
	mu      sync.Mutex
	cfg     CfgMgmtConfig // the backup fields of the configuration
	st      BackupStatus
	lastSum string // hash of the last text uploaded
	stop    chan struct{}
	busy    sync.Mutex // one upload at a time
	text    func() (host, text string)

	upload func(ctx context.Context, m CfgMgmtConfig, file string, body []byte) error // replaced in tests
}

func newBackupper(text func() (string, string)) *backupper {
	return &backupper{text: text, upload: uploadBackup}
}

// configure follows the settings: the periodic timer starts, changes or stops.
func (b *backupper) configure(m *CfgMgmtConfig) {
	var want CfgMgmtConfig
	if m != nil && m.BackupURL != "" {
		want = CfgMgmtConfig{BackupURL: m.BackupURL, BackupPassword: m.BackupPassword, BackupVRF: m.BackupVRF,
			BackupSecrets: m.BackupSecrets, WriteMemory: m.WriteMemory, TimePeriod: m.TimePeriod}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if want == b.cfg {
		return
	}
	periodChanged := want.TimePeriod != b.cfg.TimePeriod || want.BackupURL != b.cfg.BackupURL
	if want.BackupURL != b.cfg.BackupURL {
		b.lastSum = "" // a new destination gets a copy at its first period
		b.st = BackupStatus{}
	}
	b.cfg = want
	b.st.URL, b.st.VRF, b.st.Secrets, b.st.WriteMemory, b.st.Period = want.BackupURL, want.BackupVRF, want.BackupSecrets, want.WriteMemory, want.TimePeriod
	if !periodChanged {
		return
	}
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
		b.st.NextPeriod = time.Time{}
	}
	if want.BackupURL == "" || want.TimePeriod == 0 {
		return
	}
	stop := make(chan struct{})
	b.stop = stop
	period := time.Duration(want.TimePeriod) * time.Minute
	b.st.NextPeriod = time.Now().Add(period)
	go func() {
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				b.mu.Lock()
				b.st.NextPeriod = time.Now().Add(period)
				b.mu.Unlock()
				b.run("time-period", false)
			}
		}
	}()
}

// trigger uploads a copy for a reason: "write-memory" when that is configured,
// "time-period" only when the configuration changed since the last copy, "manual"
// always. It returns the file name, or an error.
func (b *backupper) run(trigger string, always bool) (string, error) {
	b.mu.Lock()
	m := b.cfg
	b.mu.Unlock()
	if m.BackupURL == "" {
		return "", errors.New("no remote archive path is configured (archive / path URL)")
	}
	if trigger == "write-memory" && !m.WriteMemory {
		return "", nil
	}
	b.busy.Lock()
	defer b.busy.Unlock()
	host, text := b.text()
	if text == "" {
		return "", errors.New("no running configuration")
	}
	sum := configHash(text)
	b.mu.Lock()
	unchanged := sum == b.lastSum
	b.mu.Unlock()
	if !always && trigger == "time-period" && unchanged {
		return "", nil
	}
	if !m.BackupSecrets {
		text = redactIOS(text)
	}
	u, _ := url.Parse(m.BackupURL)
	now := time.Now()
	file := backupFileName(u.Path, host, now)
	ctx, cancel := context.WithTimeout(context.Background(), backupHTTPTimeout+30*time.Second)
	defer cancel()
	err := b.upload(ctx, m, file, []byte(text))
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg.BackupURL != m.BackupURL {
		return file, err // reconfigured meanwhile: the result is the old destination's
	}
	b.st.LastTry, b.st.LastTrigger, b.st.LastFile = now, trigger, file
	if err != nil {
		b.st.Failed++
		b.st.LastError = err.Error()
		slog.Warn("configuration backup failed", "url", m.BackupURL, "file", file, "trigger", trigger, "err", err)
		return file, err
	}
	b.st.OK++
	b.st.LastOK, b.st.LastError = now, ""
	b.lastSum = sum
	slog.Info("configuration backed up", "url", m.BackupURL, "file", file, "trigger", trigger)
	return file, nil
}

func (b *backupper) status() *BackupStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg.BackupURL == "" {
		return nil
	}
	s := b.st
	return &s
}

// uploadBackup sends one copy.
func uploadBackup(ctx context.Context, m CfgMgmtConfig, file string, body []byte) error {
	u, err := url.Parse(m.BackupURL)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "http", "https":
		return uploadHTTP(ctx, u, m.BackupPassword, m.BackupVRF, file, body)
	default:
		return uploadSSH(ctx, u, m.BackupVRF, file, body)
	}
}

func uploadHTTP(ctx context.Context, u *url.URL, password, vrf, file string, body []byte) error {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if vrf != "" {
		d.Control = bindToDevice(vrf)
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: nil}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: backupHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	dst := *u
	dst.User, dst.Path = nil, file
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, dst.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if u.User != nil {
		req.SetBasicAuth(u.User.Username(), password)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: HTTP %s", dst.Redacted(), resp.Status)
	}
	return nil
}

// sshArgs is the command line of an scp or sftp upload of local to file. The options
// make the client fail rather than prompt: BatchMode (keys only), host keys learned on
// first use and checked afterwards (accept-new), a connect timeout.
func sshArgs(u *url.URL, vrf, local, file string) (name string, args []string, stdin string) {
	opts := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"}
	if p := u.Port(); p != "" {
		opts = append(opts, "-P", p)
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	target := host
	if n := u.User.Username(); n != "" {
		target = n + "@" + host
	}
	if u.Scheme == "scp" {
		name, args = "scp", append(append([]string{"-q", "-B"}, opts...), "--", local, target+":"+file)
	} else {
		name, args = "sftp", append(append([]string{"-q", "-b", "-"}, opts...), "--", target)
		stdin = fmt.Sprintf("put %q %q\n", local, file)
	}
	if vrf != "" {
		return "ip", append([]string{"vrf", "exec", vrf, name}, args...), stdin
	}
	return name, args, stdin
}

func uploadSSH(ctx context.Context, u *url.URL, vrf, file string, body []byte) error {
	if _, err := exec.LookPath(u.Scheme); err != nil {
		return fmt.Errorf("%s: the OpenSSH client is not installed", u.Scheme)
	}
	f, err := os.CreateTemp("", "bgprouter-backup-*.cfg")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	name, args, stdin := sshArgs(u, vrf, f.Name(), file)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%s: %v: %s", u.Scheme, err, msg)
	}
	return nil
}
