package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestArchiveBackupConfig(t *testing.T) {
	text := "router-id 1.1.1.1\narchive\n path /var/lib/bgprouter/revisions\n path https://bk:pw%2Fx@backup.example.net:8443/cfg/$h-$t.cfg vrf mgmt include-secrets\n write-memory\n time-period 60\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	m := c.ConfigMgmt
	if m.ArchivePath != "/var/lib/bgprouter/revisions" || m.BackupURL != "https://bk@backup.example.net:8443/cfg/$h-$t.cfg" || m.BackupPassword != "pw/x" ||
		m.BackupVRF != "mgmt" || !m.BackupSecrets || !m.WriteMemory || m.TimePeriod != 60 {
		t.Fatalf("%+v", m)
	}
	out := renderIOS(c)
	back, err := parseIOS(out)
	if err != nil || renderIOS(back) != out || *back.ConfigMgmt != *m {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	if h := redactIOS(out); strings.Contains(h, "pw%2Fx") || !strings.Contains(h, "path https://bk:"+redacted+"@backup.example.net") {
		t.Fatalf("not redacted:\n%s", h)
	}
	if js := string(configJSON(redactedConfig(c))); strings.Contains(js, "pw/x") {
		t.Fatalf("JSON shows the password: %s", js)
	}
	// scp without options
	c, err = parseIOS("router-id 1.1.1.1\narchive\n path scp://backup@192.0.2.10/srv/cfg/$h\n write-memory\n")
	if err != nil || c.ConfigMgmt.BackupURL != "scp://backup@192.0.2.10/srv/cfg/$h" {
		t.Fatalf("%v %+v", err, c.ConfigMgmt)
	}
	for _, bad := range []string{
		"archive\n write-memory\n",
		"archive\n time-period 10\n",
		"archive\n path /var/x vrf mgmt\n",
		"archive\n path scp://u:pw@h/x\n",
		"archive\n path https://h/\n",
		"archive\n path https://h/x?q=1\n",
		"archive\n path ftp://h/x\n",
		"archive\n path scp://-oProxyCommand=x@h/x\n",
		"archive\n path scp://h/a;reboot\n",
		"archive\n path https://h/x\n time-period 0\n",
		"archive\n path https://h/x\n time-period 600000\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestBackupFileName(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 2, 3, 0, time.UTC)
	for in, want := range map[string]string{
		"/cfg/$h-$t.cfg": "/cfg/r1-20261219-100203.cfg",
		"/cfg/router":    "/cfg/router-20261219-100203",
		"/$h":            "/r1",
	} {
		if got := backupFileName(in, "r1", now); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestBackupSSHArgs(t *testing.T) {
	u, _ := url.Parse("scp://backup@[2001:db8::10]:2222/srv/cfg/x")
	name, args, _ := sshArgs(u, "mgmt", "/tmp/f", "/srv/cfg/r1")
	got := name + " " + strings.Join(args, " ")
	want := "ip vrf exec mgmt scp -q -B -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -P 2222 -- /tmp/f backup@[2001:db8::10]:/srv/cfg/r1"
	if got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
	u, _ = url.Parse("sftp://h/srv/x")
	name, args, stdin := sshArgs(u, "", "/tmp/f", "/srv/r1")
	if name != "sftp" || args[len(args)-1] != "h" || args[len(args)-2] != "--" || stdin != "put \"/tmp/f\" \"/srv/r1\"\n" {
		t.Fatal(name, args, stdin)
	}
}

// An HTTP PUT server receives the redacted configuration with basic authentication;
// the periodic trigger skips an unchanged configuration; write-memory only when set.
func TestBackupUploadHTTP(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		u, p, _ := req.BasicAuth()
		b, _ := io.ReadAll(req.Body)
		if req.Method != http.MethodPut || u != "bk" || p != "s3cret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		got = append(got, req.URL.Path+"\n"+string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	cfgText := "hostname r9\nrouter-id 1.1.1.1\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password bgpsecret\n"
	cfg, err := parseIOS(cfgText)
	if err != nil {
		t.Fatal(err)
	}
	b := newBackupper(func() (string, string) { return cfg.Hostname, runningText(cfg) })
	m := &CfgMgmtConfig{BackupURL: strings.Replace(srv.URL, "http://", "http://bk@", 1) + "/cfg/$h.cfg", BackupPassword: "s3cret"}
	b.configure(m)
	file, err := b.run("manual", true)
	if err != nil || file != "/cfg/r9.cfg" {
		t.Fatal(file, err)
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "/cfg/r9.cfg\n") || strings.Contains(got[0], "bgpsecret") || !strings.Contains(got[0], "password "+redacted) {
		t.Fatalf("%q", got)
	}
	// periodic: unchanged, nothing sent
	if f, err := b.run("time-period", false); err != nil || f != "" || len(got) != 1 {
		t.Fatal(f, err, len(got))
	}
	// write-memory not configured: nothing sent
	if f, _ := b.run("write-memory", true); f != "" || len(got) != 1 {
		t.Fatal("write-memory uploaded without being configured")
	}
	// with secrets, and write-memory
	m2 := *m
	m2.BackupSecrets, m2.WriteMemory = true, true
	b.configure(&m2)
	if _, err := b.run("write-memory", true); err != nil || len(got) != 2 || !strings.Contains(got[1], "password bgpsecret") {
		t.Fatalf("%v %q", err, got)
	}
	st := b.status()
	if st.OK != 2 || st.Failed != 0 || st.LastTrigger != "write-memory" || st.LastOK.IsZero() {
		t.Fatalf("%+v", st)
	}
	// a wrong password fails and is reported
	m3 := m2
	m3.BackupPassword = "wrong"
	b.configure(&m3)
	if _, err := b.run("manual", true); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatal(err)
	}
	if st := b.status(); st.Failed != 1 || !strings.Contains(st.LastError, "403") || strings.Contains(st.LastError, "wrong") {
		t.Fatalf("%+v", st)
	}
	// removing the path stops everything
	b.configure(nil)
	if b.status() != nil {
		t.Fatal("status after removal")
	}
	if _, err := b.run("manual", true); err == nil {
		t.Fatal("uploaded without a path")
	}
}

// The periodic timer uploads once per change and stops when removed.
func TestBackupPeriodic(t *testing.T) {
	var mu sync.Mutex
	n := 0
	text := "router-id 1.1.1.1\n"
	b := newBackupper(func() (string, string) { mu.Lock(); defer mu.Unlock(); return "r", text })
	b.upload = func(context.Context, CfgMgmtConfig, string, []byte) error { mu.Lock(); n++; mu.Unlock(); return nil }
	b.configure(&CfgMgmtConfig{BackupURL: "https://h/x", TimePeriod: 1})
	if s := b.status(); s.NextPeriod.IsZero() || b.stop == nil {
		t.Fatalf("%+v", s)
	}
	b.run("time-period", false)
	b.run("time-period", false)
	mu.Lock()
	text = "router-id 2.2.2.2\n"
	mu.Unlock()
	b.run("time-period", false)
	if n != 2 {
		t.Fatalf("%d uploads, want 2", n)
	}
	b.configure(&CfgMgmtConfig{BackupURL: "https://h/x"})
	if b.stop != nil || !b.status().NextPeriod.IsZero() {
		t.Fatal("timer still running")
	}
}

func TestShowArchiveBackup(t *testing.T) {
	var buf bytes.Buffer
	c := &cliCtx{out: &buf}
	c.showBackup(&BackupStatus{URL: "scp://b@h/x", VRF: "mgmt", WriteMemory: true, OK: 3, Failed: 1,
		LastTry: time.Now(), LastTrigger: "write-memory", LastFile: "/x-1", LastError: "scp: exit status 1"})
	out := buf.String()
	for _, w := range []string{"Remote backup: scp://b@h/x (vrf mgmt), secrets hidden", "Copies at: write memory, archive config", "Uploads: 3, failures: 1", "FAILED: scp: exit status 1"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	if cfgSourceName("archive:12") != "12" {
		t.Error("archive:N")
	}
}
