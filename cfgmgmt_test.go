package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	for _, body := range []string{"first\n", "second, longer\n", ""} {
		if err := atomicWriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != body {
			t.Fatalf("got %q want %q", b, body)
		}
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 1 {
		t.Fatalf("temporary files left behind: %v", es)
	}
	if fi, _ := os.Stat(p); os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// a directory that does not exist fails and leaves nothing
	if err := atomicWriteFile(filepath.Join(dir, "missing", "x"), []byte("x"), 0o600); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
}

func TestArchiveStoresPrunesAndReloads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	a := newArchive(dir, 3)
	for i := 1; i <= 5; i++ {
		rev, err := a.add(revision{Source: "cli", User: "alex", Comment: "change " + strconv.Itoa(i), Saved: i == 2}, "hostname r"+strconv.Itoa(i)+"\n")
		if err != nil || rev.ID != i {
			t.Fatalf("add %d: %+v %v", i, rev, err)
		}
	}
	// the maximum is 3, but the newest saved revision (2) is kept
	var ids []int
	for _, r := range a.list() {
		ids = append(ids, r.ID)
	}
	if len(ids) != 3 || ids[0] != 2 || ids[1] != 4 || ids[2] != 5 {
		t.Fatalf("kept %v, want [2 4 5]", ids)
	}
	if _, _, err := a.get(1); err == nil {
		t.Fatal("pruned revision still readable")
	}
	rev, text, err := a.get(4)
	if err != nil || text != "hostname r4\n" || rev.Comment != "change 4" || rev.User != "alex" {
		t.Fatalf("get 4: %+v %q %v", rev, text, err)
	}
	// a new process reads the same archive and continues the numbering
	b := newArchive(dir, 3)
	if l, _ := b.latest(); l.ID != 5 || b.nextID() != 6 || len(b.list()) != 3 {
		t.Fatalf("reloaded: latest %+v next %d", l, b.nextID())
	}
	// a damaged revision is skipped, not trusted
	p := filepath.Join(dir, revisionFile(4))
	raw, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(raw), "hostname r4", "hostname evil", 1)), 0o600)
	os.WriteFile(filepath.Join(dir, "config-99.cfg"), []byte("not a revision"), 0o600)
	c := newArchive(dir, 3)
	if len(c.list()) != 2 {
		t.Fatalf("damaged files were read: %+v", c.list())
	}
	if _, _, err := b.get(4); err == nil {
		t.Fatal("a revision whose content changed was returned")
	}
	// marking saved survives a reload
	if err := c.markSaved(5); err != nil {
		t.Fatal(err)
	}
	if l, _ := newArchive(dir, 3).latest(); !l.Saved {
		t.Fatal("saved flag lost")
	}
	// a smaller maximum prunes at once, never the newest
	c.setMax(1)
	if l := c.list(); len(l) != 1 || l[0].ID != 5 {
		t.Fatalf("after maximum 1: %+v", l)
	}
}

func TestArchiveInMemory(t *testing.T) {
	a := newArchive("", 2)
	a.add(revision{Source: "boot"}, "a\n")
	a.add(revision{Source: "cli"}, "b\n")
	a.add(revision{Source: "cli"}, "c\n")
	if l := a.list(); len(l) != 2 || l[0].ID != 2 {
		t.Fatalf("%+v", l)
	}
	if _, text, err := a.get(3); err != nil || text != "c\n" {
		t.Fatal(text, err)
	}
}

// secretConfig sets every secret the model has.
const secretConfig = `router-id 10.0.0.1
key chain MS macsec
 key 1000
  key-string 00112233445566778899aabbccddeeff
l2tp-class L2TP
 password l2tppass1
 digest secret l2tpdigest1 hash sha
 digest secret l2tpdigest2
pseudowire-class L2TP
 encapsulation l2tpv3
interface eth77
 xconnect 192.0.2.9 7 encapsulation l2tpv3 manual pw-class L2TP
  l2tp cookie local 8 1234567801 1234567802
  l2tp cookie remote 4 1234567803
crypto ikev2 keyring K
 peer a
  address 192.0.2.1
  pre-shared-key ipsecpsk-one
  pre-shared-key local ipsecpsk-two
  pre-shared-key remote hex abcdef0123456789
ip http server 127.0.0.1:8080
username admin secret webpass1
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf message-digest-key 1 md5 ospfmd5key
 ip router isis
 isis password md5 isisifkey
interface eth2
 ip address 10.2.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf authentication-key ospfsimp
 ipv6 address 2001:db8:2::1/64
 ipv6 ospf 1 area 0
 ipv6 ospf authentication key-id 7 hash-algo hmac-sha-256 key ospf6secret
 ospfv3 authentication key-id 7 hash-algo hmac-sha-256 key v3general
 ospfv3 4 ipv4 area 0.0.0.0
 ospfv3 4 ipv4 authentication key-id 8 hash-algo hmac-sha-256 key v3family
router ospf 1
ipv6 router ospf 1
router isis
 net 49.0001.0100.0000.0001.00
 area-password md5 areasecret
 domain-password clear domainsecret
router bgp 65000
 neighbor 10.1.0.2 remote-as 65001
 neighbor 10.1.0.2 password bgppass1
 neighbor 10.1.0.3 remote-as 65002
 neighbor 10.1.0.3 tcp-ao hmac-sha-1-96 1 2 aokeysecret
mpls ldp router-id 10.0.0.1
mpls ldp neighbor 10.1.0.9 password ldpsecret
ip ddns update method nsu
 DDNS
  server 198.51.100.53
  zone example.net
  key upd.example.net hmac-sha256 dHNpZ3NlY3JldHRzaWdzZWNyZXQ=
archive
 path https://bk:backpass9@192.0.2.80/cfg/$h-$t vrf mgmt
key chain KC
 key 1
  key-string kcsecret1
  cryptographic-algorithm hmac-sha-256
address-list AL1
 authentication bearer listsecret1
address-list AL2
 authentication basic user listsecret2
address-list AL3
 authentication header X-Key listsecret3 more
address-list AL4
 authentication query token listsecret4
crypto pki trustpoint TP
 enrollment protocol acme url https://ca.example/directory
 enrollment protocol acme eab kid-1 ZWFic2VjcmV0ZWFic2VjcmV0
call-home
 mail-server mail.example.com priority 1 username router password mailsecret1
 profile CHAT
  destination address http https://hooks.example.com/hooksecret1
  destination http-header X-Key hdrsecret1
  destination token toksecret1
ip dns server
ip dns blocklist BL1
 authentication bearer listsecret5
vpc domain 1
 key vpcdomsecret1
`

var secretValues = []string{"webpass1", "l2tppass1", "l2tpdigest1", "l2tpdigest2", "1234567801 1234567802", "1234567803", "ospfmd5key", "isisifkey", "ospfsimp", "ospf6secret", "v3general", "v3family", "areasecret", "domainsecret", "bgppass1", "aokeysecret", "ldpsecret", "dHNpZ3NlY3JldHRzaWdzZWNyZXQ=", "backpass9", "kcsecret1",
	"ipsecpsk-one", "ipsecpsk-two", "abcdef0123456789",
	"listsecret1", "listsecret2", "listsecret3 more", "listsecret4", "listsecret5", "ZWFic2VjcmV0ZWFic2VjcmV0",
	"00112233445566778899aabbccddeeff", "mailsecret1", "hooksecret1", "hdrsecret1", "toksecret1", "vpcdomsecret1"}

func TestRedactionHidesEverySecret(t *testing.T) {
	cfg, err := parseIOS(secretConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(cfg)
	hidden := redactIOS(text)
	js, _ := json.Marshal(redactedConfig(cfg))
	for _, v := range secretValues {
		if v != "webpass1" && !strings.Contains(text, v) {
			t.Fatalf("test config lost %s:\n%s", v, text)
		}
		if strings.Contains(hidden, v) {
			t.Errorf("IOS text shows %s", v)
		}
		if strings.Contains(string(js), v) {
			t.Errorf("JSON shows %s", v)
		}
	}
	// every secret line, and every secret field, is hidden: the two lists agree
	if n := strings.Count(hidden, redacted); n != len(secretValues) {
		t.Errorf("%d placeholders in the text, want %d:\n%s", n, len(secretValues), hidden)
	}
	if n := strings.Count(string(js), redacted); n != len(secretValues) {
		t.Errorf("%d placeholders in JSON, want %d", n, len(secretValues))
	}
	// SSH secrets are hashes and stay
	if got := redactIOS("username alex ssh secret $6$a$b"); got != "username alex ssh secret $6$a$b" {
		t.Error(got)
	}
	// posting the hidden text back restores every secret
	back, err := restoreIOSSecrets(hidden, text)
	if err != nil {
		t.Fatal(err)
	}
	if back != text {
		t.Fatalf("restored text differs:\n%s", back)
	}
	// JSON too
	jb, err := restoreJSONSecrets(js, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range secretValues[1:] {
		if !strings.Contains(string(jb), v) {
			t.Errorf("JSON restore lost %s", v)
		}
	}
}

func TestRedactedSecretsCannotLeak(t *testing.T) {
	cfg, _ := parseIOS(secretConfig)
	r := &Router{cfg: cfg}
	text := redactIOS(renderIOS(cfg))
	// a line with a hidden secret that the running configuration does not have
	moved := strings.Replace(text, "neighbor 10.1.0.2", "neighbor 10.1.0.7", -1)
	if _, err := r.restoreSecrets([]byte(moved)); err == nil || !strings.Contains(err.Error(), "type the secret") {
		t.Fatalf("placeholder accepted: %v", err)
	}
	// with no running configuration nothing can be restored
	if _, err := (&Router{}).restoreSecrets([]byte(text)); err == nil {
		t.Fatal("placeholder accepted without a running configuration")
	}
	// JSON: a placeholder in a new neighbor's password is refused, not stored
	var m map[string]any
	js, _ := json.Marshal(redactedConfig(cfg))
	json.Unmarshal(js, &m)
	bgp := m["bgp"].(map[string]any)
	nb := bgp["neighbors"].([]any)
	nb = append(nb, map[string]any{"address": "10.1.0.8", "remote_as": 65003, "password": redacted})
	bgp["neighbors"] = nb
	b, _ := json.Marshal(m)
	if _, err := r.restoreSecrets(b); err == nil {
		t.Fatal("JSON placeholder accepted for a new neighbor")
	}
	// unknown fields are still refused
	if _, err := r.restoreSecrets([]byte(`{"router_id":"1.1.1.1","bogus":"` + redacted + `"}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	// typed secrets pass untouched
	if out, err := r.restoreSecrets([]byte("router-id 1.1.1.1\nrouter bgp 1\n neighbor 10.0.0.2 password new\n")); err != nil || !strings.Contains(string(out), "password new") {
		t.Fatal(string(out), err)
	}
}

func TestContextualDiff(t *testing.T) {
	a := "hostname r1\ninterface eth1\n description old\n ip address 10.0.0.1 255.255.255.0\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password aaa\n"
	b := "hostname r2\ninterface eth1\n description new\n ip address 10.0.0.1 255.255.255.0\ninterface eth2\n description added\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password bbb\n"
	got := strings.Join(contextualDiff(a, b, false), "\n")
	want := `- hostname r1
+ hostname r2
interface eth1
 - description old
 + description new
+ interface eth2
 + description added
router bgp 1
 - neighbor 10.0.0.2 password ********
 + neighbor 10.0.0.2 password ********`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(strings.Join(contextualDiff(a, b, true), "\n"), "password bbb") {
		t.Fatal("secrets=true hides the secret")
	}
	if d := contextualDiff(a, a, false); len(d) != 0 {
		t.Fatal(d)
	}
}

func TestParseCommit(t *testing.T) {
	for _, tc := range []struct {
		in      string
		confirm time.Duration
		comment string
		bad     bool
	}{
		{"", 0, "", false},
		{"confirmed", 600 * time.Second, "", false},
		{"confirmed 45", 45 * time.Second, "", false},
		{"confirmed minutes 3 comment risky change", 3 * time.Minute, "risky change", false},
		{"comment just this", 0, "just this", false},
		{"confirmed 10", 0, "", true},
		{"confirmed minutes", 0, "", true},
		{"comment", 0, "", true},
		{"bogus", 0, "", true},
	} {
		o, err := parseCommit(strings.Fields(tc.in))
		if (err != nil) != tc.bad || !tc.bad && (o.confirm != tc.confirm || o.comment != tc.comment) {
			t.Errorf("%q: %+v %v", tc.in, o, err)
		}
	}
}

func TestCfgMgmtRendersAndValidates(t *testing.T) {
	text := "router-id 1.1.1.1\nconfiguration mode exclusive\narchive\n path /var/lib/bgprouter/revisions\n maximum 20\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	m := c.ConfigMgmt
	if m == nil || !m.Exclusive || m.ArchivePath != "/var/lib/bgprouter/revisions" || m.ArchiveMaximum != 20 {
		t.Fatalf("%+v", m)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || renderIOS(back) != renderIOS(c) || *back.ConfigMgmt != *m {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	for _, bad := range []string{"archive\n path relative/dir\n", "archive\n path /a/../b\n", "archive\n maximum 0\n", "archive\n maximum 5000\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","config_management":{"archive_maximum":-1}}`)); err == nil {
		t.Error("negative maximum accepted")
	}
}

func TestFactoryConfigIsTheImageDefault(t *testing.T) {
	vm, err := loadConfig("vm/config.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parseIOS(factoryConfig)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(vm) != renderIOS(f) {
		t.Fatalf("factory default differs from vm/config.json:\n%s\n%s", renderIOS(vm), renderIOS(f))
	}
}

// testMgmtRouter is a router without units whose configuration file is in a temporary
// directory.
func testMgmtRouter(t *testing.T, text string) (*Router, *cfgManager) {
	t.Helper()
	cfg, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(renderIOS(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: cfg, cfgPath: path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	cm := cfgMgr(path)
	cm.started(r, "boot")
	t.Cleanup(func() { setPending(nil) })
	return r, cm
}

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConfirmedCommitRollsBackUnlessConfirmed(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\nhostname before\n")
	// The trial's timer is long while the test checks what the trial forbids: a short one
	// could run out on a loaded machine before those checks, and they would then pass or
	// fail by chance. The timer itself is tested below, with nothing else in between.
	trial := changeMeta{Source: "commit", User: "alex", Session: "s1", Confirm: time.Hour}
	out, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname trial\n"), nil, trial)
	if err != nil || out.Trial == nil {
		t.Fatalf("%+v %v", out, err)
	}
	if !fileExists(cm.trialMarker()) {
		t.Fatal("no marker on disk during the trial")
	}
	// nobody else may change or save the configuration during the trial
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname other\n"), nil, changeMeta{Session: "s2"}); cfgErrorCode(err) != 409 {
		t.Fatalf("other session: %v", err)
	}
	if _, err := r.writeMemory(changeMeta{}); cfgErrorCode(err) != 409 {
		t.Fatalf("save during the trial: %v", err)
	}
	// the owner may go on; the trial still goes back to where it began
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname trial2\n"), nil, changeMeta{Session: "s1"}); err != nil {
		t.Fatal(err)
	}
	if err := cm.revertNow(0); err != nil || r.config().Hostname != "before" {
		t.Fatalf("revert now: %v %s", err, r.config().Hostname)
	}
	// the timer: a trial nobody confirms goes back by itself
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname trial3\n"), nil, changeMeta{Source: "commit", User: "alex", Session: "s1", Confirm: 150 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	// revert removes the marker just after it drops the trial, outside the lock
	waitFor(t, 3*time.Second, "rollback and its marker removed", func() bool {
		return r.config().Hostname == "before" && cm.trialInfo() == nil && !fileExists(cm.trialMarker())
	})
	l, _ := cm.arch.latest()
	if l.Source != "revert" || !strings.Contains(l.Comment, "not confirmed") {
		t.Fatalf("rollback not recorded: %+v", l)
	}
	// confirmed in time: kept
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname kept\n"), nil, changeMeta{Session: "s1", Confirm: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.confirm("bob"); err != nil {
		t.Fatal(err)
	}
	// confirmed: no trial is pending any more, so no timer can take it back
	if r.config().Hostname != "kept" || fileExists(cm.trialMarker()) || cm.trialInfo() != nil {
		t.Fatalf("confirmed commit rolled back: %s", r.config().Hostname)
	}
	if _, err := cm.confirm("bob"); err == nil {
		t.Fatal("confirmed twice")
	}
	// revert now
	r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname doomed\n"), nil, changeMeta{Session: "s3", Confirm: time.Hour})
	if err := cm.revertNow(0); err != nil || r.config().Hostname != "kept" {
		t.Fatalf("revert now: %v %s", err, r.config().Hostname)
	}
	// a confirmed commit cannot be saved
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname x\n"), []byte("x"), changeMeta{Save: true, Confirm: time.Minute}); err == nil {
		t.Fatal("saved a confirmed commit")
	}
}

func TestRestartDuringTrialStartsTheSavedConfiguration(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\nhostname saved\n")
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname trial\n"), nil, changeMeta{Session: "s", User: "alex", Confirm: time.Hour}); err != nil {
		t.Fatal(err)
	}
	// the process dies: the timer is gone, the marker stays; a new process starts
	cm.stateMu.Lock()
	cm.trial.timer.Stop()
	cm.trial = nil
	cm.stateMu.Unlock()
	cfgManagers.Delete(r.cfgPath)
	cm2 := cfgMgr(r.cfgPath)
	cm2.checkUnconfirmed()
	cfg, err := loadStartup(r.cfgPath)
	if err != nil || cfg.Hostname != "saved" {
		t.Fatalf("booted %v %v", cfg, err)
	}
	if b := cm2.bootInfo(); !strings.Contains(b.Unconfirmed, "was not confirmed") || !strings.Contains(b.Unconfirmed, "alex") {
		t.Fatalf("not reported: %+v", b)
	}
	if fileExists(cm2.trialMarker()) {
		t.Fatal("marker not cleared")
	}
}

func TestLockAndConflicts(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\nhostname a\n")
	base := configHash(runningText(r.config()))
	sa, err := cm.openSession("A", "alex", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cm.openSession("B", "bob", true); cfgErrorCode(err) != 423 {
		t.Fatalf("second lock: %v", err)
	}
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname b\n"), nil, changeMeta{Session: "B"}); cfgErrorCode(err) != 423 || !strings.Contains(err.Error(), "alex") {
		t.Fatalf("change while locked: %v", err)
	}
	if _, err := r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname a2\n"), nil, changeMeta{Session: "A", Base: base}); err != nil {
		t.Fatal(err)
	}
	// B read the configuration before A's change: refused as a conflict
	if holder, err := cm.clearLock("admin"); err != nil || holder != "alex" {
		t.Fatal(holder, err)
	}
	_, err = r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname b\n"), nil, changeMeta{Session: "B", Base: base})
	var ce *cfgError
	if cfgErrorCode(err) != 409 || !errors.As(err, &ce) || !ce.conflict || !strings.Contains(err.Error(), "another session") {
		t.Fatalf("stale change: %v", err)
	}
	st := cm.lockStatus()
	if st.Locked || len(st.Sessions) != 1 {
		t.Fatalf("%+v", st)
	}
	cm.closeSession(sa)
	if len(cm.lockStatus().Sessions) != 0 {
		t.Fatal("session not closed")
	}
	if _, err := cm.clearLock("x"); err == nil {
		t.Fatal("cleared a lock nobody holds")
	}
}

func TestStartupRecovery(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\nhostname good\n")
	if _, err := r.writeMemory(changeMeta{User: "alex"}); err != nil {
		t.Fatal(err)
	}
	// a later unsaved change, then the file is damaged
	r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname unsaved\n"), nil, changeMeta{})
	os.WriteFile(r.cfgPath, []byte("router-id 1.1.1.1\nthis is not a command\n"), 0o600)
	cfgManagers.Delete(r.cfgPath)
	cfg, err := loadStartup(r.cfgPath)
	if err != nil || cfg.Hostname != "good" {
		t.Fatalf("recovered %v %v", cfg, err)
	}
	b := cfgMgr(r.cfgPath).bootInfo()
	if !strings.Contains(b.StartupError, "not a command") && !strings.Contains(b.StartupError, "Invalid") || !strings.Contains(b.Recovered, "saved") {
		t.Fatalf("%+v", b)
	}
	if got, _ := os.ReadFile(r.cfgPath + ".failed"); !strings.Contains(string(got), "this is not a command") {
		t.Fatal("broken file not kept")
	}
	if got, _ := os.ReadFile(r.cfgPath); !strings.Contains(string(got), "this is not a command") {
		t.Fatal("broken file overwritten")
	}
	_ = cm
	// nothing to fall back to: the error stands
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	os.WriteFile(p, []byte("{broken"), 0o600)
	if _, err := loadStartup(p); err == nil {
		t.Fatal("started from nothing")
	}
	// the .bak alone is enough
	os.WriteFile(p+".bak", []byte("router-id 2.2.2.2\n"), 0o600)
	cfgManagers.Delete(p)
	if c, err := loadStartup(p); err != nil || c.RouterID != "2.2.2.2" {
		t.Fatal(c, err)
	}
}

func TestWriteMemoryMarksTheRevisionSaved(t *testing.T) {
	r, cm := testMgmtRouter(t, "router-id 1.1.1.1\n")
	r.changeConfig(mustParse(t, "router-id 1.1.1.1\nhostname x\n"), nil, changeMeta{Source: "cli", Comment: "c"})
	rev, err := r.writeMemory(changeMeta{})
	if err != nil || !rev.Saved || rev.Comment != "c" {
		t.Fatalf("%+v %v", rev, err)
	}
	if l, _ := cm.arch.latest(); !l.Saved || l.ID != rev.ID {
		t.Fatalf("%+v", l)
	}
	if c, _ := loadConfig(r.cfgPath); c.Hostname != "x" {
		t.Fatal("not saved")
	}
	if b, _ := os.ReadFile(r.cfgPath + ".bak"); !strings.Contains(string(b), "router-id 1.1.1.1") || strings.Contains(string(b), "hostname x") {
		t.Fatalf(".bak: %s", b)
	}
}

// A dynamic DNS update URL keeps its user name and loses its password in IOS text, and
// posting the hidden text back restores it.
func TestRedactionHidesDDNSURLPasswords(t *testing.T) {
	line := "  add https://user:pa55word@dyn.example/nic/update?hostname=<h>&myip=<a>"
	got, ok := redactLine(line)
	if !ok || strings.Contains(got, "pa55word") || !strings.Contains(got, "https://user:********@dyn.example/") {
		t.Fatalf("got %q", got)
	}
	if got, ok := redactLine("  add https://dyn.example/nic/update?hostname=<h>"); ok {
		t.Fatalf("a URL without a password changed: %q", got)
	}
	running := "ip ddns update method dyn\n HTTP\n" + line + "\n"
	back, err := restoreIOSSecrets(redactIOS(running), running)
	if err != nil || back != running {
		t.Fatalf("restore: %v\n%s", err, back)
	}
}
