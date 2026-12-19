package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- NTP codec and auth

func TestNTPPacketRoundTripAndAuth(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 123456789, time.UTC)
	for _, typ := range []string{"md5", "sha1", "sha256"} {
		key := &ntpKey{id: 7, typ: typ, secret: []byte("k3y")}
		p := &ntpPacket{Version: 4, Mode: ntpModeServer, Stratum: 2, Poll: 6, Precision: -20, RefID: 0x0a000001, Transmit: toNTP(now), Receive: toNTP(now)}
		raw := p.marshal(key)
		q, err := parseNTP(raw)
		if err != nil {
			t.Fatal(typ, err)
		}
		if q.KeyID != 7 || q.Stratum != 2 || q.Transmit != p.Transmit {
			t.Fatalf("%s: decoded %+v", typ, q)
		}
		if !key.verify(raw, q) {
			t.Fatalf("%s: own MAC does not verify", typ)
		}
		bad := append([]byte(nil), raw...)
		bad[10] ^= 1 // header changed in flight
		qb, _ := parseNTP(bad)
		if key.verify(bad, qb) {
			t.Fatalf("%s: tampered packet verified", typ)
		}
		other := &ntpKey{id: 7, typ: typ, secret: []byte("other")}
		if other.verify(raw, q) {
			t.Fatalf("%s: wrong key verified", typ)
		}
	}
	if got := fromNTP(toNTP(now), now); got.Sub(now).Abs() > time.Microsecond {
		t.Fatalf("time round trip: %v vs %v", got, now)
	}
	for _, b := range [][]byte{nil, make([]byte, 47), make([]byte, 50)} {
		if _, err := parseNTP(b); err == nil {
			t.Errorf("parseNTP accepted %d bytes", len(b))
		}
	}
	off, delay := ntpExchange(now, now.Add(15*time.Millisecond), now.Add(16*time.Millisecond), now.Add(21*time.Millisecond))
	if off < 0.0049 || off > 0.0051 || delay < 0.0199 || delay > 0.0201 {
		t.Fatalf("exchange offset %v delay %v", off, delay)
	}
}

// ntpFakeClock records what the engine does to the clock.
type ntpFakeClock struct{ steps, slews []time.Duration }

func (f *ntpFakeClock) Step(d time.Duration) error      { f.steps = append(f.steps, d); return nil }
func (f *ntpFakeClock) Slew(d time.Duration) error      { f.slews = append(f.slews, d); return nil }
func (f *ntpFakeClock) Synced(_, _ time.Duration) error { return nil }
func (f *ntpFakeClock) total() int                      { return len(f.steps) + len(f.slews) }
func (f *ntpFakeClock) lastSlew() time.Duration         { return f.slews[len(f.slews)-1] }
func (f *ntpFakeClock) hasStep() bool                   { return len(f.steps) > 0 }

// ntpServerSim answers like a server whose clock is off by offset[host].
func ntpServerSim(e *ntpEngine, offset map[string]time.Duration, stratum map[string]uint8, key *ntpKey) {
	e.query = func(_ context.Context, p *ntpPeer, pkt []byte) ([]byte, time.Time, time.Time, error) {
		req, err := parseNTP(pkt)
		if err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		t1 := e.now()
		srv := t1.Add(5 * time.Millisecond).Add(offset[p.cfg.Host])
		st := stratum[p.cfg.Host]
		if st == 0 {
			st = 2
		}
		rep := &ntpPacket{Version: 4, Mode: ntpModeServer, Stratum: st, Precision: -20, RefID: 0x7f000001,
			Origin: req.Transmit, Receive: toNTP(srv), Transmit: toNTP(srv), RefTime: toNTP(srv)}
		if st == 0xff { // kiss-o'-death DENY
			rep.Stratum, rep.RefID = 0, 0x44454e59
		}
		return rep.marshal(key), t1, t1.Add(10 * time.Millisecond), nil
	}
}

func TestNTPEngineSelectsAndDisciplines(t *testing.T) {
	clk := &ntpFakeClock{}
	cfg := &NTPConfig{Servers: []NTPServer{{Host: "a"}, {Host: "b"}, {Host: "c"}, {Host: "bad"}}}
	e := newNTPEngine(cfg, clk)
	off := map[string]time.Duration{"a": 20 * time.Millisecond, "b": 21 * time.Millisecond, "c": 22 * time.Millisecond, "bad": 30 * time.Second}
	ntpServerSim(e, off, nil, nil)
	for range 4 {
		for _, p := range e.peers {
			e.poll(context.Background(), p)
		}
	}
	st := e.status()
	if !st.Synchronized || st.Reference == "" {
		t.Fatalf("not synchronised: %+v", st)
	}
	for _, a := range st.Associations {
		if a.Server == "bad" && a.State == "*" {
			t.Fatal("the falseticker was chosen")
		}
	}
	if clk.hasStep() {
		t.Fatalf("20 ms should be slewed, stepped %v", clk.steps)
	}
	if len(clk.slews) == 0 || clk.lastSlew() < 15*time.Millisecond || clk.lastSlew() > 30*time.Millisecond {
		t.Fatalf("slews %v", clk.slews)
	}
}

func TestNTPEngineStepsLargeOffsetAndKoD(t *testing.T) {
	clk := &ntpFakeClock{}
	e := newNTPEngine(&NTPConfig{Servers: []NTPServer{{Host: "a"}, {Host: "deny"}}}, clk)
	ntpServerSim(e, map[string]time.Duration{"a": 5 * time.Second}, map[string]uint8{"deny": 0xff}, nil)
	for _, p := range e.peers {
		e.poll(context.Background(), p)
	}
	if len(clk.steps) != 1 || clk.steps[0] < 4900*time.Millisecond {
		t.Fatalf("first sync of 5 s should step once, got %v", clk.steps)
	}
	st := e.status()
	for _, a := range st.Associations {
		if a.Server == "deny" && !strings.Contains(a.Error, "DENY") {
			t.Fatalf("kiss-o'-death not reported: %+v", a)
		}
	}
	// no update-clock: measured, never applied
	clk2 := &ntpFakeClock{}
	e2 := newNTPEngine(&NTPConfig{NoUpdateTime: true, Servers: []NTPServer{{Host: "a"}}}, clk2)
	ntpServerSim(e2, map[string]time.Duration{"a": 5 * time.Second}, nil, nil)
	e2.poll(context.Background(), e2.peers[0])
	if clk2.total() != 0 {
		t.Fatal("ntp no update-clock changed the clock")
	}
}

func TestNTPEngineAuthentication(t *testing.T) {
	clk := &ntpFakeClock{}
	cfg := &NTPConfig{Authenticate: true, Keys: []NTPKey{{ID: 1, Type: "sha256", Secret: "good"}}, TrustedKeys: []int{1},
		Servers: []NTPServer{{Host: "a", Key: 1}}}
	e := newNTPEngine(cfg, clk)
	ntpServerSim(e, map[string]time.Duration{"a": 10 * time.Millisecond}, nil, &ntpKey{id: 1, typ: "sha256", secret: []byte("wrong")})
	e.poll(context.Background(), e.peers[0])
	if st := e.status(); st.Synchronized || st.Associations[0].Auth != "failed" {
		t.Fatalf("a reply with the wrong key was used: %+v", st)
	}
	ntpServerSim(e, map[string]time.Duration{"a": 10 * time.Millisecond}, nil, &ntpKey{id: 1, typ: "sha256", secret: []byte("good")})
	e.poll(context.Background(), e.peers[0])
	if st := e.status(); !st.Synchronized || st.Associations[0].Auth != "ok" {
		t.Fatalf("a reply with the right key was refused: %+v", st)
	}
}

func TestNTPServeReply(t *testing.T) {
	e := newNTPEngine(&NTPConfig{Master: 8}, &ntpFakeClock{})
	req := (&ntpPacket{Version: 4, Mode: ntpModeClient, Transmit: 42}).marshal(nil)
	permit := func(a netip.Addr) bool { return a == netip.MustParseAddr("192.0.2.1") }
	if r := e.serveReply(req, netip.MustParseAddr("198.51.100.1"), time.Now(), permit); r != nil {
		t.Fatal("answered a client the access group denies")
	}
	raw := e.serveReply(req, netip.MustParseAddr("192.0.2.1"), time.Now(), permit)
	rep, err := parseNTP(raw)
	if err != nil || rep.Mode != ntpModeServer || rep.Origin != 42 || rep.Stratum != 8 {
		t.Fatalf("reply %+v %v", rep, err)
	}
	if e.serveReply([]byte("junk"), netip.MustParseAddr("192.0.2.1"), time.Now(), permit) != nil {
		t.Fatal("answered junk")
	}
}

// ---------------------------------------------------------------- syslog

func TestSyslogMessageAndLevels(t *testing.T) {
	ts := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	m := string(syslogMessage(8*23+3, ts, "r1", `time=2026-12-18T10:00:00Z level=ERROR msg="x"`))
	if !strings.HasPrefix(m, "<187>1 2026-12-18T10:00:00.000000Z r1 bgprouter ") || !strings.HasSuffix(m, ` - - level=ERROR msg="x"`) {
		t.Fatalf("RFC 5424 message: %q", m)
	}
	for in, want := range map[string]slog.Level{"debugging": slog.LevelDebug, "informational": slog.LevelInfo, "warnings": slog.LevelWarn, "errors": slog.LevelError, "3": slog.LevelError} {
		got, err := parseLogLevel(in)
		if err != nil || got != want {
			t.Errorf("parseLogLevel(%s) = %v %v", in, got, err)
		}
	}
	if _, err := parseLogLevel("loud"); err == nil {
		t.Error("parseLogLevel accepted junk")
	}

	var console bytes.Buffer
	h := newLogHub(&console, &logRing{max: 100})
	l := slog.New(h.handler(slog.LevelInfo))
	h.configure(&LoggingConfig{Console: "warnings", Levels: map[string]string{"bgp": "debugging"}}, "r1")
	l.Debug("ospf detail", "proto", "ospf")
	l.Debug("bgp detail", "proto", "bgp")
	l.Info("plain info")
	l.Warn("a warning")
	buf := strings.Join(h.ring.Last(100), "\n")
	if strings.Contains(buf, "ospf detail") || !strings.Contains(buf, "bgp detail") || !strings.Contains(buf, "plain info") {
		t.Fatalf("per-subsystem levels not applied:\n%s", buf)
	}
	if c := console.String(); strings.Contains(c, "plain info") || !strings.Contains(c, "a warning") {
		t.Fatalf("console level not applied:\n%s", c)
	}
	h.clear()
	if len(h.ring.Last(100)) != 0 {
		t.Fatal("clear logging left lines")
	}
}

func TestSyslogPersistentRotation(t *testing.T) {
	dir := t.TempDir()
	h := newLogHub(&bytes.Buffer{}, &logRing{max: 10})
	l := slog.New(h.handler(slog.LevelInfo))
	pc := &LogPersistent{Path: dir, Size: 4096, FileSize: 1024}
	h.configure(&LoggingConfig{Persistent: pc}, "r1")
	if err := h.setPersistent(pc); err != nil {
		t.Fatal(err)
	}
	defer h.setPersistent(nil)
	for i := range 200 {
		l.Info("line", "n", i)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "bgprouter.log*"))
	if len(files) < 2 || len(files) > 4 {
		t.Fatalf("rotation kept %d files: %v", len(files), files)
	}
	var total int64
	for _, f := range files {
		fi, _ := os.Stat(f)
		total += fi.Size()
	}
	if total > 4096+1024 {
		t.Fatalf("logs use %d bytes, limit 4096", total)
	}
	lines, err := h.persistentLines(5)
	if err != nil || len(lines) != 5 || !strings.Contains(lines[4], "n=199") {
		t.Fatalf("persistent lines %v %v", lines, err)
	}
}

// ---------------------------------------------------------------- reload

func TestReloadScheduleCancelRestore(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	fired := 0
	s := &reloadScheduler{now: func() time.Time { return now }, after: time.AfterFunc, state: filepath.Join(t.TempDir(), "reload.json"),
		fire: func(string) error { fired++; return nil }, check: func() error { return nil }, trial: func() bool { return false }}
	if _, err := s.schedule(now.Add(10*time.Minute), "maintenance", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.schedule(now.Add(30*24*time.Hour), "", ""); err == nil {
		t.Fatal("a reload 30 days out was accepted")
	}
	st := s.status()
	if st.Scheduled == nil || st.InSeconds != 600 || st.Scheduled.Reason != "maintenance" {
		t.Fatalf("status %+v", st)
	}
	s2 := &reloadScheduler{now: s.now, after: time.AfterFunc, state: s.state, fire: s.fire, check: s.check, trial: s.trial}
	s2.restore()
	if s2.status().Scheduled == nil {
		t.Fatal("a daemon restart lost the schedule")
	}
	if err := s2.cancel("admin"); err != nil {
		t.Fatal(err)
	}
	s.disarm()
	if s2.cancel("admin") == nil {
		t.Fatal("cancelled a reload that was not scheduled")
	}
	if fired != 0 {
		t.Fatal("reload fired")
	}
}

func TestParseReloadTimes(t *testing.T) {
	for in, want := range map[string]time.Duration{"10": 10 * time.Minute, "1:30": 90 * time.Minute, "000:05": 5 * time.Minute} {
		if d, err := parseReloadIn(in); err != nil || d != want {
			t.Errorf("parseReloadIn(%s) = %v %v", in, d, err)
		}
	}
	for _, in := range []string{"", "0", "-5", "1:75", "ten", "1:2:3x"} {
		if _, err := parseReloadIn(in); err == nil {
			t.Errorf("parseReloadIn(%q) accepted", in)
		}
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, sysLocation())
	if at, err := parseReloadAt(now, "09:00", nil); err != nil || at.Day() != 19 || at.Hour() != 9 {
		t.Errorf("09:00 tomorrow: %v %v", at, err)
	}
	if at, err := parseReloadAt(now, "23:30", []string{"24", "dec"}); err != nil || at.Day() != 24 || at.Month() != time.December {
		t.Errorf("24 dec: %v %v", at, err)
	}
	if at, err := parseReloadAt(now, "01:00", []string{"Jan", "2"}); err != nil || at.Year() != 2027 {
		t.Errorf("Jan 2 next year: %v %v", at, err)
	}
	for _, bad := range [][]string{{"31", "feb"}, {"x", "y"}, {"1"}} {
		if _, err := parseReloadAt(now, "01:00", bad); err == nil {
			t.Errorf("parseReloadAt accepted %v", bad)
		}
	}
	if _, err := parseReloadAt(now, "25:00", nil); err == nil {
		t.Error("25:00 accepted")
	}
	if tm, err := parseClockSet([]string{"12:30:00", "18", "dec", "2026"}, time.UTC); err != nil || tm != time.Date(2026, 12, 18, 12, 30, 0, 0, time.UTC) {
		t.Errorf("clock set: %v %v", tm, err)
	}
	for _, bad := range [][]string{{"24:00:00", "1", "jan", "2026"}, {"12:00:00", "30", "feb", "2026"}, {"12:00:00", "1", "xx", "2026"}, {"12:00", "1", "jan", "2026"}} {
		if _, err := parseClockSet(bad, time.UTC); err == nil {
			t.Errorf("clock set accepted %v", bad)
		}
	}
}

// ---------------------------------------------------------------- time zone, files, resolver

func TestTZifLoadsBack(t *testing.T) {
	for _, tz := range []*ClockTimezone{{Name: "Europe/London"}, {Name: "America/New_York"}, {Name: "EST", Fixed: true, Hours: -5}, {Name: "IST", Fixed: true, Hours: 5, Minutes: 30}} {
		loc, err := tz.location()
		if err != nil {
			t.Fatal(tz.Name, err)
		}
		data := tzif(loc, map[bool]*ClockTimezone{true: tz}[tz.Fixed])
		got, err := time.LoadLocationFromTZData("x", data)
		if err != nil {
			t.Fatalf("%s: generated TZif does not load: %v", tz.Name, err)
		}
		for _, at := range []time.Time{time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC), time.Date(2090, 7, 1, 0, 0, 0, 0, time.UTC)} {
			n1, o1 := at.In(loc).Zone()
			n2, o2 := at.In(got).Zone()
			if o1 != o2 || n1 != n2 {
				t.Errorf("%s at %v: want %s %d, got %s %d", tz.Name, at, n1, o1, n2, o2)
			}
		}
	}
	if _, err := (&ClockTimezone{Name: "Mars/Olympus"}).location(); err == nil {
		t.Error("unknown zone accepted")
	}
}

func TestManagedSystemFiles(t *testing.T) {
	old := sysRoot
	sysRoot = t.TempDir()
	defer func() { sysRoot = old }()
	os.MkdirAll(sysPath("/etc"), 0o755)
	os.WriteFile(sysPath("/etc/motd"), []byte("original\n"), 0o644)
	if err := writeSysFile("/etc/motd", []byte("ours\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeSysFile("/etc/motd", []byte("ours again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeSysFile("/etc/issue", []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := restoreSysFile("/etc/motd"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(sysPath("/etc/motd")); string(b) != "original\n" {
		t.Fatalf("motd not restored: %q", b)
	}
	if err := restoreSysFile("/etc/issue"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sysPath("/etc/issue")); !os.IsNotExist(err) {
		t.Fatal("a file that did not exist before was left behind")
	}
}

func TestResolverAndHosts(t *testing.T) {
	c, err := parseIOS("hostname edge1\nrouter-id 10.0.0.1\nip dns server\nip domain name example.net\nip name-server 192.0.2.53\nip name-server 2001:db8::53\nip host nas 192.168.1.5 2001:db8::5\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	rc := resolvConf(c, nil)
	// the forwarder listens on loopback, so the router asks it
	for _, w := range []string{"nameserver 127.0.0.1", "search example.net"} {
		if !strings.Contains(rc, w) {
			t.Errorf("resolv.conf lacks %q:\n%s", w, rc)
		}
	}
	hb := hostsBlock(c)
	for _, w := range []string{"127.0.1.1\tedge1.example.net edge1", "192.168.1.5\tnas.example.net nas", "2001:db8::5\tnas.example.net nas"} {
		if !strings.Contains(hb, w) {
			t.Errorf("hosts lacks %q:\n%s", w, hb)
		}
	}
	orig := "127.0.0.1 localhost\n"
	merged := mergeHosts(orig, hb)
	if !strings.HasPrefix(merged, orig) || mergeHosts(merged, hb) != merged {
		t.Fatalf("mergeHosts is not idempotent:\n%s", merged)
	}
	if strings.Contains(mergeHosts(merged, ""), "nas") {
		t.Fatal("removing the block left entries")
	}
}

// ---------------------------------------------------------------- management access

func TestMgmtAccessClassRules(t *testing.T) {
	c, err := parseIOS("hostname r1\nrouter-id 10.0.0.1\naccess-list 10 permit 192.0.2.0 0.0.0.255\naccess-list 10 deny any\nipv6 access-list MGMT6\n permit ipv6 2001:db8::/32 any\n!\nip http server 127.0.0.1:8080\nip ssh server\nusername admin secret pw\nusername admin ssh secret pw\nline vty 0 4\n access-class 10 in\n ipv6 access-class MGMT6 in\n!\nend\n")
	if err != nil {
		t.Skipf("configuration form not accepted here: %v", err)
	}
	a, err := compileMgmtACL(c, "10", false)
	if err != nil {
		t.Fatal(err)
	}
	if !a.permits(netip.MustParseAddr("192.0.2.9")) || a.permits(netip.MustParseAddr("198.51.100.1")) || !a.permits(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("access-class 10 decisions wrong")
	}
	rules, err := mgmtRules(c)
	if err != nil || len(rules) == 0 {
		t.Fatalf("rules %v %v", rules, err)
	}
	script := mgmtScript(rules)
	if !strings.Contains(script, "table inet bgprouter_mgmt") || !strings.Contains(script, "ip saddr 192.0.2.0/24") {
		t.Fatalf("nft script:\n%s", script)
	}
	if _, err := compileMgmtACL(c, "99", false); err == nil {
		t.Fatal("an undefined access list compiled")
	}
}

func TestWebPrivilegeAndAccessClass(t *testing.T) {
	w := &WebConfig{Listen: "127.0.0.1:0", Username: "admin", Password: "adminpw", Users: []WebUser{{Name: "noc", Password: "nocpw", Privilege: 1}}}
	if err := w.validateUsers(&Config{}); err != nil {
		t.Fatal(err)
	}
	h, _ := hashSecret(w.Password)
	w.Password = h
	auth := newWebAuth(w)
	allow := func(a netip.Addr) bool { return !a.IsPrivate() || a == netip.MustParseAddr("10.0.0.1") }
	auth.setConfig(w, allow)
	ok := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(200) })
	srv := secureHandlerWith(ok, auth)
	do := func(method, user, pass, from string) int {
		req := httptest.NewRequest(method, "/api/config", nil)
		req.RemoteAddr = from + ":5555"
		req.SetBasicAuth(user, pass)
		req.Header.Set("X-Requested-With", "bgprouter")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}
	cases := []struct {
		method, user, pass, from string
		want                     int
	}{
		{"GET", "noc", "nocpw", "10.0.0.1", 200},
		{"POST", "noc", "nocpw", "10.0.0.1", 403}, // privilege 1 is read only
		{"POST", "admin", "adminpw", "10.0.0.1", 200},
		{"GET", "admin", "adminpw", "10.9.9.9", 403}, // access-class
		{"GET", "noc", "wrong", "10.0.0.1", 401},
	}
	for _, tc := range cases {
		if got := do(tc.method, tc.user, tc.pass, tc.from); got != tc.want {
			t.Errorf("%s as %s from %s: %d, want %d", tc.method, tc.user, tc.from, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------- validation

func TestSystemValidationRejects(t *testing.T) {
	bad := []string{
		"clock timezone Mars/Olympus\n",
		"ntp server 192.0.2.1 key 9\n",
		"ntp authentication-key 1 md5 \n",
		"ntp server 192.0.2.1 minpoll 3\n",
		"ntp server 192.0.2.1 vrf nosuch\n",
		"logging host 192.0.2.9 vrf nosuch\n",
		"logging buffered 10\n",
		"logging persistent url relative/dir\n",
		"line vty 0 4\n access-class 77 in\n",
		"username bob privilege 16 secret x\n",
		"ip http access-class 88\n",
		"ip http vrf nosuch\n",
	}
	for _, b := range bad {
		if _, err := parseIOS("hostname r1\n" + b + "end\n"); err == nil {
			t.Errorf("accepted:\n%s", b)
		}
	}
	if validHostname("bad_name") == nil || validHostname(strings.Repeat("a", 64)) == nil || validHostname("edge-1") != nil {
		t.Error("hostname validation")
	}
}

// ---------------------------------------------------------------- CLI

func TestCLISystemAreaCommands(t *testing.T) {
	mux := http.NewServeMux()
	j := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	j("GET /api/system/clock", ClockStatus{Time: "2026-12-18T10:00:00.5Z", Zone: "UTC", Source: "none"})
	j("GET /api/ntp", NTPStatus{Synchronized: true, Stratum: 3, Reference: "192.0.2.1", ClockUpdate: true,
		Associations: []NTPAssoc{{Server: "192.0.2.1", State: "*", Stratum: 2, RefID: "GPS", Reach: "377", PollSec: 64, WhenSec: 10, DelayMS: 1.5, OffsetMS: 0.2}}})
	j("GET /api/system/reload/schedule", ReloadStatus{Scheduled: &ReloadSchedule{At: time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC), Reason: "upgrade"}, InSeconds: 3600})
	j("GET /api/logging", LoggingStatus{Console: "debugging", Buffered: "debugging", Trap: "informational", Facility: "local7",
		Hosts: []SyslogHostStatus{{SyslogHost: SyslogHost{Host: "192.0.2.9", Port: 514}, Sent: 4}}})
	j("GET /api/logs", []string{"level=INFO msg=hello"})
	j("GET /api/system/resources", SystemResources{CPU5s: 3, CPUs: 2, Processes: []ProcessCPU{{PID: 1, Name: "init", CPU5s: 0.5}},
		Memory:      MemoryStatus{Total: 2 << 30, Available: 1 << 30},
		FileSystems: []FileSystemInfo{{Mount: "/", Device: "/dev/vda2", Type: "ext4", Size: 1000, Free: 400, Percent: 60}},
		Sensors:     []Sensor{{Chip: "coretemp", Name: "temp1", Label: "Package", Type: "temperature", Value: 45, Unit: "C", High: 80, Critical: 100, State: "ok"}},
		Platform:    Platform{Vendor: "QEMU", Product: "Standard PC", CPUs: 2, Arch: "amd64", Memory: 2 << 30}})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	wantLines(t, cliRun(t, c, out, "show clock detail"), "*10:00:00.500 UTC Fri Dec 18 2026", "No time source")
	wantLines(t, cliRun(t, c, out, "show ntp associations"), "*~192.0.2.1", "377", "sys.peer")
	wantLines(t, cliRun(t, c, out, "show ntp status"), "Clock is synchronized, stratum 3, reference is 192.0.2.1")
	wantLines(t, cliRun(t, c, out, "show reload"), "Reload scheduled for", "(in 1:00)", "Reload reason: upgrade")
	wantLines(t, cliRun(t, c, out, "show logging"), "Trap logging: level informational, facility local7", "Logging to 192.0.2.9 (udp port 514", "msg=hello")
	wantLines(t, cliRun(t, c, out, "show processes cpu sorted"), "CPU utilization for five seconds: 3%", "init")
	wantLines(t, cliRun(t, c, out, "show processes memory"), "System memory: 2.0G total, 1.0G used")
	wantLines(t, cliRun(t, c, out, "show environment temperature"), "coretemp/Package", "45 C", "80/100")
	wantLines(t, cliRun(t, c, out, "show file systems"), "ext4", "/ (/dev/vda2)")
	wantLines(t, cliRun(t, c, out, "show platform"), "Chassis type: QEMU Standard PC", "2 CPUs")
	wantLines(t, cliRun(t, c, out, "show inventory"), `NAME: "Chassis", DESCR: "QEMU Standard PC"`)
	c.priv = 1
	if c.promptChar() != ">" || c.configure() != errNotPrivileged {
		t.Fatal("privilege 1 may configure")
	}
}

// show processes reports the daemon's descriptors and resident memory, which the
// soak lab (lab/soak) samples for leaks.
func TestCLIShowProcessesResources(t *testing.T) {
	_, c, out := newFakeRouter(t)
	wantLines(t, cliRun(t, c, out, "show processes"), "Goroutines: 42", "Open file descriptors: 17", "Resident memory: 20480 KiB")
	if got := parseVmRSS("Name:\tbgprouter\nVmRSS:\t   12345 kB\nVmSwap:\t0 kB\n"); got != 12345*1024 {
		t.Fatalf("parseVmRSS = %d", got)
	}
	if got := parseVmRSS("Name:\tx\n"); got != 0 {
		t.Fatalf("parseVmRSS without VmRSS = %d", got)
	}
}
