package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const utdTestConfig = `utd engine standard
 logging syslog
 home-network 192.0.2.0/24
 home-network 2001:db8::/32
 memory-limit 900
 cpu-threads 2
 threat-inspection
  threat protection
  policy security
  whitelist
  signature class misc-activity disable
  signature id 64510 alert
  signature generator-id 3 id 9 drop
  signature update LOCAL
   file /etc/bgprouter/local.rules
  signature update WEB
   url https://rules.example.net/all.tar.gz
   refresh 86400
!
utd threat-inspection whitelist
 generator id 1 signature id 64511 comment known scanner
!
utd
 engine standard
  fail close
!
interface eth1
 utd enable
interface eth2
 vrf forwarding red
 utd enable
`

func utdIOS(t testing.TB, s string) *Config {
	t.Helper()
	return mustIOS(t, "router-id 192.0.2.1\n"+s)
}

func TestUTDConfigRoundTrip(t *testing.T) {
	c := utdIOS(t, "vrf definition red\n!\n"+utdTestConfig)
	out := renderIOS(c)
	c2 := mustIOS(t, out)
	if !reflect.DeepEqual(c.UTD, c2.UTD) || renderIOS(c2) != out {
		t.Fatalf("round trip:\n%s\n%s", out, renderIOS(c2))
	}
	for _, l := range []string{"  threat protection", "   file /etc/bgprouter/local.rules", "  signature generator-id 3 id 9 drop", " utd enable", "  fail close",
		" generator id 1 signature id 64511 comment known scanner"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("no %q in\n%s", l, out)
		}
	}
	for _, bad := range []string{"utd engine standard\n memory-limit 100\n", "utd engine standard\n home-network 192.0.2.1/24\n",
		"utd engine standard\n threat-inspection\n  signature update X\n   file relative\n",
		"utd engine standard\n threat-inspection\n  signature update X\n   file /a\n   url https://example.net/\n",
		"utd engine standard\n threat-inspection\n  signature id 0 drop\n"} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestUTDIsOffByDefault(t *testing.T) {
	for _, s := range []string{"interface eth1\n ip address 192.0.2.1 255.255.255.0\n", "utd engine standard\n threat-inspection\n", "interface eth1\n utd enable\n",
		"utd engine standard\n threat-inspection\n!\nutd\n engine standard\n"} {
		c := utdIOS(t, s)
		if c.utdOn() || utdScript(c, 1) != "" || utdNoOffload(c) != nil {
			t.Errorf("on with:\n%s", s)
		}
	}
}

func TestUTDScript(t *testing.T) {
	c := utdIOS(t, "vrf definition red\n!\n"+utdTestConfig)
	s := utdScript(c, 2)
	for _, l := range []string{"priority filter + 8", "queue num 4200-4201\n", "meta sdifname", "iifname { \"eth1\", \"eth2\" } goto inspect"} {
		if !strings.Contains(s, l) {
			t.Errorf("no %q in\n%s", l, s)
		}
	}
	c.UTD.FailClose = false
	if s = utdScript(c, 1); !strings.Contains(s, "queue num 4200 bypass\n") {
		t.Errorf("fail open must let packets through without the engine:\n%s", s)
	}
	c.UTD.Engine.Threat.Mode = ""
	if s = utdScript(c, 1); strings.Contains(s, "queue num") || !strings.Contains(s, "log group 4200") {
		t.Errorf("detection must only copy:\n%s", s)
	}
	c.UTD.AllInterfaces = true
	if s = utdScript(c, 1); strings.Contains(s, "iifname") {
		t.Errorf("all interfaces:\n%s", s)
	}
}

// Inspected interfaces take neither the flowtable nor VPP.
func TestUTDKeepsPacketsInTheKernel(t *testing.T) {
	c := utdIOS(t, strings.Replace(utdTestConfig, " vrf forwarding red\n", "", 1)+
		"interface eth1\n firewall acceleration flowtable\ninterface eth3\n firewall acceleration flowtable\n")
	no := utdNoOffload(c)
	if no["eth1"] == "" || no["eth3"] != "" {
		t.Errorf("only inspected interfaces stay out: %v", no)
	}
	c.UTD.AllInterfaces = true
	if no = utdNoOffload(c); no["eth3"] == "" {
		t.Errorf("all interfaces stay out: %v", no)
	}
	c.UTD.AllInterfaces = false
	c.UTD.Interfaces = []string{"eth1.20"}
	got := map[string]string{}
	utdVPPModes(c, func(n, why string) { got[n] = why })
	if got["eth1"] == "" || len(got) != 1 {
		t.Errorf("the port of a subinterface is a kernel port: %v", got)
	}
}

// ---------------------------------------------------------------- signatures

const utdTestRules = `# a comment
alert tcp any any -> any 80 (msg:"TEST critical"; flow:to_server; content:"bgprouter-test-a"; classtype:trojan-activity; metadata:signature_severity Critical, confidence High; reference:url,example.net; sid:64496; rev:2;)
alert tcp any any -> any 80 (msg:"TEST major low"; content:"b\;b"; metadata:signature_severity Major, confidence Low; sid:64497; rev:1;)
alert tcp any any -> any 80 (msg:"TEST minor"; flowbits:isset,mark; metadata:signature_severity Minor; sid:64498;)
alert tcp any any -> any 80 (msg:"TEST own"; content:"own"; sid:64499;)
#alert tcp any any -> any 80 (msg:"TEST off"; flowbits:set,mark; sid:64500;)
drop udp any any -> any 53 (msg:"TEST drop"; \
  content:"x"; classtype:misc-activity; sid:64501;)
alert tcp any any -> any any (msg:"TEST script"; lua:x.lua; sid:64502;)
alert tcp any any -> any any (msg:"TEST file"; dataset:isset,x,type string,load /etc/passwd; sid:64503;)
nonsense
`

func TestUTDRuleChoice(t *testing.T) {
	d, err := parseUTDDoc([]byte(utdTestRules))
	if err != nil || len(d.Rules) != 6 || d.Skipped != 3 {
		t.Fatalf("%d rules, %d skipped (%s), %v", len(d.Rules), d.Skipped, d.Bad, err)
	}
	pick := func(c utdChoice) string {
		var out []string
		s := c.choose(d)
		for l := range strings.Lines(string(s.Text)) {
			r, err := parseUTDRule(l)
			if err != nil {
				t.Fatalf("%q: %v", l, err)
			}
			x := fmt.Sprintf("%s %d", r.Action, r.SID)
			if r.Quiet {
				x += " quiet"
			}
			out = append(out, x)
		}
		return strings.Join(out, ", ")
	}
	no := map[[2]int]string{}
	for _, x := range []struct {
		name string
		c    utdChoice
		want string
	}{
		{"balanced detection", utdChoice{Policy: "balanced", IDs: no}, "alert 64496, alert 64497, alert 64499"},
		{"balanced protection", utdChoice{Policy: "balanced", Protect: true, IDs: no}, "drop 64496, alert 64497, alert 64499"},
		{"connectivity", utdChoice{Policy: "connectivity", Protect: true, IDs: no}, "drop 64496, alert 64499"},
		{"security", utdChoice{Policy: "security", Protect: true, IDs: no}, "drop 64496, alert 64497, alert 64498, alert 64499, alert 64500 quiet, drop 64501"},
		{"lines", utdChoice{Policy: "balanced", Protect: true, IDs: map[[2]int]string{{1, 64499}: "drop", {1, 64496}: "disable", {1, 64500}: "alert"},
			Classes: map[string]string{"trojan-activity": "alert"}}, "alert 64497, drop 64499, alert 64500"},
	} {
		if got := pick(x.c); got != x.want {
			t.Errorf("%s:\n got %s\nwant %s", x.name, got, x.want)
		}
	}
	all := (&utdChoice{Policy: "security", IDs: no}).choose(d)
	if bytes.Contains(all.Text, []byte("reference")) || bytes.Contains(all.Text, []byte("metadata")) || !bytes.Contains(all.Text, []byte(`content:"b\;b"`)) {
		t.Errorf("text:\n%s", all.Text)
	}
	m, n := mergeUTDRules([][]byte{all.Text, all.Text})
	if n != all.Used || !bytes.Equal(m, all.Text) {
		t.Errorf("merging a set with itself gives %d rules", n)
	}
	if got := dropUTDLines([]byte("a\nb\nc\n"), []int{2}); string(got) != "a\nc\n" {
		t.Errorf("%q", got)
	}
}

func TestUTDRuleArchive(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for n, s := range map[string]string{"rules/a.rules": utdTestRules, "rules/readme.txt": "alert nothing"} {
		_ = w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(s)), Typeflag: tar.TypeReg})
		_, _ = w.Write([]byte(s))
	}
	w.Close()
	d, err := parseUTDDoc(b.Bytes())
	if err != nil || len(d.Rules) != 6 {
		t.Fatalf("%v, %v", d, err)
	}
}

func TestUTDCheckOutput(t *testing.T) {
	out := "Notice: suricata: This is Suricata\nError: detect-parse: unknown rule keyword 'foo'.\n" +
		"Error: detect: error parsing signature \"alert tcp any any -> any any (foo; sid:1;)\" from file /x/rules.new-1 at line 17\n"
	lines, first := utdCheckOutput(out)
	if !slices.Equal(lines, []int{17}) || !strings.Contains(first, "unknown rule keyword") {
		t.Errorf("%v %q", lines, first)
	}
}

// ---------------------------------------------------------------- outside data

func utdSeedEvent(sid int, action string) []byte {
	return fmt.Appendf(nil, `{"timestamp":"2026-01-02T03:04:05.000000+0000","event_type":"alert","src_ip":"192.0.2.1","src_port":1234,"dest_ip":"198.51.100.1","dest_port":80,`+
		`"proto":"TCP","app_proto":"http","alert":{"action":"%s","gid":1,"signature_id":%d,"rev":1,"signature":"TEST \u001b[31m","category":"Misc","severity":2}}`, action, sid)
}

func utdSeeds() [][]byte {
	return [][]byte{[]byte(utdTestRules), utdSeedEvent(64496, "allowed"), []byte(`{"return":"OK","message":{"decoder":{"pkts":5}}}`),
		[]byte(" 4200  1234     1 2 65535     0     0       10  1\n"), []byte(" 4200  1234     1 2 65535   100  1\n")}
}

func utdFuzz(b []byte) {
	if d, err := parseUTDDoc(b); err == nil {
		c := utdChoice{Policy: "security", Protect: true}
		s := c.choose(d)
		mergeUTDRules([][]byte{s.Text, s.Text})
		findUTDRules(s.Text, 0, "", "a", 10)
	}
	_, _ = parseUTDEvent(b)
	_, _ = parseUTDReply(b)
	parseUTDCounters(b)
	parseNFQueues(string(b))
	parseNFLogs(string(b))
	utdCheckOutput(string(b))
	parseUTDMemory(string(b))
}

func TestUTDEvents(t *testing.T) {
	var s utdEvents
	now := time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)
	s.line(utdSeedEvent(64496, "allowed"), now, true)
	s.line(utdSeedEvent(64496, "allowed"), now, true)
	s.line(utdSeedEvent(64497, "blocked"), now, true)
	s.line([]byte(`{"event_type":"stats"}`), now, true)
	s.line([]byte(`{`), now, true)
	es, n := s.newest(10)
	if len(es) != 2 || es[1].Count != 2 || es[0].Action != "drop" || strings.Contains(es[0].Message, "\x1b") {
		t.Errorf("%+v", es)
	}
	if n.Alerts != 3 || n.Dropped != 1 || n.Unreadable != 1 || n.ByPriority[2] != 3 {
		t.Errorf("%+v", n)
	}
	for i := range 5 * utdEventRate {
		s.line(utdSeedEvent(i+1, "allowed"), now.Add(time.Duration(1+i/(2*utdEventRate))*time.Second), false)
	}
	if es, n = s.newest(1 << 20); len(es) != utdMaxEvents || n.Skipped == 0 {
		t.Errorf("%d events kept, %d skipped", len(es), n.Skipped)
	}
}

func TestUTDEventLines(t *testing.T) {
	a, b := net.Pipe()
	var got []int
	long := 0
	done := make(chan struct{})
	go func() {
		readUTDLines(b, func(l []byte) { got = append(got, len(l)) }, func() { long++ })
		close(done)
	}()
	_, _ = a.Write([]byte("abc\n\nde"))
	_, _ = a.Write([]byte("f\n"))
	_, _ = a.Write(append(bytes.Repeat([]byte("x"), 3*utdMaxEventLine), '\n'))
	_, _ = a.Write([]byte("z\nunfinished"))
	a.Close()
	<-done
	if !slices.Equal(got, []int{3, 3, 1}) || long != 1 {
		t.Errorf("lines %v, %d too long", got, long)
	}
}

func TestUTDCommand(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "c")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets:", err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		d := json.NewDecoder(c)
		for i := range 2 {
			var m map[string]string
			if d.Decode(&m) != nil {
				return
			}
			if i == 0 {
				fmt.Fprintln(c, `{"return":"OK"}`)
			} else {
				fmt.Fprintf(c, "{\"return\":\"NOK\",\"message\":\"no %s\"}\n", m["command"])
			}
		}
	}()
	if _, err := utdCommand(sock, "jump", 5*time.Second); err == nil || !strings.Contains(err.Error(), "no jump") {
		t.Errorf("%v", err)
	}
}

func TestUTDYAMLKeepsNothingPrivate(t *testing.T) {
	c := utdIOS(t, strings.Replace(utdTestConfig, " vrf forwarding red\n", "", 1))
	s := utdSetupOf(c.UTD, 4, 4096)
	y := s.yaml()
	for _, l := range []string{"payload: no", "packet: no", "http-body: no", "allow-rules: false", "allow-write: no", "fail-open: no", `HOME_NET: "[192.0.2.0/24,2001:db8::/32]"`} {
		if !strings.Contains(y, l) {
			t.Errorf("no %q", l)
		}
	}
	if strings.Contains(y, "\t") {
		t.Error("a tab is no YAML")
	}
	// the engine does not load signatures again that it got with -S
	s.Rules = "/x/rules.good"
	if y = s.yaml(); !strings.Contains(y, "rule-files:\n  - /x/rules.good\n") {
		t.Error("no rule file")
	}
	if a := strings.Join(s.args("/r", false), " "); strings.Contains(a, "-S") || !strings.Contains(a, "-q 4200 -q 4201 --runmode workers") {
		t.Error(a)
	}
}

// ---------------------------------------------------------------- the runtime with an engine that is not there

type utdFakeProc struct {
	pid       int
	mem       int
	gone      bool
	why       string
	deaf      bool // ignores a polite request
	rules     string
	setup     utdSetup
	stopCalls int
}

func (p *utdFakeProc) PID() int               { return p.pid }
func (p *utdFakeProc) MemoryMB() int          { return p.mem }
func (p *utdFakeProc) Output() []string       { return []string{"Error: nfq: something is wrong"} }
func (p *utdFakeProc) Exited() (bool, string) { return p.gone, p.why }
func (p *utdFakeProc) Stop(kill bool) {
	p.stopCalls++
	if kill || !p.deaf {
		p.gone, p.why = true, "signal: killed"
	}
}

type utdFakeOS struct {
	t           *testing.T
	now         time.Time
	missing     bool
	free        int
	loading     time.Duration // until the queues are bound
	begun       time.Time
	procs       []*utdFakeProc
	startErr    error
	checks      int
	check       func(rules string) (string, error)
	scripts     []string
	commands    []string
	mute        bool
	reloadStuck bool
	waiting     uint64
	seq         uint64
	stuck       bool
	seen        uint64
	read        uint64
}

func (o *utdFakeOS) Installed() error {
	if o.missing {
		return errors.New("the engine is not installed")
	}
	return nil
}
func (o *utdFakeOS) Version() string                 { return "Fake 1" }
func (o *utdFakeOS) CPUs() int                       { return 4 }
func (o *utdFakeOS) Memory() (int, int)              { return 4096, o.free }
func (o *utdFakeOS) Prepare(map[string]string) error { return nil }
func (o *utdFakeOS) Start(s utdSetup, rules string) (utdProc, error) {
	if o.startErr != nil {
		return nil, o.startErr
	}
	b, err := os.ReadFile(rules)
	if err != nil {
		o.t.Error(err)
	}
	p := &utdFakeProc{pid: 100 + len(o.procs), mem: 200, rules: string(b), setup: s}
	o.procs, o.begun = append(o.procs, p), o.now
	return p, nil
}
func (o *utdFakeOS) Check(_ context.Context, _ utdSetup, rules string) (string, error) {
	o.checks++
	b, err := os.ReadFile(rules)
	if err != nil || o.check == nil {
		return "", err
	}
	return o.check(string(b))
}
func (o *utdFakeOS) Listen() (net.Listener, error) { return nil, errors.New("not in this test") }
func (o *utdFakeOS) proc() *utdFakeProc {
	if len(o.procs) == 0 || o.procs[len(o.procs)-1].gone {
		return nil
	}
	return o.procs[len(o.procs)-1]
}
func (o *utdFakeOS) Listeners() (queues, logs map[int]utdListener) {
	queues, logs = map[int]utdListener{}, map[int]utdListener{}
	p := o.proc()
	if p == nil || o.now.Sub(o.begun) < o.loading {
		return
	}
	if !p.setup.Protect {
		logs[utdLogGroup] = utdListener{}
		return
	}
	if !o.stuck {
		o.seq += 10
	}
	for i := range p.setup.Threads {
		queues[utdQueue+i] = utdListener{Waiting: o.waiting, Sequence: o.seq + o.waiting}
	}
	return
}
func (o *utdFakeOS) LoadNFT(s string) error        { o.scripts = append(o.scripts, s); return nil }
func (o *utdFakeOS) Seen() (uint64, uint64, error) { return o.seen / 100, o.seen, nil }
func (o *utdFakeOS) Command(c string, d time.Duration) (json.RawMessage, error) {
	o.commands = append(o.commands, c)
	if o.mute {
		return nil, errors.New("timeout")
	}
	if c == "reload-rules" {
		if o.reloadStuck {
			o.reloadStuck = false
			return nil, fmt.Errorf("no answer within %s", d)
		}
		b, _ := os.ReadFile(filepath.Join(utdState, "rules.good"))
		o.proc().rules = string(b)
	}
	return json.RawMessage(fmt.Sprintf(`{"decoder":{"bytes":%d}}`, o.read)), nil
}

type utdRig struct {
	*utdFakeOS
	u     *utdRuntime
	rules string // the file of the set
	c     *Config
}

func newUTDRig(t *testing.T, mode string) *utdRig {
	t.Helper()
	dir := t.TempDir()
	oldRun, oldState, oldLists := utdRunDir, utdState, listCopyDir
	utdRunDir, utdState, listCopyDir = filepath.Join(dir, "run"), filepath.Join(dir, "state"), filepath.Join(dir, "lists")
	t.Cleanup(func() { utdRunDir, utdState, listCopyDir = oldRun, oldState, oldLists })
	r := &utdRig{utdFakeOS: &utdFakeOS{t: t, now: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), free: 3000, loading: 5 * time.Second}, rules: filepath.Join(dir, "x.rules")}
	r.u = newUTDRuntime(r.utdFakeOS)
	r.u.now = func() time.Time { return r.now }
	r.write(utdTestRules)
	r.c = utdIOS(t, "utd engine standard\n memory-limit 600\n cpu-threads 2\n threat-inspection\n  threat "+mode+"\n  signature update A\nutd\n engine standard\ninterface eth1\n utd enable\n")
	r.c.UTD.Engine.Threat.Updates[0].File = r.rules // a path of this system
	if err := r.u.start(r.c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.u.stop)
	return r
}

func (r *utdRig) write(s string) {
	r.t.Helper()
	if err := os.WriteFile(r.rules, []byte(s), 0o644); err != nil {
		r.t.Fatal(err)
	}
	_ = os.Chtimes(r.rules, r.now, r.now)
}

// run lets seconds pass.
func (r *utdRig) run(seconds int) {
	for range seconds {
		r.u.step()
		for _, j := range r.u.takeJobs() {
			j()
		}
		r.now = r.now.Add(time.Second)
	}
}

func (r *utdRig) want(state string) UTDStatus {
	r.t.Helper()
	st := r.u.status(r.c)
	if st.State != state {
		r.t.Fatalf("state %s (%s), want %s", st.State, st.Reason, state)
	}
	return st
}

func TestUTDEngineStarts(t *testing.T) {
	r := newUTDRig(t, "protection")
	if len(r.scripts) != 1 || !strings.Contains(r.scripts[0], "queue num 4200-4201 bypass") {
		t.Fatal(r.scripts)
	}
	r.run(8)
	if st := r.want("starting"); !strings.Contains(st.Effect, "without inspection") {
		t.Errorf("effect %q", st.Effect)
	}
	r.run(8)
	if st := r.want("running"); st.Signatures.InUse != 3 || st.Signatures.Drop != 1 || r.checks != 1 {
		t.Errorf("%+v, %d checks", st.Signatures, r.checks)
	}
	// the next start of the router needs no check, and no source
	r.u.stop()
	_ = os.Remove(r.rules)
	r.checks = 0
	if err := r.u.start(r.c); err != nil {
		t.Fatal(err)
	}
	r.run(15)
	if st := r.want("running"); r.checks != 0 || st.Signatures.InUse != 3 {
		t.Errorf("%d checks, %d signatures", r.checks, st.Signatures.InUse)
	}
}

func TestUTDEngineDies(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.run(15)
	r.want("running")
	r.proc().gone, r.procs[0].why = true, "signal: segmentation fault"
	r.run(1)
	st := r.want("waiting")
	if !strings.Contains(st.Reason, "segmentation fault") || st.Engine.Restarts != 1 {
		t.Errorf("%+v", st.Engine)
	}
	r.run(10)
	r.want("running")
	// one that dies at once, always: the starts become rare
	r.loading = time.Hour
	n := len(r.procs)
	for range 3600 {
		if p := r.proc(); p != nil {
			p.gone, p.why = true, "exit status 1"
		}
		r.run(1)
	}
	if d := len(r.procs) - n; d < 10 || d > 25 {
		t.Errorf("%d starts in an hour", d)
	}
	r.loading = 0
	r.run(400)
	r.want("running")
}

func TestUTDEngineHangs(t *testing.T) {
	r := newUTDRig(t, "protection")
	r.run(15)
	r.want("running")
	r.stuck = true
	r.run(20)
	r.want("running") // nothing waits
	r.waiting = 7
	p := r.proc()
	r.run(12)
	if !p.gone || !strings.Contains(r.u.status(r.c).Engine.LastExit, "hung") {
		t.Fatalf("not killed: %+v", r.u.status(r.c).Engine)
	}
	r.stuck, r.waiting = false, 0
	r.run(60)
	r.want("running")
	// it takes packets, but does not answer
	r.mute = true
	p = r.proc()
	r.run(200)
	if !p.gone {
		t.Error("a mute engine lives on")
	}
}

func TestUTDEngineOverload(t *testing.T) {
	r := newUTDRig(t, "protection")
	r.run(15)
	r.waiting = 4096
	r.run(3)
	if st := r.want("overloaded"); st.Traffic.OverloadSeconds == 0 {
		t.Error("no seconds counted")
	}
	r.waiting = 3
	r.run(2)
	r.want("running")
	r.seen, r.read = 100000, 1000
	r.run(20)
	if m := r.u.status(r.c).Traffic.MissedBytes; m != 99000 {
		t.Errorf("missed %d", m)
	}
	r.u.clearCounters()
	r.seen, r.read = 100500, 1500
	r.run(20)
	if x := r.u.status(r.c).Traffic; x.Bytes != 500 || x.InspectedBytes != 500 || x.MissedBytes != 0 {
		t.Errorf("after clear: %+v", x)
	}
}

func TestUTDEngineEatsMemory(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.run(15)
	p := r.proc()
	p.mem = 700
	r.run(1)
	if !p.gone {
		t.Fatal("not killed")
	}
	r.run(1)
	if s := r.u.status(r.c).Engine.LastExit; !strings.Contains(s, "more than the limit of 600 MB") {
		t.Error(s)
	}
	// a machine without memory: a reason, not an attempt
	r.free = 100
	n := len(r.procs)
	r.run(300)
	if st := r.want("not running"); len(r.procs) != n || !strings.Contains(st.Reason, "not enough memory") {
		t.Errorf("%d starts, %s", len(r.procs)-n, st.Reason)
	}
	r.free = 3000
	r.run(70)
	r.want("running")
}

func TestUTDNewRules(t *testing.T) {
	r := newUTDRig(t, "protection")
	r.run(15)
	p := r.proc()
	r.write(utdTestRules + "alert ip any any -> any any (msg:\"new\"; sid:64510;)\n")
	r.run(30)
	if p.gone || !strings.Contains(p.rules, "64510") || r.u.status(r.c).Signatures.InUse != 4 {
		t.Fatalf("not read again by the running engine: %v\n%s", r.commands, p.rules)
	}
	// a reload that does not end: a new start with the new signatures
	r.reloadStuck = true
	r.write(utdTestRules + "alert ip any any -> any any (msg:\"newer\"; sid:64510;)\n")
	r.run(40)
	if r.want("running"); !p.gone || !strings.Contains(r.proc().rules, "newer") || r.u.status(r.c).Engine.Restarts != 0 {
		t.Fatal("a stuck reload")
	}
	p = r.proc()
	// broken ones: the engine refuses them, those in use stay
	r.check = func(string) (string, error) { return "Error: conf: everything is wrong\n", errors.New("exit status 1") }
	r.write("alert ip any any -> any any (msg:\"bad\"; sid:64511;)\n")
	r.run(30)
	st := r.want("running")
	if p.gone || st.Signatures.InUse != 4 || !strings.Contains(st.Signatures.Problem, "everything is wrong") {
		t.Errorf("%+v", st.Signatures)
	}
	n := r.checks
	r.run(300)
	if r.checks != n {
		t.Errorf("the same refused signatures were checked %d times more", r.checks-n)
	}
	// a file that is no rule set at all
	r.write("<html>not found</html>\n")
	r.run(30)
	if st = r.want("running"); st.Signatures.InUse != 4 || st.Sets[0].State != "stale" {
		t.Errorf("%+v", st.Sets[0])
	}
	// one of many refused: left out
	var b strings.Builder
	for i := range 30 {
		fmt.Fprintf(&b, "alert ip any any -> any any (msg:\"n\"; sid:%d;)\n", 64000+i)
	}
	r.check = func(s string) (string, error) {
		if strings.Contains(s, "sid:64006;") {
			return "Error: detect: error parsing signature \"alert ...\" from file x at line 7\n", errors.New("exit status 1")
		}
		return "", nil
	}
	r.write(b.String())
	r.run(30)
	if st = r.want("running"); st.Signatures.InUse != 29 || st.Signatures.Refused != 1 || strings.Contains(p.rules, "64006") {
		t.Errorf("%+v", st.Signatures)
	}
	// and a reload that does not fit beside the old signatures is a new start
	p.mem = 590
	r.write(b.String() + "alert ip any any -> any any (msg:\"n\"; sid:65000;)\n")
	r.run(60)
	if r.want("running"); !p.gone || !strings.Contains(r.proc().rules, "65000") || r.u.status(r.c).Engine.Restarts != 0 {
		t.Error("not started again with the new signatures, or counted as a failure")
	}
}

func TestUTDRulesNeedMemory(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.run(15)
	r.free = 150 // beside the running engine there is no room for a check
	r.write(utdTestRules + "alert ip any any -> any any (msg:\"new\"; sid:64510;)\n")
	p := r.proc()
	r.run(30)
	st := r.want("running")
	if p.gone || st.Signatures.InUse != 3 || !strings.Contains(st.Signatures.Problem, "force") {
		t.Fatalf("%+v", st.Signatures)
	}
	if _, err := r.u.again("A", true); err != nil {
		t.Fatal(err)
	}
	for range 60 { // the memory of the engine is free once it is gone
		if r.proc() == nil {
			r.free = 350
		}
		r.run(1)
	}
	if st = r.want("running"); !p.gone || st.Signatures.InUse != 4 {
		t.Errorf("%+v", st.Signatures)
	}
	if _, err := r.u.again("nothing", false); err == nil {
		t.Error("a set that is not configured")
	}
}

func TestUTDConfigurationChanges(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.run(15)
	p := r.proc()
	c := mustIOS(t, renderIOS(utdIOS(t, "utd engine standard\n memory-limit 600\n cpu-threads 2\n threat-inspection\n  threat protection\n  signature update A\n  signature id 64499 disable\nutd\n engine standard\n  fail close\ninterface eth1\n utd enable\n")))
	c.UTD.Engine.Threat.Updates[0].File = r.rules
	r.c = c
	if err := r.u.update(c); err != nil {
		t.Fatal(err)
	}
	if s := r.scripts[len(r.scripts)-1]; !strings.Contains(s, "queue num 4200-4201\n") {
		t.Error(s)
	}
	p.deaf = true
	r.run(3)
	if st := r.want("stopping"); !strings.Contains(st.Effect, "dropped") {
		t.Errorf("%+v", st)
	}
	r.run(40)
	st := r.want("running")
	if !p.gone || st.Signatures.InUse != 2 || strings.Contains(r.proc().rules, "64499") || !r.proc().setup.Protect || st.Engine.Restarts != 0 {
		t.Errorf("%+v\n%s", st, r.proc().rules)
	}
	// no signatures at all: nothing runs, and it is said
	c.UTD.Engine.Threat.Updates = nil
	if err := r.u.update(c); err != nil {
		t.Fatal(err)
	}
	r.run(15)
	if st = r.want("no signatures"); !strings.Contains(st.Reason, "signature update") {
		t.Error(st.Reason)
	}
}

// An engine started for protection with the signatures of detection drops nothing: said so.
func TestUTDDetectionToProtection(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.run(15)
	c := mustIOS(t, strings.Replace(renderIOS(r.c), "threat detection", "threat protection", 1))
	if !c.UTD.Engine.Threat.protects() {
		c = mustIOS(t, strings.Replace(renderIOS(r.c), "threat-inspection\n", "threat-inspection\n  threat protection\n", 1))
	}
	c.UTD.Engine.Threat.Updates[0].File = r.rules
	r.c = c
	if err := r.u.update(c); err != nil {
		t.Fatal(err)
	}
	only := false
	for range 40 {
		r.run(1)
		st := r.u.status(r.c)
		only = only || st.State == "reporting only"
		if st.State == "running" && !strings.Contains(r.proc().rules, "drop ") {
			t.Fatal("said to run, and nothing drops")
		}
	}
	if !only {
		t.Error("never said")
	}
	r.want("running")
}

func TestUTDLargeSet(t *testing.T) {
	r := newUTDRig(t, "detection")
	s := &r.c.UTD.Engine.Threat.Updates[0]
	if s.maxMB() != 64 {
		t.Error(s.maxMB())
	}
	s.MaxSize = 1
	r.write(utdTestRules + strings.Repeat("# a comment\n", 100000))
	r.run(15)
	if st := r.want("no signatures"); !strings.Contains(st.Reason, "signature set A: larger than max-size") {
		t.Error(st.Reason)
	}
	s.MaxSize = 0
	if err := r.u.update(r.c); err != nil {
		t.Fatal(err)
	}
	r.run(40)
	r.want("running")
}

// Signatures must leave room for the traffic within the limit.
func TestUTDLimitHasRoomForTraffic(t *testing.T) {
	r := newUTDRig(t, "detection")
	var b strings.Builder
	for i := range 60000 {
		fmt.Fprintf(&b, "alert ip any any -> any any (msg:\"n\"; sid:%d;)\n", 1000000+i)
	}
	r.write(b.String()) // 510 MB and 150 for the traffic, of 600
	r.run(30)
	if st := r.want("no signatures"); r.checks != 0 || !strings.Contains(st.Reason, "for the traffic") {
		t.Errorf("%d checks, %s", r.checks, st.Reason)
	}
}

func TestUTDNotInstalled(t *testing.T) {
	r := newUTDRig(t, "detection")
	r.missing = true
	r.run(30)
	if st := r.u.status(r.c); st.State != "no signatures" || !strings.Contains(st.Reason, "not installed") {
		t.Errorf("%s: %s", st.State, st.Reason)
	}
}

func TestUTDShow(t *testing.T) {
	r := newUTDRig(t, "protection")
	r.run(15)
	r.u.events.line(utdSeedEvent(64496, "blocked"), r.now, false)
	old := utdRT
	utdRT = r.u
	defer func() { utdRT = old }()
	mux := newAPIMux()
	registerUTDAPI(mux, func() *Config { return r.c })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	show := func(s string) string { return cliRun(t, c, out, s) }
	if s := show("show utd engine standard signatures contains critical"); !strings.Contains(s, "1:64496") || strings.Contains(s, "64499") {
		t.Error(s)
	}
	wantLines(t, show("show utd engine standard signatures id 64499"), "TEST own")
	wantLines(t, show("show utd engine standard logging events 5"), "drop  [1:64496:1]", "192.0.2.1:1234 -> 198.51.100.1:80")
	wantLines(t, show("show utd engine standard status"), "Intrusion detection: running", "let through (fail open)", "3 in use, 1 of them drop", "Alerts: 1, dropped 1")
	wantLines(t, show("show utd engine standard config"), "Threat: protection", "Memory limit: 600 MB")
	wantLines(t, show("show utd engine standard statistics"), "Alerts: 1, dropped 1")
	wantLines(t, show("show utd engine standard signature update status"), "Signature set A", "State: ok", "Lines that are no signature that can be used: 3", "Chosen: 3 signatures")
	wantLines(t, show("utd signature update A force"), "Reading 1 signature set;")
	show("clear utd engine standard logging events")
	wantLines(t, show("show utd engine standard logging events"), "No alerts.")
	st := r.u.status(r.c)
	p := &promWriter{seen: map[string]bool{}}
	p.utd(&st)
	if !strings.Contains(p.b.String(), "bgprouter_utd_up 1") || !strings.Contains(p.b.String(), "bgprouter_utd_drops_total 1") {
		t.Error(p.b.String())
	}
}
