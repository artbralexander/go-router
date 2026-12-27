package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const roleConfig = `hostname edge
router-id 192.0.2.1
enable secret topsecret
enable secret level 7 sevensecret
parser view OPS
 secret opssecret
 commands exec include show version
 commands exec include show ip route
 commands exec include all ping
 commands exec include configure terminal
 commands exec include show running-config
 commands exec include write memory
 commands configure include interface
 commands configure include-exclusive all ip prefix-list
 commands interface include description
 commands interface include shutdown
parser view LOOK
 commands exec include all show
 commands exec exclude show running-config
 commands exec exclude show ip bgp
parser view BOTH superview
 secret bothsecret
 view OPS
 view LOOK
privilege exec level 5 clear counters
privilege exec level 7 configure terminal
privilege configure all level 7 interface
privilege exec level 10 show logging
username admin secret adminpw12
username olga view OPS secret olgapw12
ntp authentication-key 5 md5 ntpsecret
snmp-server community writers rw
ip http server 127.0.0.1:0
ip ssh server
username nobody ssh secret $6$abcdefgh$abc
username nobody ssh view OPS
ip prefix-list P seq 5 permit 192.0.2.0/24
interface eth0
 description uplink
 ip address 198.51.100.1 255.255.255.0
interface eth1
 ip address 203.0.113.1 255.255.255.0
`

func roleRig(t *testing.T) *modelRig {
	t.Helper()
	g := newModelRig(t, roleConfig, "eth0", "eth1")
	old := roleRT.Load()
	roleRT.Store(compileRoles(g.r.config())) // the model does not start units
	tries := enableTries
	enableTries = &tryLimit{now: time.Now, users: map[string]*tryState{}}
	t.Cleanup(func() { roleRT.Store(old); enableTries = tries })
	return g
}

// as runs lines as a session on the API socket with this role.
func (g *modelRig) as(level int, view string, lines ...string) string {
	h := newHostedCLI(g.r, "olga", level, view)
	h.local, h.uid, h.pid, h.c.priv = true, 65534, 4242, level
	return h.runLines(context.Background(), lines).Output
}

func TestRolesRoundTrip(t *testing.T) {
	c, err := parseIOS(roleConfig + "parser view ABBR\n commands exec include sh ip ro\n commands interface exclude desc\n commands exec include no such thing\n")
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, want := range []string{" commands exec include show ip route\n", " commands interface exclude description\n", " commands exec include no such thing\n",
		"privilege configure all level 7 interface\n", "parser view BOTH superview\n", "username nobody ssh view OPS\n", "username olga view OPS secret $6$",
		"enable secret level 7 $6$", " commands configure include-exclusive all ip prefix-list\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := renderIOS(c2); got != text {
		t.Error("not the same after a round trip")
	}
	red := redactIOS(text)
	js, _ := json.Marshal(redactedConfig(c))
	for _, s := range []string{c.Roles.Enable[0].Secret, c.Roles.Enable[1].Secret, c.Roles.Views[0].Secret, c.Web.Users[0].Password} {
		if s == "" || strings.Contains(red, s) || strings.Contains(string(js), s) {
			t.Errorf("secret %q is shown", s)
		}
	}
	for _, bad := range []string{
		"ip ssh server\nusername x ssh secret $6$a$b\nusername x ssh view NONE\n", "parser view root\n secret x\n",
		"parser view A superview\n view B\n", "parser view A superview\nparser view B superview\n view A\n",
		"parser view A superview\n commands exec include show version\n", "parser view A\n view B\n",
		"privilege exec level 5 show version\nprivilege exec level 6 show version\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestRoleDecisions(t *testing.T) {
	c, err := parseIOS(roleConfig)
	if err != nil {
		t.Fatal(err)
	}
	rt := compileRoles(c)
	exec := func(level int, view, line string) bool {
		root := cliTree()
		_, canon, _, err := parseCanon(root, line, true)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		ok, _ := rt.policy(level, view).allowExec(roleToks(root, canon))
		return ok
	}
	conf := func(level int, view string, lines ...string) bool {
		var path []cfgStep
		mode := modeGlobal
		for _, l := range lines {
			s, sub, ok := cfgLineStep(mode, l)
			if !ok {
				t.Fatalf("%s: does not parse in %s", l, mode)
			}
			path, mode = append(path, s), sub
		}
		return rt.policy(level, view).allowConfig(path)
	}
	for _, x := range []struct {
		level int
		view  string
		line  string
		want  bool
	}{
		{15, "OPS", "show version", true}, {15, "OPS", "show ip route", true},
		{15, "OPS", "show ip route 192.0.2.1", true},     // a parameter
		{15, "OPS", "show ip route summary", false},      // another command
		{15, "OPS", "show ip route vrf RED", false},      // the same
		{15, "OPS", "show ip bgp", false},                //
		{15, "OPS", "ping 192.0.2.1 repeat 3", true},     // all
		{15, "OPS", "copy running-config /tmp/x", false}, //
		{15, "OPS", "exit", true}, {15, "OPS", "show privilege", true}, {15, "OPS", "enable", true},
		{15, "LOOK", "show ip bgp summary", false}, {15, "LOOK", "show ip ospf neighbor", true},
		{15, "LOOK", "show running-config interface eth0", false}, {15, "LOOK", "reload", false},
		{15, "BOTH", "show running-config", true}, {15, "BOTH", "show ip ospf", true}, {15, "BOTH", "show ip bgp", false},
		{15, "GONE", "show version", false}, {15, "GONE", "exit", true},
		{1, "", "show version", true}, {1, "", "clear counters", false}, {5, "", "clear counters", true},
		{5, "", "show logging", false}, {10, "", "show logging", true}, {5, "", "show logging persistent", false},
		{7, "", "configure terminal", true}, {7, "", "reload", false}, {14, "", "write memory", false},
	} {
		if got := exec(x.level, x.view, x.line); got != x.want {
			t.Errorf("level %d view %q: %s: %v, want %v", x.level, x.view, x.line, got, x.want)
		}
	}
	for _, x := range []struct {
		level int
		view  string
		lines []string
		want  bool
	}{
		{15, "OPS", []string{"interface eth0"}, true},
		{15, "OPS", []string{"interface eth0", "description x y shutdown"}, true},
		{15, "OPS", []string{"interface eth0", "ip address 192.0.2.1 255.255.255.0"}, false},
		{15, "OPS", []string{"hostname x"}, false},
		{15, "OPS", []string{"ip prefix-list P seq 5 permit 192.0.2.0/24"}, true},
		{15, "LOOK", []string{"interface eth0"}, false},
		{7, "", []string{"interface eth0", "ip address 192.0.2.1 255.255.255.0"}, true},
		{7, "", []string{"hostname x"}, false}, {6, "", []string{"interface eth0"}, false},
	} {
		if got := conf(x.level, x.view, x.lines...); got != x.want {
			t.Errorf("level %d view %q: %q: %v, want %v", x.level, x.view, x.lines, got, x.want)
		}
	}
	// include-exclusive: no other view gets it, however wide its own rules are
	c, err = parseIOS("router-id 192.0.2.1\nparser view A\n commands exec include-exclusive show version\nparser view B\n commands exec include all show\nparser view C superview\n view A\n view B\n")
	if err != nil {
		t.Fatal(err)
	}
	rt = compileRoles(c)
	if !exec(15, "A", "show version") || exec(15, "B", "show version") || !exec(15, "C", "show version") || !exec(15, "B", "show clock") {
		t.Error("include-exclusive")
	}
	if rt.policy(15, "") != nil {
		t.Error("level 15 is restricted")
	}
}

// What the view permits works, and "?" shows that and nothing else.
func TestViewSession(t *testing.T) {
	g := roleRig(t)
	wantLines := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in\n%s", w, out)
			}
		}
	}
	wantLines(g.as(15, "OPS", "show parser view", "sh ver", "show privilege"), "Current view is 'OPS'", "bgprouter", "Current privilege level is 15")
	out := g.as(15, "OPS", "show ?")
	wantLines(out, "version", "running-config", "privilege", "ip ")
	for _, no := range []string{"bgp", "logging", "firewall", "vrf"} {
		if strings.Contains(out, "  "+no) {
			t.Errorf("help shows %s:\n%s", no, out)
		}
	}
	if out := g.as(15, "OPS", "?"); strings.Contains(out, "reload") || strings.Contains(out, "api") || !strings.Contains(out, "configure") {
		t.Errorf("help:\n%s", out)
	}
	out = g.as(15, "OPS", "configure terminal", "?", "interface eth0", "?")
	wantLines(out, "interface", "description", "shutdown")
	for _, no := range []string{"  hostname", "  router", "  mtu", "  username"} {
		if strings.Contains(out, no) {
			t.Errorf("configuration help shows%s:\n%s", no, out)
		}
	}
	out = g.as(15, "OPS", "configure terminal", "interface eth0", "description new uplink", "shutdown", "ip prefix-list P seq 10 permit 198.51.100.0/24", "end", "write memory")
	wantLines(out, "[OK]")
	text := renderIOS(g.r.config())
	wantLines(text, " description new uplink\n", " shutdown\n", "seq 10 permit 198.51.100.0/24", "ip address 198.51.100.1 255.255.255.0")
	out = g.as(15, "OPS", "show running-config")
	wantLines(out, "interface eth0", "description new uplink", "ip prefix-list P")
	for _, no := range []string{"ip address", "hostname", "username", "parser", "enable", "writers", "ntp", "$6$"} {
		if strings.Contains(out, no) {
			t.Errorf("the view sees %q:\n%s", no, out)
		}
	}
	// show commands that take their part from the configuration
	if out := g.as(15, "LOOK", "show ip protocols", "show ip sla configuration", "show route-map"); strings.Contains(out, "%") {
		t.Errorf("show commands:\n%s", out)
	}
	// the session is registered with the router, as any other
	t0 := time.Now()
	if out := g.as(15, "OPS", "configure terminal lock"); !strings.Contains(out, "Invalid input") { // a word the view does not have
		t.Errorf("lock:\n%s", out)
	}
	if out := g.as(7, "", "configure terminal", "end"); strings.Contains(out, "Invalid") || time.Since(t0) > sessionWait {
		t.Errorf("after %s:\n%s", time.Since(t0), out)
	}
	// a level: what "privilege" gives works with full rights, and secrets stay hidden
	out = g.as(7, "", "configure terminal", "interface eth1", "ip address 203.0.113.9 255.255.255.0", "end", "show running-config")
	wantLines(out, "203.0.113.9")
	for _, no := range []string{"writers rw", "$6$", "ntpsecret"} {
		if strings.Contains(out, no) {
			t.Errorf("level 7 sees %q:\n%s", no, out)
		}
	}
}

// Everything a user with a restricted account might try on the command line. Nothing may
// change, and nothing may be shown.
func TestViewSessionEscapes(t *testing.T) {
	g := roleRig(t)
	before := renderIOS(g.r.config())
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("hostname fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, lines := range [][]string{
		{"show ip bgp"}, {"show startup-config"}, {"more system:running-config"}, {"show tech-support"}, {"show archive"},
		{"show version | redirect /tmp/x"},
		{"api get /api/config/ios"}, {"api post /api/config/merge", "hostname pwned"}, {"ap g /api/config/raw?secrets=1"},
		{"copy running-config " + secretFile + ".out"}, {"copy " + secretFile + " running-config"}, {"configure replace " + secretFile},
		{"rollback running-config last 1"}, {"configure terminal", "do show ip bgp"}, {"configure terminal", "do show startup-config"},
		{"configure terminal", "hostname pwned"}, {"configure terminal", "interface eth0", "hostname pwned"},
		{"configure terminal", "no hostname"}, {"configure terminal", "no username admin"}, {"configure terminal", "no parser view OPS"},
		{"configure terminal", "parser view OPS", "commands exec include all show"},
		{"configure terminal", "username olga secret newpassword"}, {"configure terminal", "enable secret newpassword"},
		{"configure terminal", "interface eth0", "ip address 192.0.2.77 255.255.255.0"}, {"configure terminal", "interface eth0", "no ip address"},
		{"configure terminal", "no interface eth0"},       // it holds an address the view may not touch
		{"configure terminal", "interface eth0", "no ip"}, // a part of a hidden command
		{"configure terminal", "event manager applet X"},  // runs commands as root
		{"configure terminal", "kron policy-list X"},      // the same
		{"conf t", "hostn pwned"}, {"configure terminal lock"}, {"clear configuration lock"},
		{"configure terminal", "interface eth0", "do configure replace " + secretFile},
		{"reload"}, {"enable view LOOK", "wrong"}, {"enable", "wrong"}, {"enable 7", "wrong"}, {"disable"},
	} {
		out := g.as(15, "OPS", lines...)
		if now := renderIOS(g.r.config()); now != before {
			t.Fatalf("%q changed the configuration:\n%s\n%s", lines, out, strings.Join(contextualDiff(before, now, true), "\n"))
		}
		for _, s := range []string{"pwned\n", "198.51.100.1", "writers", "ntpsecret", "fromfile", "$6$", "BGP router"} {
			if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(out, "hostname pwned", ""), "hostn pwned", ""), s) {
				t.Errorf("%q shows %q:\n%s", lines, s, out)
			}
		}
		if !strings.Contains(out, "%") {
			t.Errorf("%q was not refused:\n%s", lines, out)
		}
	}
	if _, err := os.Stat(secretFile + ".out"); err == nil {
		t.Error("a file was written")
	}
	// a line break is not a second line
	h := newHostedCLI(g.r, "olga", 15, "OPS")
	for _, l := range []string{"show version\nreload", "description x\rhostname y", "a\x00b", "\x1b[2J", strings.Repeat("x", hostedMaxLine+1)} {
		if h.feed(CLIHostLine{Line: l}) == nil {
			t.Errorf("accepted %.20q", l)
		}
	}
	// the last line of defence: a change that touches anything else is refused as a whole
	p := roleRT.Load().policy(15, "OPS")
	for _, x := range [][2]string{
		{"hostname edge", "hostname edgy"}, {" ip address 198.51.100.1 255.255.255.0\n", ""},
		{"interface eth0\n", "interface eth9\n"}, {"username olga view OPS", "username olga view LOOK"},
	} {
		if after := strings.Replace(before, x[0], x[1], 1); after == before || p.permitChange(before, after) == nil {
			t.Errorf("%q -> %q was permitted", x[0], x[1])
		}
	}
	if err := p.permitChange(before, strings.Replace(before, " description uplink\n", "", 1)); err != nil {
		t.Errorf("a permitted change: %v", err)
	}
}

func TestLevelSessionEscapes(t *testing.T) {
	g := roleRig(t)
	before := renderIOS(g.r.config())
	for _, x := range []struct {
		level int
		lines []string
	}{
		{1, []string{"clear counters"}}, {1, []string{"configure terminal", "hostname x"}}, {6, []string{"configure terminal"}},
		{7, []string{"configure terminal", "hostname x"}}, {7, []string{"write memory"}}, {7, []string{"show logging"}},
		{7, []string{"configure terminal", "privilege exec level 1 reload"}}, {7, []string{"reload"}},
		{7, []string{"api get /api/bgp/neighbors"}}, {7, []string{"configure terminal", "interface eth0", "do write memory"}},
		{7, []string{"configure replace startup-config"}}, {14, []string{"rollback running-config last 1"}},
	} {
		out := g.as(x.level, "", x.lines...)
		if now := renderIOS(g.r.config()); now != before || !strings.Contains(out, "%") {
			t.Errorf("level %d: %q was not refused:\n%s", x.level, x.lines, out)
		}
	}
}

func TestEnable(t *testing.T) {
	g := roleRig(t)
	has := func(out, want string) {
		t.Helper()
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	has(g.as(1, "", "enable 7", "sevensecret", "show privilege"), "level is 7")
	has(g.as(1, "", "enable", "topsecret", "show privilege", "disable 3", "show privilege"), "level is 3")
	has(g.as(1, "", "enable 9"), "No password set")
	has(g.as(15, "OPS", "enable view BOTH", "bothsecret", "show parser view"), "'BOTH'")
	has(g.as(15, "OPS", "enable", "topsecret", "show parser view", "show ip bgp summary"), "'root'")
	has(g.as(15, "", "enable view LOOK", "show parser view"), "'LOOK'")                    // from the root view
	has(g.as(15, "", "enable view LOOK", "enable view OPS", "x", "y", "z"), "Bad secrets") // and no way back without one
	has(g.as(15, "", "enable view LOOK", "configure terminal"), "Invalid input")           //
	// a view without a password and one that does not exist answer alike
	enableTries.users = map[string]*tryState{}
	a := g.as(15, "OPS", "enable view LOOK", "", "", "")
	enableTries.users = map[string]*tryState{}
	b := g.as(15, "OPS", "enable view NONE", "", "", "")
	if a != b || !strings.Contains(a, "Bad secrets") {
		t.Errorf("%q and %q", a, b)
	}
	// guessing gets slower, across sessions, and the right password does not help while waiting
	now := time.Unix(1000, 0)
	enableTries = &tryLimit{now: func() time.Time { return now }, users: map[string]*tryState{}}
	for i := 0; i < 5; i++ {
		g.as(1, "", "enable", "a", "b", "c")
	}
	has(g.as(1, "", "enable", "topsecret"), "too many wrong passwords")
	now = now.Add(tryMaxWait + time.Second)
	has(g.as(1, "", "enable", "topsecret", "show privilege"), "level is 15")
	guesses := 0
	for d := time.Duration(0); d < 24*time.Hour; d += time.Second {
		if enableTries.wait("x") == nil {
			guesses++
			enableTries.check("x", func() bool { return false })
		}
		now = now.Add(time.Second)
	}
	if guesses > 310 {
		t.Errorf("%d guesses in a day", guesses)
	}
}

// viewPeer serves a router's socket API with the peer's credentials given.
func viewPeer(t *testing.T, r *Router, uid, pid *atomic.Int64) string {
	srv := httptest.NewUnstartedServer(r.webHandler(nil))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		ctx = context.WithValue(markAPISocket(ctx, c), peerUIDKey{}, int(uid.Load()))
		return context.WithValue(ctx, peerPIDKey{}, int(pid.Load()))
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// The end of the request that brought a line must not touch the command of the next line:
// it once dropped its output and interrupted it, when its watcher ran late.
func TestHostedLateEndOfRequest(t *testing.T) {
	n := 3000
	if testing.Short() {
		n = 300
	}
	h := newHostedCLI(nil, "u", 1, "")
	defer h.close()
	go func() {
		for {
			l, err := h.readLine("> ")
			if err != nil {
				return
			}
			fmt.Fprintln(h, l)
		}
	}()
	request := func() string {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out strings.Builder
		h.follow(ctx.Done(), func(e CLIHostEvent) { out.WriteString(e.Out) })
		return out.String()
	}
	request()
	for i := range n {
		l := fmt.Sprint("line ", i)
		if err := h.feed(CLIHostLine{Line: l}); err != nil {
			t.Fatal(err)
		}
		if got := request(); got != l+"\n" {
			t.Fatalf("line %d: output %q", i, got)
		}
	}
}

// The client hears that the session waits, sends its next line and hangs up before the
// request that told it has returned: the next command still runs, and its output arrives.
func TestHostedNextLineBeforeRequestReturns(t *testing.T) {
	h := newHostedCLI(nil, "u", 1, "")
	defer h.close()
	var cut atomic.Bool
	go func() {
		for {
			l, err := h.readLine("> ")
			if err != nil {
				return
			}
			select {
			case <-h.context().Done():
				cut.Store(true)
			case <-time.After(50 * time.Millisecond):
			}
			fmt.Fprintln(h, l)
		}
	}()
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	h.follow(ctx.Done(), func(e CLIHostEvent) {
		if err := h.feed(CLIHostLine{Line: "next"}); err != nil {
			t.Error(err)
		}
		hangUp()
		time.Sleep(20 * time.Millisecond)
	})
	var out strings.Builder
	h.follow(nil, func(e CLIHostEvent) { out.WriteString(e.Out) })
	if out.String() != "next\n" || cut.Load() {
		t.Errorf("output %q, interrupted %v", out.String(), cut.Load())
	}
}

// The CLI program of a view's user, and the same user going around it.
func TestViewUserOnTheSocket(t *testing.T) {
	g := roleRig(t)
	uid, pid := 65534, os.Getpid()
	if _, name := socketLevel(httptest.NewRequest("GET", "/", nil).WithContext(context.WithValue(context.Background(), peerUIDKey{}, uid))); name != "nobody" {
		t.Skip("no user nobody (uid 65534) here")
	}
	var peer, proc atomic.Int64
	peer.Store(int64(uid))
	proc.Store(int64(pid))
	addr := viewPeer(t, g.r, &peer, &proc)
	run := func(cmds ...string) (string, int) {
		var out strings.Builder
		c := &cliCtx{api: addr, out: &out, host: "r"}
		if !c.aaaStart() {
			t.Fatal("no session")
		}
		defer c.aaaStop()
		if !cliAAA.hosted.Load() {
			t.Fatal("the session is not hosted")
		}
		defer cliAAA.hosted.Store(false)
		rc := c.runAttached(cmds)
		return out.String(), rc
	}
	if out, rc := run("show version", "show parser view"); rc != 0 || !strings.Contains(out, "'OPS'") {
		t.Errorf("%d\n%s", rc, out)
	}
	if out, rc := run("show version", "show ip bgp"); rc != 1 || !strings.Contains(out, "% Invalid input") {
		t.Errorf("%d\n%s", rc, out)
	}
	if out, rc := run("configure terminal", "interface eth1", "description by view", "end"); rc != 0 || !strings.Contains(renderIOS(g.r.config()), " description by view\n") {
		t.Errorf("%d\n%s", rc, out)
	}

	raw := func(method, path, body string, hdr ...string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("X-Requested-With", "bgprouter")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := make([]byte, 4096)
		n, _ := resp.Body.Read(b)
		return resp.StatusCode, string(b[:n])
	}
	// every endpoint there is, whatever is added later
	for _, e := range apiRegistry.all() {
		if strings.HasPrefix(e.Path, "/api/cli/") || strings.HasPrefix(e.Path, "/api/aaa/session") || e.Path == "/api/aaa/command" || e.Path == "/api/system/session" {
			continue
		}
		m := orStr(e.Method, "GET")
		p := strings.NewReplacer("{id}", "1", "{name}", "x").Replace(e.Path)
		if code, body := raw(m, p, ""); code != http.StatusForbidden {
			t.Errorf("%s %s: %d %.80s", m, p, code, body)
		}
	}
	for _, h := range [][]string{{hdrCandidate, "1"}, {hdrRemote, "1"}, {hdrUser, "root"}, {"Authorization", "Basic YWRtaW46eA=="}} {
		if code, _ := raw("GET", "/api/config/ios", "", h...); code != http.StatusForbidden {
			t.Errorf("with %s: %d", h[0], code)
		}
	}
	for _, p := range []string{"/api//config/ios", "/api/./config/ios", "/x/../api/config/ios", "/API/config/ios", "/metrics"} {
		if code, body := raw("GET", p, ""); code == 200 && strings.Contains(body, "edge") {
			t.Errorf("%s: %s", p, body)
		}
	}

	// an administrator's session is not the user's, although its number is known
	admin := &aaaSession{Kind: "con", User: "root", uid: 0, pid: 77777, Priv: 15}
	aaaRT.open(admin)
	defer aaaRT.close(admin, 0, "test")
	h := newHostedCLI(g.r, "root", 15, "")
	h.sess = admin
	admin.hosted.Store(h)
	go h.run()
	defer h.close()
	for _, p := range []string{"/api/cli/line", "/api/cli/open", "/api/cli/help", "/api/cli/complete", "/api/cli/interrupt", "/api/cli/run"} {
		if code, _ := raw("POST", p, `{"line":"show running-config","lines":["show running-config"]}`, aaaSessionHeader, admin.ID); code != http.StatusForbidden {
			t.Errorf("%s with a foreign session: %d", p, code)
		}
	}
	// a user of a view cannot start in another one, or in none
	mine := &aaaSession{Kind: "vty", User: "nobody", uid: uid, pid: pid, Priv: 15, view: "OPS"}
	aaaRT.open(mine)
	defer aaaRT.close(mine, 0, "test")
	if code, _ := raw("POST", "/api/cli/open", `{"view":"LOOK"}`, aaaSessionHeader, mine.ID); code != http.StatusForbidden {
		t.Errorf("opened another view: %d", code)
	}
	if _, body := raw("POST", "/api/cli/run", `{"lines":["show ip bgp","show parser view"]}`, aaaSessionHeader, mine.ID); !strings.Contains(body, "Invalid input") || !strings.Contains(body, "'OPS'") {
		t.Errorf("run: %s", body)
	}
	// root is never limited: the way back
	peer.Store(0)
	http.DefaultTransport.(*http.Transport).CloseIdleConnections() // the peer belongs to the connection
	if code, body := raw("GET", "/api/config/ios", ""); code != 200 {
		t.Errorf("root: %d %s", code, body)
	}
}

func TestViewUserOnTheWeb(t *testing.T) {
	g := roleRig(t)
	c := g.r.config()
	srv := httptest.NewServer(g.r.webHandler(c.Web))
	defer srv.Close()
	do := func(user, pass, method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.SetBasicAuth(user, pass)
		req.Header.Set("X-Requested-With", "bgprouter")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var sb strings.Builder
		buf := make([]byte, 8192)
		for {
			n, err := resp.Body.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, sb.String()
	}
	for _, p := range []string{"/api/config/ios", "/api/system", "/api/bgp/neighbors", "/metrics", "/api/roles", "/api/logs"} {
		if code, _ := do("olga", "olgapw12", "GET", p, ""); code != http.StatusForbidden {
			t.Errorf("GET %s: %d", p, code)
		}
	}
	if code, _ := do("olga", "olgapw12", "POST", "/api/config", "hostname pwned\n"); code != http.StatusForbidden {
		t.Errorf("POST /api/config: %d", code)
	}
	run := `{"lines":["show parser view","show ip bgp","enable","topsecret","show privilege"]}`
	code, body := do("olga", "olgapw12", "POST", "/api/cli/run", run)
	if code != 200 || !strings.Contains(body, "'OPS'") || !strings.Contains(body, "Invalid input") || !strings.Contains(body, "level is 15") {
		t.Errorf("%d %s", code, body)
	}
	// the password counted for that script only
	if code, _ := do("olga", "olgapw12", "GET", "/api/config/ios", ""); code != http.StatusForbidden {
		t.Errorf("after enable: %d", code)
	}
	if _, body := do("olga", "olgapw12", "POST", "/api/cli/run", `{"lines":["show parser view"]}`); !strings.Contains(body, "'OPS'") {
		t.Errorf("after enable: %s", body)
	}
	if code, body := do("admin", "adminpw12", "POST", "/api/cli/run", `{"lines":["show parser view all"]}`); code != 200 || !strings.Contains(body, "Superview BOTH") {
		t.Errorf("admin: %d %s", code, body)
	}
	// what only the socket answers stays there
	if _, body := do("admin", "adminpw12", "POST", "/api/cli/run", `{"lines":["ping 127.0.0.1"]}`); !strings.Contains(body, "local API socket only") {
		t.Errorf("a web script reached a local endpoint: %s", body)
	}
}

func TestViewFromAAA(t *testing.T) {
	if avViewName("shell:cli-view-name=OPS") != "OPS" || avViewName("cli-view-name*OPS") != "OPS" || avViewName("shell:priv-lvl=15") != "" {
		t.Error("attribute")
	}
	p := &radiusPacket{}
	p.add(radVendorSpecific, radiusCiscoAVPair("shell:priv-lvl=15"))
	p.add(radVendorSpecific, radiusCiscoAVPair("shell:cli-view-name=OPS"))
	if v := radiusView(p); v != "OPS" {
		t.Errorf("RADIUS: %q", v)
	}
	// a view the server names is known, or the login fails: never without one
	g := roleRig(t)
	f := newAAAFakeServers(t, "127.0.0.1:0")
	defer f.close()
	c := aaaTestConfig(f, "127.0.0.1")
	c.Web = g.r.config().Web
	c.RouterID = "192.0.2.1"
	c.AAA.HTTP = &AAAHTTP{}
	if err := c.AAA.validate(c); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.view = map[string]string{"alice": "OPS", "bob": "NONE", "1000": "OPS", "1001": "NONE"}
	f.users["1000"], f.users["1001"], f.priv["1000"], f.priv["1001"] = "x", "x", 15, 15
	f.mu.Unlock()
	aaaRT.configure(c)
	defer aaaRT.configure(nil)
	a := newWebAuth(c.Web)
	login := func(u, p string) (int, privInfo) {
		req := httptest.NewRequest("GET", "/api/system", nil)
		req.RemoteAddr = "192.0.2.50:1234"
		req.SetBasicAuth(u, p)
		w := httptest.NewRecorder()
		who, _ := a.checkUser(w, req)
		return w.Code, who
	}
	for _, exec := range []string{"RADIUS", "TACACS+"} { // the view from the login, then from exec authorization
		if exec == "RADIUS" {
			c.AAA.AuthorExec = nil
		} else {
			c.AAA.AuthorExec = []AAAList{{Name: "default", Methods: []string{"group TAC"}}}
			c.AAA.Authentication[0].Methods = []string{"group TAC", "local"}
		}
		aaaRT.configure(c)
		aaaRT.clear("", "alice")
		_, _ = login("alice", "wonderland") // a cleared login is asked once more
		if code, who := login("alice", "wonderland"); code != 200 || who.view != "OPS" {
			t.Errorf("%s: %d %+v", exec, code, who)
		}
		if code, who := login("bob", "builder"); code == 200 {
			t.Errorf("%s: logged in with an unknown view: %+v", exec, who)
		}
	}

	// the CLI session of an SSH user
	var uid, pid atomic.Int64
	uid.Store(1000)
	pid.Store(aaaTestProcess(t))
	srv := aaaSocketRig(t, c, &uid, &pid)
	code, body := aaaDo(t, srv, "POST", "/api/aaa/session", "", 0, `{"remote":"192.0.2.9"}`)
	var s AAASessionInfo
	_ = json.Unmarshal([]byte(body), &s)
	if code != 200 || !s.Hosted {
		t.Errorf("session: %d %s", code, body)
	}
	if code, _ := aaaDo(t, srv, "GET", "/api/config/ios", s.ID, 0, ""); code != http.StatusForbidden {
		t.Errorf("the view's user reads the configuration: %d", code)
	}
	uid.Store(1001)
	if code, body := aaaDo(t, srv, "POST", "/api/aaa/session", "", 0, `{"remote":"192.0.2.9"}`); code != http.StatusForbidden {
		t.Errorf("a session with an unknown view: %d %s", code, body)
	}
	aaaRT.clear("", "1000")
	aaaRT.clear("", "alice")
}

// A command that is running can be interrupted, and a client that goes away does not
// leave one behind.
func TestHostedInterrupt(t *testing.T) {
	g := roleRig(t)
	h := newHostedCLI(g.r, "olga", 15, "")
	h.local = true
	hang := make(chan struct{}, 4)
	var inner http.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/api/diag/") {
			w.Write([]byte(`{"type":"start"}` + "\n"))
			<-req.Context().Done()
			hang <- struct{}{}
			return
		}
		g.r.webHandler(nil).ServeHTTP(w, req)
	})
	g.r.cliHandler.Store(&inner)
	defer g.r.cliHandler.Store(nil)
	go h.run()
	defer h.close()
	emit := func(CLIHostEvent) {}
	h.follow(nil, emit)
	for i := 0; i < 2; i++ {
		if err := h.feed(CLIHostLine{Line: "ping 192.0.2.1"}); err != nil {
			t.Fatal(err)
		}
		gone := make(chan struct{})
		time.AfterFunc(50*time.Millisecond, func() {
			if i == 0 {
				h.interrupt()
			} else {
				close(gone)
			}
		})
		h.follow(gone, emit)
		select {
		case <-hang:
		case <-time.After(5 * time.Second):
			t.Fatal("the request still runs")
		}
	}
	waitUntil(t, "the prompt", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.waiting })
	if err := h.feed(CLIHostLine{Line: "show parser view"}); err != nil {
		t.Fatal(err)
	}
	out := ""
	h.follow(nil, func(e CLIHostEvent) { out += e.Out })
	if !strings.Contains(out, "root") {
		t.Errorf("after an interrupt: %q", out)
	}
}

// The commands of a restricted session run inside the daemon, as root. What they do with
// files, processes and the environment was reviewed; a new use must be too.
func TestCLIFilesTouchNothingLocal(t *testing.T) {
	reviewed := map[string][]string{
		"cli.go":            {"os.Stdout", "os.Stdin", "os.Stderr", "os.UserHomeDir"},                  // runCLI and interactive: the CLI program only
		"cli_attach.go":     {"os.Stdin", "os.Stdout", "os.UserHomeDir", "os.Signal", "os.Interrupt"},  // the CLI program only
		"cli_aaa.go":        {"os.Getenv"},                                                             // aaaStart: the CLI program only
		"cli_capture.go":    {"os.OpenFile", "os.O_WRONLY", "os.O_CREATE", "os.O_EXCL", "os.ErrExist"}, // the daemon's side of the API
		"cli_cfgmgmt.go":    {"os.Getenv"},                                                             // cliUser: a hosted session has its name already
		"cli_diag.go":       {"os.Signal", "os.Interrupt"},                                             // Ctrl-C of the CLI program
		"cli_exec.go":       {"exec.Command", "os.Stdin"},                                              // fixed commands
		"cli_interfaces.go": {"os.Stat"},                                                               // the daemon's inventory
		"cli_pki.go":        {"os.ReadFile"},                                                           // refused in a hosted session
		"cli_processes.go":  {"os.ReadDir", "os.ReadFile"},                                             // /proc/self
		"cli_qos.go":        {"exec.Command"},                                                          // the daemon's side of the API
		"cli_system.go":     {"os.Getenv", "os.Exit"},                                                  // startSession and idleWatch: the CLI program only
		"cli_tunnel.go":     {"exec.Command"},                                                          // the daemon's side of the API
	}
	files, _ := filepath.Glob("cli*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := s.X.(*ast.Ident); ok && x.Obj == nil && (x.Name == "os" || x.Name == "exec" || x.Name == "syscall") {
				if use := x.Name + "." + s.Sel.Name; !slices.Contains(reviewed[name], use) {
					t.Errorf("%s uses %s: is it safe in a session inside the daemon (cli_host.go)?", name, use)
				}
			}
			if x, ok := s.X.(*ast.Ident); ok && x.Name == "c" && s.Sel.Name == "api" && name != "cli_host.go" && name != "cli_attach.go" {
				if b, _ := os.ReadFile(name); strings.Contains(string(b), "apiClient(c.api") {
					t.Errorf("%s calls apiClient: use c.client, which also works inside the daemon", name)
				}
			}
			return true
		})
	}
}

// A view that includes "monitor capture" does not let its users create files as root.
func TestViewCaptureExport(t *testing.T) {
	g := roleRig(t)
	mux := newAPIMux()
	captureAPI(mux, func(w http.ResponseWriter, _ any) {})
	path := filepath.Join(t.TempDir(), "x.pcap")
	post := func(h *hostedCLI) *httptest.ResponseRecorder {
		body, _ := json.Marshal(CapRequest{Name: "c1", Action: "export", File: path})
		ctx := withRole(context.WithValue(context.Background(), apiSocketKey{}, true), privAdmin, "olga", "")
		if h != nil {
			ctx = context.WithValue(ctx, hostedKey{}, h)
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/diag/capture", bytes.NewReader(body)).WithContext(ctx)
		req.Header.Set("X-Requested-With", "bgprouter")
		mux.ServeHTTP(w, req)
		return w
	}
	if w := post(newHostedCLI(g.r, "olga", 15, "OPS")); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "writes no files") {
		t.Errorf("restricted session: %d %s", w.Code, w.Body)
	}
	if w := post(nil); w.Code == http.StatusForbidden { // no such capture, but not refused for the role
		t.Errorf("administrator: %d %s", w.Code, w.Body)
	}
}
