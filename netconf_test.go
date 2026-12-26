package main

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ncTestRPC(op string) string {
	return `<rpc xmlns="` + ncBase + `" message-id="7">` + op + `</rpc>`
}

func ncTestIface(name, more string) string {
	return `<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>` + name +
		`</name><type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>` + more + `</interface></interfaces>`
}

func ncTestHost(name string) string {
	return `<system xmlns="urn:ietf:params:xml:ns:yang:ietf-system"><hostname>` + name + `</hostname></system>`
}

func ncTestEdit(ds, config string) string {
	return `<edit-config><target><` + ds + `/></target><config xmlns:nc="` + ncBase + `">` + config + `</config></edit-config>`
}

// ncRig is the router of a model rig with its API on a real socket. The tests share the
// package's NETCONF runtime, so they do not run in parallel.
type ncRig struct {
	*modelRig
	t    *testing.T
	addr string
	uid  atomic.Int64
}

func newNCRig(t *testing.T, text string) *ncRig {
	g := &ncRig{modelRig: newModelRig(t, "router-id 1.1.1.1\nhostname r1\nnetconf-yang\n"+text, "eth0", "eth1"), t: t}
	netconfRT.attach(g.r) // the model's units do not start
	srv := httptest.NewUnstartedServer(g.r.webHandler(nil))
	srv.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(markAPISocket(ctx, conn), peerUIDKey{}, int(g.uid.Load()))
	}
	srv.Start()
	g.addr = srv.Listener.Addr().String()
	t.Cleanup(func() {
		netconfRT.detach()
		ncWait(t, "the sessions to end", func() bool {
			netconfRT.mu.Lock()
			defer netconfRT.mu.Unlock()
			return len(netconfRT.sessions) == 0
		})
		netconfRT.candMu.Lock()
		netconfRT.cand = nil
		netconfRT.candMu.Unlock()
		netconfRT.router.Store(nil)
		srv.Close()
	})
	return g
}

func ncWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

type ncClient struct {
	t      *testing.T
	c      net.Conn
	f      *ncFrames
	s      *ncSession
	hello  string
	id     string
	notifs []string
}

func (g *ncRig) dial() (net.Conn, *bufio.Reader, *http.Response) {
	g.t.Helper()
	c, err := net.Dial("tcp", g.addr)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: r1\r\nX-Requested-With: bgprouter\r\nConnection: Upgrade\r\nUpgrade: netconf\r\n\r\n", ncSessionPath)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	return c, r, resp
}

func (g *ncRig) connect(version string) *ncClient {
	g.t.Helper()
	c, r, resp := g.dial()
	if resp.StatusCode != 101 {
		b, _ := io.ReadAll(resp.Body)
		g.t.Fatalf("%d %s", resp.StatusCode, b)
	}
	cl := &ncClient{t: g.t, c: c, f: &ncFrames{r: r, w: c}}
	cl.hello = cl.read()
	cl.id = regexp.MustCompile(`<session-id>(\d+)<`).FindStringSubmatch(cl.hello)[1]
	_ = cl.f.write(`<hello xmlns="` + ncBase + `"><capabilities><capability>` + version + `</capability></capabilities></hello>`)
	cl.f.chunked = version == ncBase11
	netconfRT.mu.Lock()
	for id, s := range netconfRT.sessions {
		if fmt.Sprint(id) == cl.id {
			cl.s = s
		}
	}
	netconfRT.mu.Unlock()
	return cl
}

func (c *ncClient) read() string {
	c.t.Helper()
	_ = c.c.SetReadDeadline(time.Now().Add(30 * time.Second))
	m, err := c.f.read(64 << 20)
	if err != nil {
		c.t.Fatalf("reading a message: %v", err)
	}
	d := xml.NewDecoder(strings.NewReader(m))
	for {
		if _, err := d.Token(); err == io.EOF {
			return m
		} else if err != nil {
			c.t.Fatalf("the message is not XML: %v\n%s", err, m)
		}
	}
}

func (c *ncClient) rpc(op string) string {
	c.t.Helper()
	if err := c.f.write(ncTestRPC(op)); err != nil {
		c.t.Fatal(err)
	}
	for {
		m := c.read()
		if strings.Contains(m, "<notification") {
			c.notifs = append(c.notifs, m)
			continue
		}
		if !strings.Contains(m, `message-id="7"`) {
			c.t.Fatalf("message-id is not repeated: %s", m)
		}
		return m
	}
}

func (c *ncClient) ok(op string) {
	c.t.Helper()
	if m := c.rpc(op); !strings.Contains(m, "<ok/>") {
		c.t.Fatalf("%s: %s", op, m)
	}
}

// bad wants an error with all of the texts in it.
func (c *ncClient) bad(op, tag string, has ...string) {
	c.t.Helper()
	m := c.rpc(op)
	for _, w := range append(has, "<error-tag>"+tag+"</error-tag>") {
		if !strings.Contains(m, w) {
			c.t.Errorf("%.300s: want %s in %s", op, w, m)
		}
	}
}

func (c *ncClient) has(op string, want ...string) string {
	c.t.Helper()
	m := c.rpc(op)
	for _, w := range want {
		if !strings.Contains(m, w) {
			c.t.Errorf("%.300s: no %s in %s", op, w, m)
		}
	}
	return m
}

func (g *ncRig) run(want string, there bool) {
	g.t.Helper()
	if text := runningText(g.r.config()); strings.Contains("\n"+text, "\n"+want+"\n") != there {
		g.t.Fatalf("%q in the running configuration: want %v\n%s", want, there, text)
	}
}

const (
	ncRunning   = `<get-config><source><running/></source></get-config>`
	ncCandidate = "netconf-yang feature candidate-datastore\n"
)

// TestNetconfMergeKeepsEntries: a new entry of a list must not push out those that were there,
// although other things stand between them and the end of the tree.
func TestNetconfMergeKeepsEntries(t *testing.T) {
	g := newNCRig(t, "router bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.3 remote-as 65003\n timers bgp 10 30\n")
	c := g.connect(ncBase11)
	c.ok(ncTestEdit("running", `<native xmlns="urn:bgprouter:yang:native"><bgp><neighbors><address>192.0.2.4</address><remote_as>65004</remote_as></neighbors></bgp></native>`))
	for i := 2; i < 5; i++ {
		g.run(fmt.Sprintf(" neighbor 192.0.2.%d remote-as 6500%d", i, i), true)
	}
}

func TestNetconfFrames(t *testing.T) {
	read := func(chunked bool, in string, limit int) (string, error) {
		return (&ncFrames{r: bufio.NewReader(strings.NewReader(in)), chunked: chunked}).read(limit)
	}
	for _, x := range []struct {
		chunked  bool
		in, want string
		err      error
	}{
		{false, "<a/>]]>]]>", "<a/>", nil},
		{false, "a]]>]]]>]]>]]>", "a]]>]", nil},
		{false, "<a/>]]>]]", "", io.EOF},
		{false, strings.Repeat("x", 200), "", errNCTooBig},
		{true, "\n#4\n<a/>\n##\n", "<a/>", nil},
		{true, "\n#2\n<a\n#2\n/>\n##\n", "<a/>", nil},
		{true, "\n#0\n\n##\n", "", errNCFraming},
		{true, "\n#04\n<a/>\n##\n", "", errNCFraming},
		{true, "\n##\n", "", errNCFraming},
		{true, "\n#+4\n<a/>\n##\n", "", errNCFraming},
		{true, "<a/>]]>]]>", "", errNCFraming},
		{true, "\n#4294967295\n", "", errNCTooBig},
		{true, "\n#99999999999\n", "", errNCFraming},
		{true, "\n#60\n" + strings.Repeat("x", 60) + "\n#60\n", "", errNCTooBig},
		{true, "\n#4\n<a", "", io.ErrUnexpectedEOF},
	} {
		got, err := read(x.chunked, x.in, 100)
		if got != x.want || err != x.err && !(x.err == io.ErrUnexpectedEOF && err == io.EOF) {
			t.Errorf("%q: %q %v", x.in, got, err)
		}
	}
	for _, chunked := range []bool{false, true} { // several messages in a row
		var b strings.Builder
		w := &ncFrames{w: &b, chunked: chunked}
		_ = w.write("<one/>")
		_ = w.write("<two/>")
		r := &ncFrames{r: bufio.NewReader(strings.NewReader(b.String())), chunked: chunked}
		if a, _ := r.read(99); a != "<one/>" {
			t.Error(a)
		}
		if a, _ := r.read(99); a != "<two/>" {
			t.Error(a)
		}
	}
}

func TestNetconfOffByDefault(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\n")
	if err != nil || c.Netconf.on() {
		t.Fatal(err)
	}
	g := newNCRig(t, "")
	g.r.cfg.Netconf = nil
	if _, _, resp := g.dial(); resp.StatusCode != 404 {
		t.Error(resp.StatusCode)
	}
}

func TestNetconfGrammarAndSSHD(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nnetconf-yang\nnetconf-yang ssh port 2830\nnetconf-yang feature candidate-datastore\n")
	if err != nil {
		t.Fatal(err)
	}
	if *c.Netconf != (NetconfConfig{true, 2830, true}) {
		t.Errorf("%+v", c.Netconf)
	}
	text := renderIOS(c)
	d, err := parseIOS(text)
	if err != nil || renderIOS(d) != text || !strings.Contains(text, "netconf-yang ssh port 2830\n") {
		t.Errorf("%v\n%s", err, text)
	}
	if _, err := parseIOS("netconf-yang ssh port 70000\n"); err == nil {
		t.Error("port 70000 is accepted")
	}

	off := sshdConfigFor(&SSHConfig{}, nil, "")
	if strings.Contains(off, "etconf") || strings.Contains(off, "Match") {
		t.Errorf("sshd without NETCONF:\n%s", off)
	}
	own := sshdConfigFor(&SSHConfig{Netconf: 830}, []sshListener{{"192.0.2.1", ""}, {"192.0.2.2:2222", "A"}, {"[2001:db8::1]:22", ""}}, "")
	for _, w := range []string{"\nPort 830\n", "\nSubsystem netconf netconf-session\n", "\nListenAddress 192.0.2.1\n", "\nListenAddress 192.0.2.2:830 rdomain A\n",
		"\nListenAddress [2001:db8::1]:830\n", "\nMatch LocalPort 830\n\tForceCommand netconf-session\n\tPermitTTY no\n"} {
		if !strings.Contains("\n"+own, w) {
			t.Errorf("no %q in\n%s", w, own)
		}
	}
	if i := strings.Index(own, "Match "); strings.Contains(own[i:], "Subsystem") || strings.Contains(own[i:], "Listen") {
		t.Errorf("global options after Match:\n%s", own)
	}
	same := sshdConfigFor(&SSHConfig{Netconf: 22}, nil, "")
	if strings.Contains(same, "Match") || strings.Count(same, "Port 22\n") != 1 || !strings.Contains(same, "Subsystem netconf") {
		t.Errorf("NETCONF on the SSH port:\n%s", same)
	}
}

func TestNetconfHelloAndReads(t *testing.T) {
	g := newNCRig(t, "interface eth0\n description uplink\n ip address 192.0.2.1 255.255.255.0\n!\ninterface eth1\n description lan\n!\nrouter bgp 65001\n neighbor 192.0.2.9 remote-as 65002\n neighbor 192.0.2.9 password write-string\n!\n")
	for _, v := range []string{ncBase10, ncBase11} {
		c := g.connect(v)
		for _, w := range []string{ncBase10, ncBase11, "writable-running:1.0", "module=ietf-interfaces&amp;revision=2018-02-20", "yang-library:1.1?revision=2019-01-04&amp;content-id="} {
			if !strings.Contains(c.hello, w) {
				t.Errorf("no %s in %s", w, c.hello)
			}
		}
		if strings.Contains(c.hello, "candidate") {
			t.Error("a candidate is announced")
		}
		all := c.has(ncRunning, "<hostname>r1</hostname>", "<description>uplink</description>", "<native ")
		if strings.Contains(all, "write-string") || strings.Contains(all, "oper-status") {
			t.Errorf("a secret or state in get-config: %s", all)
		}
		one := c.has(`<get-config><source><running/></source><filter type="subtree">`+
			`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth1</name><description/></interface></interfaces></filter></get-config>`,
			"<name>eth1</name>", "<description>lan</description>")
		if strings.Contains(one, "eth0") || strings.Contains(one, "hostname") {
			t.Error(one)
		}
		if m := c.rpc(`<get-config><source><running/></source><filter/></get-config>`); strings.Contains(m, "hostname") {
			t.Errorf("an empty filter selects something: %s", m)
		}
		c.has(`<get><filter><netconf-state xmlns="`+ncMonNS+`"/></filter></get>`, "<session-id>"+c.id+"</session-id>", "<identifier>bgprouter-native</identifier>", ":netconf-ssh</transport>")
		c.has(`<get-schema xmlns="`+ncMonNS+`"><identifier>bgprouter-operations</identifier></get-schema>`, "module bgprouter-operations {")
		c.bad(`<get-schema xmlns="`+ncMonNS+`"><identifier>nope</identifier></get-schema>`, "invalid-value")
		c.bad(`<get-config><source><running/></source><filter type="xpath" select="/"/></get-config>`, "operation-not-supported")
		c.bad(`<get-config><source><candidate/></source></get-config>`, "operation-not-supported")
		c.bad(`<commit/>`, "operation-not-supported", "candidate-datastore")
		c.bad(`<get-config/>`, "missing-element", "<bad-element>source</bad-element>")
		c.bad(`<get><bogus/></get>`, "unknown-element", "<bad-element>bogus</bad-element>")
		c.bad(`<reboot/>`, "operation-not-supported")
		c.ok(`<close-session/>`)
		if _, err := c.f.r.ReadByte(); err != io.EOF {
			t.Errorf("open after close-session: %v", err)
		}
	}
}

func TestNetconfBadMessages(t *testing.T) {
	g := newNCRig(t, "")
	c := g.connect(ncBase11)
	for _, x := range [][2]string{
		{`<rpc xmlns="` + ncBase + `"><get/></rpc>`, "missing-attribute"},
		{`<rpc xmlns="` + ncBase + `" message-id="1">`, "malformed-message"},
		{`<!DOCTYPE a [<!ENTITY x "y">]><rpc xmlns="` + ncBase + `" message-id="1"><get/></rpc>`, "malformed-message"},
		{`<get xmlns="` + ncBase + `"/>`, "unknown-element"},
		{`<rpc xmlns="` + ncBase + `" message-id="1"><get/><get/></rpc>`, "malformed-message"},
		{`<rpc xmlns="` + ncBase + `" message-id="1"/>`, "missing-element"},
		{`<rpc xmlns="` + ncBase + `" message-id="1"><get><filter>` + strings.Repeat("<a>", 5000) + strings.Repeat("</a>", 5000) + `</filter></get></rpc>`, "too-big"},
		{"", "malformed-message"},
	} {
		if x[0] == "" {
			x[0] = " "
		}
		_ = c.f.write(x[0])
		if m := c.read(); !strings.Contains(m, "<error-tag>"+x[1]+"<") {
			t.Errorf("%.80s: %s", x[0], m)
		}
	}
	// every attribute of <rpc> comes back
	_ = c.f.write(`<rpc xmlns="` + ncBase + `" message-id="a&lt;b&quot;" xmlns:ex="http://example.com/x" ex:user="fred"><get-config><source><nowhere/></source></get-config></rpc>`)
	if m := c.read(); !strings.Contains(m, `ex:user="fred"`) || !strings.Contains(m, "message-id=\"a&lt;b&") || !strings.Contains(m, `xmlns:ex="http://example.com/x"`) {
		t.Error(m)
	}
	// a client that is not NETCONF
	n := netconfRT.status(g.r).BadHellos
	conn, r, _ := g.dial()
	f := &ncFrames{r: r, w: conn}
	_, _ = f.read(1 << 20)
	_ = f.write(`<hello xmlns="` + ncBase + `"><capabilities><capability>urn:example:9</capability></capabilities></hello>`)
	_, _ = io.ReadAll(r)
	ncWait(t, "the bad hello to be counted", func() bool { return netconfRT.status(g.r).BadHellos == n+1 })
}

func TestNetconfMessageLimit(t *testing.T) {
	old := ncMaxMessage
	t.Cleanup(func() { ncMaxMessage = old }) // after the rig's sessions have ended
	ncMaxMessage = 1000
	d := newNCRig(t, "").connect(ncBase11)
	_ = d.f.write(strings.Repeat("x", 2000))
	if m := d.read(); !strings.Contains(m, "too-big") {
		t.Error(m)
	}
	if _, err := io.ReadAll(d.f.r); err != nil { // the rest was not read: the connection ends
		t.Log(err)
	}
}

func TestNetconfEditRunning(t *testing.T) {
	g := newNCRig(t, "interface eth0\n description uplink\n!\n")
	c := g.connect(ncBase11)
	run := func(x string) string { return ncTestEdit("running", x) }
	c.ok(run(ncTestHost("r2")))
	g.run("hostname r2", true)
	if s := cfgMgr(g.r.cfgPath).startupText(); strings.Contains(s, "hostname r2") {
		t.Error("an edit was saved")
	}
	c.ok(`<copy-config><target><startup/></target><source><running/></source></copy-config>`)
	c.has(`<get-config><source><startup/></source></get-config>`, "<hostname>r2</hostname>")

	d := func(op, v string) string {
		return run(ncTestIface("eth0", `<description nc:operation="`+op+`">`+v+`</description>`))
	}
	c.bad(d("create", "x"), "data-exists", "<bad-element>description</bad-element>")
	c.ok(d("delete", ""))
	c.bad(d("delete", ""), "data-missing")
	c.ok(d("remove", ""))
	c.ok(d("create", "again"))
	g.run(" description again", true)
	c.bad(d("destroy", ""), "bad-attribute", "<bad-attribute>operation</bad-attribute>")

	// all or nothing
	c.bad(run(ncTestHost("r3")+ncTestIface("eth0", `<bogus/>`)), "unknown-element", "<bad-element>bogus</bad-element>")
	c.bad(run(ncTestHost("not a name!")), "invalid-value")
	c.bad(run(`<system xmlns="urn:example:none"><hostname>x</hostname></system>`), "unknown-namespace", "<bad-namespace>urn:example:none</bad-namespace>")
	c.bad(run(`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth0</name><oper-status>up</oper-status></interface></interfaces>`), "invalid-value")
	g.run("hostname r2", true)

	for _, x := range [][2]string{{"<test-option>test-only</test-option>", ""}, {"<default-operation>none</default-operation>", ""}} {
		c.ok(`<edit-config><target><running/></target>` + x[0] + `<config>` + ncTestIface("eth0", "") + `</config></edit-config>`)
	}
	c.ok(`<edit-config><target><running/></target><test-option>test-only</test-option><config>` + ncTestHost("r9") + `</config></edit-config>`)
	g.run("hostname r2", true)
	c.bad(`<edit-config><target><running/></target><error-option>continue-on-error</error-option><config/></edit-config>`, "operation-not-supported")
	c.bad(`<edit-config><target><startup/></target><config/></edit-config>`, "operation-not-supported")
	c.bad(`<edit-config><target><running/></target></edit-config>`, "missing-element")

	// the native model, and secrets that were read as asterisks
	g.mustApply(t, "router bgp 65001", "neighbor 192.0.2.9 remote-as 65002", "neighbor 192.0.2.9 password write-string", "end")
	native := c.has(`<get-config><source><running/></source><filter><native xmlns="urn:bgprouter:yang:native"/></filter></get-config>`, "<hostname>r2</hostname>")
	native = native[strings.Index(native, "<data>")+6 : strings.Index(native, "</data>")]
	c.ok(`<copy-config><target><running/></target><source><config>` + strings.Replace(native, ">r2<", ">r4<", 1) + `</config></source></copy-config>`)
	g.run("hostname r4", true)
	if !strings.Contains(runningText(g.r.config()), "write-string") {
		t.Error("a hidden secret was lost")
	}
	c.bad(`<copy-config><target><running/></target><source><config>`+ncTestHost("r5")+`</config></source></copy-config>`, "missing-element")
	c.ok(`<validate><source><running/></source></validate>`)

	// saving
	c.ok(`<save-config xmlns="urn:bgprouter:yang:operations"/>`)
	c.has(`<get-config><source><startup/></source></get-config>`, "<hostname>r4</hostname>")
	c.bad(`<delete-config><target><running/></target></delete-config>`, "operation-not-supported")
	c.ok(`<delete-config><target><startup/></target></delete-config>`)
	g.run("hostname r4", true)
}

func TestNetconfAccess(t *testing.T) {
	g := newNCRig(t, "snmp-server community write-string rw\n")
	c := g.connect(ncBase11)
	c.s.role.Store(&privInfo{level: 1})
	c.has(ncRunning, "<hostname>r1</hostname>")
	for _, op := range []string{ncTestEdit("running", ncTestHost("x")), `<lock><target><running/></target></lock>`, `<kill-session><session-id>1</session-id></kill-session>`,
		`<delete-config><target><startup/></target></delete-config>`, `<save-config xmlns="urn:bgprouter:yang:operations"/>`} {
		c.bad(op, "access-denied", "privilege level 15")
	}
	if m := c.rpc(ncRunning); strings.Contains(m, "write-string") {
		t.Error("a secret is shown")
	}
	g.run("hostname r1", true)

	g.uid.Store(1000) // not root, and no login session of the CLI
	if _, _, resp := g.dial(); resp.StatusCode != 403 {
		t.Errorf("a user without a session: %d", resp.StatusCode)
	}
}

// A session must not go on when its rights end, even if it asks nothing.
func TestNetconfRightsAreCheckedAgain(t *testing.T) {
	g := newNCRig(t, "aaa new-model\nenable secret e\nparser view ops\n secret s\n commands exec include show version\n!\n")
	roleRT.Store(compileRoles(g.r.config()))
	defer roleRT.Store(nil)
	c := g.connect(ncBase11)
	c.has(ncRunning, "r1")
	c.s.uid = 1000
	c.s.role.Store(&privInfo{level: 15, view: "ops"})
	_ = c.f.write(ncTestRPC(ncRunning))
	if m, err := c.f.read(1 << 20); err == nil {
		t.Errorf("a user of a view was answered: %s", m)
	}
	d := g.connect(ncBase11)
	d.ok(`<lock><target><running/></target></lock>`)
	g.r.cfgMu.Lock()
	x := *g.r.cfg
	x.Netconf = nil
	g.r.cfg = &x
	g.r.cfgMu.Unlock()
	ncWait(t, "the session to end", func() bool { return d.s.ctx.Err() != nil })
	ncWait(t, "the lock to be free", func() bool { return !cfgMgr(g.r.cfgPath).lockStatus().Locked })
}

func TestNetconfLocks(t *testing.T) {
	g := newNCRig(t, "")
	a, b := g.connect(ncBase11), g.connect(ncBase10)
	lock, unlock := `<lock><target><running/></target></lock>`, `<unlock><target><running/></target></unlock>`
	a.ok(lock)
	a.bad(lock, "lock-denied", "<session-id>"+a.id+"</session-id>")
	b.bad(lock, "lock-denied", "<session-id>"+a.id+"</session-id>")
	b.bad(unlock, "operation-failed")
	b.bad(ncTestEdit("running", ncTestHost("b")), "in-use")
	a.ok(ncTestEdit("running", ncTestHost("a")))
	if out := g.session(t, "hostname cli", "end"); !strings.Contains(out, "locked") {
		t.Errorf("the CLI ignores the lock: %s", out)
	}
	a.ok(unlock)
	b.ok(ncTestEdit("running", ncTestHost("b")))

	// "configure terminal lock" of the CLI
	cm := cfgMgr(g.r.cfgPath)
	s, err := cm.openSession("cli-1", "bob", true)
	if err != nil {
		t.Fatal(err)
	}
	a.bad(lock, "lock-denied", "<session-id>0</session-id>", "bob")
	a.bad(ncTestEdit("running", ncTestHost("a")), "in-use")
	cm.closeSession(s)

	// the startup configuration
	a.ok(`<lock><target><startup/></target></lock>`)
	b.bad(`<copy-config><target><startup/></target><source><running/></source></copy-config>`, "in-use")
	if _, err := g.r.writeMemory(changeMeta{User: "bob"}); err == nil {
		t.Error("write memory ignores the lock")
	}
	a.ok(`<copy-config><target><startup/></target><source><running/></source></copy-config>`)

	// what a session holds is free when it ends, however it ends
	a.ok(lock)
	b.ok(`<kill-session><session-id>` + a.id + `</session-id></kill-session>`)
	b.ok(lock)
	b.bad(`<kill-session><session-id>`+b.id+`</session-id></kill-session>`, "invalid-value")
	b.bad(`<kill-session><session-id>999999</session-id></kill-session>`, "invalid-value")
	if _, err := g.r.writeMemory(changeMeta{User: "bob"}); err != nil {
		t.Errorf("the startup lock is still held: %v", err)
	}
	b.c.Close()
	ncWait(t, "the lock to be free", func() bool { return !cm.lockStatus().Locked })
}

// The answer to kill-session comes when the locks are free (RFC 6241 section 7.9), also when
// the session that ends needs its time.
func TestNetconfKillWaitsForLocks(t *testing.T) {
	g := newNCRig(t, ncCandidate)
	a, b := g.connect(ncBase11), g.connect(ncBase11)
	a.ok(`<lock><target><candidate/></target></lock>`)
	a.ok(`<lock><target><running/></target></lock>`)
	netconfRT.candMu.Lock()
	go func() {
		time.Sleep(200 * time.Millisecond)
		netconfRT.candMu.Unlock()
	}()
	b.ok(`<kill-session><session-id>` + a.id + `</session-id></kill-session>`)
	b.ok(`<lock><target><running/></target></lock>`)
	b.ok(`<lock><target><candidate/></target></lock>`)
}

func TestNetconfCandidate(t *testing.T) {
	g := newNCRig(t, ncCandidate)
	a, b := g.connect(ncBase11), g.connect(ncBase11)
	cand := func(x string) string { return ncTestEdit("candidate", x) }
	const read = `<get-config><source><candidate/></source></get-config>`
	if !strings.Contains(a.hello, "candidate:1.0") || !strings.Contains(a.hello, "confirmed-commit:1.1") || strings.Contains(a.hello, "writable-running") {
		t.Error(a.hello)
	}
	a.bad(ncTestEdit("running", ncTestHost("x")), "operation-not-supported")
	a.ok(cand(ncTestHost("r2")))
	g.run("hostname r1", true)
	b.has(read, "<hostname>r2</hostname>") // one candidate for all
	a.bad(cand(ncTestHost("no good!")), "invalid-value")
	a.has(read, "<hostname>r2</hostname>")
	b.bad(`<lock><target><candidate/></target></lock>`, "lock-denied", "<session-id>0<")
	a.ok(`<validate><source><candidate/></source></validate>`)
	a.ok(`<commit/>`)
	g.run("hostname r2", true)
	a.ok(`<commit/>`) // nothing to do

	a.ok(cand(ncTestHost("r3")))
	a.ok(`<discard-changes/>`)
	a.has(read, "<hostname>r2</hostname>")

	// a lock protects the candidate, and what it protected goes with it
	a.ok(`<lock><target><candidate/></target></lock>`)
	a.ok(cand(ncTestHost("r4")))
	b.bad(cand(ncTestHost("r5")), "in-use")
	b.bad(`<commit/>`, "in-use")
	b.bad(`<discard-changes/>`, "in-use")
	a.ok(`<unlock><target><candidate/></target></unlock>`)
	a.has(read, "<hostname>r2</hostname>")
	a.ok(`<lock><target><candidate/></target></lock>`)
	a.ok(cand(ncTestHost("r4")))
	a.c.Close()
	ncWait(t, "the candidate to be dropped", func() bool { return strings.Contains(b.rpc(read), "<hostname>r2</hostname>") })

	// somebody else changed the running configuration
	b.ok(cand(ncTestHost("r6")))
	g.mustApply(t, "clock timezone Europe/Berlin", "end")
	b.bad(`<commit/>`, "operation-failed", "discard-changes")
	g.run("hostname r2", true)
	b.ok(`<discard-changes/>`)
	b.ok(cand(ncTestHost("r6")))
	b.ok(`<commit/>`)
	g.run("hostname r6", true)
	g.run("clock timezone Europe/Berlin", true)

	// both locks and then a commit, as clients do
	b.ok(`<lock><target><running/></target></lock>`)
	b.ok(`<lock><target><candidate/></target></lock>`)
	b.ok(cand(ncTestHost("r7")))
	b.ok(`<commit/>`)
	g.run("hostname r7", true)
}

// A commit that turns NETCONF's candidate off ends the sessions; it must not wait for itself.
func TestNetconfCommitThatEndsNetconf(t *testing.T) {
	g := newNCRig(t, ncCandidate)
	a := g.connect(ncBase11)
	a.ok(ncTestEdit("candidate", ncTestHost("r2")))
	done := make(chan bool)
	netconfRT.candMu.Lock() // as in a commit
	go func() { netconfRT.endAll("the datastores changed"); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("endAll waits for the commit that calls it")
	}
	netconfRT.candMu.Unlock()
	ncWait(t, "the candidate to be dropped", func() bool { return !netconfRT.status(g.r).Modified })
}

func TestNetconfConfirmedCommit(t *testing.T) {
	g := newNCRig(t, ncCandidate)
	cm := cfgMgr(g.r.cfgPath)
	cand := func(x string) string { return ncTestEdit("candidate", ncTestHost(x)) }
	a, b := g.connect(ncBase11), g.connect(ncBase11)

	// confirmed in time, by the same session
	a.ok(cand("r2"))
	a.ok(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`)
	g.run("hostname r2", true)
	b.bad(`<commit/>`, "in-use")
	b.bad(`<lock><target><running/></target></lock>`, "lock-denied")
	b.bad(`<cancel-commit/>`, "invalid-value")
	a.ok(`<commit/>`)
	if cm.trialInfo() != nil {
		t.Fatal("still on trial")
	}

	// a further change in the trial, then cancelled: back to before the first
	a.ok(cand("r3"))
	a.ok(`<commit><confirmed/></commit>`)
	a.ok(cand("r4"))
	a.ok(`<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>`)
	g.run("hostname r4", true)
	a.ok(`<cancel-commit/>`)
	g.run("hostname r2", true)
	a.bad(`<cancel-commit/>`, "invalid-value")

	// the time runs out
	a.ok(cand("r5"))
	a.ok(`<commit><confirmed/><confirm-timeout>1</confirm-timeout></commit>`)
	g.run("hostname r5", true)
	ncWait(t, "the rollback", func() bool { return cm.trialInfo() == nil })
	g.run("hostname r2", true)

	// the session ends
	a.ok(cand("r6"))
	a.ok(`<commit><confirmed/></commit>`)
	a.c.Close()
	ncWait(t, "the rollback", func() bool { return cm.trialInfo() == nil })
	g.run("hostname r2", true)

	// with persist it goes on without the session, and any session with the token ends it
	c := g.connect(ncBase11)
	c.ok(cand("r7"))
	c.ok(`<lock><target><running/></target></lock>`)
	c.ok(`<commit><confirmed/><persist>tok</persist></commit>`)
	c.ok(`<close-session/>`)
	ncWait(t, "the session to end", func() bool { return len(netconfRT.status(g.r).Sessions) == 1 })
	g.run("hostname r7", true)
	b.bad(`<commit/>`, "in-use")
	b.bad(`<commit><persist-id>wrong</persist-id></commit>`, "invalid-value")
	b.bad(`<cancel-commit><persist-id>wrong</persist-id></cancel-commit>`, "invalid-value")
	b.ok(`<commit><confirmed/><persist-id>tok</persist-id><persist>new</persist></commit>`)
	b.bad(`<commit><persist-id>tok</persist-id></commit>`, "invalid-value")
	b.ok(`<commit><persist-id>new</persist-id></commit>`)
	if cm.trialInfo() != nil {
		t.Fatal("still on trial")
	}
	g.run("hostname r7", true)
	b.bad(`<commit><persist>x</persist></commit>`, "bad-element")
	b.bad(`<commit><confirmed/><confirm-timeout>0</confirm-timeout></commit>`, "invalid-value")
}

func TestNetconfNotifications(t *testing.T) {
	g := newNCRig(t, ncCandidate)
	a, b := g.connect(ncBase11), g.connect(ncBase11)
	sub := `<create-subscription xmlns="` + ncNotifNS + `">`
	// an answer means that b's session has started, so a does not hear of it below
	b.bad(`<cancel-commit/>`, "invalid-value")
	a.bad(sub+`<stream>other</stream></create-subscription>`, "invalid-value")
	a.bad(sub+`<startTime>2026-01-01T00:00:00Z</startTime></create-subscription>`, "operation-not-supported")
	a.ok(sub + `<stream>NETCONF</stream></create-subscription>`)
	a.bad(sub+`</create-subscription>`, "operation-failed")
	b.ok(sub + `<filter><netconf-config-change xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-notifications"><datastore>startup</datastore></netconf-config-change></filter></create-subscription>`)

	next := func(c *ncClient, want ...string) {
		t.Helper()
		var m string
		if len(c.notifs) > 0 {
			m, c.notifs = c.notifs[0], c.notifs[1:]
		} else {
			m = c.read()
		}
		for _, w := range append(want, "<eventTime>20") {
			if !strings.Contains(m, w) {
				t.Errorf("no %s in %s", w, m)
			}
		}
	}
	a.ok(ncTestEdit("candidate", ncTestHost("r2")))
	a.ok(`<commit><confirmed/><confirm-timeout>99</confirm-timeout></commit>`)
	next(a, "<netconf-config-change", "<session-id>"+a.id+"</session-id>", "<datastore>running</datastore>")
	next(a, "<confirm-event>start</confirm-event>", "<timeout>99</timeout>")
	a.ok(`<commit/>`)
	next(a, "<confirm-event>complete</confirm-event>")
	a.ok(ncTestEdit("candidate", ncTestHost("r9")))
	a.ok(`<commit><confirmed/><confirm-timeout>1</confirm-timeout></commit>`)
	next(a, "<netconf-config-change")
	next(a, "<confirm-event>start</confirm-event>")
	next(a, "<netconf-config-change")                                                                                                 // the change back
	next(a, "<netconf-confirmed-commit xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-notifications\">\n  <confirm-event>timeout<") // RFC 6470: names nobody
	g.mustApply(t, "hostname r3", "end")                                                                                              // the CLI
	next(a, "<netconf-config-change", "<session-id>0</session-id>")
	if _, err := g.r.writeMemory(changeMeta{User: "bob"}); err != nil {
		t.Fatal(err)
	}
	next(a, "<username>bob</username>", "<datastore>startup</datastore>")
	next(b, "<datastore>startup</datastore>") // only that passed the filter
	d := g.connect(ncBase11)
	next(a, "<netconf-session-start", "<session-id>"+d.id+"<")
	d.ok(`<close-session/>`)
	next(a, "<netconf-session-end", "<termination-reason>closed<")
}

// A client that stops reading is cut off; nobody waits for it.
func TestNetconfSlowSubscriber(t *testing.T) {
	g := newNCRig(t, "")
	a := g.connect(ncBase11)
	a.ok(`<create-subscription xmlns="` + ncNotifNS + `"/>`)
	a.s.wmu.Lock() // a write that does not come back
	defer a.s.wmu.Unlock()
	start := time.Now()
	for range ncMaxQueue + 2 {
		netconfRT.changed("running", changeMeta{User: "x"})
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a change waited %v", d)
	}
	if a.s.ctx.Err() == nil {
		t.Error("the session goes on with a gap")
	}
}

func TestNetconfSessionLimitAndClear(t *testing.T) {
	g := newNCRig(t, "")
	var cs []*ncClient
	for range ncMaxSessions {
		cs = append(cs, g.connect(ncBase11))
	}
	if _, _, resp := g.dial(); resp.StatusCode != 503 {
		t.Errorf("one more: %d", resp.StatusCode)
	}
	post := func(q string) int {
		req := httptest.NewRequest("POST", "/api/netconf/clear"+q, nil)
		req.Header.Set("X-Requested-With", "bgprouter")
		w := httptest.NewRecorder()
		g.r.webHandler(nil).ServeHTTP(w, req.WithContext(withPrivilege(req.Context(), privAdmin, "alice")))
		return w.Code
	}
	if a, b, c := post(""), post("?session=999999"), post("?session="+cs[0].id); a != 400 || b != 404 || c != 200 {
		t.Error(a, b, c)
	}
	g.connect(ncBase11)
}

// A restart inside the process keeps the session, which has to confirm the commit.
func TestNetconfSurvivesRestart(t *testing.T) {
	g := newNCRig(t, "")
	c := g.connect(ncBase11)
	restarting.Store(true)
	netconfRT.detach()
	restarting.Store(false)
	time.AfterFunc(300*time.Millisecond, func() { netconfRT.attach(g.r) })
	c.has(ncRunning, "<hostname>r1</hostname>")
	// ... but not for ever when the new router has no NETCONF
	netconfRT.router.Store(nil)
	netconfRT.mu.Lock()
	netconfRT.lost = time.Now().Add(-2 * time.Minute)
	netconfRT.mu.Unlock()
	if c.s.check() == nil {
		t.Error("the session waits for ever")
	}
	netconfRT.router.Store(g.r)
}

func TestNetconfInsertOrder(t *testing.T) {
	n := &yNode{Name: "l", Mod: "ietf-system", Kind: yList, Keys: []string{"name"}, ByUser: true}
	n.add(&yNode{Name: "name", Kind: yLeaf, Type: yType{Base: "string"}})
	entry := func(k string) *yData { return (&yData{N: n}).set("name", k) }
	names := func(d *yData) (s string) {
		for _, k := range d.Kids {
			s += k.Kids[0].V
		}
		return s
	}
	for _, x := range []struct {
		op   ncOp
		want string
	}{{ncOp{insert: "first"}, "xabc"}, {ncOp{insert: "last"}, "abcx"}, {ncOp{insert: "before", key: "[name='b']"}, "axbc"},
		{ncOp{insert: "after", key: `[p:name = "b"]`}, "abxc"}, {ncOp{insert: "after", key: "[name='z']"}, ""}, {ncOp{insert: "after", key: "name=b"}, ""}} {
		dst := &yData{N: &yNode{Name: "data"}, Kids: []*yData{entry("a"), entry("b"), entry("c")}}
		e := entry("x")
		err := (&ncEditor{ops: map[*yData]ncOp{e: x.op}}).apply(dst, []*yData{e}, "merge")
		if (err != nil) != (x.want == "") || err == nil && names(dst) != x.want {
			t.Errorf("%+v: %s %v", x.op, names(dst), err)
		}
	}
}

// The options may be typed before the command that turns NETCONF on.
func TestNetconfTypedInAnyOrder(t *testing.T) {
	lines := []string{"netconf-yang", "netconf-yang ssh port 2830", "netconf-yang feature candidate-datastore"}
	for i := range lines {
		g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
		g.mustApply(t, append(append(append([]string{}, lines[i:]...), lines[:i]...), "end")...)
		if n := g.r.config().Netconf; n == nil || *n != (NetconfConfig{Enabled: true, Port: 2830, Candidate: true}) {
			t.Errorf("from line %d: %+v", i, n)
		}
	}
}
