package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const svcVRFText = `router-id 192.0.2.1
vrf definition A
vrf definition B
interface eth1
 vrf forwarding A
 ip address 198.51.100.1 255.255.255.0
interface eth2
 ip address 192.0.2.1 255.255.255.0
access-list 20 permit any
username op ssh secret pw1
username admin secret pw2
ip ssh server
ip ssh server vrf A
ip ssh server vrf default
ip dns server
ip dns server vrf A
ip dns server vrf B
ntp access-group serve-only 20
ntp vrf B
ip http server 0.0.0.0:8080
ip http vrf A
ip http vrf B
snmp-server community public ro
snmp-server vrf default
tftp-server /tmp/a
tftp-server vrf A
`

func TestSvcVRFRoundTrip(t *testing.T) {
	c := mustParse(t, svcVRFText)
	want := map[string][]string{"ssh": {"A", "default"}, "dns": {"A", "B"}, "ntp": {"B"}, "web": {"A", "B"}, "snmp": {"default"}, "tftp": {"A"}}
	for _, b := range svcBindings(c) {
		if !slices.Equal([]string(b.vrfs), want[b.name]) {
			t.Errorf("%s: %v, want %v", b.name, b.vrfs, want[b.name])
		}
		delete(want, b.name)
	}
	if len(want) > 0 {
		t.Errorf("no binding for %v", want)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(svcVRFText, "\n") {
		if strings.Contains(l, " vrf ") && !strings.HasPrefix(l, " ") && !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	if again := renderIOS(mustParse(t, text)); again != text {
		t.Errorf("round trip changed:\n%s\n---\n%s", text, again)
	}
	if w := svcVRFWarnings(c); len(w) > 0 {
		t.Errorf("warnings: %v", w)
	}
}

// A configuration of an older release has at most one VRF, in the JSON field "vrf". It
// must mean the same, and stay in that field, where the older release would find it.
func TestSvcVRFOldSingleField(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"192.0.2.1","vrfs":[{"name":"mgmt"}],
	 "ssh":{"vrf":"mgmt","users":[{"name":"a","secret":"$6$x$y"}]},
	 "web":{"listen":"0.0.0.0:8080","username":"admin","password":"x","vrf":"mgmt"},
	 "snmp":{"communities":[{"community":"public"}],"vrf":"mgmt"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.SSH.VRF != "mgmt" || c.SSH.VRFs != nil || c.Web.VRF != "mgmt" || c.Web.VRFs != nil || c.SNMP.VRF != "mgmt" || c.SNMP.VRFs != nil {
		t.Errorf("fields moved: %+v %+v %+v", c.SSH, c.Web, c.SNMP)
	}
	if !slices.Equal(c.SSH.bind().devices(), []string{"mgmt"}) || len(svcVRFRules(c)) != 0 {
		t.Errorf("devices %v rules %v", c.SSH.bind().devices(), svcVRFRules(c))
	}
}

func TestSvcVRFDefaultsUnchanged(t *testing.T) {
	c := mustParse(t, "router-id 192.0.2.1\nusername a ssh secret x\nip ssh server\nip dns server\n")
	if b := svcBindings(c); len(b) != 0 {
		t.Fatalf("bindings without a vrf line: %+v", b)
	}
	if d := c.SSH.bind().devices(); !slices.Equal(d, []string{""}) {
		t.Errorf("devices %q", d)
	}
	if s := sshdConfig(c.SSH); strings.Contains(s, "ListenAddress") {
		t.Errorf("sshd_config:\n%s", s)
	}
	for _, v := range []string{"", "A"} {
		if !c.SSH.bind().has(v) {
			t.Errorf("not served in %q", v)
		}
	}
}

func TestSvcVRFMissingIsAWarning(t *testing.T) {
	c := mustParse(t, "router-id 192.0.2.1\nusername a ssh secret x\nip ssh server\nip ssh server vrf nosuch\n")
	w := svcVRFWarnings(c)
	if len(w) != 1 || !strings.Contains(w[0], "ip ssh server vrf nosuch") || !strings.Contains(w[0], "nobody can log in") {
		t.Errorf("warnings %q", w)
	}
	c = mustParse(t, "router-id 192.0.2.1\nusername a ssh secret x\nip ssh server\nip ssh server vrf nosuch\nip ssh server vrf default\n")
	if w := svcVRFWarnings(c); len(w) != 1 || strings.Contains(w[0], "nobody") {
		t.Errorf("warnings %q", w)
	}
	notes := svcVRFNotes(parseCfgTree("vrf definition A\nntp vrf A\nip ssh server vrf X\nip dns server vrf A\nip dns server vrf Y\n"))
	if len(notes) != 2 || !strings.Contains(notes[0], "NOWHERE") || strings.Contains(notes[1], "NOWHERE") {
		t.Errorf("notes %q", notes)
	}
	if _, err := parseIOS("vrf definition default\n"); err == nil {
		t.Error("a VRF named default is accepted: it would collide with the keyword")
	}
}

func TestSvcVRFRules(t *testing.T) {
	rules := strings.Join(svcVRFRules(mustParse(t, svcVRFText)), "\n")
	for _, w := range []string{
		`meta iifkind "vrf" iifname != { "A" } tcp dport 22 tcp flags & (syn | ack) == syn counter drop comment "ssh: vrf not selected"`,
		`meta iifkind "vrf" udp dport 161 counter drop comment "snmp: vrf not selected"`,
	} {
		if !strings.Contains(rules, w) {
			t.Errorf("no rule %s in\n%s", w, rules)
		}
	}
	if n := strings.Count(rules, "\n"); n != 1 {
		t.Errorf("services bound to VRFs only need no rule:\n%s", rules)
	}
	if s := svcVRFScript(nil); strings.Contains(s, "chain") || !strings.Contains(s, "delete table inet "+svcVRFTable) {
		t.Errorf("removal script:\n%s", s)
	}
}

func TestSvcVRFAcceptRules(t *testing.T) {
	c := mustParse(t, svcVRFText+"firewall\n input-policy drop\n")
	a := &allowList{c: c, seen: map[string]bool{}}
	for _, tc := range []struct {
		b    svcVRFs
		want string
	}{
		{nil, ""},
		{svcVRFs{"A"}, `iifname { "A" } `},
		{svcVRFs{"default"}, `iifname != { "A", "B" } `},
		{svcVRFs{"default", "B"}, `iifname != { "A", "B" } |iifname { "B" } `},
	} {
		if got := strings.Join(a.boundMatches(tc.b), "|"); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.b, got, tc.want)
		}
	}
}

func TestSvcVRFCompletion(t *testing.T) {
	root := iosGrammar()[modeGlobal]
	vrfs := func() []string { return []string{"default", "red", "blue"} }
	for _, tc := range []struct{ line, want string }{
		{"ip ssh server vrf r", "ip ssh server vrf red "}, {"ip dns server vrf bl", "ip dns server vrf blue "}, {"ntp vrf d", "ntp vrf default "},
		{"ip http vrf r", "ip http vrf red "}, {"snmp-server vrf r", "snmp-server vrf red "}, {"tftp-server vrf r", "tftp-server vrf red "},
	} {
		if got, all := completeWithInterfaces(root, tc.line, nil, vrfs); got != tc.want {
			t.Errorf("%q: %q %v, want %q", tc.line, got, all, tc.want)
		}
	}
}

func TestSSHListeners(t *testing.T) {
	index := func(v string) int { return map[string]int{"A": 7, "B": 9}[v] }
	in := func(v, a string) bool {
		return slices.Contains(map[string][]string{"": {"192.0.2.1", "0.0.0.0"}, "A": {"198.51.100.1", "192.0.2.1"}, "B": {"203.0.113.1"}}[v], sshListenHost(a))
	}
	devs := func() []string { return []string{"A", "B"} }
	for _, tc := range []struct {
		name   string
		c      SSHConfig
		want   string
		sig    string
		listen string
	}{
		{"unbound", SSHConfig{}, "[]", "", "all listening"},
		{"no VRF chosen: an address is used in the table that has it", SSHConfig{Listen: []string{"203.0.113.1", "198.51.100.1:2222", "192.0.2.1"}}, "[{203.0.113.1 B} {198.51.100.1:2222 A} {192.0.2.1 }]", "B=9 A=7", "all listening"},
		{"one address is nowhere yet", SSHConfig{Listen: []string{"192.0.2.1", "10.9.9.9"}}, "[{192.0.2.1 }]", "", "all listening, but no interface has 10.9.9.9"},
		{"none is anywhere", SSHConfig{Listen: []string{"10.9.9.9"}}, "[]", "", "all waiting: no interface has 10.9.9.9"},
		{"every address, and one in a VRF", SSHConfig{Listen: []string{"0.0.0.0", "198.51.100.1", "198.51.100.1:2222"}}, "[{0.0.0.0 } {198.51.100.1:2222 A}]", "A=7", "all listening"},
		{"two", SSHConfig{VRFs: []string{"A", "B"}}, "[{0.0.0.0 A} {0.0.0.0 B} {:: A} {:: B}]", "A=7 B=9", "A listening|B listening"},
		{"one is missing", SSHConfig{VRFs: []string{"A", "X"}}, "[{0.0.0.0 A} {:: A}]", "A=7", "A listening|X waiting: no such VRF"},
		{"all missing", SSHConfig{VRF: "X"}, "[]", "", "X waiting: no such VRF"},
		{"with the global table one unbound socket", SSHConfig{VRFs: []string{"default", "A"}}, "[{0.0.0.0 } {:: }]", "", "default listening|A listening"},
		{"listen address in one VRF", SSHConfig{VRFs: []string{"A", "B"}, Listen: []string{"198.51.100.1:2222"}}, "[{198.51.100.1:2222 A}]", "A=7 B=9",
			"A listening|B waiting: none of the listen addresses is in this table"},
		{"shared address", SSHConfig{VRFs: []string{"default", "A"}, Listen: []string{"192.0.2.1", "198.51.100.1"}}, "[{192.0.2.1 } {198.51.100.1 A}]", "A=7", "default listening|A listening"},
	} {
		ls, sig := sshListeners(&tc.c, devs, index, in)
		if fmt.Sprint(ls) != tc.want || sig != tc.sig {
			t.Errorf("%s: %v %q, want %s %q", tc.name, ls, sig, tc.want, tc.sig)
		}
		var st []string
		for _, l := range sshListenState(&tc.c, true, devs, index, in) {
			st = append(st, l.VRF+" "+l.State)
		}
		if got := strings.Join(st, "|"); got != tc.listen {
			t.Errorf("%s: state %q, want %q", tc.name, got, tc.listen)
		}
	}
	s := sshdConfigFor(&SSHConfig{}, []sshListener{{"::", "A"}, {"192.0.2.1", ""}}, "A=7")
	if !strings.Contains(s, "# vrf devices: A=7\nListenAddress :: rdomain A\nListenAddress 192.0.2.1\n") {
		t.Errorf("sshd_config:\n%s", s)
	}
}

// fakeBinder counts what a binder opens and closes; idx is the kernel's VRF devices.
type fakeBinder struct {
	*vrfBinder
	idx    map[string]int
	log    []string
	fail   map[string]error
	failed map[string]func(error)
}

func newFakeBinder(v svcVRFs) *fakeBinder {
	f := &fakeBinder{idx: map[string]int{"A": 1, "B": 2}, fail: map[string]error{}, failed: map[string]func(error){}}
	f.vrfBinder = newVRFBinder("test", v, func(dev string, failed func(error)) (func(), error) {
		if err := f.fail[dev]; err != nil {
			return nil, err
		}
		f.log = append(f.log, "+"+dev)
		f.failed[dev] = failed
		return func() { f.log = append(f.log, "-"+dev) }, nil
	})
	f.index = func(d string) int { return f.idx[d] }
	return f
}

func (f *fakeBinder) took(t *testing.T, want string) {
	t.Helper()
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("sockets: %q, want %q", got, want)
	}
	f.log = nil
}

func TestVRFBinder(t *testing.T) {
	f := newFakeBinder(svcVRFs{"A", "C"})
	if err := f.sync(); err != nil {
		t.Fatal(err)
	}
	f.took(t, "+A")
	if s := svcListenText(f.listeners(svcVRFs{"A", "C"})); s != "A, C (waiting: no such VRF)" {
		t.Errorf("listeners %q", s)
	}
	f.idx["C"] = 3 // the VRF appears
	f.sync()
	f.took(t, "+C")
	f.idx["A"] = 9 // deleted and created again
	f.sync()
	f.took(t, "-A +A")
	f.set(svcVRFs{"C", "B"}) // C stays as it is
	f.took(t, "-A +B")
	delete(f.idx, "C")
	f.sync()
	f.took(t, "-C")
	f.failed["B"](errors.New("gone")) // a socket that died is opened again
	for range 100 {
		f.mu.Lock()
		dead := f.socks["B"].close == nil
		f.mu.Unlock()
		if dead {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.sync()
	f.took(t, "-B +B")
	f.fail[""] = errors.New("in use")
	f.want = []string{""}
	if err := f.sync(); err == nil {
		t.Error("no error for a socket that cannot open")
	}
	f.took(t, "-B")
	f.closeAll()
	f.took(t, "")
}

func TestVRFBinderGlobalWithVRFs(t *testing.T) {
	f := newFakeBinder(svcVRFs{"default", "A"})
	f.sync()
	f.took(t, "+") // one unbound socket
	f.set(svcVRFs{"default", "A", "B"})
	f.took(t, "")
	if s := svcListenText(f.listeners(svcVRFs{"default", "A", "X"})); s != "default (global table), A, X (waiting: no such VRF)" {
		t.Errorf("listeners %q", s)
	}
}

func TestNTPServerServes(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	e := newNTPEngine(&NTPConfig{Master: 6}, &ntpFakeClock{})
	s := newNTPServer(func() *ntpEngine { return e }, nil, func(netip.Addr) bool { return true })
	done := make(chan error)
	go func() { done <- s.serve(pc) }()
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := (&ntpPacket{Version: 4, Mode: ntpModeClient, Transmit: 42}).marshal(nil)
	ask := func() (int, error) {
		c.Write(req)
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 100)
		n, err := c.Read(b)
		if err != nil {
			return 0, err
		}
		r, err := parseNTP(b[:n])
		if err != nil {
			return 0, err
		}
		return int(r.Stratum), nil
	}
	if st, err := ask(); err != nil || st != 6 {
		t.Fatalf("stratum %d %v", st, err)
	}
	deny := func(netip.Addr) bool { return false }
	s.permit.Store(&deny)
	if _, err := ask(); err == nil {
		t.Error("a client the new access group refuses is served")
	}
	pc.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

// The router's old configuration files keep one meaning per line.
func TestSvcVRFSSHFiles(t *testing.T) {
	root := t.TempDir()
	c := &SSHConfig{VRF: "A", Users: []SSHUser{{Name: "a", Secret: "$6$x$y"}}}
	if err := writeSSHFiles(root, c, sshdConfig(c)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc", "ssh", "sshd_config"))
	if !strings.Contains(string(b), "ListenAddress 0.0.0.0 rdomain A\nListenAddress :: rdomain A\n") {
		t.Errorf("%s", b)
	}
}
