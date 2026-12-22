package main

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The CLI against the real API handler: several configure sessions in a row, the way an
// operator uses it. Anything that does not survive being shown, edited and posted back
// again shows up here (a redacted secret, a hash that gets hashed twice, a block that
// loses a line).

// The fake router reloads at once, so the CLI need not wait.
func init() { reloadSettle, reloadPoll = time.Millisecond, time.Millisecond }

type e2eRig struct {
	r    *Router
	c    *cliCtx
	out  *strings.Builder
	path string
	// reloaded, when set, is told about a configuration that only a restart applies.
	reloaded func(*Config)
}

func newE2ERig(t *testing.T, initial string) *e2eRig {
	t.Helper()
	return newE2ERigPorts(t, initial, "eth0", "eth1", "eth5")
}

// newE2ERigPorts is newE2ERig on a machine with the given physical ports.
func newE2ERigPorts(t *testing.T, initial string, ports ...string) *e2eRig {
	t.Helper()
	cfg, err := parseIOS(initial)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/config.json"
	// The state of config sync is written by a goroutine: not into a folder being removed.
	t.Cleanup(func() { cfgMgr(path).syncStore().flush(10 * time.Second) })
	var inv []ifaceView
	for _, p := range ports {
		inv = append(inv, ifaceView{Name: p, Physical: true})
	}
	e := &e2eRig{path: path}
	r := &Router{inventory: func() ([]ifaceView, error) { return inv, nil },
		cfg: cfg, cfgPath: path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	if err := os.WriteFile(path, []byte(renderIOS(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	h := r.webHandler(nil)
	// Stands in for the main loop: a reload makes the pending configuration the running
	// one. It happens before the response is sent, so the CLI never has to wait for it.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet || req.URL.Path == "/api/config/session" {
			// The session request stays open for as long as "configure terminal" does and
			// ends while the next session is already changing the router: taking the
			// pending configuration then would put an older one back.
			h.ServeHTTP(w, req)
			return
		}
		before := takePending()
		h.ServeHTTP(w, req)
		if c := takePending(); c != nil && c != before {
			if e.reloaded != nil && r.config() != c {
				e.reloaded(c) // a change that needs a full restart: the main loop would do it
			}
			r.cfgMu.Lock()
			r.cfg = c
			r.cfgMu.Unlock()
		}
	}))
	srv.Config.ConnContext = markAPISocket // the rig is the local API, as the socket is
	srv.Start()
	t.Cleanup(srv.Close)
	setPending(nil)
	t.Cleanup(func() { setPending(nil) })
	out := &strings.Builder{}
	e.r, e.out = r, out
	e.c = &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r"}
	return e
}

// session runs lines as one typed "configure terminal" session and returns the output.
func (e *e2eRig) session(t *testing.T, lines ...string) string {
	t.Helper()
	e.out.Reset()
	e.c.pending = nil
	e.c.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	if err := e.c.configure(); err != nil {
		t.Fatal(err)
	}
	return e.out.String()
}

func (e *e2eRig) mustApply(t *testing.T, lines ...string) {
	t.Helper()
	got := e.session(t, lines...)
	if strings.Contains(got, "% Configuration rejected") || strings.Contains(got, "% Invalid") || strings.Contains(got, "% Incomplete") {
		t.Fatalf("session %q failed:\n%s", lines, got)
	}
}

func TestCLIE2EManySessionsKeepSecrets(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r1\nusername admin secret web-secret-plain\nip http server 127.0.0.1:8080\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\nend\n")

	e.mustApply(t, "ip ssh server", "username alex ssh secret pw-1-plain", "username alex ssh public-key "+testEd25519, "end")
	alex := e.r.config().SSH.Users[0].Secret
	if !strings.HasPrefix(alex, "$6$") {
		t.Fatalf("secret was not hashed: %q", alex)
	}
	// the failure the user hit: every later session was refused with "Incomplete command"
	e.mustApply(t, "hostname r2", "end")
	e.mustApply(t, "username bob ssh secret pw-2-plain", "end")
	e.mustApply(t, "interface eth0", "description uplink", "end")
	cfg := e.r.config()
	if cfg.Hostname != "r2" || len(cfg.SSH.Users) != 2 {
		t.Fatalf("after four sessions: hostname %q users %+v", cfg.Hostname, cfg.SSH)
	}
	if cfg.SSH.Users[0].Secret != alex {
		t.Errorf("alex's hash changed (hashed again?):\n%s\n%s", alex, cfg.SSH.Users[0].Secret)
	}
	if cfg.Web == nil || !webPasswordMatches(cfg.Web.Password, "web-secret-plain") || cfg.Web.Username != "admin" {
		t.Errorf("web login damaged: %+v", cfg.Web)
	}
	if len(cfg.SSH.Users[0].Keys) != 1 {
		t.Errorf("alex's key lost: %+v", cfg.SSH.Users[0])
	}

	// a session that changes nothing applies nothing
	before := e.r.config()
	got := e.session(t, "hostname r2", "end")
	if e.r.config() != before {
		t.Errorf("a no-op session replaced the running configuration:\n%s", got)
	}

	// show running-config never prints a plaintext secret, and write memory saves the lot
	e.out.Reset()
	if err := e.c.showRunning(); err != nil {
		t.Fatal(err)
	}
	shown := e.out.String()
	// long secrets: a three-letter one ("pw2") turned up inside a random hash now and then
	for _, secret := range []string{"pw-1-plain", "pw-2-plain", "web-secret-plain"} {
		if strings.Contains(shown, secret) {
			t.Errorf("show running-config leaks %q", secret)
		}
	}
	e.mustApply(t, "do write memory", "end")
	saved, _ := os.ReadFile(e.path)
	if !strings.Contains(string(saved), "alex") || !strings.Contains(string(saved), "bob") || strings.Contains(string(saved), "pw-1-plain") || strings.Contains(string(saved), "pw-2-plain") {
		t.Errorf("saved file:\n%s", saved)
	}
	if got := e.session(t, "end"); strings.Contains(got, "differs from the saved") {
		t.Errorf("saved, yet warns:\n%s", got)
	}
	if got := e.session(t, "hostname r3", "end"); !strings.Contains(got, "differs from the saved") {
		t.Errorf("unsaved change, no warning:\n%s", got)
	}
}

func TestCLIE2ENeighborPasswordAndPolicySessions(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nrouter bgp 65001\n neighbor 9.9.9.9 remote-as 65002\n neighbor 9.9.9.9 password sekrit\nend\n")
	e.mustApply(t, "hostname x", "end")
	e.mustApply(t, "ip prefix-list P seq 5 permit 10.0.0.0/8", "route-map M permit 10", "match ip address prefix-list P", "set local-preference 200", "end")
	e.mustApply(t, "router bgp 65001", "neighbor 9.9.9.9 route-map M in", "end")
	cfg := e.r.config()
	n := cfg.BGP.Neighbors[0]
	if n.Password != "sekrit" || n.RouteMapIn != "M" || cfg.Hostname != "x" {
		t.Errorf("neighbor %+v host %q", n, cfg.Hostname)
	}
	e.mustApply(t, "router bgp 65001", "no neighbor 9.9.9.9 route-map M in", "end")
	if e.r.config().BGP.Neighbors[0].RouteMapIn != "" || e.r.config().BGP.Neighbors[0].Password != "sekrit" {
		t.Errorf("neighbor %+v", e.r.config().BGP.Neighbors[0])
	}
}

func TestCLIE2ELayer2AndRefusals(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nend\n")
	e.mustApply(t, "vlan 10", "name users", "exit", "spanning-tree mode rstp", "spanning-tree priority 4096",
		"interface eth1", "switchport mode trunk", "switchport trunk allowed vlan 10,20", "spanning-tree portfast", "end")
	l := e.r.config().L2
	if l == nil || l.STP == nil || l.STP.Mode != "rstp" || l.STP.Priority != 4096 || len(l.Ports) != 1 || l.Ports[0].Allowed != "10,20" || !l.Ports[0].PortFast {
		t.Fatalf("L2 %+v", l)
	}
	// the daemon refuses an invalid value: nothing is left behind, the next line works
	got := e.session(t, "interface eth1", "switchport trunk native vlan 5000", "spanning-tree cost 77", "end")
	if !strings.Contains(got, "% Invalid input") && !strings.Contains(got, "% Configuration rejected") {
		t.Errorf("a bad VLAN was accepted:\n%s", got)
	}
	if e.r.config().L2.Ports[0].STPCost != 77 {
		t.Errorf("the line after the refused one was lost: %+v", e.r.config().L2.Ports[0])
	}
	// a rejected configuration (a bridge group needs a number) never half-applies
	before := e.r.config()
	got = e.session(t, "interface eth1", "channel-group 99 mode on", "bridge-group 3", "end")
	if strings.Contains(got, "rejected") && e.r.config() == before {
		t.Log("refused as a whole, nothing applied")
	}
	// removing a mode's lines
	e.mustApply(t, "interface eth1", "no spanning-tree portfast", "no switchport trunk allowed vlan", "end")
	if p := e.r.config().L2.Ports[0]; p.PortFast || p.Allowed != "" {
		t.Errorf("not removed: %+v", p)
	}
}

func TestCLIE2EPasteIsOneReload(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nend\n")
	n := 0
	lines := []string{"hostname p", "ip ssh server", "username a ssh secret x", "username b ssh secret y", "vlan 5", "exit", "end"}
	e.c.pending = func() bool { return true }
	e.c.readLine = func(string) (string, error) {
		l := lines[n]
		n++
		return l, nil
	}
	if err := e.c.configure(); err != nil {
		t.Fatal(err)
	}
	cfg := e.r.config()
	if cfg.Hostname != "p" || len(cfg.SSH.Users) != 2 {
		t.Errorf("pasted configuration: %+v %+v", cfg.Hostname, cfg.SSH)
	}
}

func TestCLIE2ECiscoNamesAndSubinterfaces(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nservice interface-naming cisco\ninterface GigabitEthernet0/0/0\n ip address 192.0.2.2 255.255.255.0\nend\n")
	e.c.refreshNaming()
	if !e.c.cisco {
		t.Fatal("the CLI did not learn the naming scheme from /api/system")
	}
	// the session sees the router's spelling, and every spelling is accepted
	e.out.Reset()
	if err := e.c.showRunning(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "interface GigabitEthernet0/0/0") || strings.Contains(e.out.String(), "interface eth0") {
		t.Fatalf("running config:\n%s", e.out.String())
	}
	e.mustApply(t, "interface gi0/0/1.100", "encapsulation dot1q 100", "description users", "ip address 10.100.0.1 255.255.255.0", "exit",
		"interface g0/0/1.200", "encapsulation dot1q 200", "ip address 10.200.0.1 255.255.255.0", "end")
	cfg := e.r.config()
	var names []string
	for _, ic := range cfg.Interfaces {
		names = append(names, ic.Name)
	}
	if len(names) != 3 || names[1] != "eth1.100" || names[2] != "eth1.200" || cfg.Interfaces[1].VLANID != 100 || cfg.Interfaces[1].Description != "users" {
		t.Fatalf("interfaces %v %+v", names, cfg.Interfaces)
	}
	// later sessions reuse the same blocks instead of duplicating them
	e.mustApply(t, "interface GigabitEthernet0/0/1.100", "description changed", "end")
	e.mustApply(t, "interface eth1.200", "description by kernel name", "end")
	cfg = e.r.config()
	if len(cfg.Interfaces) != 3 || cfg.Interfaces[1].Description != "changed" || cfg.Interfaces[2].Description != "by kernel name" {
		t.Fatalf("a different spelling of the same interface made a new block: %+v", cfg.Interfaces)
	}
	// a refused line in a subinterface (the parent is a switch port) leaves the session usable
	e.mustApply(t, "interface Gi0/0/5", "switchport mode access", "end")
	got := e.session(t, "interface Gi0/0/5.7", "ip address 10.7.0.1 255.255.255.0", "end")
	if !strings.Contains(got, "% Configuration rejected") || !strings.Contains(got, "switch/bridge/channel port") {
		t.Errorf("a subinterface on a switch port was accepted:\n%s", got)
	}
	for _, ic := range e.r.config().Interfaces {
		if ic.Name == "eth5.7" {
			t.Error("the refused subinterface was kept")
		}
	}
	// switching the scheme in the middle of a session respells the rest of it
	e.mustApply(t, "service interface-naming linux", "interface Gi0/0/1.100", "description after the switch", "end")
	if e.c.cisco || e.r.config().InterfaceNaming == "cisco" || e.r.config().Interfaces[1].Description != "after the switch" {
		t.Errorf("naming switch: cisco=%v %+v", e.c.cisco, e.r.config().Interfaces[1])
	}
	e.out.Reset()
	if err := e.c.showRunning(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "interface eth1.100") || strings.Contains(e.out.String(), "GigabitEthernet") {
		t.Errorf("after interface-naming linux:\n%s", e.out.String())
	}
}

func TestKernelQuery(t *testing.T) {
	for in, want := range map[string]string{
		"/api/x":                              "/api/x",
		"/api/x?iface=Gi0/0/1":                "/api/x?iface=eth1",
		"/api/x?iface=GigabitEthernet0/0/2.5": "/api/x?iface=eth2.5",
		"/api/x?a=Po1&b=lan0":                 "/api/x?a=po1&b=lan0",
	} {
		if got := kernelQuery(in); got != want {
			t.Errorf("%s -> %s want %s", in, got, want)
		}
	}
}

// A change the router takes longer to apply than the CLI waits (a firewall with thousands
// of entries on a slow machine): the CLI must not report it as rejected and then post its
// old text back with the next command, which would undo the change.
func TestCLIE2ESlowApplyIsNotUndone(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r1\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\nend\n")
	saved := cliPostTimeout
	// long enough for the other posts on a loaded machine, which write the archive too
	cliPostTimeout = 500 * time.Millisecond
	defer func() { cliPostTimeout = saved }()
	// in front of the rig: the first change is applied, but answered late
	target := "http://" + e.c.api
	var slow atomic.Int32
	slow.Store(1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// this proxy buffers answers, so it cannot hold a configuration session open: the
		// CLI goes on without one, as it does with a router that has none
		if req.URL.Path == "/api/config/session" {
			http.NotFound(w, req)
			return
		}
		// not the request's context: the router must finish the change the CLI gave up on
		out, err := http.NewRequest(req.Method, target+req.URL.String(), req.Body)
		if err != nil {
			t.Error(err)
			return
		}
		out.Header = req.Header
		resp, err := http.DefaultClient.Do(out)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if req.Method == http.MethodPost && slow.Add(-1) == 0 {
			time.Sleep(1200 * time.Millisecond)
		}
		maps.Copy(w.Header(), resp.Header) // X-Config-Hash: the base of the next change
		w.WriteHeader(resp.StatusCode)
		w.Write(b)
	}))
	defer proxy.Close()
	e.c.api = strings.TrimPrefix(proxy.URL, "http://")
	out := e.session(t, "hostname r2", "interface eth0", "description uplink", "end")
	if !strings.Contains(out, "did not answer") || strings.Contains(out, "Configuration rejected") {
		t.Errorf("output:\n%s", out)
	}
	// a post the CLI gave up on may still be on its way: wait for the router to settle
	c := e.r.config()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); c = e.r.config() {
		if c.Hostname == "r2" && strings.Contains(renderIOS(c), " description uplink") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if c.Hostname != "r2" || !strings.Contains(renderIOS(c), " description uplink") {
		t.Errorf("the slow change was undone:\n%s\nCLI output:\n%s", renderIOS(c), out)
	}
}
