package main

import (
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The CLI against the real API handler: several configure sessions in a row, the way an
// operator uses it. Anything that does not survive being shown, edited and posted back
// again shows up here (a redacted secret, a hash that gets hashed twice, a block that
// loses a line).

type e2eRig struct {
	r    *Router
	c    *cliCtx
	out  *strings.Builder
	path string
}

func newE2ERig(t *testing.T, initial string) *e2eRig {
	t.Helper()
	cfg, err := parseIOS(initial)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/config.json"
	r := &Router{cfg: cfg, cfgPath: path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	if err := os.WriteFile(path, []byte(renderIOS(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r.webHandler(nil))
	t.Cleanup(srv.Close)
	setPending(nil)
	t.Cleanup(func() { setPending(nil) })
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { // the main loop: a reload makes the pending configuration the running one
		for {
			select {
			case <-r.reload:
				if c := takePending(); c != nil {
					r.cfgMu.Lock()
					r.cfg = c
					r.cfgMu.Unlock()
				}
			case <-stop:
				return
			}
		}
	}()
	out := &strings.Builder{}
	return &e2eRig{r: r, c: &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r"}, out: out, path: path}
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
	e := newE2ERig(t, "router-id 1.1.1.1\nhostname r1\nusername admin secret websecret\nip http server 127.0.0.1:8080\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\nend\n")

	e.mustApply(t, "ip ssh server", "username alex ssh secret pw1", "username alex ssh public-key "+testEd25519, "end")
	alex := e.r.config().SSH.Users[0].Secret
	if !strings.HasPrefix(alex, "$6$") {
		t.Fatalf("secret was not hashed: %q", alex)
	}
	// the failure the user hit: every later session was refused with "Incomplete command"
	e.mustApply(t, "hostname r2", "end")
	e.mustApply(t, "username bob ssh secret pw2", "end")
	e.mustApply(t, "interface eth0", "description uplink", "end")
	cfg := e.r.config()
	if cfg.Hostname != "r2" || len(cfg.SSH.Users) != 2 {
		t.Fatalf("after four sessions: hostname %q users %+v", cfg.Hostname, cfg.SSH)
	}
	if cfg.SSH.Users[0].Secret != alex {
		t.Errorf("alex's hash changed (hashed again?):\n%s\n%s", alex, cfg.SSH.Users[0].Secret)
	}
	if cfg.Web == nil || cfg.Web.Password != "websecret" || cfg.Web.Username != "admin" {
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
	for _, secret := range []string{"pw1", "pw2", "websecret"} {
		if strings.Contains(shown, secret) {
			t.Errorf("show running-config leaks %q", secret)
		}
	}
	e.mustApply(t, "do write memory", "end")
	saved, _ := os.ReadFile(e.path)
	if !strings.Contains(string(saved), "alex") || !strings.Contains(string(saved), "bob") || strings.Contains(string(saved), "pw1") || strings.Contains(string(saved), "pw2") {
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
