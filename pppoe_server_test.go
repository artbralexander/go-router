package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const pppServerConf = `router-id 192.0.2.1
ip local pool SUBS 10.8.0.10 10.8.0.12
ip local pool SUBS 10.8.0.20
username alice password 0 Al1ce-secret
username bob password b0b!
pppoe server eth1 10.8.0.1 pool SUBS ipv6 2001:db8:42::/56
pppoe server eth1 ppp authentication pap chap
pppoe server eth1 ppp timeout idle 600
pppoe server eth1 ppp timeout absolute 1440
pppoe server eth1 sessions per-mac limit 2
pppoe server eth1 ac name BRAS-1
pppoe server eth1 service name internet
interface pppoe0
 source interface eth0
 ppp chap hostname carol
 ppp chap password 0 c4rol
`

func TestPPPServerIOS(t *testing.T) {
	c, err := parseIOS(pppServerConf)
	if err != nil {
		t.Fatal(err)
	}
	var srv PPPoEConfig
	for _, p := range c.PPPoE {
		if p.Role == "server" {
			srv = p
		}
	}
	if srv.Pool != "SUBS" || srv.Auth != "pap chap" || srv.IdleTimeout != 600 || srv.SessionTimeout != 1440 || srv.MaxPerMAC != 2 ||
		srv.ACName != "BRAS-1" || srv.ServiceName != "internet" || srv.IPv6Pool != "2001:db8:42::/56" || srv.Sessions != 0 {
		t.Fatalf("%+v", srv)
	}
	if len(c.PPPUsers) != 2 || c.PPPUsers[1] != (PPPUser{Name: "bob", Password: "b0b!"}) || len(c.IPLocalPools[0].Ranges) != 2 {
		t.Fatalf("%+v %+v", c.PPPUsers, c.IPLocalPools)
	}
	out := renderIOS(c)
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(out, err)
	}
	if !reflect.DeepEqual(back.PPPoE, c.PPPoE) || !reflect.DeepEqual(back.PPPUsers, c.PPPUsers) || !reflect.DeepEqual(back.IPLocalPools, c.IPLocalPools) {
		t.Fatalf("round trip:\n%s", out)
	}
	// the option lines may come before the main line
	moved := strings.Replace(pppServerConf, "pppoe server eth1 10.8.0.1 pool SUBS ipv6 2001:db8:42::/56\n", "", 1) + "pppoe server eth1 10.8.0.1 pool SUBS ipv6 2001:db8:42::/56\n"
	if m, err := parseIOS(moved); err != nil || !reflect.DeepEqual(m.PPPoE, c.PPPoE) {
		t.Fatalf("%v %+v", err, m)
	}
	// the pool resolves to its addresses and the session count
	entries, err := c.pppSessions()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range entries {
		if p.Role == "server" {
			if p.Sessions != 4 || len(p.subscriberAddrs()) != 4 || p.subscriberAddrs()[3].String() != "10.8.0.20" {
				t.Fatalf("%+v", p)
			}
			args := strings.Join(p.serverArgs("/run/x"), " ")
			if args != "-p /run/x-pool -x 2 -C BRAS-1 -S internet" {
				t.Fatalf("args %q", args)
			}
			opts := p.serverOptions()
			for _, s := range []string{"require-pap\nrequire-chap\n", "idle 600\n", "maxconnect 86400\n"} {
				if !strings.Contains(opts, s) {
					t.Errorf("options lack %q:\n%s", s, opts)
				}
			}
		}
	}
	if def := (PPPoEConfig{Role: "server", First: "10.0.0.2"}); !strings.Contains(def.serverOptions(), "require-chap\n") || strings.Contains(def.serverOptions(), "pap") ||
		strings.Join(def.serverArgs("o"), " ") != "-R 10.0.0.2" {
		t.Errorf("defaults: %q %q", def.serverOptions(), def.serverArgs("o"))
	}
}

func TestPPPServerValidation(t *testing.T) {
	for _, bad := range []string{
		"ip local pool P 10.0.0.5 10.0.0.1\n",
		"ip local pool P 10.0.0.1\nip local pool P 10.0.0.1\n",
		"ip local pool P 10.0.0.1 10.0.17.1\n",
		"ip local pool P 224.0.0.1\n",
		"pppoe server eth1 10.8.0.1 pool NONE\n",
		"ip local pool P 10.8.0.1\npppoe server eth1 10.8.0.1 pool P\n",
		"ip local pool P 10.8.0.2\npppoe server eth1 10.8.0.1 pool P\nip local pool Q 10.8.0.2\npppoe server eth2 10.9.0.1 pool Q\n",
		"pppoe server eth1 ppp authentication chap\n",
		"username bad password a\"b\n",
		"username bad password ********\n",
		"username admin secret x\nusername admin password y\n",
		"ip local pool P 10.8.0.2\npppoe server eth1 10.8.0.1 pool P\npppoe server eth1 ac name bad!name\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","pppoe":[{"role":"server","interface":"eth1","local":"10.8.0.1","first":"10.8.0.2","sessions":2,"pool":"P"}],"ip_local_pools":[{"name":"P","ranges":[{"first":"10.8.0.9"}]}]}`)); err == nil {
		t.Error("pool and first/sessions together")
	}
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","pppoe":[{"role":"server","interface":"eth1","local":"10.8.0.1","first":"10.8.0.2","sessions":2,"authentication":"mschap"}]}`)); err == nil {
		t.Error("unknown authentication")
	}
	if _, err := parseConfig([]byte(`{"router_id":"192.0.2.1","pppoe":[{"role":"client","interface":"eth1","device":"dial0","username":"u","idle_timeout":5}]}`)); err == nil {
		t.Error("server option on a client")
	}
}

func TestPPPServerSecretsRedacted(t *testing.T) {
	c, err := parseIOS(pppServerConf)
	if err != nil {
		t.Fatal(err)
	}
	full := renderIOS(c)
	red := redactIOS(full)
	for _, s := range []string{"Al1ce-secret", "b0b!", "c4rol"} {
		if !strings.Contains(full, s) || strings.Contains(red, s) {
			t.Errorf("%s: not redacted", s)
		}
	}
	if !strings.Contains(red, "username alice password 0 "+redacted) || !strings.Contains(red, " ppp chap password 0 "+redacted) {
		t.Fatalf("%s", red)
	}
	// posting the redacted text back keeps the secrets
	restored, err := restoreIOSSecrets(red, full)
	if err != nil || restored != full {
		t.Fatalf("%v\n%s", err, restored)
	}
	// and the model's secrets are found by field too
	r := redactedConfig(c)
	if r.PPPUsers[0].Password != redacted {
		t.Fatalf("%+v", r.PPPUsers)
	}
	for _, p := range r.PPPoE {
		if p.Role == "client" && p.Password != redacted {
			t.Fatalf("%+v", p)
		}
	}
}

func TestPPPSecretsFile(t *testing.T) {
	old := pppSecretsDir
	pppSecretsDir = t.TempDir()
	defer func() { pppSecretsDir = old }()
	chap := filepath.Join(pppSecretsDir, "chap-secrets")
	if err := os.WriteFile(chap, []byte("# operator\nsubscriber bgprouter lab-only *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	users := []PPPUser{{Name: "alice", Password: "x1"}, {Name: "bob", Password: "y2"}}
	for i := 0; i < 2; i++ { // idempotent
		if err := writePPPSecrets(users); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"chap-secrets", "pap-secrets"} {
		b, _ := os.ReadFile(filepath.Join(pppSecretsDir, name))
		if strings.Count(string(b), pppSecretsBegin) != 1 || !strings.Contains(string(b), "alice * \"x1\" *\nbob * \"y2\" *\n") {
			t.Fatalf("%s:\n%s", name, b)
		}
		if runtime.GOOS != "windows" {
			if fi, _ := os.Stat(filepath.Join(pppSecretsDir, name)); fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", name, fi.Mode())
			}
		}
	}
	if err := writePPPSecrets(nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(chap)
	if string(b) != "# operator\nsubscriber bgprouter lab-only *\n" {
		t.Fatalf("operator lines changed:\n%q", b)
	}
	// a block without an end (an interrupted edit) is not doubled
	if got := withSecretsBlock("a\n"+pppSecretsBegin+"\nx\n", pppSecretsBlock(users)); strings.Count(got, pppSecretsBegin) != 1 || !strings.HasPrefix(got, "a\n") {
		t.Fatalf("%q", got)
	}
}

func TestPPPSessions(t *testing.T) {
	dir := t.TempDir()
	w := &pppoeWorker{config: PPPoEConfig{Role: "server", Interface: "eth1"}, sessDir: dir}
	start := time.Now().Add(-90 * time.Second).Unix()
	write := func(dev, body string) {
		if err := os.WriteFile(filepath.Join(dir, dev), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ppp1", "alice\n10.8.0.10\n101\naa:bb:cc:00:00:01\n"+itoa64(start)+"\n")
	write("ppp0", "bob\n10.8.0.11\n102\n\n"+itoa64(start)+"\n")
	write("ppp2", "dead\n10.8.0.12\n103\n\n"+itoa64(start)+"\n")
	write("ppp3.tmp", "x")
	write("ppp4", "short\n")
	alive := func(pid int) bool { return pid != 103 }
	ss := readPPPSessions([]*pppoeWorker{w, {config: PPPoEConfig{Role: "client"}}}, time.Now(), alive)
	if len(ss) != 2 || ss[0].Device != "ppp0" || ss[1].User != "alice" || ss[1].MAC != "aa:bb:cc:00:00:01" || ss[1].Uptime < 89 || ss[1].Interface != "eth1" {
		t.Fatalf("%+v", ss)
	}
	if n := len(pppSessionsToClear(ss, true, "", "")); n != 2 {
		t.Error(n)
	}
	if got := pppSessionsToClear(ss, false, "ppp1", ""); len(got) != 1 || got[0].PID != 101 {
		t.Errorf("%+v", got)
	}
	if got := pppSessionsToClear(ss, false, "", "bob"); len(got) != 1 || got[0].PID != 102 {
		t.Errorf("%+v", got)
	}
	if got := pppSessionsToClear(ss, false, "", "nobody"); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// TestPPPSessionScripts runs the ip-up and ip-down scripts as pppd would.
func TestPPPSessionScripts(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	base := filepath.Join(t.TempDir(), "0")
	p := PPPoEConfig{Role: "server", Interface: "eth1"}
	if err := p.writeServerFiles(base); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "IFNAME=ppp7", "PEERNAME=alice", "IPREMOTE=10.8.0.10", "PPPD_PID=4242", "MACREMOTE=aa:bb:cc:dd:ee:ff")
	run := func(script string, env []string) {
		cmd := exec.Command(base + "-" + script)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
	}
	run("ip-up", env)
	w := &pppoeWorker{config: p, sessDir: base + "-sessions"}
	ss := readPPPSessions([]*pppoeWorker{w}, time.Now(), func(int) bool { return true })
	if len(ss) != 1 || ss[0].User != "alice" || ss[0].PID != 4242 || ss[0].MAC != "aa:bb:cc:dd:ee:ff" || ss[0].Device != "ppp7" {
		t.Fatalf("%+v", ss)
	}
	// ip-down of an older pppd that had the same device name leaves the record
	run("ip-down", append(env[:len(env)-2:len(env)-2], "PPPD_PID=1", "MACREMOTE="))
	if len(readPPPSessions([]*pppoeWorker{w}, time.Now(), func(int) bool { return true })) != 1 {
		t.Fatal("removed another session's record")
	}
	run("ip-down", env)
	if len(readPPPSessions([]*pppoeWorker{w}, time.Now(), func(int) bool { return true })) != 0 {
		t.Fatal("record left behind")
	}
}

// TestPPPServerVPPMode: a pool-based concentrator's port stays in kernel mode under
// VPP, where pppd and pppoe-server run.
func TestPPPServerVPPMode(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\ndataplane vpp\n port vpp1 af-packet veth1\n port vpp2 af-packet veth2\n" +
		"ip local pool SUBS 10.8.0.10 10.8.0.20\nusername alice password 0 pw\npppoe server vpp2 10.8.0.1 pool SUBS\npppoe server vpp2 ppp timeout idle 60\n")
	if err != nil {
		t.Fatal(err)
	}
	if m := vppPortModes(c); m["vpp2"] != "PPPoE" || m["vpp1"] != "" {
		t.Fatalf("%+v", m)
	}
}
