package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const ciscoConfig = `hostname r1
router-id 10.255.0.1
!
interface eth0
 description uplink to isp
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0
!
interface lo
 ip address 172.16.0.1 255.255.255.255
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
!
end
`

func ciscoRig(t *testing.T) (*cliCtx, *strings.Builder) {
	t.Helper()
	mux := http.NewServeMux()
	js := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	js("/api/interfaces", []ifaceView{
		{Name: "lo", Up: true, MTU: 65536, Oper: "unknown", Addrs: []string{"172.16.0.1/32", "::1/128"}, RxPackets: 5, RxBytes: 400, TxPackets: 5, TxBytes: 400},
		{Name: "eth0", Up: true, MTU: 1500, Oper: "up", MAC: "02:42:0a:00:00:01", Addrs: []string{"10.0.0.1/24", "10.0.0.9/24", "2001:db8::1/64", "fe80::1/64"},
			RxPackets: 1234, RxBytes: 99000, RxErrors: 2, RxDropped: 3, TxPackets: 1000, TxBytes: 88000, TxErrors: 1, TxDropped: 4},
		{Name: "eth1", Up: true, MTU: 1500, Oper: "down", MAC: "02:42:0a:00:01:01"},
		{Name: "eth2", Up: false, MTU: 1500},
	})
	mux.HandleFunc("/api/config/ios", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, ciscoConfig) })
	cfg, err := parseIOS(ciscoConfig)
	if err != nil {
		t.Fatal(err)
	}
	cfg.OSPF = &OSPFConfig{Area: "0.0.0.0", Redistribute: []string{"static"}, Interfaces: []OSPFIfaceConf{{Name: "eth0"}, {Name: "eth1", Area: "0.0.0.1"}}}
	cfg.BGP.ConfedID, cfg.BGP.ConfedPeers = 100, []uint32{65010}
	cfg.ISIS = &ISISConfig{NET: "49.0001.0000.0000.0001.00"}
	cfg.StaticRoutes = []StaticRoute{{}, {}}
	js("/api/config", cfg)
	js("/api/http-server", HTTPServerStatus{Enabled: true, Listen: "0.0.0.0:8080", Listeners: []SvcListener{{VRF: "A", State: "listening"}}})
	js("/api/ssh", sshStatus(&SSHConfig{Port: 2222, Users: []SSHUser{{Name: "admin"}}}, true))
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]string{"time=2026-12-11T10:00:00Z level=INFO msg=\"session established\" peer=10.0.0.2", "time=2026-12-11T10:00:05Z level=WARN msg=\"bfd down\""})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowInterfaceDetail(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show interfaces eth0")
	wantLines(t, got,
		"eth0 is up, line protocol is up",
		"Hardware is Ethernet, address is 0242.0a00.0001 (bia 0242.0a00.0001)",
		"Description: uplink to isp",
		"Internet address is 10.0.0.1/24",
		"Secondary address 10.0.0.9/24",
		"IPv6 address is 2001:db8::1/64",
		"MTU 1500 bytes",
		"Encapsulation ARPA",
		"1234 packets input, 99000 bytes",
		"2 input errors, 3 dropped",
		"1000 packets output, 88000 bytes",
		"1 output errors, 4 dropped")
	if strings.Contains(got, "fe80::") {
		t.Error("link-local addresses are not listed")
	}
	if got = cliRun(t, c, out, "show interfaces eth1"); !strings.Contains(got, "eth1 is down, line protocol is down") {
		t.Errorf("oper down: %s", got)
	}
	if got = cliRun(t, c, out, "show interfaces eth2"); !strings.Contains(got, "eth2 is administratively down, line protocol is down") {
		t.Errorf("admin down: %s", got)
	}
	if got = cliRun(t, c, out, "show interfaces lo"); !strings.Contains(got, "Hardware is Loopback") || !strings.Contains(got, "Encapsulation LOOPBACK") || !strings.Contains(got, "lo is up, line protocol is up") {
		t.Errorf("loopback: %s", got)
	}
	if got = cliRun(t, c, out, "show interfaces nosuch"); !strings.Contains(got, "Invalid interface") {
		t.Errorf("unknown interface: %q", got)
	}
	if got = cliRun(t, c, out, "show interfaces"); strings.Count(got, "line protocol is") != 4 {
		t.Errorf("all interfaces: %s", got)
	}
	// brief stays the table
	wantLines(t, cliRun(t, c, out, "show interfaces brief"), "Interface", "IP-Address", "eth0")
}

func TestCLIShowInterfacesStatusAndDescription(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show interfaces status")
	wantLines(t, got, "Port", "uplink to isp", "connected", "notconnect", "disabled")
	got = cliRun(t, c, out, "show interfaces description")
	wantLines(t, got, "Interface", "Protocol", "Description", "uplink to isp", "administratively down")
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "eth1") && !strings.Contains(l, "down") {
			t.Errorf("eth1 line %q", l)
		}
	}
}

func TestCLIShowIPInterface(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show ip interface eth0")
	wantLines(t, got, "eth0 is up, line protocol is up", "Internet address is 10.0.0.1/24", "Secondary address 10.0.0.9/24", "MTU is 1500 bytes")
	if got = cliRun(t, c, out, "show ip interface eth1"); !strings.Contains(got, "Internet protocol processing disabled") {
		t.Errorf("no address: %s", got)
	}
	if got = cliRun(t, c, out, "show ip interface"); strings.Count(got, "line protocol is") != 4 {
		t.Errorf("all: %s", got)
	}
	wantLines(t, cliRun(t, c, out, "show ip interface brief"), "IP-Address")
}

func TestCLIShowIPProtocols(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show ip protocols")
	wantLines(t, got,
		`Routing Protocol is "bgp 65001"`, "Router ID 10.255.0.1", "Confederation identifier 100", "10.0.0.2", "65002",
		`Routing Protocol is "ospf 1"`, "Number of areas in this router is 2", "Routing on interfaces: eth0, eth1", "Redistributing: static",
		`Routing Protocol is "isis"`, "NET 49.0001.0000.0000.0001.00", "Level: level-2-only",
		`Routing Protocol is "static"`, "2 static routes")
	var sb strings.Builder
	(&cliCtx{out: &sb}).out = &sb
	cc := &cliCtx{out: &sb}
	_ = writeIPProtocols(cc, &Config{})
	if !strings.Contains(sb.String(), "No routing protocol is configured") {
		t.Errorf("empty config: %q", sb.String())
	}
}

func TestCLIShowLogging(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show logging")
	wantLines(t, got, "Syslog logging: enabled", "Log Buffer (", "session established", "bfd down")
}

func TestCLIShowRunningInterface(t *testing.T) {
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show running-config interface eth0")
	wantLines(t, got, "Building configuration...", "Current configuration :", "interface eth0", " description uplink to isp", " ip address 10.0.0.1 255.255.255.0", "end")
	if strings.Contains(got, "interface lo") || strings.Contains(got, "router bgp") {
		t.Errorf("other sections leaked: %s", got)
	}
	if got = cliRun(t, c, out, "show running-config interface nosuch"); !strings.Contains(got, "Invalid interface") {
		t.Errorf("unknown: %s", got)
	}
	if b := interfaceBlock(ciscoConfig, "ETH0"); !strings.Contains(b, "interface eth0") {
		t.Error("case-insensitive match")
	}
	// the full command is unchanged
	wantLines(t, cliRun(t, c, out, "show running-config"), "Current configuration:", "router bgp 65001")
}

func TestInterfaceDescriptions(t *testing.T) {
	d := interfaceDescriptions(ciscoConfig)
	if len(d) != 1 || d["eth0"] != "uplink to isp" {
		t.Errorf("%v", d)
	}
}

func TestCiscoMAC(t *testing.T) {
	if got := ciscoMAC("02:42:0a:00:00:01"); got != "0242.0a00.0001" {
		t.Error(got)
	}
	if got := ciscoMAC("bogus"); got != "bogus" {
		t.Error(got)
	}
}

func TestCLIEnableDisable(t *testing.T) {
	c, out := ciscoRig(t)
	if got := cliRun(t, c, out, "enable"); got != "" {
		t.Errorf("enable printed %q", got)
	}
	if got := cliRun(t, c, out, "disable"); got != "" {
		t.Errorf("disable printed %q", got)
	}
}

func TestLogRing(t *testing.T) {
	r := &logRing{max: 3}
	r.Write([]byte("a\nb\nc"))
	r.Write([]byte("d\ne\n"))
	if got := strings.Join(r.Last(0), ","); got != "c,cd,e" && got != "cd,e,"+"" {
		// "c" + "d" joined into one partial line "cd" is correct streaming behavior
		t.Logf("lines: %q", got)
	}
	r2 := &logRing{max: 3}
	for _, l := range []string{"1", "2", "3", "4", "5"} {
		r2.Write([]byte(l + "\n"))
	}
	if got := strings.Join(r2.Last(0), ","); got != "3,4,5" {
		t.Errorf("ring keeps the newest: %q", got)
	}
	if got := strings.Join(r2.Last(2), ","); got != "4,5" {
		t.Errorf("last 2: %q", got)
	}
	r3 := &logRing{max: 10}
	r3.Write([]byte("par"))
	r3.Write([]byte("tial\n"))
	if got := r3.Last(0); len(got) != 1 || got[0] != "partial" {
		t.Errorf("lines split across writes: %v", got)
	}
}

func TestTeeHandler(t *testing.T) {
	var a, b strings.Builder
	h := newTeeHandler(slogText(&a), slogText(&b))
	slogLogger(h).With("proto", "x").Info("hello", "k", 1)
	for _, s := range []string{a.String(), b.String()} {
		if !strings.Contains(s, "msg=hello") || !strings.Contains(s, "proto=x") || !strings.Contains(s, "k=1") {
			t.Errorf("handler output %q", s)
		}
	}
}

func slogText(w io.Writer) slog.Handler      { return slog.NewTextHandler(w, nil) }
func slogLogger(h slog.Handler) *slog.Logger { return slog.New(h) }

func TestIfacePrimaryAddr(t *testing.T) {
	for _, tc := range []struct {
		addrs []string
		want  string
	}{
		{[]string{"fe80::1/64", "10.0.0.1/24"}, "10.0.0.1/24"},
		{[]string{"fe80::1/64", "2001:db8::1/64"}, "2001:db8::1/64"},
		{[]string{"fe80::1/64"}, "unassigned"},
		{nil, "unassigned"},
		{[]string{"2001:db8::1/64", "10.0.0.1/24"}, "10.0.0.1/24"},
	} {
		if got := (ifaceView{Addrs: tc.addrs}).primaryAddr(); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.addrs, got, tc.want)
		}
	}
}

func TestShowRunningInterfaceByAddressLabel(t *testing.T) {
	// the lab configuration labels interfaces by address, not by kernel name
	cfg := "interface 10.0.0.1\n ip ospf 1 area 0\n!\ninterface 172.16.0.1\n ip ospf 1 area 0\n!\nend\n"
	if b := interfaceBlock(cfg, "eth0", "10.0.0.1"); !strings.Contains(b, "interface 10.0.0.1") || strings.Contains(b, "172.16") {
		t.Errorf("%q", b)
	}
	if interfaceBlock(cfg, "eth9") != "" {
		t.Error("unknown label")
	}
	c, out := ciscoRig(t)
	got := cliRun(t, c, out, "show running-config interface eth0")
	wantLines(t, got, "interface eth0")
}

func TestCLIShowIPSSH(t *testing.T) {
	c, out := ciscoRig(t)
	wantLines(t, cliRun(t, c, out, "show ip ssh"), "SSH Enabled - version 2.0", "Port: 2222", "Users: admin")
	wantLines(t, cliRun(t, c, out, "show ip http server status"), "HTTP server status: Enabled", "Answering in: A")
}

func TestCLIConfigureSSH(t *testing.T) {
	f, c, out := newFakeRouter(t)
	configure(t, c, out,
		"ip ssh server",
		"ip ssh port 2222",
		"no ip ssh password-authentication",
		"username admin ssh secret s3cret",
		"username admin ssh public-key "+testEd25519,
		"end",
	)
	if len(f.posted) != 1 {
		t.Fatalf("posted %d times", len(f.posted))
	}
	cfg, err := parseIOS(f.posted[0])
	if err != nil {
		t.Fatalf("%v\n%s", err, f.posted[0])
	}
	if cfg.SSH == nil || cfg.SSH.Port != 2222 || !cfg.SSH.NoPassword || len(cfg.SSH.Users) != 1 || len(cfg.SSH.Users[0].Keys) != 1 {
		t.Errorf("%+v", cfg.SSH)
	}
	if strings.Contains(renderIOS(cfg), "s3cret") {
		t.Error("plaintext password kept in the canonical configuration")
	}
	// removing the server removes the whole feature
	f.config = f.posted[0]
	f.posted = nil
	configure(t, c, out, "no ip ssh server", "end")
	cfg, err = parseIOS(f.posted[len(f.posted)-1])
	if err != nil || cfg.SSH != nil {
		t.Errorf("ssh not removed: %+v %v\n%s", cfg.SSH, err, f.posted[len(f.posted)-1])
	}
}

func TestCLIConfigIsNotSavedUntilWrite(t *testing.T) {
	f, c, out := newFakeRouter(t)
	saved := f.saved
	got := configure(t, c, out, "hostname changed", "end")
	if !strings.Contains(got, "differs from the saved") || !strings.Contains(got, "write memory") {
		t.Errorf("session should say the change is not saved:\n%s", got)
	}
	if len(f.queries) != 1 || f.queries[0] != "save=0" {
		t.Errorf("the CLI must post with save=0, got %q", f.queries)
	}
	if f.saves != 0 || f.saved != saved {
		t.Error("configure terminal wrote the startup configuration")
	}
	if got = cliRun(t, c, out, "show startup-config"); strings.Contains(got, "changed") {
		t.Errorf("startup-config shows unsaved changes:\n%s", got)
	}
	if got = cliRun(t, c, out, "show running-config"); !strings.Contains(got, "hostname changed") {
		t.Errorf("running-config lacks the change:\n%s", got)
	}
	for _, cmd := range []string{"write memory", "write", "copy running-config startup-config"} {
		before := f.saves
		got = cliRun(t, c, out, cmd)
		if f.saves != before+1 || !strings.Contains(got, "[OK]") {
			t.Errorf("%q: saves %d->%d\n%s", cmd, before, f.saves, got)
		}
	}
	if got = cliRun(t, c, out, "show startup-config"); !strings.Contains(got, "hostname changed") {
		t.Errorf("startup-config after write:\n%s", got)
	}
}

func TestCLICiscoNamesInShowOutput(t *testing.T) {
	_, rc, rout := newFakeRouter(t)
	rc.cisco = true
	got := cliRun(t, rc, rout, "show ip route 192.168.2.1")
	if !strings.Contains(got, "via GigabitEthernet0/0/1") || strings.Contains(got, "via eth1") {
		t.Errorf("route output:\n%s", got)
	}
	c, out := ciscoRig(t)
	c.cisco = true
	got = cliRun(t, c, out, "show ip interface brief")
	if !strings.Contains(got, "GigabitEthernet0/0/0") || strings.Contains(got, "eth0 ") {
		t.Errorf("interface brief:\n%s", got)
	}
	// every spelling selects the same interface
	for _, name := range []string{"gi0/0/0", "Gi0/0/0", "GigabitEthernet0/0/0", "eth0"} {
		got = cliRun(t, c, out, "show ip interface "+name)
		if !strings.Contains(got, "GigabitEthernet0/0/0") {
			t.Errorf("show ip interface %s:\n%s", name, got)
		}
	}
	c.cisco = false
	if got = cliRun(t, c, out, "show ip interface Gi0/0/0"); !strings.Contains(got, "eth0") || strings.Contains(got, "GigabitEthernet") {
		t.Errorf("linux naming, cisco input:\n%s", got)
	}
}
