package main

import (
	"os"
	"strings"
	"testing"
)

func TestCLIInterfaceTab(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\ninterface eth1\n description uplink\n")
	ed := newLineEditor(strings.NewReader(""), e.out)
	e.c.attachEditor(ed, cliTree())
	check := func(line, want string) {
		t.Helper()
		got, options := ed.complete(line)
		if got != want {
			t.Errorf("Tab %q got %q %v, want %q", line, got, options, want)
		}
	}
	check("sh int gi0/0/5", "sh int eth5 ")
	check("show running-config interface eth1", "show running-config interface eth1 ")
	check("show ip interface bri", "show ip interface brief ")
	check("show interfaces status", "show interfaces status ")
	check("show interfaces zz", "show interfaces zz")
	e.c.cisco = true
	s := &cfgSession{c: e.c, exec: cliTree(), modes: []string{modeGlobal}, tree: parseCfgTree("interface eth1\ninterface vlan37\n")}
	e.c.candidate = s
	e.c.cur = s.root()
	check("int gi0/0/1", "int GigabitEthernet0/0/1 ")
	check("no int eth5", "no int GigabitEthernet0/0/5 ")
	check("interface vl", "interface Vlan37 ")
	check("do show interfaces g0/0/0", "do show interfaces GigabitEthernet0/0/0 ")
	if line, matches := ed.complete("interface Gi"); line != "interface GigabitEthernet0/0/" || len(matches) != 3 {
		t.Fatalf("ambiguous %q %v", line, matches)
	}
	s.modes = append(s.modes, modeIf)
	e.c.cur = s.root()
	check("source interface eth1", "source interface GigabitEthernet0/0/1 ")
	check("int eth5", "int GigabitEthernet0/0/5 ")
}

func TestCLIInterfaceInventory(t *testing.T) {
	e := newE2ERig(t, `router-id 1.1.1.1
service interface-naming cisco
vrf definition blue
 table 1001
!
interface eth1
 vrf forwarding blue
 description keep
 ipv6 address 2001:db8::1/64
`)
	e.c.refreshNaming()
	before := e.r.runningIOS()
	wantLines(t, before, "interface GigabitEthernet0/0/0\n!\n", "interface GigabitEthernet0/0/5\n!\n", " vrf forwarding blue", " ipv6 address 2001:db8::1/64")
	if strings.Count(before, "interface GigabitEthernet0/0/1\n") != 1 {
		t.Fatal(before)
	}
	wantLines(t, cliRun(t, e.c, e.out, "show running-config interface eth5"), "interface GigabitEthernet0/0/5")
	got := e.session(t, "no interface Gi0/0/1", "no int eth5", "no interface", "end")
	wantLines(t, got, "Cannot remove physical interface GigabitEthernet0/0/1", "Cannot remove physical interface GigabitEthernet0/0/5", "Specify an interface")
	if before != e.r.runningIOS() || strings.Contains(got, "differs from") {
		t.Fatalf("inventory change: %s", got)
	}
	e.mustApply(t, "interface eth1", "no description", "exit", "interface eth1.42", "ipv6 address 2001:db8:42::1/64", "end")
	e.mustApply(t, "no interface Gi0/0/1.42", "end")
	if got := e.r.runningIOS(); strings.Contains(got, ".42") || strings.Contains(got, "description keep") {
		t.Fatal(got)
	}
	if err := e.c.writeMemory(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.path)
	if err != nil || string(b) != e.r.runningIOS()+"\n" {
		t.Fatalf("saved %v %s", err, b)
	}
}

func TestCLIInterfaceValidation(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	for _, name := range []string{"typo", "eth999", "Gi0/0/88", "eth9.2", "eth1.0", "eth1.4095", "vlan4095", "vlan0", "eth0.1.2", "eth1.042", "po0", "po10000", "bg0", "Loopback01", "2001:db8::77"} {
		got := e.session(t, "interface "+name, "description bogus", "end")
		if !strings.Contains(got, "Invalid interface") || strings.Contains(e.r.runningIOS(), "bogus") {
			t.Errorf("%s: %s", name, got)
		}
	}
	e.mustApply(t, "pppoe client eth1 wanppp alice", "interface wanppp", "ip nat outside", "end")
	e.mustApply(t, "interface po1", "description bundle", "exit", "interface eth5", "channel-group 1 mode on", "end")
	e.mustApply(t, "interface vlan42", "description users", "end")
	e.mustApply(t, "no interface vlan42", "end")
	e.mustApply(t, "interface Tunnel3", "tunnel source 192.0.2.1", "tunnel destination 192.0.2.2", "end")
	if !strings.Contains(e.r.runningIOS(), "interface Tunnel3") {
		t.Fatal(e.r.runningIOS())
	}
}

func TestCLIInterfaceAddressSelectors(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.r.inventory = func() ([]ifaceView, error) {
		return []ifaceView{
			{Name: "wan0", Physical: true, Addrs: []string{"192.0.2.1/24", "2001:db8::1/64"}},
			{Name: "lan0", Physical: true, Addrs: []string{"192.0.2.1/24"}},
			{Name: "lo"}, {Name: "vlan10"},
		}, nil
	}
	got := e.session(t, "interface 192.0.2.1", "no interface 2001:db8::1", "end")
	wantLines(t, got, "Ambiguous interface address", "Cannot remove physical interface wan0")
	e.mustApply(t, "interface 2001:db8::1", "description outside", "end")
	got = e.r.runningIOS()
	wantLines(t, got, "interface wan0\n description outside")
	if strings.Contains(got, "interface lo") || strings.Contains(got, "interface vlan10") {
		t.Fatal(got)
	}
}
