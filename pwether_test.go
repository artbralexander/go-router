package main

import (
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const pwEtherBase = "router-id 10.255.0.1\nmpls ldp router-id 10.255.0.1\ninterface eth1\n mpls ip\n"

func TestPWEtherNames(t *testing.T) {
	for name, want := range map[string]bool{"pw-ether1": true, "pw-ether9999": true, "pw-ether0": false,
		"pw-ether10000": false, "pw-ether01": false, "pw-ether1.100": false, "pw-ether1o": false, "pw-ether": false} {
		if isPWEther(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	if !isL2VPNDevice("pw-ether12o") || isL2VPNDevice("pw-ether12") {
		t.Error("only the outer end is internal")
	}
}

// interface pw-etherN parses, renders back, and is checked.
func TestIOSPWEther(t *testing.T) {
	text := pwEtherBase + "interface pw-ether1\n mtu 1400\n ip address 192.168.100.2 255.255.255.0\n" +
		" ipv6 address fd00:100::2/64\n xconnect 10.0.0.7 100 encapsulation mpls\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if x := c.L2VPN.Xconnects; len(x) != 1 || x[0].Interface != "pw-ether1" || x[0].VCID != 100 {
		t.Fatalf("xconnects %+v", x)
	}
	c2, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(c2.Interfaces, c.Interfaces) || !reflect.DeepEqual(c2.L2VPN, c.L2VPN) {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	// an interface without anything still makes the device, so it is kept
	if c, err := parseIOS(pwEtherBase + "interface pw-ether2\n"); err != nil || len(pwEtherNames(c.Interfaces)) != 1 {
		t.Errorf("bare pw-ether2: %v", err)
	} else if c2, err := parseIOS(renderIOS(c)); err != nil || len(pwEtherNames(c2.Interfaces)) != 1 {
		t.Errorf("bare pw-ether2 not rendered: %v\n%s", err, renderIOS(c))
	}

	for _, tc := range []struct{ text, want string }{
		{"interface pw-ether0\n", "pw-ether1 to pw-ether9999"},
		{"interface pw-ether1.100\n encapsulation dot1q 100\n", "pw-ether1 to pw-ether9999"},
		{"pseudowire-class T\n vc type vlan\ninterface pw-ether1\n xconnect 10.0.0.7 1 encapsulation mpls pw-class T\n", "vc type vlan"},
		{"interface pw-ether1\nl2vpn vfi context V\n vpn id 2\nbridge-domain 2\n member pw-ether1\n member vfi V\n", "cannot be a bridge-domain member"},
	} {
		if _, err := parseIOS(pwEtherBase + tc.text); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want %q", tc.text, err, tc.want)
		}
	}
}

// configure terminal creates and removes it like a loopback.
func TestCLIE2EPWEther(t *testing.T) {
	e := newE2ERig(t, pwEtherBase+"end\n")
	e.mustApply(t, "interface pw-ether1", "ip address 192.168.100.2 255.255.255.0", "xconnect 10.0.0.7 100 encapsulation mpls", "end")
	wantLines(t, e.r.runningIOS(), "interface pw-ether1", " ip address 192.168.100.2 255.255.255.0", " xconnect 10.0.0.7 100 encapsulation mpls")
	e.mustApply(t, "interface pw-ether2", "end")
	wantLines(t, e.r.runningIOS(), "interface pw-ether2")
	e.mustApply(t, "no interface pw-ether1", "no interface pw-ether2", "end")
	if run := e.r.runningIOS(); strings.Contains(run, "pw-ether") {
		t.Fatalf("not removed:\n%s", run)
	}
}

// The pairs: made with the alias and the outer end down, left alone when they
// exist, removed when no longer configured, and someone else's device refused.
func TestSyncPWEthers(t *testing.T) {
	links := `[{"ifname":"pw-ether3","ifalias":"bgprouter:pw-ether","linkinfo":{"info_kind":"veth"}},` +
		`{"ifname":"pw-ether3o","ifalias":"bgprouter:pw-ether","linkinfo":{"info_kind":"veth"}},` +
		`{"ifname":"pw-ether9","ifalias":"bgprouter:pw-ether","linkinfo":{"info_kind":"veth"}},` +
		`{"ifname":"pw-ether9o","ifalias":"bgprouter:pw-ether","linkinfo":{"info_kind":"veth"}},` +
		`{"ifname":"veth7","linkinfo":{"info_kind":"veth"}}]`
	var ran []string
	run := func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "show type veth") {
			return []byte(links), nil
		}
		ran = append(ran, cmd)
		return nil, nil
	}
	ifs := []InterfaceConf{{Name: "pw-ether1"}, {Name: "pw-ether3"}, {Name: "eth0"}}
	if err := syncPWEthers(ifs, run); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link delete dev pw-ether9",
		"ip link add pw-ether1 type veth peer name pw-ether1o",
		"ip link set dev pw-ether1o alias bgprouter:pw-ether mtu 9238",
		"ip link set dev pw-ether1 alias bgprouter:pw-ether up",
	}
	if !reflect.DeepEqual(ran, want) {
		t.Errorf("ran %q", ran)
	}

	links = `[{"ifname":"pw-ether1","linkinfo":{"info_kind":"veth"}}]`
	if err := syncPWEthers(ifs[:1], run); err == nil || !strings.Contains(err.Error(), "not managed by the router") {
		t.Errorf("someone else's pw-ether1: %v", err)
	}

	// half a pair is made again
	links = `[{"ifname":"pw-ether1","ifalias":"bgprouter:pw-ether","linkinfo":{"info_kind":"veth"}}]`
	ran = nil
	if err := syncPWEthers(ifs[:1], run); err != nil || len(ran) != 4 || ran[0] != "ip link delete dev pw-ether1" {
		t.Errorf("half a pair: %v %q", err, ran)
	}
}

// An xconnect on a pw-ether: the pseudowire's device is the interface, there is
// no cross-connect, and its MTU is the interface's.
func TestL2VPNPWEtherPlan(t *testing.T) {
	cfg := &Config{MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: netip.MustParseAddr("10.0.0.1"),
		Interfaces: []InterfaceConf{{Name: "pw-ether1", MTU: 1400}},
		L2VPN: &L2VPNConfig{Xconnects: []XconnectConfig{
			{Interface: "pw-ether1", Peer: "10.0.0.2", VCID: 100},
			{Interface: "eth2", Peer: "10.0.0.2", VCID: 200}}}}
	dp := newFakeL2DP()
	m := newL2VPN(cfg, nil, nil, nil, dp, slog.Default())
	m.transport = func(a netip.Addr) []PathNH { return []PathNH{{Addr: a, Ifindex: 7}} }
	m.sync()
	pw := m.pws["xc:pw-ether1"]
	if pw == nil || pw.Name != "pw-ether1" || !pw.local || pw.MTU != 1400 || pw.spec.FEC.Params.MTU != 1400 {
		t.Fatalf("pw %+v", pw)
	}
	if p := m.planPW(pw); !p.Local || p.Name != "pw-ether1" || p.Bridge != 0 {
		t.Errorf("plan %+v", p)
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	if _, ok := dp.xc["pw-ether1"]; ok {
		t.Error("cross-connected a pw-ether")
	}
	if _, ok := dp.pws["pw-ether1"]; !ok {
		t.Errorf("not programmed: %v", dp.pws)
	}
	if other := m.pws["xc:eth2"]; other == nil || !strings.HasPrefix(other.Name, "l2pw") || other.local {
		t.Errorf("the port xconnect %+v", other)
	}
}
