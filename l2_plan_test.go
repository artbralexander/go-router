package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func plan(t *testing.T, ios string, st l2State) []string {
	t.Helper()
	c, err := parseIOS(ios)
	if err != nil {
		t.Fatal(err)
	}
	if st.Links == nil {
		st.Links = map[string]l2Link{}
	}
	cmds, err := planL2(c, st)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range cmds {
		out = append(out, c.String())
	}
	return out
}

func has(t *testing.T, cmds []string, want ...string) {
	t.Helper()
	for _, w := range want {
		found := false
		for _, c := range cmds {
			if c == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing command %q in:\n  %s", w, strings.Join(cmds, "\n  "))
		}
	}
}

func lacks(t *testing.T, cmds []string, sub ...string) {
	t.Helper()
	for _, s := range sub {
		for _, c := range cmds {
			if strings.Contains(c, s) {
				t.Errorf("unexpected command %q (matches %q)", c, s)
			}
		}
	}
}

func index(cmds []string, c string) int {
	for i, x := range cmds {
		if x == c {
			return i
		}
	}
	return -1
}

func TestPlanSwitchAccessTrunk(t *testing.T) {
	cmds := plan(t, `router-id 1.1.1.1
vlan 10
vlan 20
interface eth1
 switchport mode access
 switchport access vlan 10
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30-32
 switchport trunk native vlan 20
 switchport protected
interface eth3
 switchport
end
`, l2State{})
	has(t, cmds,
		"ip link add sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0",
		"ip link set sw0 alias "+l2Alias, "ip link set sw0 up",
		"ip link set eth1 master sw0", "ip link set eth1 up",
		"bridge vlan add dev eth1 vid 10 pvid untagged",
		"bridge vlan add dev eth2 vid 20 pvid untagged",
		"bridge vlan add dev eth2 vid 10",
		"bridge vlan add dev eth2 vid 30-32",
		"bridge vlan add dev eth3 vid 1 pvid untagged",
		"bridge link set dev eth1 guard off root_block off isolated off",
		"bridge link set dev eth2 guard off root_block off isolated on")
	lacks(t, cmds, "mstpctl", "type bond")
	if index(cmds, "ip link add sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0") > index(cmds, "ip link set eth1 master sw0") {
		t.Error("the bridge must exist before ports join it")
	}
}

func TestPlanTrunkDefaultsAllVLANs(t *testing.T) {
	cmds := plan(t, "router-id 1.1.1.1\ninterface eth1\n switchport mode trunk\nend\n", l2State{})
	has(t, cmds, "bridge vlan add dev eth1 vid 1 pvid untagged", "bridge vlan add dev eth1 vid 2-4094")
}

func TestPlanTrunkNativeNotAllowed(t *testing.T) {
	cmds := plan(t, "router-id 1.1.1.1\ninterface eth1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\nend\n", l2State{})
	has(t, cmds, "bridge vlan add dev eth1 vid 10", "bridge vlan add dev eth1 vid 20")
	lacks(t, cmds, "pvid untagged") // native VLAN 1 is not allowed, so untagged frames are not accepted
}

func TestPlanIdempotentAndDiff(t *testing.T) {
	ios := "router-id 1.1.1.1\ninterface eth1\n switchport mode access\n switchport access vlan 10\nend\n"
	// already configured: no VLAN commands
	st := l2State{
		Links:     map[string]l2Link{"sw0": {Kind: "bridge", Alias: l2Alias}, "eth1": {Kind: "veth", Master: "sw0"}},
		PortVLANs: map[string]map[int]vlanFlags{"eth1": {10: {PVID: true, Untagged: true}}},
	}
	cmds := plan(t, ios, st)
	lacks(t, cmds, "bridge vlan", "master sw0", "type bridge stp_state 0 ageing_time 30000 vlan_default_pvid")
	has(t, cmds, "ip link set sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1")
	// the access VLAN changed from 5 to 10, and a stray VLAN 7 must go
	st.PortVLANs["eth1"] = map[int]vlanFlags{5: {PVID: true, Untagged: true}, 7: {}}
	cmds = plan(t, ios, st)
	has(t, cmds, "bridge vlan del dev eth1 vid 5", "bridge vlan del dev eth1 vid 7", "bridge vlan add dev eth1 vid 10 pvid untagged")
	// flags changed (was tagged)
	st.PortVLANs["eth1"] = map[int]vlanFlags{10: {}}
	cmds = plan(t, ios, st)
	has(t, cmds, "bridge vlan del dev eth1 vid 10", "bridge vlan add dev eth1 vid 10 pvid untagged")
}

func TestPlanSTP(t *testing.T) {
	cmds := plan(t, `router-id 1.1.1.1
spanning-tree mode stp
spanning-tree priority 8192
spanning-tree forward-time 10
spanning-tree hello-time 1
spanning-tree max-age 8
mac address-table aging-time 120
interface eth1
 switchport
 spanning-tree bpduguard enable
 spanning-tree guard root
 spanning-tree cost 50
 spanning-tree port-priority 64
 spanning-tree portfast
end
`, l2State{})
	has(t, cmds,
		"ip link add sw0 type bridge stp_state 1 priority 8192 ageing_time 12000 forward_delay 1000 hello_time 100 max_age 800 vlan_filtering 1 vlan_default_pvid 0",
		"bridge link set dev eth1 guard on root_block on isolated off cost 50 priority 64")
	lacks(t, cmds, "mstpctl", "mstpd") // classic STP is in the kernel
	// default priority when none is configured
	cmds = plan(t, "router-id 1.1.1.1\nspanning-tree mode stp\ninterface eth1\n switchport\nend\n", l2State{})
	has(t, cmds, "ip link add sw0 type bridge stp_state 1 priority 32768 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0")
}

func TestPlanRSTP(t *testing.T) {
	cmds := plan(t, "router-id 1.1.1.1\nspanning-tree mode rapid-pvst\ninterface eth1\n switchport\n spanning-tree portfast\ninterface eth2\n switchport\nend\n", l2State{})
	// stp_state 2 hands BPDUs to user space, where bgprouter's own RSTP engine runs
	has(t, cmds, "ip link add sw0 type bridge stp_state 2 priority 32768 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0")
	lacks(t, cmds, "mstpctl", "mstpd")
}

func TestPlanSVI(t *testing.T) {
	cmds := plan(t, "router-id 1.1.1.1\ninterface vlan10\n ip address 10.10.0.1 255.255.255.0\nend\n", l2State{})
	has(t, cmds, "ip link add link sw0 name vlan10 type vlan id 10", "bridge vlan add dev sw0 vid 10 self", "ip link set vlan10 up")
	if index(cmds, "ip link add sw0 type bridge stp_state 0 ageing_time 30000 vlan_filtering 1 vlan_default_pvid 0") > index(cmds, "ip link add link sw0 name vlan10 type vlan id 10") {
		t.Error("the SVI needs its bridge")
	}
}

func TestPlanClassicBridge(t *testing.T) {
	cmds := plan(t, `router-id 1.1.1.1
bridge 1 protocol ieee
bridge 1 priority 100
bridge 1 aging-time 60
bridge 2
interface eth1
 bridge-group 1
interface eth2
 bridge-group 1
interface eth3
 bridge-group 2
interface bg1
 ip address 10.50.0.1 255.255.255.0
end
`, l2State{})
	has(t, cmds,
		"ip link add bg1 type bridge stp_state 1 priority 100 ageing_time 6000",
		"ip link add bg2 type bridge stp_state 0 ageing_time 30000",
		"ip link set eth1 master bg1", "ip link set eth2 master bg1", "ip link set eth3 master bg2")
	lacks(t, cmds, "vlan_filtering", "bridge vlan", "sw0")
}

func TestPlanLACP(t *testing.T) {
	cmds := plan(t, `router-id 1.1.1.1
port-channel 1 lacp rate fast
port-channel load-balance src-dst-port
interface eth1
 channel-group 1 mode active
interface eth2
 channel-group 1 mode passive
interface po1
 switchport mode trunk
 switchport trunk allowed vlan 10,20
end
`, l2State{})
	has(t, cmds,
		"ip link add po1 type bond mode 802.3ad miimon 100 xmit_hash_policy layer3+4 lacp_rate fast",
		"ip link set eth1 down", "ip link set eth1 master po1", "ip link set eth2 master po1",
		"ip link set po1 master sw0", "bridge vlan add dev po1 vid 10", "bridge vlan add dev po1 vid 20")
	if index(cmds, "ip link set eth1 master po1") > index(cmds, "ip link set po1 master sw0") {
		t.Error("bond members must be enslaved before the bond joins the bridge")
	}
	lacks(t, cmds, "bridge vlan add dev eth1", "bridge link set dev eth1")
	// static channel
	cmds = plan(t, "router-id 1.1.1.1\nport-channel 2 lacp rate slow\ninterface eth1\n channel-group 2 mode on\nend\n", l2State{})
	has(t, cmds, "ip link add po2 type bond mode balance-xor miimon 100 xmit_hash_policy layer2+3")
	// an existing bond with a different mode is recreated
	st := l2State{Links: map[string]l2Link{"po2": {Kind: "bond", Alias: l2Alias, BondMode: "802.3ad", LACPRate: "slow", Hash: "layer2+3"}}}
	cmds = plan(t, "router-id 1.1.1.1\nport-channel 2 lacp rate slow\ninterface eth1\n channel-group 2 mode on\nend\n", st)
	has(t, cmds, "ip link del po2", "ip link add po2 type bond mode balance-xor miimon 100 xmit_hash_policy layer2+3")
	// an identical bond is left alone
	st.Links["po2"] = l2Link{Kind: "bond", Alias: l2Alias, BondMode: "balance-xor", Hash: "layer2+3"}
	cmds = plan(t, "router-id 1.1.1.1\nport-channel 2 lacp rate slow\ninterface eth1\n channel-group 2 mode on\nend\n", st)
	lacks(t, cmds, "link add po2", "link del po2")
}

func TestPlanStaticMAC(t *testing.T) {
	ios := "router-id 1.1.1.1\nmac address-table static 00:11:22:33:44:AA vlan 10 interface eth1\ninterface eth1\n switchport access vlan 10\nend\n"
	cmds := plan(t, ios, l2State{})
	has(t, cmds, "bridge fdb replace 00:11:22:33:44:aa dev eth1 master static vlan 10")
	// a stale static entry is removed, a current one kept
	st := l2State{StaticFDB: map[string]bool{fdbKey("00:11:22:33:44:aa", 10, "eth1"): true, fdbKey("de:ad:be:ef:00:01", 20, "eth1"): true}}
	cmds = plan(t, ios, st)
	has(t, cmds, "bridge fdb del de:ad:be:ef:00:01 dev eth1 master vlan 20")
	lacks(t, cmds, "fdb del 00:11")
	// an entry for an interface that is not a bridge port is skipped
	cmds = plan(t, "router-id 1.1.1.1\nmac address-table static 00:11:22:33:44:aa interface eth9\nvlan 5\nend\n", l2State{})
	lacks(t, cmds, "fdb replace")
}

func TestPlanCleanup(t *testing.T) {
	st := l2State{Links: map[string]l2Link{
		"sw0":    {Kind: "bridge", Alias: l2Alias},
		"vlan10": {Kind: "vlan", Alias: l2Alias},
		"bg3":    {Kind: "bridge", Alias: l2Alias},
		"po9":    {Kind: "bond", Alias: l2Alias},
		"vlan77": {Kind: "vlan"}, // not created by us: never touched
		"eth1":   {Kind: "veth", Master: "sw0"},
		"eth7":   {Kind: "veth", Master: "br-other"},
	}}
	cmds := plan(t, "router-id 1.1.1.1\nend\n", st)
	has(t, cmds, "ip link del sw0", "ip link del vlan10", "ip link del bg3", "ip link del po9", "ip link set eth1 nomaster")
	lacks(t, cmds, "vlan77", "eth7")
	if index(cmds, "ip link del vlan10") > index(cmds, "ip link del sw0") {
		t.Error("SVIs are removed before their bridge")
	}
	// an empty configuration on a system with no devices does nothing
	if cmds := plan(t, "router-id 1.1.1.1\nend\n", l2State{}); len(cmds) != 0 {
		t.Errorf("%v", cmds)
	}
	// a port that leaves the config is released
	st = l2State{Links: map[string]l2Link{"sw0": {Kind: "bridge", Alias: l2Alias}, "eth1": {Master: "sw0"}, "eth2": {Master: "sw0"}}}
	cmds = plan(t, "router-id 1.1.1.1\ninterface eth1\n switchport\nend\n", st)
	has(t, cmds, "ip link set eth2 nomaster")
	lacks(t, cmds, "eth1 nomaster")
}

func TestPlanMoveBetweenBridges(t *testing.T) {
	st := l2State{Links: map[string]l2Link{"bg1": {Kind: "bridge", Alias: l2Alias}, "eth1": {Master: "bg1"}}}
	cmds := plan(t, "router-id 1.1.1.1\ninterface eth1\n switchport\nend\n", st)
	has(t, cmds, "ip link set eth1 nomaster", "ip link set eth1 master sw0")
	if index(cmds, "ip link set eth1 nomaster") > index(cmds, "ip link set eth1 master sw0") {
		t.Error("leave the old bridge first")
	}
}

func TestParseKernelJSON(t *testing.T) {
	links, err := parseIPLinks([]byte(`[{"ifindex":1,"ifname":"lo"},{"ifname":"sw0","ifalias":"bgprouter-l2","linkinfo":{"info_kind":"bridge"}},
	 {"ifname":"po1","master":"sw0","linkinfo":{"info_kind":"bond","info_data":{"mode":"802.3ad","ad_lacp_rate":"fast","xmit_hash_policy":"layer2+3"}}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if links["sw0"].Kind != "bridge" || links["sw0"].Alias != l2Alias || links["po1"].Master != "sw0" || links["po1"].BondMode != "802.3ad" || links["po1"].LACPRate != "fast" {
		t.Errorf("%+v", links)
	}
	v, err := parseBridgeVLANs([]byte(`[{"ifname":"eth1","vlans":[{"vlan":1,"flags":["PVID","Egress Untagged"]},{"vlan":10},{"vlan":20,"vlanEnd":22}]},{"ifname":"eth2","vlans":[]}]`))
	if err != nil {
		t.Fatal(err)
	}
	if !v["eth1"][1].PVID || !v["eth1"][1].Untagged || v["eth1"][10].PVID || len(v["eth1"]) != 5 || v["eth1"][22] != (vlanFlags{}) {
		t.Errorf("%+v", v)
	}
	f, err := parseFDB([]byte(`[{"mac":"00:11:22:33:44:55","ifname":"eth1","vlan":10,"master":"sw0","state":"static","flags":[]}]`))
	if err != nil || len(f) != 1 || f[0].State != "static" || f[0].VLAN != 10 {
		t.Errorf("%v %+v", err, f)
	}
	if _, err := parseIPLinks([]byte("garbage")); err == nil {
		t.Error("bad JSON accepted")
	}
}

type fakeKernel struct {
	calls   []string
	failOn  string
	failMsg string
	outputs map[string]string
}

func (k *fakeKernel) run(args ...string) ([]byte, error) {
	c := strings.Join(args, " ")
	k.calls = append(k.calls, c)
	if k.failOn != "" && strings.HasPrefix(c, k.failOn) {
		return []byte(k.failMsg), fmt.Errorf("exit status 2")
	}
	return []byte(k.outputs[c]), nil
}

func TestApplyL2ReadsStateAndRuns(t *testing.T) {
	k := &fakeKernel{outputs: map[string]string{
		"ip -j -d link show":  `[{"ifname":"eth1"},{"ifname":"sw0","ifalias":"bgprouter-l2","linkinfo":{"info_kind":"bridge"}}]`,
		"bridge -j vlan show": `[{"ifname":"eth1","vlans":[{"vlan":5,"flags":["PVID","Egress Untagged"]}]}]`,
		"bridge -j fdb show":  `[]`,
	}}
	c, _ := parseIOS("router-id 1.1.1.1\ninterface eth1\n switchport access vlan 10\nend\n")
	if err := applyL2With(c, k.run); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(k.calls, "\n")
	for _, want := range []string{"bridge vlan del dev eth1 vid 5", "bridge vlan add dev eth1 vid 10 pvid untagged", "ip link set eth1 master sw0"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

func TestRunL2Errors(t *testing.T) {
	cmds := []l2Cmd{{Args: []string{"ip", "link", "add", "x"}}, {Args: []string{"mstpctl", "a"}, Soft: true}, {Args: []string{"ip", "link", "set", "y"}}}
	k := &fakeKernel{failOn: "mstpctl", failMsg: "not found"}
	if err := runL2(cmds, k.run); err != nil || len(k.calls) != 3 {
		t.Errorf("soft failure must not fail the apply: %v (%d calls)", err, len(k.calls))
	}
	k = &fakeKernel{failOn: "ip link add", failMsg: "RTNETLINK answers: Operation not supported"}
	err := runL2(cmds, k.run)
	if err == nil || !strings.Contains(err.Error(), "Operation not supported") || len(k.calls) != 3 {
		t.Errorf("hard failure is reported, later commands still run: %v (%d)", err, len(k.calls))
	}
	k = &fakeKernel{failOn: "ip link add", failMsg: "RTNETLINK answers: File exists"}
	if err := runL2(cmds, k.run); err != nil {
		t.Errorf("File exists is fine: %v", err)
	}
}

// TestExecRunnerStdoutOnly: a notice on standard error (Ubuntu's iproute2
// prints one for every VXLAN device) must not reach a JSON parser; a failure
// still carries it. The test binary itself is the command.
func TestExecRunnerStdoutOnly(t *testing.T) {
	if mode := os.Getenv("BGPROUTER_EXEC_HELPER"); mode != "" {
		fmt.Print(`[{"ifname":`)
		fmt.Fprintln(os.Stderr, "info: Using default fan map value (33)")
		fmt.Print(`"eth1"}]`)
		if mode == "fail" {
			os.Exit(2)
		}
		os.Exit(0)
	}
	run := func(mode string) ([]byte, error) {
		t.Setenv("BGPROUTER_EXEC_HELPER", mode)
		return execRunner(os.Args[0], "-test.run", "^TestExecRunnerStdoutOnly$")
	}
	out, err := run("ok")
	if err != nil || string(out) != `[{"ifname":"eth1"}]` {
		t.Errorf("success: %q, %v", out, err)
	}
	out, err = run("fail")
	if err == nil || !strings.Contains(string(out), "fan map") {
		t.Errorf("failure: %q, %v", out, err)
	}
}

// TestApplyL2ReadErrorWithSubinterfaces: a kernel state that cannot be read
// is only ignored when there is no layer 2 work at all, not when dot1q
// subinterfaces must be created (they were silently left out after a VPP
// restart).
func TestApplyL2ReadErrorWithSubinterfaces(t *testing.T) {
	k := &fakeKernel{failOn: "ip -j -d link show", failMsg: "boom"}
	c, _ := parseIOS("router-id 1.1.1.1\ninterface eth1\n ip address 10.0.0.1/24\nend\n")
	if err := applyL2With(c, k.run); err != nil {
		t.Errorf("no layer 2 work: %v", err)
	}
	c, err := parseIOS("router-id 1.1.1.1\ninterface eth1.100\n ip address 10.0.1.1/24\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyL2With(c, k.run); err == nil {
		t.Error("a subinterface to create, and the kernel state unread: no error")
	}
}
