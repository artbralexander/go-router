package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const stpEverything = `router-id 1.1.1.1
spanning-tree mode mst
spanning-tree extend system-id
spanning-tree portfast default
spanning-tree portfast bpduguard default
spanning-tree portfast bpdufilter default
spanning-tree loopguard default
spanning-tree pathcost method short
spanning-tree transmit hold-count 8
no spanning-tree vlan 30,40-42
spanning-tree vlan 10,20 priority 4096
spanning-tree vlan 50 root primary
spanning-tree vlan 51 root secondary
spanning-tree vlan 10 forward-time 10
spanning-tree vlan 10 hello-time 1
spanning-tree vlan 10 max-age 15
spanning-tree mst configuration
 name campus
 revision 7
 instance 1 vlan 10-19
 instance 2 vlan 20,30
!
spanning-tree mst forward-time 9
spanning-tree mst hello-time 1
spanning-tree mst max-age 12
spanning-tree mst max-hops 10
spanning-tree mst 0,2 priority 0
spanning-tree mst 1 root primary
interface eth1
 switchport
 switchport mode trunk
 spanning-tree portfast
 spanning-tree bpduguard enable
 spanning-tree guard loop
 spanning-tree link-type shared
 spanning-tree vlan 10-11 cost 5
 spanning-tree vlan 10 port-priority 0
 spanning-tree mst 1 cost 7
 spanning-tree mst 0-1 port-priority 64
interface eth2
 switchport
 spanning-tree portfast disable
 spanning-tree bpduguard disable
 spanning-tree bpdufilter disable
 spanning-tree guard none
interface eth3
 switchport
 spanning-tree bpdufilter enable
 spanning-tree guard root
end
`

func TestSTPConfigRoundTrip(t *testing.T) {
	c, err := parseIOS(stpEverything)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(stpEverything, "\n") {
		if l = strings.TrimRight(l, " "); l != "" && l != "!" && !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	c2, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.L2, c2.L2) {
		t.Fatalf("%v\n%s\n%+v\n%+v", err, text, c.L2, c2.L2)
	}
	if s := c.L2.STP; s.MST.Instances[1].Root != "primary" || *s.MST.Instances[0].Priority != 0 || s.MST.Instances[2].VLANs != "20,30" || !s.VLANs[2].Off {
		t.Errorf("%+v %+v", s, s.MST)
	}
	b, _ := json.Marshal(c)
	c3, err := parseConfig(b)
	if err != nil || renderIOS(c3) != text {
		t.Errorf("JSON: %v", err)
	}
}

func TestSTPConfigErrors(t *testing.T) {
	for text, want := range map[string]string{
		"spanning-tree vlan 10 priority 100":                                                                       "4096",
		"spanning-tree vlan 0 priority 4096":                                                                       "1 to 4094",
		"spanning-tree mst 1 priority 100":                                                                         "4096",
		"spanning-tree mst configuration\n name " + strings.Repeat("x", 33):                                        "32",
		"spanning-tree mst configuration\n instance 1 vlan 5000":                                                   "4094",
		"interface eth1\n switchport\n spanning-tree vlan 10 port-priority 5":                                      "16",
		"spanning-tree mode mst\nspanning-tree vlan 10 hello-time 11":                                              "",
		"spanning-tree mode rapid-pvst\nspanning-tree extend system-id\nvlan 1-600\ninterface eth1\n switchport\n": "",
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + text + "\nend\n")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Until there were trees per VLAN, "mode rapid-pvst" was another name of rstp.
func TestRapidPVSTOfOlderVersions(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nspanning-tree mode rapid-pvst\nspanning-tree priority 4096\ninterface eth1\n switchport\nend\n")
	if err != nil || c.L2.STP.Mode != "rstp" || !strings.Contains(renderIOS(c), "spanning-tree mode rstp\n") {
		t.Fatalf("%v %+v", err, c.L2.STP)
	}
	// a Cisco configuration, in any order
	for _, text := range []string{"spanning-tree mode rapid-pvst\nspanning-tree extend system-id\n", "spanning-tree extend system-id\nspanning-tree mode rapid-pvst\n"} {
		c, err := parseIOS("router-id 1.1.1.1\n" + text + "interface eth1\n switchport\nend\n")
		if err != nil || c.L2.STP.Mode != "rapid-pvst" {
			t.Fatalf("%v %+v", err, c.L2.STP)
		}
		if out := renderIOS(c); !strings.Contains(out, "spanning-tree mode rapid-pvst\n") || !strings.Contains(out, "spanning-tree extend system-id\n") {
			t.Error(out)
		}
	}
	// JSON had no such mode
	c, err = parseConfig([]byte(`{"router_id":"1.1.1.1","l2":{"stp":{"mode":"rapid-pvst"},"ports":[{"name":"eth1","mode":"access"}]}}`))
	if err != nil || c.L2.STP.Mode != "rapid-pvst" || !c.L2.STP.ExtendSystemID {
		t.Errorf("%v %+v", err, c)
	}
}

func TestSTPTypedLines(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nvlan 10\ninterface eth1\n switchport\n switchport mode trunk\n")
	lines := func() []string {
		var out []string
		for _, l := range strings.Split(renderIOS(g.r.config()), "\n") {
			if strings.Contains(l, "spanning-tree") || strings.HasPrefix(l, " instance") {
				out = append(out, l)
			}
		}
		return out
	}
	step := func(want []string, typed ...string) {
		t.Helper()
		g.mustApply(t, append(typed, "end")...)
		if got := lines(); !slices.Equal(got, want) {
			t.Errorf("after %q:\n got %q\nwant %q", typed, got, want)
		}
	}
	m, x := "spanning-tree mode rapid-pvst", "spanning-tree extend system-id"
	step([]string{m, x}, m)
	step([]string{m, x, "spanning-tree vlan 10-12 priority 4096"}, "spanning-tree vlan 10-12 priority 4096")
	step([]string{m, x, "spanning-tree vlan 10,12 priority 4096", "spanning-tree vlan 11 root primary"}, "spanning-tree vlan 11 root primary")
	step([]string{m, x, "spanning-tree vlan 11 root primary", "spanning-tree vlan 12 priority 4096"}, "no spanning-tree vlan 10 priority")
	step([]string{m, x, "no spanning-tree vlan 20-22", "spanning-tree vlan 11 root primary", "spanning-tree vlan 12 priority 4096"}, "no spanning-tree vlan 20-22")
	step([]string{m, x, "no spanning-tree vlan 20,22", "spanning-tree vlan 11 root primary", "spanning-tree vlan 12 priority 4096"}, "spanning-tree vlan 21")
	step(nil, "no spanning-tree mode")
	mst := "spanning-tree mode mst"
	conf := "spanning-tree mst configuration"
	step([]string{mst, conf, " instance 1 vlan 10-20"}, mst, conf, "instance 1 vlan 10-20")
	step([]string{mst, conf, " instance 1 vlan 10-14,16-20", " instance 2 vlan 15"}, conf, "instance 2 vlan 15")
	step([]string{mst, conf, " instance 1 vlan 11-14,16-20", " instance 2 vlan 15"}, conf, "no instance 1 vlan 10")
	step([]string{mst, conf, " instance 2 vlan 15"}, conf, "no instance 1")
	step([]string{mst, conf, " instance 2 vlan 15", " spanning-tree portfast"}, "interface eth1", "spanning-tree portfast edge trunk", "spanning-tree portfast trunk")
	step([]string{mst, "spanning-tree portfast bpduguard default", conf, " instance 2 vlan 15", " spanning-tree portfast"}, "spanning-tree portfast edge bpduguard default")
	step([]string{mst, conf, " instance 2 vlan 15"}, "no spanning-tree portfast bpduguard default", "interface eth1", "no spanning-tree portfast edge")
}

// ---------------------------------------------------------------- show

func stpFakeCLI(t *testing.T, st stpStatus, l2 L2Status) (*cliCtx, *strings.Builder, *[]string) {
	var posts []string
	mux := http.NewServeMux()
	j := func(p string, v any) {
		mux.HandleFunc("GET "+p, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	j("/api/spanning-tree", st)
	j("/api/l2", l2)
	mux.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) { posts = append(posts, r.URL.String()) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}, out, &posts
}

func TestCLIShowSpanningTreeMST(t *testing.T) {
	w := newSwNet(t)
	w.mst("a", 1, swRegion("campus", [3]uint16{4096, 4096, 4096}))
	b := w.mst("b", 2, swRegion("campus", [3]uint16{32768, 32768, 32768}))
	w.link("a", "eth1", "b", "eth1")
	w.link("a", "eth2", "b", "eth2")
	w.up()
	w.run(3, nil)
	c, err := parseIOS("router-id 1.1.1.1\nspanning-tree mode mst\nspanning-tree mst configuration\n name campus\n revision 1\n instance 1 vlan 10-19\n instance 2 vlan 20-29\ninterface eth1\n switchport\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	st := stpStatus{Mode: "mst", Bridge: "sw0", Instances: b.status(), Region: mstRegionOf(c.L2.STP.MST), Defaults: c.L2.STP}
	cli, out, posts := stpFakeCLI(t, st, L2Status{Bridges: []BridgeStatus{{Name: "sw0", STP: true, Protocol: "mst"}}})
	for cmd, want := range map[string][]string{
		"show spanning-tree": {"MST0\n  Spanning tree enabled protocol mstp", "  Bridge ID  Priority    32769  (priority 32768 sys-id-ext 1)", "eth2       Altn  BLK  20000  128.2     P2p"},
		"show spanning-tree mst": {"##### MST0    vlans mapped:   1-9,30-4094", "Bridge        address 0200.0000.0002  priority 32768 (32768 sysid 0)", "Regional Root address 0200.0000.0001",
			"              internal cost 20000  rem hops 19", "Operational   hello time 2, forward delay 15, max age 20, txholdcount 6", "##### MST2    vlans mapped:   20-29", "              port    eth1  cost 20000  rem hops 19"},
		"show spanning-tree mst 1":                    {"##### MST1    vlans mapped:   10-19"},
		"show spanning-tree mst configuration":        {"Name      [campus]", "Revision  1     Instances configured 3", "0         1-9,30-4094", "2         20-29"},
		"show spanning-tree mst configuration digest": {"Digest          0x"},
		"show spanning-tree mst 1 detail":             {" Port 2 (eth2) of MST1 is alternate blocking", "   Designated bridge has priority 4097, address 0200.0000.0001"},
		"show spanning-tree vlan 12":                  {"MST1\n"},
		"show spanning-tree interface eth2":           {"MST0  Altn  BLK  20000  128.2     P2p"},
		"show spanning-tree interface eth2 detail":    {" Port 2 (eth2) of MST2 is alternate"},
		"show spanning-tree summary":                  {"Switch is in mst mode", "Root bridge for: none", "MST1     1         0          0         1           2"},
		"show spanning-tree blockedports":             {"MST2  eth2", "Number of blocked ports (segments) in the system : 3"},
		"show spanning-tree inconsistentports":        {"Number of inconsistent ports (segments) in the system : 0"},
		"show spanning-tree root":                     {"MST0  4096 0200.0000.0001"},
		"show spanning-tree detail":                   {" MST2 is executing the mstp compatible Spanning Tree protocol", "  Root port is 1 (eth1), cost of root path is 20000", "  Number of topology changes"},
	} {
		wantLines(t, cliRun(t, cli, out, cmd), want...)
	}
	if got := cliRun(t, cli, out, "show spanning-tree mst 1"); strings.Contains(got, "MST2") {
		t.Error(got)
	}
	cliRun(t, cli, out, "clear spanning-tree detected-protocols interface eth1")
	cliRun(t, cli, out, "clear spanning-tree detected-protocols")
	if want := []string{"/api/spanning-tree/detect-protocols?interface=eth1", "/api/spanning-tree/detect-protocols"}; !slices.Equal(*posts, want) {
		t.Errorf("%q", *posts)
	}
}

func TestCLIShowSpanningTreeInconsistent(t *testing.T) {
	st := stpStatus{Mode: "rapid-pvst", Bridge: "sw0", NoTree: "30", Instances: []stpInstanceStatus{{Name: "VLAN0010", ID: 10, BridgeID: "100a.020000000001", RootID: "100a.020000000001",
		Ports: []stpPortStatus{{Name: "eth1", No: 1, Priority: 128, Role: "designated", State: "blocking", P2P: true, Inconsistent: "pvid"}, {Name: "eth2", No: 2, Role: "disabled", State: "disabled", ErrDisabled: true},
			{Name: "eth3", No: 3, Role: "designated", State: "blocking", Inconsistent: "loop"}, {Name: "eth4", No: 4, Role: "designated", State: "forwarding", Edge: true, P2P: true}}}}}
	c, out, _ := stpFakeCLI(t, st, L2Status{Bridges: []BridgeStatus{{Name: "sw0", STP: true, Protocol: "rapid-pvst"}}})
	wantLines(t, cliRun(t, c, out, "show spanning-tree vlan 10"), "VLAN0010\n  Spanning tree enabled protocol rstp", "This bridge is the root", "*PVID_Inc", "*ERR_DISABLED", "*LOOP_Inc", "P2p Edge")
	wantLines(t, cliRun(t, c, out, "show spanning-tree inconsistentports"), "VLAN0010  eth1       Port VLAN ID Mismatch", "VLAN0010  eth3       Loop Inconsistent", "in the system : 2")
	wantLines(t, cliRun(t, c, out, "show spanning-tree vlan 11"), "No spanning tree instances exist.")
	wantLines(t, cliRun(t, c, out, "show spanning-tree summary"), "Root bridge for: VLAN0010", "VLANs without a spanning tree 30")
	wantLines(t, cliRun(t, c, out, "show spanning-tree mst"), "Switch is not in mst mode")
	wantLines(t, cliRun(t, c, out, "show spanning-tree interface eth9"), "no spanning tree info available for eth9")
}

// /api/l2 and the kernel's own 802.1D in the common form
func TestSTPStatusOverlay(t *testing.T) {
	l2 := L2Status{Bridges: []BridgeStatus{{Name: "sw0"}, {Name: "bg1", STP: true, BridgeID: "8000.020000000001", RootID: "1000.020000000002", RootPort: 1, RootCost: 4}},
		Ports: []L2PortStatus{{Name: "eth1", Bridge: "sw0"}, {Name: "eth5", Bridge: "bg1", PortID: 1, State: "forwarding", Role: "root"}}}
	w := newSwNet(t)
	a := w.pvst("a", 1, map[int]uint16{1: 4096, 10: 4096})
	a.port("eth1", 1, rstpPortConf{})
	a.e.LinkChange("eth1", true, 1000, true)
	overlaySTP(&l2, stpStatus{Mode: "rapid-pvst", Instances: a.status()})
	if b, p := l2.Bridges[0], l2.Ports[0]; !b.STP || b.Protocol != "rapid-pvst" || b.Priority != 4097 || p.State != "blocking" || p.Role != "designated" {
		t.Errorf("%+v %+v", b, p)
	}
	c, err := parseIOS("router-id 1.1.1.1\nbridge 1 protocol ieee\ninterface eth5\n bridge-group 1\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{cfg: c}
	st := r.spanningTree(func() L2Status { return l2 })
	if len(st.Instances) != 2 && len(st.Instances) != 1 || st.Instances[len(st.Instances)-1].RootPort != "eth5" {
		t.Errorf("%+v", st)
	}
}

// ---------------------------------------------------------------- plan and unit

func TestL2PlanSpanningTreeModes(t *testing.T) {
	port := "interface eth1\n switchport\nend\n"
	have := func(stp int) l2State {
		return l2State{Links: map[string]l2Link{"sw0": {Kind: "bridge", Alias: l2Alias, STP: stp}, "eth1": {Master: "sw0"}}}
	}
	off := "ip link set sw0 type bridge stp_state 0"
	for _, c := range []struct {
		text    string
		stp     int
		refused bool
		off     bool
		want    string
	}{
		{"spanning-tree mode mst\n", 0, false, false, "stp_state 2"},
		{"spanning-tree mode mst\n", 1, false, true, "stp_state 2"},
		{"spanning-tree mode mst\n", 1, true, false, "stp_state 2"}, // a container: asked once
		{"spanning-tree mode rapid-pvst\nspanning-tree extend system-id\n", 2, false, false, "stp_state 2"},
		{"spanning-tree mode stp\n", 2, false, true, "stp_state 1"},
		{"spanning-tree mode stp\n", 1, false, false, "stp_state 1"},
		{"", 2, false, false, "stp_state 0"},
	} {
		st := have(c.stp)
		st.UserSTPRefused = c.refused
		cmds := plan(t, "router-id 1.1.1.1\n"+c.text+port, st)
		if (index(cmds, off) >= 0) != c.off {
			t.Errorf("%q from stp_state %d: %q", c.text, c.stp, cmds)
		}
		if !strings.Contains(strings.Join(cmds, "\n"), "type bridge "+c.want) {
			t.Errorf("%q from stp_state %d lacks %s: %q", c.text, c.stp, c.want, cmds)
		}
	}
}

func TestSpanningTreeUnitUpdates(t *testing.T) {
	r := &Router{}
	spec := func(text string) any {
		c, err := parseIOS("router-id 1.1.1.1\n" + text + "end\n")
		if err != nil {
			t.Fatal(err)
		}
		_ = r
		return stpSpec(c)
	}
	base := "spanning-tree mode rapid-pvst\nspanning-tree extend system-id\nvlan 10\ninterface eth1\n switchport\n switchport mode trunk\n"
	a := spec(base)
	for _, more := range []string{" spanning-tree cost 5\n", " switchport trunk native vlan 10\n", " switchport trunk allowed vlan 1\n", "vlan 20\n", "interface eth2\n switchport\n", "spanning-tree vlan 10 priority 4096\n"} {
		if reflect.DeepEqual(a, spec(base+more)) {
			t.Errorf("%q does not reach the spanning tree", more)
		}
	}
	if !reflect.DeepEqual(a, spec(base+" description x\n")) {
		t.Error("a description changes the spanning tree")
	}
}
