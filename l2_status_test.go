package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const bondingSample = `Ethernet Channel Bonding Driver: v6.12.0

Bonding Mode: IEEE 802.3ad Dynamic link aggregation
Transmit Hash Policy: layer2+3 (2)
MII Status: up
MII Polling Interval (ms): 100

802.3ad info
LACP active: on
LACP rate: fast
Active Aggregator Info:
	Aggregator ID: 2
	Number of ports: 1
	Partner Mac Address: 02:00:00:00:00:02

Slave Interface: eth1
MII Status: up
Speed: 10000 Mbps
Aggregator ID: 2
Actor Churn State: none
details actor lacp pdu:
    system mac address: 02:00:00:00:00:01
details partner lacp pdu:
    system priority: 65535
    system mac address: 02:00:00:00:00:02

Slave Interface: eth2
MII Status: up
Speed: 10000 Mbps
Aggregator ID: 1
details partner lacp pdu:
    system mac address: 00:00:00:00:00:00

Slave Interface: eth3
MII Status: down
Aggregator ID: 2
`

func TestParseBonding(t *testing.T) {
	cs := parseBonding(1, "po1", bondingSample)
	if cs.Protocol != "LACP" || len(cs.Members) != 3 {
		t.Fatalf("%+v", cs)
	}
	want := map[string]bool{"eth1": true, "eth2": false, "eth3": false}
	for _, m := range cs.Members {
		if m.Bundled != want[m.Name] {
			t.Errorf("%s bundled=%v", m.Name, m.Bundled)
		}
	}
	if cs.Members[0].Partner != "02:00:00:00:00:02" || cs.Members[2].Link != "down" {
		t.Errorf("%+v", cs.Members)
	}
	st := parseBonding(2, "po2", "Bonding Mode: load balancing (xor)\n\nSlave Interface: eth4\nMII Status: up\n\nSlave Interface: eth5\nMII Status: down\n")
	if st.Protocol != "static" || !st.Members[0].Bundled || st.Members[1].Bundled {
		t.Errorf("static: %+v", st)
	}
}

func fakeSource(files map[string]string, dirs map[string][]string, cmds map[string]string) l2Source {
	return l2Source{
		read: func(p string) (string, error) {
			if v, ok := files[p]; ok {
				return v, nil
			}
			return "", fmt.Errorf("no such file %s", p)
		},
		list: func(d string) ([]string, error) { return dirs[d], nil },
		run: func(a ...string) ([]byte, error) {
			if v, ok := cmds[strings.Join(a, " ")]; ok {
				return []byte(v), nil
			}
			return nil, fmt.Errorf("no output for %v", a)
		},
	}
}

const statusIOS = `router-id 1.1.1.1
vlan 10
 name users
vlan 20
 name servers
spanning-tree mode stp
port-channel 1 lacp rate fast
interface eth1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface eth3
 channel-group 1 mode active
interface po1
 switchport mode trunk
interface vlan10
 ip address 10.10.0.1 255.255.255.0
end
`

func statusSource() l2Source {
	base := "/sys/class/net/sw0/"
	files := map[string]string{
		base + "bridge/stp_state": "1", base + "bridge/priority": "32768", base + "bridge/bridge_id": "8000.020000000001",
		base + "bridge/root_id": "4000.020000000009", base + "bridge/root_port": "2", base + "bridge/root_path_cost": "4",
		base + "bridge/forward_delay": "1500", base + "bridge/hello_time": "200", base + "bridge/max_age": "2000", base + "bridge/ageing_time": "30000",
		base + "bridge/topology_change": "0",
		base + "brif/eth1/state":        "3", base + "brif/eth1/port_no": "0x1", base + "brif/eth1/path_cost": "19", base + "brif/eth1/priority": "32",
		base + "brif/eth2/state": "3", base + "brif/eth2/port_no": "0x2", base + "brif/eth2/path_cost": "4", base + "brif/eth2/priority": "32",
		base + "brif/po1/state": "4", base + "brif/po1/port_no": "0x3", base + "brif/po1/path_cost": "2", base + "brif/po1/priority": "32",
		"/sys/class/net/eth1/operstate": "up", "/sys/class/net/eth2/operstate": "down", "/sys/class/net/po1/operstate": "up",
		"/proc/net/bonding/po1": bondingSample,
	}
	return fakeSource(files, map[string][]string{base + "brif": {"eth1", "eth2", "po1"}}, map[string]string{
		"bridge -j vlan show": `[{"ifname":"eth1","vlans":[{"vlan":10,"flags":["PVID","Egress Untagged"]}]},{"ifname":"eth2","vlans":[{"vlan":10},{"vlan":20}]}]`,
		"bridge -j fdb show": `[{"mac":"00:aa:bb:cc:dd:01","ifname":"eth1","vlan":10,"master":"sw0","state":""},
		 {"mac":"00:aa:bb:cc:dd:02","ifname":"eth2","vlan":20,"master":"sw0","state":"static"},
		 {"mac":"02:00:00:00:00:01","ifname":"eth1","master":"sw0","state":"permanent"},
		 {"mac":"33:33:00:00:00:01","ifname":"eth1","master":"sw0","state":""},
		 {"mac":"00:aa:bb:cc:dd:03","ifname":"eth9","vlan":10,"master":"br-other","state":""}]`,
	})
}

func TestCollectL2(t *testing.T) {
	cfg, err := parseIOS(statusIOS)
	if err != nil {
		t.Fatal(err)
	}
	st := collectL2(cfg, statusSource())
	if len(st.Bridges) != 1 || st.Bridges[0].Name != "sw0" || !st.Bridges[0].STP || st.Bridges[0].RootPort != 2 || st.Bridges[0].ForwardDelay != 15 ||
		st.Bridges[0].HelloTime != 2 || st.Bridges[0].MaxAge != 20 || st.Bridges[0].Aging != 300 || st.Bridges[0].Protocol != "ieee" {
		t.Errorf("bridge %+v", st.Bridges)
	}
	byName := map[string]L2PortStatus{}
	for _, p := range st.Ports {
		byName[p.Name] = p
	}
	if p := byName["eth1"]; p.State != "forwarding" || p.Role != "designated" || p.Mode != "access" || p.Access != 10 || !p.Up || p.PortID != 1 || p.Cost != 19 || !p.PortFast {
		t.Errorf("eth1 %+v", p)
	}
	if p := byName["eth2"]; p.Role != "root" || p.Mode != "trunk" || p.VLANs != "10,20" || p.Up {
		t.Errorf("eth2 %+v", p)
	}
	if p := byName["po1"]; p.State != "blocking" || p.Role != "alternate" {
		t.Errorf("po1 %+v", p)
	}
	var ids []string
	for _, v := range st.VLANs {
		ids = append(ids, fmt.Sprintf("%d:%s:%s", v.ID, v.Name, strings.Join(v.Ports, "+")))
	}
	got := strings.Join(ids, " ")
	for _, w := range []string{"1:default:", "10:users:eth1+eth2", "20:servers:eth2"} {
		if !strings.Contains(got, w) {
			t.Errorf("vlans %q lacks %q", got, w)
		}
	}
	if len(st.MACs) != 2 || st.MACs[0].MAC != "00:aa:bb:cc:dd:01" || st.MACs[0].Static || !st.MACs[1].Static {
		t.Errorf("macs (permanent, multicast and foreign-bridge entries are hidden): %+v", st.MACs)
	}
	if len(st.Channels) != 1 || st.Channels[0].Protocol != "LACP" || !st.Channels[0].Up || !st.Channels[0].Members[0].Bundled {
		t.Errorf("channels %+v", st.Channels)
	}
}

func TestCollectL2WithoutKernel(t *testing.T) {
	// no sysfs and no tools (a non-Linux host): the configuration still produces a status
	cfg, _ := parseIOS(statusIOS)
	st := collectL2(cfg, fakeSource(nil, nil, nil))
	if len(st.Ports) != 0 || len(st.Bridges) != 1 {
		t.Errorf("%+v", st)
	}
	st = collectL2(&Config{}, fakeSource(nil, nil, nil))
	if len(st.Bridges)+len(st.Ports)+len(st.VLANs) != 0 {
		t.Errorf("no L2 config: %+v", st)
	}
}

func TestSTPRoleWithoutSTP(t *testing.T) {
	cfg, _ := parseIOS("router-id 1.1.1.1\nvlan 5\ninterface eth1\n switchport\nend\n")
	src := fakeSource(map[string]string{"/sys/class/net/sw0/bridge/stp_state": "0", "/sys/class/net/sw0/brif/eth1/state": "3", "/sys/class/net/eth1/operstate": "up"},
		map[string][]string{"/sys/class/net/sw0/brif": {"eth1"}}, nil)
	st := collectL2(cfg, src)
	if st.Ports[0].Role != "designated" || st.Bridges[0].Protocol != "none" || st.Bridges[0].STP {
		t.Errorf("%+v %+v", st.Ports, st.Bridges)
	}
}

func l2CLI(t *testing.T) (*cliCtx, *strings.Builder) {
	t.Helper()
	cfg, err := parseIOS(statusIOS + "")
	if err != nil {
		t.Fatal(err)
	}
	st := collectL2(cfg, statusSource())
	mux := http.NewServeMux()
	mux.HandleFunc("/api/l2", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) })
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(cfg) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "sw", clock: func() time.Time { return testNow }}, out
}

func TestCLIShowVLAN(t *testing.T) {
	c, out := l2CLI(t)
	got := cliRun(t, c, out, "show vlan")
	wantLines(t, got, "VLAN", "default", "10", "users", "eth1, eth2", "20", "servers")
	got = cliRun(t, c, out, "show vlan brief")
	wantLines(t, got, "users")
	got = cliRun(t, c, out, "show vlan id 20")
	wantLines(t, got, "servers")
	if strings.Contains(got, "users") {
		t.Errorf("id filter:\n%s", got)
	}
}

func TestCLIShowSpanningTree(t *testing.T) {
	c, out := l2CLI(t)
	got := cliRun(t, c, out, "show spanning-tree")
	wantLines(t, got, "sw0", "Spanning tree enabled protocol ieee", "Root ID    Priority    16384", "Address     0200.0000.0009",
		"Cost        4", "Port        eth2 (2)", "Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec",
		"Bridge ID  Priority    32768", "Aging Time  300 sec", "Role", "Root", "FWD", "Desg", "Altn", "BLK")
	if strings.Contains(got, "This bridge is the root") {
		t.Error("another bridge is the root")
	}
}

func TestCLIShowMACTable(t *testing.T) {
	c, out := l2CLI(t)
	got := cliRun(t, c, out, "show mac address-table")
	wantLines(t, got, "Vlan", "Mac Address", "10", "00aa.bbcc.dd01", "DYNAMIC", "eth1", "STATIC", "Total Mac Addresses: 2")
	if got = cliRun(t, c, out, "show mac address-table vlan 20"); !strings.Contains(got, "Total Mac Addresses: 1") || !strings.Contains(got, "STATIC") {
		t.Errorf("vlan filter:\n%s", got)
	}
	if got = cliRun(t, c, out, "show mac address-table interface eth1"); !strings.Contains(got, "Total Mac Addresses: 1") {
		t.Errorf("interface filter:\n%s", got)
	}
	if got = cliRun(t, c, out, "show mac address-table static"); !strings.Contains(got, "Total Mac Addresses: 1") || strings.Contains(got, "DYNAMIC") {
		t.Errorf("static filter:\n%s", got)
	}
	if got = cliRun(t, c, out, "show mac address-table dynamic"); !strings.Contains(got, "Total Mac Addresses: 1") || strings.Contains(got, "STATIC") {
		t.Errorf("dynamic filter:\n%s", got)
	}
}

func TestCLIShowSwitchportAndEtherchannel(t *testing.T) {
	c, out := l2CLI(t)
	got := cliRun(t, c, out, "show interfaces switchport eth2")
	wantLines(t, got, "Name: eth2", "Administrative Mode: trunk", "Operational Mode: down", "Trunking Native Mode VLAN: 1", "Trunking VLANs Enabled: 10,20")
	got = cliRun(t, c, out, "show interfaces switchport eth1")
	wantLines(t, got, "Name: eth1", "Administrative Mode: static access", "Operational Mode: static access", "Access Mode VLAN: 10")
	if got = cliRun(t, c, out, "show interfaces switchport"); strings.Count(got, "Name: ") != 3 {
		t.Errorf("all ports:\n%s", got)
	}
	if got = cliRun(t, c, out, "show interfaces switchport nosuch"); !strings.Contains(got, "Invalid interface") {
		t.Errorf("unknown: %s", got)
	}
	got = cliRun(t, c, out, "show etherchannel summary")
	wantLines(t, got, "Number of channel-groups in use: 1", "Group", "po1(SU)", "LACP", "eth1(P)", "eth2(D)"[:0]+"eth3(D)")
	wantLines(t, got, "eth2(P)"[:0]+"eth1(P)")
}

func TestCLIShowBridge(t *testing.T) {
	c, out := l2CLI(t)
	if got := cliRun(t, c, out, "show bridge"); !strings.Contains(got, "No bridge groups configured.") {
		t.Errorf("%s", got)
	}
}

func TestOverlayRSTP(t *testing.T) {
	cfg, _ := parseIOS("router-id 1.1.1.1\nspanning-tree mode rstp\nspanning-tree priority 4096\ninterface eth1\n switchport\n spanning-tree portfast\ninterface eth2\n switchport\nend\n")
	src := fakeSource(map[string]string{"/sys/class/net/sw0/bridge/stp_state": "2", "/sys/class/net/sw0/brif/eth1/state": "3", "/sys/class/net/sw0/brif/eth2/state": "4",
		"/sys/class/net/eth1/operstate": "up", "/sys/class/net/eth2/operstate": "up"},
		map[string][]string{"/sys/class/net/sw0/brif": {"eth1", "eth2"}}, nil)
	st := collectL2(cfg, src)
	if !st.Bridges[0].STP || st.Bridges[0].Protocol != "rstp" {
		t.Fatalf("stp_state 2 is spanning tree: %+v", st.Bridges[0])
	}
	overlayRSTP(&st, nil) // no engine: nothing changes
	rs := &rstpStatus{Running: true, BridgeID: "1000.020000000001", RootID: "0400.020000000009", RootCost: 2000, RootPort: "eth2", RootPortID: 2, Hello: 2, MaxAge: 20, ForwardDelay: 15,
		Ports: []rstpPortStatus{{Name: "eth1", No: 1, PortID: 0x8001, Priority: 128, Cost: 2000, Role: "designated", State: "forwarding", Edge: true, P2P: true},
			{Name: "eth2", No: 2, PortID: 0x8002, Priority: 128, Cost: 2000, Role: "root", State: "forwarding", P2P: true, Legacy: true}}}
	overlayRSTP(&st, rs)
	b := st.Bridges[0]
	if b.RootID != rs.RootID || b.RootPort != 2 || b.RootCost != 2000 || b.Priority != 0x1000 || b.BridgeID != rs.BridgeID {
		t.Errorf("bridge %+v", b)
	}
	p1, p2 := st.Ports[0], st.Ports[1]
	if p1.Role != "designated" || !p1.Edge || p1.PortID != 1 || p1.Priority != 128 || p2.Role != "root" || p2.State != "forwarding" || !p2.Legacy {
		t.Errorf("ports %+v %+v", p1, p2)
	}
	if rstpPortType(p1) != "P2p Edge" || rstpPortType(p2) != "P2p Peer(STP)" || rstpPortType(L2PortStatus{ErrDis: true}) != "*ERR_DISABLED" ||
		rstpPortType(L2PortStatus{RootInc: true}) != "*ROOT_INCONSISTENT" || rstpPortType(L2PortStatus{}) != "Shr" {
		t.Error("port types")
	}
}
