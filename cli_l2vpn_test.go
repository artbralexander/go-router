package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fakeL2VPNStatus() L2VPNStatus {
	return L2VPNStatus{
		RouterID: "10.255.0.1",
		LastSync: testNow.Add(-2 * time.Second),
		Pseudowires: []L2VPNPWStatus{
			{ID: "vfi:CUST:ve2", Kind: "vfi", Owner: "CUST", BridgeDomain: 100, Peer: "10.255.0.2", Signal: "bgp", VCID: 100, RemoteVE: 2,
				Device: "l2pw1", Up: true, LocalLabel: 1001, RemoteLabel: 5000, MTU: 1500, Type: "Ethernet", Since: testNow.Add(-65 * time.Second)},
			{ID: "vfi:CUST:ve3", Kind: "vfi", Owner: "CUST", BridgeDomain: 100, Peer: "10.255.0.3", Signal: "bgp", VCID: 100, RemoteVE: 3,
				Device: "l2pw2", Reason: "MTU mismatch: local 1500, remote 9000", MTU: 1500, Type: "Ethernet"},
			{ID: "xc:eth5.20", Kind: "xconnect", Owner: "eth5.20", Peer: "10.255.0.2", Signal: "ldp", VCID: 1000, Device: "l2pw0", Up: true,
				Since: testNow.Add(-10 * time.Second), LocalLabel: 1000, RemoteLabel: 2000, CW: true, MTU: 1500, Type: "Eth VLAN",
				Transport: []uint32{17}, OutIf: "eth1", NextHop: "10.0.1.2", LocalStatus: "forwarding", RemoteStatus: "forwarding",
				RemoteMTU: 1500, RemoteType: "Eth VLAN", RemoteDesc: "to CE", RemoteVCCV: "CC 0x02 CV 0x02", StatusTLV: true,
				FEC: "FEC 128 PW ID 1000", Counters: &l2PWCounters{TxPackets: 20, TxBytes: 2000, RxPackets: 10, RxBytes: 1000, TxNoNeigh: 3}},
		},
		VFIs: []L2VPNVFIStatus{{Name: "CUST", VPNID: 100, Mode: "bgp", BridgeDomain: 100, RD: "65000:100",
			ImportRT: []string{"65000:100"}, ExportRT: []string{"65000:100"}, VEID: 1, VERange: 10,
			Blocks: []string{"1/10 1000-1009"}, PWs: 2, PWsUp: 1}},
		BridgeDomains: []L2VPNBridgeStatus{{ID: 100, Device: "l2bd100", VFI: "CUST", Aging: 300, MACWithdraw: true,
			Interfaces: []L2VPNACStatus{{Name: "eth2", Up: true}, {Name: "eth3", Up: false}},
			MACs:       []L2VPNMAC{{MAC: "02:00:00:00:00:02", Port: "pw 10.255.0.2", Age: 12}, {MAC: "02:00:00:00:00:01", Port: "eth2", Local: true}}}},
		Errors: map[string]string{"pw vfi:CUST:ve3": "set pw: no such device"},
		Routes: []L2VPNRouteStatus{{Route: "RD 65000:100 VE 2 offset 1", NextHop: "10.255.0.2", Labels: "5000-5009"}},
	}
}

func TestCLIShowL2VPN(t *testing.T) {
	c, out := newStatusCLI(t, map[string]any{
		"/api/l2vpn":  fakeL2VPNStatus(),
		"/api/system": map[string]any{"RouterID": "10.255.0.1", "ASN": 65000},
		"/api/bgp/rib": []BGPRouteStatus{
			{Family: "l2vpn-vpls", Prefix: "RD 65000:100 VE 2 offset 1", Best: true, Internal: true, NextHop: "10.255.0.2", Origin: "i",
				Labels: "5000-5009", ExtComm: "RT:65000:100 L2Info"},
			{Family: "ipv4-unicast", Prefix: "10.0.0.0/8", NextHop: "1.1.1.1"},
		},
		"/api/bgp/neighbors": []BGPNeighborStatus{{Address: "10.255.0.2", RemoteAS: 65000, State: "Established",
			Families: []string{"l2vpn-vpls"}, PfxRcvd: map[string]int{"l2vpn-vpls": 1}, PfxSent: map[string]int{"l2vpn-vpls": 1}}},
	})
	for _, cmd := range []string{"show l2vpn atom vc", "show mpls l2transport vc"} {
		wantLines(t, cliRun(t, c, out, cmd),
			"Local intf", "eth5.20     Eth VLAN 20    10.255.0.2    1000        UP",
			"VFI CUST    vfi            10.255.0.3    100 (VE 3)  DOWN")
	}
	for _, cmd := range []string{"show l2vpn atom vc detail", "show mpls l2transport vc detail"} {
		wantLines(t, cliRun(t, c, out, cmd),
			"Local interface: eth5.20, Eth VLAN 20, pseudowire xc:eth5.20 (device l2pw0)",
			"Destination address: 10.255.0.2, VC ID: 1000, VC status: up",
			"Output interface: eth1, imposed label stack {17 2000}", "Next hop: 10.0.1.2",
			"Last status change time: 00:00:10", "Signaling protocol: LDP, FEC 128 PW ID 1000",
			"Status TLV (remote): supported", "Local status: forwarding, remote status: forwarding",
			"MPLS VC labels: local 1000, remote 2000", "MTU: local 1500, remote 1500",
			"PW type: local Eth VLAN, remote Eth VLAN", "Control word: on", "Remote interface description: to CE",
			"Remote VCCV: CC 0x02 CV 0x02", "transit packet totals: receive 10, send 20",
			"transit byte totals:   receive 1000, send 2000", "transit packet drops:  receive 0, send 0, no neighbour 3",
			"Down reason: MTU mismatch: local 1500, remote 9000", "Remote VE ID: 3", "MPLS VC labels: local unassigned, remote unassigned",
			"Signaling protocol: BGP")
	}
	vfi := cliRun(t, c, out, "show l2vpn vfi")
	wantLines(t, vfi, "VFI name: CUST, state: up, type: multipoint, signaling: BGP signalling",
		"VPN ID: 100, bridge-domain: 100", "RD: 65000:100", "Import RT: 65000:100", "VE ID: 1, VE range: 10",
		"Label blocks (offset/size labels): 1/10 1000-1009", "Pseudowires: 2, 1 up",
		"10.255.0.2  2          1001         5000          UP",
		"10.255.0.3  3          unassigned   unassigned    DOWN   MTU mismatch")
	if got := cliRun(t, c, out, "show l2vpn vfi name CUST"); got != vfi {
		t.Errorf("show l2vpn vfi name CUST differs:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show l2vpn vfi name OTHER"), "% No VFI named OTHER")
	bd := cliRun(t, c, out, "show bridge-domain")
	wantLines(t, bd, "Bridge-domain 100 (4 ports in all), device l2bd100", "Aging-Timer: 300 second(s), MAC withdrawal: enabled",
		"    eth2 (up)", "    eth3 (down)", "vfi CUST: 2 pseudowires, 1 up", "pseudowire 10.255.0.3, VC ID 100 (down)")
	if got := cliRun(t, c, out, "show bridge-domain 100"); got != bd {
		t.Errorf("show bridge-domain 100 differs:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show bridge-domain 7"), "% Bridge-domain 7 is not configured")
	for _, cmd := range []string{"show bridge-domain 100 mac", "show l2vpn mac"} {
		got := cliRun(t, c, out, cmd)
		wantLines(t, got, "100            02:00:00:00:00:01  -     eth2 (local)   -",
			"100            02:00:00:00:00:02  -     pw 10.255.0.2  12", "Total MAC addresses: 2")
		if strings.Index(got, ":01") > strings.Index(got, ":02") {
			t.Errorf("%s: not sorted:\n%s", cmd, got)
		}
	}
	wantLines(t, cliRun(t, c, out, "show l2vpn"), "L2VPN router ID 10.255.0.1, last sync 00:00:02 ago",
		"vfi          1   1", "xconnect     1   0", "VFIs: 1, bridge domains: 1, VPLS routes in BGP: 1",
		"Dataplane errors:", "pw vfi:CUST:ve3: set pw: no such device")
	got := cliRun(t, c, out, "show bgp l2vpn vpls")
	wantLines(t, got, "local router ID is 10.255.0.1", "Network", "*>i  RD 65000:100 VE 2 offset 1  10.255.0.2  5000-5009  i     RT:65000:100 L2Info",
		"Displayed 1 routes and 1 total paths")
	if strings.Contains(got, "10.0.0.0/8") {
		t.Errorf("other families in the vpls table:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show bgp l2vpn vpls summary"), "L2VPN VPLS Summary:", "10.255.0.2", "Total number of neighbors 1")
}

func TestCLIShowL2VPNNotConfigured(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/l2vpn", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "l2vpn not configured", 404) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}
	for _, cmd := range []string{"show l2vpn", "show l2vpn atom vc", "show mpls l2transport vc detail", "show l2vpn vfi", "show bridge-domain", "show bridge-domain 5 mac", "show l2vpn mac"} {
		if got := cliRun(t, c, out, cmd); strings.TrimSpace(got) != "% L2VPN is not configured" {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	// a configured L2VPN with nothing in it
	c2, out2 := newStatusCLI(t, map[string]any{"/api/l2vpn": L2VPNStatus{RouterID: "1.1.1.1"}})
	wantLines(t, cliRun(t, c2, out2, "show l2vpn atom vc"), "% No pseudowires")
	wantLines(t, cliRun(t, c2, out2, "show l2vpn vfi"), "% No VFIs")
	wantLines(t, cliRun(t, c2, out2, "show bridge-domain"), "% No bridge domains")
}
