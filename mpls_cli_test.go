package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const mplsIOS = `hostname pe1
router-id 10.255.0.1
!
no mpls ip propagate-ttl
mpls label range 100 199999
mpls ldp router-id 10.255.0.1
mpls ldp discovery transport-address 10.255.0.1
mpls ldp discovery hello interval 3
mpls ldp discovery hello holdtime 12
mpls ldp discovery targeted-hello holdtime 30
mpls ldp discovery targeted-hello accept
mpls ldp holdtime 60
mpls ldp explicit-null
mpls ldp label allocate global host-routes
mpls ldp neighbor 10.255.0.3 targeted
mpls ldp neighbor 10.255.0.3 password s3cret
mpls ldp neighbor 10.255.0.2 password other
!
interface eth1
 ip address 10.0.1.1/24
 mpls ip
!
interface eth2
 mpls ip
!
end
`

func TestIOSMPLSRoundTrip(t *testing.T) {
	c, err := parseIOS(mplsIOS)
	if err != nil {
		t.Fatal(err)
	}
	want := &MPLSConfig{Interfaces: []string{"eth1", "eth2"}, RouterID: "10.255.0.1", TransportAddress: "10.255.0.1",
		LabelMin: 100, LabelMax: 199999, HelloInterval: 3, HelloHoldtime: 12, TargetHoldtime: 30, Holdtime: 60,
		ExplicitNull: true, HostRoutesOnly: true, NoPropagateTTL: true, AcceptTargeted: true,
		Neighbors: []LDPNeighbor{{Address: "10.255.0.3", Targeted: true, Password: "s3cret"}, {Address: "10.255.0.2", Password: "other"}}}
	if !reflect.DeepEqual(c.MPLS, want) {
		t.Fatalf("parsed %+v", c.MPLS)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(again.MPLS, c.MPLS) {
		t.Errorf("round trip changed the MPLS settings:\n%s", text)
	}
	// "no mpls ip propagate-ttl" is the only line that switches something off
	on, err := parseIOS("router-id 1.1.1.1\nmpls ip propagate-ttl\n")
	if err != nil || on.MPLS == nil || on.MPLS.NoPropagateTTL {
		t.Errorf("propagate-ttl: %+v %v", on.MPLS, err)
	}
	for _, bad := range []string{"mpls label range 5 10", "mpls ldp neighbor 10.0.0.1 password " + strings.Repeat("x", 90), "mpls ldp router-id nope"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCLIShowMPLS(t *testing.T) {
	local := uint32(16)
	status := MPLSStatus{LSRID: "10.255.0.1:0", Kernel: true, LabelMin: 16, LabelMax: 1048575,
		Interfaces: []MPLSIfStatus{{Name: "eth1", Up: true}},
		Discovery:  []LDPAdjStatus{{Peer: "10.255.0.2:0", Interface: "eth1", Source: "10.0.1.2", Transport: "10.255.0.2", HoldSec: 15}},
		Neighbors: []LDPNbrStatus{{Peer: "10.255.0.2:0", State: "operational", Transport: "10.255.0.2", Active: true, HoldSec: 180,
			UptimeSec: 65, Received: 4, Addresses: []string{"10.0.1.2", "10.0.2.1"}, Sources: []string{"eth1"}, MD5: true}},
		Bindings: []LDPBindStatus{{Prefix: netip.MustParsePrefix("10.255.0.3/32"), Local: &local,
			Remote: []LDPRemoteBinding{{Peer: "10.255.0.2:0", Label: 17, InUse: true}, {Peer: "10.255.0.4:0", Label: 3}}}},
		Forwarding: []lfibEntry{
			{Label: 16, FEC: netip.MustParsePrefix("10.255.0.3/32"), Paths: []lfibPath{
				{NextHop: netip.MustParseAddr("10.0.1.2"), Out: []uint32{17}, Iface: "eth1"},
				{NextHop: netip.MustParseAddr("10.0.3.2"), Iface: "eth3"}}},
			{Label: 1000, VRF: "red"}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mpls", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(status) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "pe1"}
	wantLines(t, cliRun(t, c, out, "show mpls forwarding-table"),
		"16           17              10.255.0.3/32  eth1                10.0.1.2",
		"Pop Label                      eth3                10.0.3.2",
		"1000         Pop Label       vrf red")
	wantLines(t, cliRun(t, c, out, "show mpls ldp neighbor"),
		"Peer LDP Ident: 10.255.0.2:0; Local LDP Ident 10.255.0.1:0", "TCP connection: 10.255.0.2, we are active, MD5 on",
		"State: Oper; Holdtime: 180 sec; Labels received: 4", "Up time: 1m5s", "10.0.1.2  10.0.2.1")
	wantLines(t, cliRun(t, c, out, "show mpls ldp bindings"),
		"lib entry: 10.255.0.3/32", "local binding:  label: 16", "remote binding: lsr: 10.255.0.2:0, label: 17 (in use)",
		"remote binding: lsr: 10.255.0.4:0, label: imp-null")
	wantLines(t, cliRun(t, c, out, "show mpls ldp bindings 10.9.9.9/32"), "% No matching bindings")
	wantLines(t, cliRun(t, c, out, "show mpls ldp discovery"), "eth1       10.255.0.2:0  10.0.1.2  10.255.0.2         15 sec")
	wantLines(t, cliRun(t, c, out, "show mpls interfaces"), "eth1       Yes (ldp)  No      No   No      Yes")
	wantLines(t, cliRun(t, c, out, "show mpls label range"), "Min/Max label: 16/1048575")
}
