package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestCTHelpers(t *testing.T) {
	c := aclConfig(t, `router-id 1.1.1.1
ip nat service ftp
ip nat service ftp tcp port 2121
ip nat service sip
ip nat service h323 udp port 1800
ip nat service tftp
`)
	f := c.Firewall
	if len(f.NATServices) != 5 || f.NATServices[1] != (CTHelper{"ftp", "tcp", 2121}) {
		t.Fatalf("%+v", f.NATServices)
	}
	out := renderIOS(c)
	wantLines(t, out, "ip nat service ftp\n", "ip nat service ftp tcp port 2121", "ip nat service h323 udp port 1800")
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c, d) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s,
		`ct helper ftp_tcp_21 { type "ftp" protocol tcp; l3proto inet; }`,
		`ct helper sip_udp_5060 { type "sip" protocol udp; l3proto inet; }`,
		`ct helper sip_tcp_5060 { type "sip" protocol tcp; l3proto inet; }`,
		`ct helper h323_udp_1800 { type "RAS" protocol udp; l3proto inet; }`,
		"type filter hook prerouting priority filter; policy accept;",
		`meta l4proto tcp th dport 2121 ct state new counter ct helper set "ftp_tcp_2121" comment "nat service ftp tcp 2121"`,
		`meta l4proto udp th dport 69 ct state new counter ct helper set "tftp_udp_69" comment "nat service tftp udp 69"`)
	if strings.Contains(s, "Q.931") {
		t.Error("h323 with a UDP port only must not add the TCP helper")
	}
	v := ctHelpersView(c, map[string]fwCount{"nat service ftp tcp 21": {Packets: 4}})
	if len(v.Helpers) != 6 || v.Helpers[0].Connections != 4 || v.Helpers[0].Helper != "ftp" {
		t.Errorf("%+v", v)
	}
	if why := vppFirewallConflict(f); !strings.Contains(why, "conntrack helpers") {
		t.Errorf("VPP: %q", why)
	}
	// nothing by default
	plain := aclConfig(t, "router-id 1.1.1.1\nip nat hairpin\n")
	if s, _ := compileRouterFirewall(plain); strings.Contains(s, "ct helper") {
		t.Error("a helper without ip nat service")
	}
	for _, bad := range []CTHelper{{Service: "http"}, {Service: "ftp", Proto: "udp", Port: 21}, {Service: "tftp", Proto: "udp", Port: 0},
		{Service: "pptp", Proto: "tcp", Port: 70000}} {
		if _, err := planCTHelpers([]CTHelper{bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := planCTHelpers([]CTHelper{{Service: "ftp"}, {Service: "ftp", Proto: "tcp", Port: 21}}); err == nil {
		t.Error("two services on one port")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nip nat service ftp udp port 21\n"); err == nil {
		t.Error("ftp over udp parsed")
	}
}
