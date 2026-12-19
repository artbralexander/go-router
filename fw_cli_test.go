package main

import (
	"strings"
	"testing"
)

const fwCLIIOS = `router-id 1.1.1.1
interface eth0
 ip address 203.0.113.1/24
 zone-member security OUTSIDE
 ip access-group EDGE in
 ipv6 traffic-filter EDGE6 in
interface eth1
 ip address 10.1.0.1/24
 zone-member security INSIDE
zone security INSIDE
 description the LAN
zone security OUTSIDE
ip access-list extended EDGE
 10 remark web
 20 permit tcp any any eq 443
 30 deny ip any any log
ip access-list extended UNUSED
 permit ip any any
ipv6 access-list EDGE6
 permit tcp any any eq 22
class-map type inspect match-any ALL
 match protocol tcp
parameter-map type inspect LIM
 sessions maximum 5
policy-map type inspect IN-OUT
 class type inspect ALL
  inspect LIM
 class class-default
  drop
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect IN-OUT
`

const fwCLINft = `{"nftables":[{"metainfo":{}},
{"rule":{"chain":"acl_in","comment":"ip EDGE seq 20","expr":[{"match":{}},{"counter":{"packets":7,"bytes":700}},{"accept":null}]}},
{"rule":{"chain":"acl_in","comment":"ip EDGE seq 30","expr":[{"counter":{"packets":1,"bytes":60}},{"drop":null}]}},
{"rule":{"chain":"acl_in","comment":"ipv6 EDGE6 seq 10","expr":[{"counter":{"packets":3,"bytes":300}}]}},
{"rule":{"chain":"zp","comment":"zone-pair IN-OUT class ALL","expr":[{"counter":{"packets":4,"bytes":400}}]}},
{"rule":{"chain":"zp","comment":"zone-pair IN-OUT class ALL/2","expr":[{"counter":{"packets":1,"bytes":100}}]}},
{"rule":{"chain":"zp","comment":"zone-pair IN-OUT class ALL sessions","expr":[{"counter":{"packets":2,"bytes":120}}]}},
{"rule":{"chain":"zp","comment":"zone-pair IN-OUT class class-default","expr":[{"counter":{"packets":9,"bytes":900}}]}}
]}`

func TestFirewallShowAndClear(t *testing.T) {
	nft := fwCLINft
	old := nftListTable
	nftListTable = func() ([]byte, error) { return []byte(nft), nil }
	defer func() { nftListTable = old }()
	oldC := fwCounters
	fwCounters = &fwCounterState{base: map[string]fwCount{}}
	defer func() { fwCounters = oldC }()

	e := newE2ERig(t, fwCLIIOS)
	got := cliRun(t, e.c, e.out, "show access-lists")
	wantLines(t, got,
		"Extended IP access list EDGE",
		"    10 remark web",
		"    20 permit tcp any any eq 443 (7 matches, 700 bytes)",
		"    30 deny ip any any log (1 match, 60 bytes)",
		"    applied to: eth0 in",
		"Extended IP access list UNUSED",
		"    not applied to an interface (no counters)",
		"IPv6 access list EDGE6",
		"    permit tcp any any eq 22 (3 matches, 300 bytes) sequence 10")
	got = cliRun(t, e.c, e.out, "show ip access-lists EDGE")
	if strings.Contains(got, "EDGE6") || !strings.Contains(got, "seq") && !strings.Contains(got, "20 permit") {
		t.Errorf("show ip access-lists EDGE:\n%s", got)
	}
	if got := cliRun(t, e.c, e.out, "show ipv6 access-list"); strings.Contains(got, "Extended") || !strings.Contains(got, "EDGE6") {
		t.Errorf("show ipv6 access-list:\n%s", got)
	}
	if got := cliRun(t, e.c, e.out, "show access-lists NOPE"); !strings.Contains(got, "not configured") {
		t.Errorf("unknown list: %s", got)
	}

	got = cliRun(t, e.c, e.out, "show zone security")
	wantLines(t, got, "zone INSIDE", "  Description: the LAN", "    eth1", "zone OUTSIDE", "    eth0", "zone self")
	got = cliRun(t, e.c, e.out, "show zone-pair security")
	wantLines(t, got, "Zone-pair name IN-OUT", "    Source-Zone INSIDE  Destination-Zone OUTSIDE", "    service-policy IN-OUT")
	got = cliRun(t, e.c, e.out, "show policy-map type inspect zone-pair IN-OUT")
	wantLines(t, got,
		"    Class-map: ALL (match-any)",
		"      inspect",
		"      5 packets, 500 bytes",
		"      Maximum sessions 5: 2 new sessions dropped",
		"    Class-map: class-default",
		"      drop",
		"      9 packets, 900 bytes")

	// clearing one list leaves the others; new packets count from zero
	cliRun(t, e.c, e.out, "clear access-list counters EDGE")
	nft = strings.Replace(nft, `"packets":7,"bytes":700`, `"packets":10,"bytes":1000`, 1)
	got = cliRun(t, e.c, e.out, "show access-lists")
	wantLines(t, got, "    20 permit tcp any any eq 443 (3 matches, 300 bytes)", "    30 deny ip any any log",
		"    permit tcp any any eq 22 (3 matches, 300 bytes) sequence 10")
	if strings.Contains(got, "1 match, 60") {
		t.Errorf("seq 30 not cleared:\n%s", got)
	}
	cliRun(t, e.c, e.out, "clear ipv6 access-list")
	cliRun(t, e.c, e.out, "clear zone-pair IN-OUT counter")
	got = cliRun(t, e.c, e.out, "show access-lists EDGE6") + cliRun(t, e.c, e.out, "show policy-map type inspect zone-pair")
	wantLines(t, got, "    permit tcp any any eq 22 sequence 10", "      0 packets, 0 bytes")
}

func TestFirewallExplainCLI(t *testing.T) {
	e := newE2ERig(t, fwCLIIOS)
	got := cliRun(t, e.c, e.out, "show firewall explain in eth1 out eth0 tcp 10.1.0.5 10.9.9.9 443")
	wantLines(t, got, "Result: ACCEPT")
	if !strings.Contains(got, "IN-OUT") {
		t.Errorf("zone-pair not in the trace:\n%s", got)
	}
	got = cliRun(t, e.c, e.out, "show firewall explain in eth0 tcp 198.51.100.7 40000 10.1.0.5 80")
	wantLines(t, got, "Result: DROP")
	if !strings.Contains(got, "EDGE") {
		t.Errorf("inbound access list not in the trace:\n%s", got)
	}
	for _, bad := range []string{"tcp 1.1.1.1 2.2.2.2", "in eth0 tcp 1.1.1.1", "in eth0 tcp x 2.2.2.2", "in eth0 tcp 1.1.1.1 2.2.2.2 80 9"} {
		if got := cliRun(t, e.c, e.out, "show firewall explain "+bad); !strings.Contains(got, "%") && !strings.Contains(strings.ToLower(got), "bad") {
			t.Errorf("explain %q accepted:\n%s", bad, got)
		}
	}
}
