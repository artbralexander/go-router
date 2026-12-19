package main

import (
	"reflect"
	"strings"
	"testing"
)

const bridgeFWCfg = `router-id 192.0.2.1
bridge 1 protocol ieee
interface eth1
 switchport mode access
 ip access-group GUEST-IN in
 ipv6 traffic-filter GUEST6 in
 mac access-group NO-LLDP in
!
interface eth2
 bridge-group 1
 ip access-group GUEST-IN in
!
interface eth3
 ip address 10.9.0.1/24
 ip access-group GUEST-IN in
!
ip access-list extended GUEST-IN
 10 deny tcp any any eq 445
 20 permit ip any any
!
ipv6 access-list GUEST6
 deny ipv6 any 2001:db8::/32
 permit ipv6 any any
!
mac access-list extended NO-LLDP
 10 deny any host 0180.c200.000e 0x88cc 0x0
 20 deny 0011.2200.0000 0000.00ff.ffff any
 30 permit any any 0x806 0x0
 40 permit any any 0x8800 0xff
!
`

func TestBridgeFirewallRuleset(t *testing.T) {
	c, s := natRuleset(t, bridgeFWCfg)
	br := s[strings.Index(s, "table bridge bgprouter {\n"):]
	inet := s[:strings.Index(s, "table bridge bgprouter {}")]
	mustContain(t, br,
		`iifname "eth1" ether type ip jump pacl`,
		`iifname "eth1" ether type ip6 jump pacl`,
		`iifname "eth2" ether type ip jump pacl`,
		`iifname "eth1" ether type != { ip, ip6 } jump macl0`,
		`tcp dport 445 counter drop comment "bridge ip GUEST-IN seq 10"`,
		`counter drop comment "bridge ip GUEST-IN implicit deny"`,
		`ip6 daddr 2001:db8::/32 counter drop comment "bridge ipv6 GUEST6 seq 10"`,
		`ether daddr 01:80:c2:00:00:0e ether type 0x88cc counter drop comment "mac NO-LLDP seq 10"`,
		`ether saddr & ff:ff:ff:00:00:00 == 00:11:22:00:00:00 counter drop comment "mac NO-LLDP seq 20"`,
		`ether type 0x0806 counter accept comment "mac NO-LLDP seq 30"`,
		`ether type & 0xff00 == 0x8800 counter accept`,
		`counter drop comment "mac NO-LLDP implicit deny"`,
		"type filter hook prerouting priority filter; policy accept;")
	// the routed interface keeps its list in the inet table; the ports do not
	if !strings.Contains(inet, `iifname "eth3" meta nfproto ipv4 jump acl`) || strings.Contains(inet, `"eth1"`) || strings.Contains(inet, `"eth2"`) {
		t.Errorf("inet table:\n%s", inet)
	}

	text := renderIOS(c)
	wantLines(t, text, "mac access-list extended NO-LLDP", " 10 deny any host 0180.c200.000e 0x88cc 0x0",
		" 20 deny 0011.2200.0000 0000.00ff.ffff any", " mac access-group NO-LLDP in")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall.MACAccessLists, d.Firewall.MACAccessLists) || !reflect.DeepEqual(c.Firewall.MACAccessGroups, d.Firewall.MACAccessGroups) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}

	// counters of both tables reach show access-lists
	cnt := fwParseCounters(mergeNftJSON(
		[]byte(`{"nftables":[{"rule":{"comment":"ip GUEST-IN seq 10","expr":[{"counter":{"packets":2,"bytes":20}}]}}]}`),
		[]byte(`{"nftables":[{"rule":{"comment":"bridge ip GUEST-IN seq 10","expr":[{"counter":{"packets":3,"bytes":30}}]}},`+
			`{"rule":{"comment":"mac NO-LLDP seq 30","expr":[{"counter":{"packets":7,"bytes":70}}]}}]}`)))
	got := map[string]uint64{}
	for _, v := range aclViews(c, cnt) {
		for _, e := range v.Entries {
			got[v.Name+" "+e.Text] = e.Packets
		}
		if v.Type == "mac" && (v.Name != "NO-LLDP" || !reflect.DeepEqual(v.Bindings, []string{"eth1 in"})) {
			t.Errorf("mac view %+v", v)
		}
	}
	if got["GUEST-IN deny tcp any any eq 445"] != 5 || got["NO-LLDP permit any any 0x806 0x0"] != 7 {
		t.Errorf("counters %v", got)
	}
}

// No port list: no bridge table at all (kernels without bridge nftables load the
// rest), and the loader removes one left from before.
func TestBridgeFirewallAbsent(t *testing.T) {
	_, s := natRuleset(t, "router-id 192.0.2.1\ninterface eth3\n ip address 10.9.0.1/24\n ip access-group A in\nip access-list extended A\n permit ip any any\n")
	if strings.Contains(s, "bridge") {
		t.Errorf("ruleset:\n%s", s)
	}
}

func TestBridgeFirewallRejects(t *testing.T) {
	acl := "ip access-list extended A\n permit ip any any\nmac access-list extended M\n permit any any\n"
	for name, text := range map[string]string{
		"outbound on a port": "interface eth1\n switchport mode access\n ip access-group A out\n" + acl,
		"trunk port":         "interface eth1\n switchport mode trunk\n ip access-group A in\n" + acl,
		"mac on a trunk":     "interface eth1\n switchport mode trunk\n mac access-group M in\n" + acl,
		"mac on a routed if": "interface eth1\n ip address 10.0.0.1/24\n mac access-group M in\n" + acl,
		"missing mac list":   "interface eth1\n switchport mode access\n mac access-group NOPE in\n" + acl,
		"limit on a port": "interface eth1\n switchport mode access\n ip access-group L in\n" + acl +
			"ip access-list extended L\n permit tcp any any eq 22 connection-limit 3\n",
		"synproxy on a port": "interface eth1\n switchport mode access\n ip access-group S in\n" + acl +
			"ip access-list extended S\n permit tcp any any eq 22 synproxy\n",
		"IPv4 EtherType":    "mac access-list extended X\n permit any any 0x800 0x0\n",
		"type without mask": "mac access-list extended X\n permit any any 0x806\n",
		"bad wildcard":      "mac access-list extended X\n permit 0011.2233.4455 zz any\n",
	} {
		_, err := parseIOS("router-id 192.0.2.1\n" + text)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}

func TestBridgeFirewallCLINoEntry(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nmac access-list extended M\n permit any host 0011.2233.4455\n deny any any 0x806 0x0\n")
	if err != nil {
		t.Fatal(err)
	}
	l := c.Firewall.MACAccessLists[0]
	if len(l.Entries) != 2 || l.Entries[0].Sequence != 10 || l.Entries[1].Sequence != 20 || l.Entries[0].Destination != "host 0011.2233.4455" {
		t.Fatalf("entries %+v", l.Entries)
	}
	if !aclEntryIs(modeMACACL, "20 deny any any 0x806 0x0", "deny any any 0x806 0x0") {
		t.Error("no ENTRY does not find the entry")
	}
}
