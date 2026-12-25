package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestFirewallAllowsWhatIsConfigured(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition red
!
interface eth0
 ip address 203.0.113.2/24
 ip nat outside
!
interface eth1
 ip address 10.0.0.1/24
 ip pim sparse-mode
!
interface eth2
 vrf forwarding red
 ip address 10.2.0.1/24
!
router bgp 65001
 neighbor 203.0.113.1 remote-as 65000
 neighbor 203.0.113.1 fall-over bfd
 neighbor 2001:db8::9 remote-as 65002
!
interface eth1
 ip ospf 1 area 0
!
router ospf 1
!
firewall
 input-policy drop
 rule input drop src 198.51.100.0/24 log
`)
	if err != nil {
		t.Fatal(err)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ip saddr 203.0.113.1/32 tcp dport 179 counter accept comment "bgp neighbor"`,
		`ip6 saddr 2001:db8::9/128 tcp dport 179 counter accept`,
		`ip saddr 203.0.113.1/32 udp dport { 3784, 3785, 4784 } counter accept`,
		`meta l4proto 89 counter accept comment "ospf"`,
		`iifname { "eth1" } meta l4proto { 2, 103 } counter accept comment "pim, igmp"`,
		`ip saddr 198.51.100.0/24 log prefix "fw drop: " counter drop`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ruleset missing %q\n%s", want, s)
		}
	}
	// Nothing that is off, and nothing open to the whole Internet.
	for _, no := range []string{"4789", "dport 646", "dport 67", "\n    tcp dport 179"} {
		if strings.Contains(s, no) {
			t.Errorf("ruleset should not contain %q", no)
		}
	}
	// the operator's rule wins over the automatic ones
	if strings.Index(s, "198.51.100.0/24") > strings.Index(s, `comment "bgp neighbor"`) {
		t.Error("user rule placed after the automatic allowances")
	}

	text := renderIOS(c)
	wantLines(t, text, " rule input drop src 198.51.100.0/24 log")
	d, err := parseIOS(text)
	if err != nil || !d.Firewall.Rules[0].Log {
		t.Fatal("log flag lost in the round trip", err, text)
	}
}

func TestFirewallAllowsInterfaceProtocols(t *testing.T) {
	c := &Config{
		Firewall:   &FirewallConfig{InputPolicy: "drop", WAN: []string{"eth0"}},
		Interfaces: []InterfaceConf{{Name: "eth2", VRF: "red"}, {Name: "gre1", GRE: &GREConfig{Destination: "198.51.100.7"}}},
		MPLS:       &MPLSConfig{Interfaces: []string{"eth2"}},
		DHCP:       &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan0"}}},
		EVPN:       &EVPNConfig{VTEP: "10.0.0.1"},
		WAN:        &WANConfig{Interface: "eth0", Mode: "dhcp", DHCPv6PD: true},
		WGMesh:     &WGMeshConfig{},
	}
	s := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{
		`iifname { "eth2", "red" } meta l4proto { tcp, udp } th dport 646`,
		`iifname { "lan0" } udp dport 67`,
		`iifname != { "eth0" } udp dport 4789`,
		`ip saddr 198.51.100.7/32 meta l4proto 47`,
		`iifname { "eth0" } udp dport 68`,
		`iifname { "eth0" } udp dport 546`,
		`udp dport 51820`,
		`iifname { "wg-ctl" } tcp dport 179`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// with an accept policy and no WAN zone there is nothing to open
	c.Firewall = &FirewallConfig{}
	script, err := compileRouterFirewall(c)
	if err != nil || strings.Contains(script, "dport 646") {
		t.Fatal(err, script)
	}
}

// Removing the firewall must remove its rules from the kernel.
func TestSyncFirewallClears(t *testing.T) {
	old := runNft
	defer func() { runNft = old }()
	var got string
	runNft = func(s string) error { got = s; return nil }
	if err := syncFirewall(&Config{Firewall: &FirewallConfig{InputPolicy: "drop"}}); err != nil || !strings.Contains(got, "policy drop") {
		t.Fatal(err, got)
	}
	got = ""
	runNft = func(s string) error { got = s; return errors.New("no permission") }
	if err := syncFirewall(&Config{}); err != nil {
		t.Fatal("a failed cleanup must not stop the router:", err)
	}
	// without nft installed nothing runs; where it is, both tables are deleted
	if got != "" && got != clearFirewallScript {
		t.Fatal(got)
	}
}

// Past routing, a packet from an interface in a VRF carries the VRF device as its input
// interface, so zones and "in" rules need the member interface matched as well.
func TestFirewallVRFMembers(t *testing.T) {
	c := &Config{
		Interfaces: []InterfaceConf{{Name: "eth0", VRF: "isp"}, {Name: "lan0", VRF: "isp"}},
		Firewall: &FirewallConfig{WAN: []string{"eth0", "eth9"}, LAN: []string{"lan0"},
			Rules: []FWRule{{Action: "drop", In: "eth0", Proto: "tcp", DPort: "23"}}},
		EVPN: &EVPNConfig{VTEP: "10.0.0.1"},
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`meta sdifname "eth0" tcp dport 23 counter drop`,
		`meta sdifname { "eth0" } counter drop comment "wan"`,
		`meta sdifname { "eth0" } meta nfproto ipv4 ct status dnat counter accept`,
		`meta sdifname { "lan0" } counter accept comment "lan out"`,
		`iifname != { "eth0", "eth9" } meta sdifname != { "eth0" } udp dport 4789`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	// the LAN accepts stay ahead of the WAN drops
	fwd := s[strings.Index(s, "chain forward"):]
	if strings.Index(fwd, `meta sdifname { "lan0" }`) > strings.Index(fwd, `drop comment "wan"`) {
		t.Error("LAN member accept placed after the WAN drop")
	}
}

// A bare "firewall" line turns the firewall on with nothing else configured. Rendering
// it must keep it, or saving and reloading the configuration would remove the ruleset.
func TestBareFirewallRoundTrip(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nfirewall\n!\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Firewall == nil {
		t.Fatal("a bare firewall line is not a firewall")
	}
	text := renderIOS(c)
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if d.Firewall == nil || !strings.Contains(text, "\nfirewall\n") {
		t.Fatalf("the firewall was lost:\n%s", text)
	}
	if !sameConfig(canonicalConfig(c), canonicalConfig(d)) {
		t.Error("round trip changed the configuration")
	}
	// a firewall that other lines bring about gains no empty block
	n, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n ip nat outside\n!\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	if text := renderIOS(n); strings.Contains(text, "\nfirewall\n") {
		t.Errorf("an empty block was added:\n%s", text)
	}
}

// sameConfig reports whether two configurations are identical.
func sameConfig(a, b *Config) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
