package main

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

const synproxyCfg = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 ip access-group WAN-IN in
 ipv6 traffic-filter WAN6 in
!
interface eth1
 ip address 10.1.0.1/24
!
ip access-list extended WAN-IN
 10 permit tcp any host 10.1.0.2 eq 80 synproxy
 20 permit tcp any host 10.1.0.2 eq 443 synproxy mss 1400 wscale 5 rate-limit 100 second
 30 permit icmp any any
!
ipv6 access-list WAN6
 permit tcp any any eq 22 synproxy wscale 0
 permit ipv6 any any
!
`

func TestSynProxyRuleset(t *testing.T) {
	c, s := natRuleset(t, synproxyCfg)
	mustContain(t, s,
		// the SYN is not tracked, in the access-list chain before the entry
		`ip daddr 10.1.0.2 tcp dport 80 tcp flags & (fin | syn | rst | ack) == syn notrack`,
		`ip daddr 10.1.0.2 tcp dport 80 counter accept comment "ip WAN-IN seq 10"`,
		`ip daddr 10.1.0.2 tcp dport 443 tcp flags & (fin | syn | rst | ack) == syn notrack`,
		`tcp dport 22 tcp flags & (fin | syn | rst | ack) == syn notrack`,
		// the proxy itself, in input and forward
		`iifname "eth0" meta nfproto ipv4 ip daddr 10.1.0.2 tcp dport 80 ct state invalid,untracked counter synproxy mss 1460 wscale 7 timestamp sack-perm comment "synproxy ip WAN-IN seq 10"`,
		`iifname "eth0" meta nfproto ipv4 ip daddr 10.1.0.2 tcp dport 443 ct state invalid,untracked counter synproxy mss 1400 wscale 5 timestamp sack-perm`,
		`iifname "eth0" meta nfproto ipv6 tcp dport 22 ct state invalid,untracked counter synproxy mss 1440 wscale 0 timestamp sack-perm`)
	// the notrack rule carries no limit: only the entry's own rule counts packets
	if strings.Contains(s, "limit name \"rl4_WAN_2dIN_20\" tcp flags") || strings.Count(s, "synproxy mss 1460") != 2 {
		t.Errorf("ruleset:\n%s", s)
	}
	for _, chain := range []string{"chain input {", "chain forward {"} {
		body := s[strings.Index(s, chain):]
		body = body[:strings.Index(body, "\n  }")]
		if !strings.Contains(body, "synproxy mss 1460") {
			t.Errorf("%s has no synproxy rule:\n%s", chain, body)
		}
		if i := strings.Index(body, "ct state invalid drop"); i >= 0 && i < strings.Index(body, "synproxy mss") {
			t.Errorf("%s drops invalid packets before the proxy sees the ACK:\n%s", chain, body)
		}
	}

	text := renderIOS(c)
	wantLines(t, text, " 10 permit tcp any host 10.1.0.2 eq 80 synproxy",
		" 20 permit tcp any host 10.1.0.2 eq 443 rate-limit 100 second synproxy mss 1400 wscale 5",
		" permit tcp any any eq 22 synproxy wscale 0")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}

	// conntrack must not pick up the client's ACK as a connection
	if got := synproxySysctls(c); got["nf_conntrack_tcp_loose"] != "0" {
		t.Errorf("sysctls %v", got)
	}
	if got := synproxySysctls(nil); got != nil {
		t.Errorf("no firewall: %v", got)
	}

	// the flowtable and XDP leave the interface to nftables
	prog, err := lookupACL(c.Firewall, "WAN-IN", false)
	if err != nil {
		t.Fatal(err)
	}
	if r := prog.Rules[0]; r.XDPDefer == "" || r.firewallOnly() == "" {
		t.Errorf("XDPDefer %q firewallOnly %q", r.XDPDefer, r.firewallOnly())
	}
	pol, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	if why := ftIneligible("eth0", pol, nil, true); !strings.Contains(why, "SYN proxy") {
		t.Errorf("flowtable eligibility: %q", why)
	}
}

func TestSynProxyNotConfiguredLeavesLoose(t *testing.T) {
	c, s := natRuleset(t, strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(synproxyCfg, " synproxy mss 1400 wscale 5", ""), " synproxy wscale 0", ""), " synproxy", ""))
	if strings.Contains(s, "synproxy") || strings.Contains(s, "notrack") {
		t.Errorf("ruleset:\n%s", s)
	}
	if got := synproxySysctls(c); got != nil {
		t.Errorf("sysctls %v", got)
	}
	// a list with the option but bound nowhere changes nothing either
	c, _ = natRuleset(t, "router-id 192.0.2.1\nip access-list extended X\n permit tcp any any eq 80 synproxy\n")
	if got := synproxySysctls(c); got != nil {
		t.Errorf("unbound list: %v", got)
	}
}

func TestSynProxyRejects(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface eth0\n ip address 203.0.113.2/24\n"
	for name, text := range map[string]string{
		"deny entry":       base + "ip access-list extended A\n deny tcp any any eq 80 synproxy\n",
		"udp":              base + "ip access-list extended A\n permit udp any any eq 53 synproxy\n",
		"established":      base + "ip access-list extended A\n permit tcp any any established synproxy\n",
		"connection-limit": base + "ip access-list extended A\n permit tcp any any eq 80 connection-limit 5 synproxy\n",
		"bad mss":          base + "ip access-list extended A\n permit tcp any any eq 80 synproxy mss 100\n",
		"bad wscale":       base + "ip access-list extended A\n permit tcp any any eq 80 synproxy wscale 15\n",
		"no value":         base + "ip access-list extended A\n permit tcp any any eq 80 synproxy mss\n",
		"outbound":         base + " ip access-group A out\nip access-list extended A\n permit tcp any any eq 80 synproxy\n",
		"zone class": base + "ip access-list extended A\n permit tcp any any eq 80 synproxy\n" +
			"zone security in\nzone security out\nclass-map type inspect match-any C\n match access-group name A\n" +
			"policy-map type inspect P\n class type inspect C\n  inspect\nzone-pair security ZP source out destination in\n service-policy type inspect P\n",
		"NAT list": base + " ip nat outside\ninterface eth1\n ip address 10.1.0.1/24\n ip nat inside\n" +
			"ip access-list extended A\n permit tcp any any eq 80 synproxy\nip nat inside source list A interface eth0 overload\n",
	} {
		c, err := parseIOS(text)
		if err == nil {
			_, err = compileRouterFirewall(c)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// in a VRF the proxy's packets would be routed in the main table
	f := &FirewallConfig{ExtAccessLists: []ExtAccessList{{Name: "A", Entries: []ACE{{Action: "permit", Protocol: "tcp", Source: "any", Destination: "any", DestPort: "eq 80", SynProxy: &ACLSynProxy{}}}}},
		AccessGroups: []AccessGroup{{Interface: "eth0", List: "A", Direction: "in"}}}
	if _, err := buildFWPolicy(f, func(string) string { return "red" }); err == nil || !strings.Contains(err.Error(), "VRF") {
		t.Errorf("VRF: %v", err)
	}
	if _, err := buildFWPolicy(f, nil); err != nil {
		t.Errorf("default VRF: %v", err)
	}
}

func TestSynProxyConntrackRestored(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSaved := ctProc, ctSaved
	ctProc, ctSaved = dir, dir+"/saved.json"
	defer func() { ctProc, ctSaved = oldProc, oldSaved }()
	if err := os.WriteFile(dir+"/nf_conntrack_tcp_loose", []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctApplyExtra(nil, map[string]string{"nf_conntrack_tcp_loose": "0"})
	if v, _ := ctRead("nf_conntrack_tcp_loose"); v != "0" {
		t.Fatalf("loose = %q while the proxy is configured", v)
	}
	ctApplyExtra(nil, nil)
	if v, _ := ctRead("nf_conntrack_tcp_loose"); v != "1" {
		t.Fatalf("loose = %q after the proxy is removed", v)
	}
}

// A kernel without nft synproxy: the loader retries with the entries as plain
// permits, and show access-lists says so.
func TestSynProxyKernelFallback(t *testing.T) {
	c, err := parseIOS(synproxyCfg)
	if err != nil {
		t.Fatal(err)
	}
	s, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{NoSynProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "synproxy") || strings.Contains(s, "notrack") {
		t.Errorf("fallback ruleset still proxies:\n%s", s)
	}
	mustContain(t, s, `ip daddr 10.1.0.2 tcp dport 80 counter accept comment "ip WAN-IN seq 10"`)
	synproxySetNote(pol, fwCompileOpts{NoSynProxy: true}, nil)
	defer synproxySetNote(pol, fwCompileOpts{}, nil)
	views := aclViews(c, nil)
	found := false
	for _, v := range views {
		for _, e := range v.Entries {
			if strings.Contains(e.Text, "synproxy") {
				found = true
				if !strings.Contains(e.Note, "not active") {
					t.Errorf("%s: note %q", e.Text, e.Note)
				}
			}
		}
	}
	if !found {
		t.Error("no synproxy entry in the views")
	}
}

// A list with an object group still sets the sysctl, whatever order the units'
// specs are computed in.
func TestSynProxySysctlWithObjectGroup(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nobject-group network WEB\n host 10.1.0.2\ninterface eth0\n ip address 203.0.113.2/24\n ip access-group A in\nip access-list extended A\n permit tcp any object-group WEB eq 80 synproxy\n")
	if err != nil {
		t.Fatal(err)
	}
	c.Firewall.groups = nil
	if got := synproxySysctls(c); got["nf_conntrack_tcp_loose"] != "0" {
		t.Errorf("sysctls %v", got)
	}
}
