package main

import (
	"strings"
	"testing"
)

// The flowtable must never let a connection bypass a policy loaded after it was
// offloaded. The guarantee rests on four properties of the generated ruleset,
// checked here; the lab checks the re-evaluation with real connections.
func TestFlowtableCannotBypassNewPolicy(t *testing.T) {
	old := fwLinkPresent
	fwLinkPresent = func(string) bool { return true }
	defer func() { fwLinkPresent = old }()
	text := `router-id 1.1.1.1
ip access-list extended REPLIES
 deny tcp host 198.51.100.7 eq 443 any
 permit tcp any eq 443 any
 permit udp any any
interface eth1
 firewall acceleration flowtable
interface eth2
 ip access-group REPLIES in
 firewall acceleration flowtable
firewall
 acceleration flowtable
`
	c := aclConfig(t, text)
	s, pol, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Accel.FTMembers) != 2 {
		t.Fatalf("members %v (excluded %+v)", pol.Accel.FTMembers, pol.Accel.Excluded)
	}
	// 1. Every load deletes and recreates the table, and with it the flowtable, in
	//    one transaction: offloaded connections return to the normal path.
	if !strings.HasPrefix(s, "table inet bgprouter {}\ndelete table inet bgprouter\n") || !strings.Contains(s, "  flowtable ft {") {
		t.Fatalf("the script does not replace the flowtable:\n%s", s)
	}
	// 2. Nothing in the forward filter chain offloads: only the later chain does,
	//    which sees only packets the filter chain accepted.
	fwd := s[strings.Index(s, "  chain forward {"):]
	fwd = fwd[:strings.Index(fwd, "\n  }")]
	if strings.Contains(fwd, "flow add") {
		t.Errorf("forward chain offloads:\n%s", fwd)
	}
	wantLines(t, s, "  chain ft_offload {", "    type filter hook forward priority filter + 10; policy accept;")
	// 3. Only the original direction offloads, and the original direction of an
	//    established connection is not accepted before the policy: replies are.
	off := s[strings.Index(s, "  chain ft_offload {"):]
	off = off[:strings.Index(off, "\n  }")]
	if !strings.Contains(off, "ct direction original ct state established") {
		t.Errorf("offload is not restricted to the original direction:\n%s", off)
	}
	if !strings.Contains(fwd, "ct state established ct direction reply accept") || strings.Contains(fwd, "established,related accept") {
		t.Errorf("forward accepts the original direction of established connections before its policy:\n%s", fwd)
	}
	// 4. Replies skip the inbound list of the interface they arrive on once
	//    offloaded, so the connection is offloaded only if its reply tuple passes
	//    that list now.
	wantLines(t, s,
		`oifname vmap { "eth1" : goto ft_add, "eth2" : goto ftchk_eth2 }`,
		"  chain ftchk_eth2 {",
		"    meta nfproto ipv4 ct reply ip saddr 198.51.100.7 ct reply protocol 6 ct reply proto-src 443 return",
		"    meta nfproto ipv4 ct reply protocol 6 ct reply proto-src 443 goto ft_add",
		"    meta nfproto ipv4 ct reply protocol 17 goto ft_add",
		`    meta nfproto ipv4 return comment "implicit deny: not offloaded"`,
		"    meta nfproto ipv6 goto ft_add")
	// a new policy that denies the replies: the check follows it
	c2 := aclConfig(t, strings.Replace(text, " permit tcp any eq 443 any\n", " deny tcp any eq 443 any\n", 1))
	s2, _, err := compileRouterFirewallOpts(c2, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s2, "ct reply proto-src 443 goto ft_add") {
		t.Errorf("the new policy still offloads denied replies:\n%s", s2)
	}
}
