package main

import (
	"math/rand"
	"strings"
	"testing"
)

func TestFWShadows(t *testing.T) {
	c := aclConfig(t, `router-id 1.1.1.1
object-group network NETS
 10.1.0.0 255.255.0.0
object-group network ONE
 host 10.1.2.3
object-group service WEB
 tcp eq 80
 tcp eq 443
ip access-list extended S
 10 permit tcp 10.0.0.0 0.0.0.255 any
 15 permit udp 10.0.0.0 0.0.0.255 any
 20 deny tcp host 10.0.0.5 any eq 22
 25 permit tcp any any eq 22 rate-limit 5 second
 26 permit tcp any any eq 22
 30 permit tcp object-group NETS any
 35 deny tcp object-group ONE any eq 80
 36 permit object-group WEB host 10.9.0.1 any
 37 deny tcp host 10.9.0.1 any eq 443
 40 permit ip any any
 50 permit udp any any eq 53
ipv6 access-list V6
 permit tcp 2001:db8::/32 any
 deny tcp host 2001:db8::1 any eq 22 hbh
zone security IN
zone security OUT
class-map type inspect match-any ALL
 match protocol tcp
 match protocol udp
class-map type inspect match-any WEBC
 match protocol http
class-map type inspect match-any PINGC
 match protocol icmp
policy-map type inspect P
 class type inspect ALL
  inspect
 class type inspect WEBC
  drop
 class type inspect PINGC
  pass
 class class-default
  drop
zone-pair security IN-OUT source IN destination OUT
 service-policy type inspect P
interface eth0
 zone-member security IN
interface eth1
 zone-member security OUT
`)
	got := map[string]string{}
	for _, s := range fwShadows(c) {
		got[s.Where+": "+s.Rule] = s.Kind + " by " + s.By
	}
	want := map[string]string{
		"access-list S: 20 deny tcp host 10.0.0.5 any eq 22":              "shadowed by 10 permit tcp 10.0.0.0 0.0.0.255 any",
		"access-list S: 35 deny tcp object-group ONE any eq 80":           "shadowed by 30 permit tcp object-group NETS any",
		"access-list S: 37 deny tcp host 10.9.0.1 any eq 443":             "shadowed by 36 permit object-group WEB host 10.9.0.1 any",
		"access-list S: 50 permit udp any any eq 53":                      "redundant by 40 permit ip any any",
		"ipv6 access-list V6: 20 deny tcp host 2001:db8::1 any eq 22 hbh": "shadowed by 10 permit tcp 2001:db8::/32 any",
		"policy-map P: class WEBC":                                        "shadowed by class ALL",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s: %s", k, got[k])
		}
	}
	// entry 26 follows a limited entry (25) that does not cover it; 15 differs in protocol
	if _, ok := got["access-list S: 26 permit tcp any any eq 22"]; ok {
		t.Error("a limited entry covers nothing")
	}
}

func TestFWShadowedCLI(t *testing.T) {
	c := aclConfig(t, "router-id 1.1.1.1\nip access-list extended S\n 10 permit ip any any\n 20 deny tcp any any\n")
	s := fwShadows(c)
	if len(s) != 1 || s[0].Kind != "shadowed" || !strings.Contains(s[0].Detail, "never takes effect") {
		t.Fatalf("%+v", s)
	}
}

// TestRuleCoversIsSound: whenever the analysis says a covers b, every random
// packet b matches, a matches too (checked with the reference evaluator).
func TestRuleCoversIsSound(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	found := 0
	for range 20000 {
		v6 := r.Intn(2) == 0
		a, err1 := aceRule(randACE(r, v6), v6)
		b, err2 := aceRule(randACE(r, v6), v6)
		if err1 != nil || err2 != nil || !ruleCovers(&a, &b, v6) {
			continue
		}
		found++
		for range 200 {
			k := randPkt(r, v6)
			for _, ack := range []bool{false, true} {
				k.TCPAckRst = ack
				if b.match(k) && !a.match(k) {
					t.Fatalf("%q said to cover %q, but %+v matches only the second", a.Text, b.Text, k)
				}
			}
		}
	}
	if found < 50 {
		t.Errorf("only %d covering pairs: the test checks little", found)
	}
}
