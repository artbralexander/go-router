package main

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const preauth1x = "ip access-list extended WEB\n permit tcp any any eq 80\nip access-list extended PRE\n permit udp any any eq 67\n"

// Before the login the port's list applies, afterwards the server's in its place, and only
// on ports with "authentication open".
func TestDot1xPreAuthList(t *testing.T) {
	r := newDot1xRig(t, preauth1x+access1x+" authentication open\n ip access-group PRE in\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "aclWEB", pass: "pw"}
	r.wantOpen("eth1", h, true)
	r.f.log = nil
	r.eapol("eth1", h, eapolStart)
	r.pass(time.Second)
	mine := dot1xOwnElement("eth1", h)
	if len(r.f.own[0]) != 1 || r.f.own[0][0] != mine || len(r.f.own[1]) != 0 {
		t.Fatalf("own lists %v", r.f.own) // the server's list is IPv4 only
	}
	if a, o := slices.Index(r.f.log, "acl"), slices.Index(r.f.log, "own"); a < 0 || o < a {
		t.Fatalf("the host left the port's list before its own was there: %v", r.f.log)
	}
	r.f.log = nil
	r.d.clear("eth1", "", false)
	r.pass(time.Second)
	if a, o := slices.Index(r.f.log, "acl"), slices.Index(r.f.log, "own"); o < 0 || a >= 0 && a < o {
		t.Fatalf("the host's own list went before the port's was back: %v", r.f.log)
	}

	// the port's list cannot be told: the host is held to both, and stays on
	r.f.own, r.d.own, r.f.noOwn = [2][]string{}, [2][]string{}, errors.New("nft")
	r.eapol("eth1", h, eapolStart)
	r.pass(time.Second)
	if s := r.session("eth1", h); s == nil || !s.authz || !strings.Contains(r.f.acls, "tcp dport 80") {
		t.Fatalf("%+v", s)
	}
	r.f.noOwn = nil

	r.configure(preauth1x + access1x + " ip access-group PRE in\n") // closed: both lists
	r.eapol("eth1", h, eapolStart)
	r.pass(time.Second)
	if len(r.f.own[0]) != 0 {
		t.Fatalf("own lists on a closed port: %v", r.f.own)
	}
}

func TestDot1xPreAuthRuleset(t *testing.T) {
	const allow = "iifname . ether saddr @dot1x4 accept"
	text := dot1xTestHead + preauth1x + access1x + " authentication open\n ip access-group PRE in\n"
	c, s := natRuleset(t, text)
	mustContain(t, s, "  set dot1x4 {\n    type ifname . ether_addr\n  }", allow, `comment "bridge ip PRE seq 10"`)
	if strings.Contains(s, "dot1x6") {
		t.Error("a set for a family without a list")
	}
	if _, s := natRuleset(t, strings.Replace(text, " authentication open\n", "", 1)); strings.Contains(s, "dot1x4") {
		t.Error("a closed port leaves hosts out of its list")
	}
	if a, b := firewallSpec(c), firewallSpec(mustIOS(t, strings.Replace(text, " authentication open\n", "", 1))); reflect.DeepEqual(a, b) {
		t.Error("the firewall does not follow authentication open")
	}

	// the hosts survive a reload of the ruleset, and only differences are loaded
	var ran []string
	o := &dot1xOwnLists{run: func(s string) error { ran = append(ran, s); return nil }}
	hosts := [2][]string{{dot1xOwnElement("eth1", mac1x(2)), dot1xOwnElement("eth1", mac1x(1))}}
	if err := o.set(hosts); err != nil || len(ran) != 0 {
		t.Fatal(err, ran) // no ruleset yet
	}
	want := "add element bridge bgprouter dot1x4 { \"eth1\" . 02:00:00:00:01:01, \"eth1\" . 02:00:00:00:01:02 }\n"
	if k := o.keep(s); !strings.HasSuffix(k, "}\n"+want) {
		t.Fatalf("%s", k)
	}
	if err := o.set(hosts); err != nil || len(ran) != 0 {
		t.Fatal(err, ran)
	}
	if err := o.set([2][]string{}); err != nil || len(ran) != 1 || ran[0] != "flush set bridge bgprouter dot1x4\n" {
		t.Fatal(err, ran)
	}
	o.noFirewall()
	if err := o.set(hosts); err != nil || len(ran) != 1 {
		t.Fatal(err, ran)
	}
	if k := o.keep("table inet x {}\n"); k != "table inet x {}\n" {
		t.Fatal(k)
	}
}
