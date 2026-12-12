package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestPPPoEIOS(t *testing.T) {
	cfg, err := parseConfig([]byte(`{"router_id":"192.0.2.1","pppoe":[
 {"role":"client","interface":"eth0.7","device":"dial0","username":"alice@example.net","ipv6":true,"default_route":true},
 {"role":"client","interface":"eth3","device":"dial2","username":"carol","ipv6":true},
 {"role":"server","interface":"eth4","local":"10.1.0.1","first":"10.1.0.2","sessions":1},
 {"role":"client","interface":"eth2","device":"dial1","username":"bob"},
 {"role":"server","interface":"eth1","local":"10.0.0.1","first":"10.0.0.2","sessions":8,"ipv6_pool":"2001:db8:42::/56"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(cfg)
	got, err := parseIOS(text)
	if err != nil {
		t.Fatal(text, err)
	}
	if !reflect.DeepEqual(got.PPPoE, cfg.PPPoE) {
		t.Fatalf("%s: %+v", text, got.PPPoE)
	}
}

func TestPPPoEValidation(t *testing.T) {
	for _, line := range []string{
		"server eth0 10.0.0.1 10.0.0.2 2 ipv6 2001:db8::/64",
		"server eth0 10.0.0.1 10.0.0.2 1 ipv6 2001:db8::1/64",
		"server eth0 10.0.0.1 10.0.0.2 1 ipv6 192.0.2.0/24",
		"server eth0 10.0.0.1 10.0.0.2 1 ipv6 fe80::/64",
		"server eth0 10.0.0.1 10.0.0.2 1 ipv6 2001:db8::/56\npppoe server eth1 10.0.1.1 10.0.1.2 1 ipv6 2001:db8:0:1::/64",
		"client eth0 eth0 a",
		"client eth0 dial0 a\npppoe client eth1 dial0 b",
		"client eth0 dial0 a default-route\npppoe client eth1 dial1 b default-route",
		"server eth0 10.0.0.3 10.0.0.2 2",
		"server eth0 10.0.0.1 10.0.0.2 2\npppoe server eth1 10.0.0.4 10.0.0.3 2",
		"server eth0 10.0.0.1 223.255.255.255 2",
		"server eth0 10.0.0.1 10.0.0.2 0",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\npppoe " + line + "\n"); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}

func TestPPPoEInterface(t *testing.T) {
	const base = "router-id 192.0.2.1\nvrf definition blue\n!\n"
	const block = `interface pppoe0
 vrf forwarding blue
 source interface eth0
 ppp chap hostname alice
 ppp ipv6
 ppp default-route
 ppp reject-dns
`
	for _, input := range []string{block, "pppoe client eth0 pppoe0 alice ipv6 default-route reject-dns vrf blue\n"} {
		c, err := parseIOS(base + input)
		if err != nil {
			t.Fatal(err)
		}
		text := renderIOS(c)
		if strings.Contains(text, "pppoe client ") || !strings.Contains(text, block) {
			t.Fatal(text)
		}
		d, err := parseIOS(text)
		if err != nil || !reflect.DeepEqual(c.PPPoE, d.PPPoE) || !reflect.DeepEqual(c.Interfaces, d.Interfaces) {
			t.Fatal(text, err)
		}
	}
	for _, bad := range []string{" source interface eth0", " ppp chap hostname alice", " source interface pppoe0\n ppp chap hostname alice", " source interface eth0\n ppp chap hostname alice\n!\npppoe client eth1 pppoe0 bob"} {
		if _, err := parseIOS(base + "interface pppoe0\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCLIPPPoEInterface(t *testing.T) {
	e := newE2ERig(t, "router-id 192.0.2.1\n")
	e.mustApply(t, "interface pppoe0", "source interface eth0", "ppp chap hostname alice", "ppp reject-dns", "end")
	if p := e.r.config().PPPoE[0]; !p.RejectDNS || p.Interface != "eth0" || p.Username != "alice" {
		t.Fatal(p)
	}
	e.mustApply(t, "interface pppoe0", "source interface Gi0/0/1.7", "no ppp reject-dns", "ppp default-route", "end")
	if p := e.r.config().PPPoE[0]; p.RejectDNS || p.Interface != "eth1.7" || !p.DefaultRoute {
		t.Fatal(p)
	}
	e.mustApply(t, "no interface pppoe0", "end")
	if len(e.r.config().PPPoE) != 0 {
		t.Fatal("client still present")
	}
}
