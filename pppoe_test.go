package main

import (
	"reflect"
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
