package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const dnsFullIOS = `hostname r1
router-id 192.0.2.1
vrf definition red
!
interface eth0
 ip address 203.0.113.2 255.255.255.0
 ip ddns update hostname home.example.net
 ip ddns update dyn
 ip ddns update nsu
!
interface eth1
 ip address 192.168.1.1 255.255.255.0
 ip dns view-group split
!
interface eth2
 vrf forwarding red
 ip address 10.9.0.1 255.255.255.0
!
ip access-list standard lanclients
 permit 192.168.1.0 0.0.0.255
!
ipv6 access-list lan6
 permit ipv6 2001:db8:1::/48 any
!
nat64 prefix stateful 64:ff9b::/96
!
ip dns server
ip dns server access-group lanclients
ip dns server view-group split
ip dns listen 192.168.1.1
ip dns listen interface eth2
ip dns cache-size 5000
ip dns cache min-ttl 30
ip dns cache max-ttl 3600
ip dns cache negative-ttl 300
ip dns cache serve-stale
ip dns logging
ip dns rate-limit 100
ip dns rebinding-protection
ip dns rebinding-protection allow corp.example
ip dns dns64
ip dns dns64 vrf red prefix 2001:db8:64::/96
ip dns private-reverse-zones
ip dns hosts-file /etc/hosts.lan
ip domain name home
ip domain list home
ip domain list corp.example
ip domain timeout 3
ip domain retry 1
ip domain lookup source-interface eth0
ip name-server 9.9.9.9
ip name-server 2620:fe::fe
ip name-server vrf red 10.9.0.53
ip host nas 192.168.1.5 fd00::5
ip host vrf red files 10.9.0.7
ip host view corp intranet 10.1.1.1
ip host home mx 10 mail.home
ip host _sip._udp.home srv 10 60 5060 pbx.home
ip host www cname nas.home
ip host home txt v=spf1 mx -all
ip host 5.1.168.192.in-addr.arpa ptr nas-alias.home
ip host *.dev 192.168.1.50
ip host home ns ns1.home
ip dns name-list 1 permit \.corp\.example$
ip dns name-list 1 deny .*
!
ip dns view default
 dns forwarder 1.1.1.1 tls one.one.one.one
 dns forwarder 9.9.9.9 port 443 https https://dns.quad9.net/dns-query
 dns forwarder vrf red 10.9.0.53 port 5353
 dns forwarding source-interface eth0
!
ip dns view corp
 dns forwarder 10.1.1.53
!
ip dns view-list split
 view corp 10
  restrict name-group 1
  restrict source access-group lanclients
 view default 20
!
ip ddns update method dyn
 HTTP
  add https://user:pass@dyn.example/nic/update?hostname=<h>&myip=<a>
 interval maximum 1 0 0 0
!
ip ddns update method nsu
 DDNS
  server 198.51.100.53 port 5353
  zone example.net
  ttl 120
  key upd.example.net hmac-sha256 c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0
 interval minimum 0 0 5 0
!
`

func TestDNSIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(dnsFullIOS)
	if err != nil {
		t.Fatal(err)
	}
	d := c.DNS
	if d == nil || d.AccessGroup != "lanclients" || d.ViewGroup != "split" || d.CacheSize != 5000 || !d.ServeStale || d.RateLimit != 100 ||
		len(d.Records) != 8 || d.Hosts["nas"] != "192.168.1.5 fd00::5" || len(d.Views) != 2 || len(d.Views[0].Forwarders) != 3 ||
		d.Views[0].Forwarders[0].TLS != "one.one.one.one" || d.Views[0].Forwarders[2].VRF != "red" || d.Views[0].Forwarders[2].Port != 5353 ||
		d.VRFUpstreams["red"][0] != "10.9.0.53" || len(d.Upstreams) != 2 || d.InterfaceViewGroups["eth1"] != "split" ||
		len(d.DNS64) != 2 || d.Timeout != 3 || d.Retry != 1 || len(d.Search) != 2 || d.ViewLists[0].Entries[0].NameGroup != 1 {
		b, _ := json.MarshalIndent(d, "", " ")
		t.Fatalf("parsed:\n%s", b)
	}
	dd := c.DDNS
	if dd == nil || len(dd.Methods) != 2 || dd.Methods[0].IntervalMax != 86400 || dd.Methods[1].IntervalMin != 300 ||
		dd.Methods[1].DDNS.Port != 5353 || len(dd.Interfaces) != 1 || len(dd.Interfaces[0].Methods) != 2 {
		b, _ := json.MarshalIndent(dd, "", " ")
		t.Fatalf("ddns:\n%s", b)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if text2 := renderIOS(c2); text2 != text {
		t.Fatalf("round trip differs:\n%s\n----\n%s", text, text2)
	}
	a, _ := json.Marshal(c.DNS)
	b, _ := json.Marshal(c2.DNS)
	if string(a) != string(b) {
		t.Fatalf("model changed:\n%s\n%s", a, b)
	}
	for _, want := range []string{"ip host www cname nas.home", "ip host home txt v=spf1 mx -all", " dns forwarder vrf red 10.9.0.53 port 5353",
		"  add https://user:pass@dyn.example/nic/update?hostname=<h>&myip=<a>", " ip ddns update hostname home.example.net"} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("rendered text lacks %q", want)
		}
	}
	if _, err := compileDNS(c); err != nil {
		t.Fatal(err)
	}
}

func TestDNSIOSErrors(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface eth1\n ip address 192.168.1.1 255.255.255.0\n!\n"
	for _, tc := range []struct{ text, want string }{
		{"ip host nas 10.0.0.1\n", "needs \"ip dns server\""},
		{"ip domain name home\n", "needs \"ip dns server\""},
		{"ip dns listen 10.0.0.1\n", "needs \"ip dns server\""},
		{"ip dns server\nip dns server access-group nolist\n", "not defined"},
		{"ip dns server\nip dns server view-group nolist\n", "not defined"},
		{"ip dns server\nip dns view-list l\n view corp 10\n", "not defined"},
		{"ip dns server\nip dns dns64\n", "no prefix given"},
		{"ip dns server\nip dns dns64 prefix 2001:db8::/80\n", "length"},
		{"ip dns server\nip dns rebinding-protection allow x.example\n", "needs \"ip dns rebinding-protection\""},
		{"ip dns server\nip dns name-list 1 permit (\n", "name-list 1"},
		{"ip dns server\nip host 1.2.3.4.in-addr.arpa.x ptr a.b\n", "ptr"},
		{"ip dns server\nip host a.*.b 1.2.3.4\n", "wildcard"},
		{"ip dns server\nip host vrf blue x 1.2.3.4\n", "VRF blue not defined"},
		{"ip dns server\nip dns hosts-file relative/path\n", "absolute"},
		{"ip dns server\nip dns view default\n dns forwarder 1.1.1.1 https http://x/\n", "https"},
		{"ip ddns update method m\n HTTP\n  add https://x.example/?h=<h>\n", "<a>"},
		{"ip ddns update method m\n DDNS\n  server 192.0.2.1\n", "zone"},
		{"ip ddns update method m\n DDNS\n  server 192.0.2.1\n  zone ex\n  key k hmac-sha256 c2hvcnQ=\n", "16 bytes"},
		{"interface eth1\n ip ddns update hostname h.example\n ip ddns update nope\n", "not defined"},
		{"interface eth1\n ip ddns update nope\n", "hostname"},
	} {
		_, err := parseIOS(base + tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.text, err, tc.want)
		}
	}
}

// The legacy configuration keeps loading and rendering as before.
func TestDNSIOSLegacy(t *testing.T) {
	text := "router-id 192.0.2.1\nip dns server\nip domain name home\nip name-server 1.1.1.1\nip host nas 192.168.7.5\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.Domain != "home" || c.DNS.Hosts["nas"] != "192.168.7.5" || c.DNS.Upstreams[0] != "1.1.1.1" || c.DNS.CacheSize != 2000 {
		t.Fatalf("%+v", c.DNS)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("render lost %q:\n%s", l, out)
		}
	}
	// a WAN override without the forwarder still works
	c, err = parseIOS("router-id 192.0.2.1\ninterface eth0\n ip address dhcp\n!\nip name-server 9.9.9.9\n")
	if err != nil || c.WAN == nil || c.WAN.DNS[0] != "9.9.9.9" || c.DNS != nil {
		t.Fatalf("%v %+v", err, c.WAN)
	}
	// JSON written by older versions
	c, err = parseConfig([]byte(`{"router_id":"192.0.2.1","dns":{"listen":["127.0.0.1"],"upstreams":["1.1.1.1"],"domain":"lan","hosts":{"a":"10.0.0.1"},"cache_size":0}}`))
	if err != nil || c.DNS.Timeout != 2 || c.DNS.MaxTTL != 86400 {
		t.Fatalf("%v %+v", err, c.DNS)
	}
}
