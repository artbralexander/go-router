package main

import (
	"strings"
	"testing"
)

const systemTestConfig = `hostname edge1
router-id 192.0.2.1
interface eth1
 ip address 192.168.1.1 255.255.255.0
!
vrf definition mgmt
!
interface eth2
 vrf forwarding mgmt
 ip address 10.99.0.1 255.255.255.0
!
access-list 10 permit 10.99.0.0 0.0.0.255
access-list 10 deny any
ipv6 access-list MGMT6
 permit ipv6 fd00:99::/64 any
!
ip http server 0.0.0.0:443
ip http secure-server
username admin secret s3cret
username viewer privilege 1 secret look
ip http access-class 10
ip http access-class ipv6 MGMT6
ip http vrf mgmt
ip ssh server
username ops ssh secret opspass
username ops ssh privilege 1
clock timezone Europe/Berlin
banner motd ^CAuthorised access only\nAll use is logged^C
banner login #Who goes there#
banner exec %Welcome%
ntp authentication-key 1 md5 k3y
ntp authentication-key 2 sha1 other
ntp trusted-key 1
ntp authenticate
ntp source eth1
ntp server 192.0.2.10 key 1 prefer iburst
ntp server vrf mgmt 10.99.0.5 version 3 minpoll 5 maxpoll 8
ntp server pool.ntp.org source eth2
ntp access-group serve-only 10
ntp master 9
logging console warnings
logging buffered 65536 informational
logging persistent url /var/log/rtr size 4194304 filesize 262144
logging level bgp debugging
logging trap notifications
logging facility local5
logging source-interface eth1
logging host 192.0.2.20
logging host 2001:db8::20 transport tcp port 6514
logging host vrf mgmt 10.99.0.6 transport udp port 1514
line vty 0 4
 exec-timeout 10 30
 access-class 10 in
 ipv6 access-class MGMT6 in
line console 0
 exec-timeout 5
`

func TestSystemConfigRoundTrip(t *testing.T) {
	c, err := parseIOS(systemTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if a, b := renderIOS(c2), text; a != b {
		t.Fatalf("round trip differs:\n%s\n---\n%s", a, b)
	}
	for _, want := range []string{"clock timezone Europe/Berlin", "ntp server 192.0.2.10 key 1 prefer iburst",
		"ntp server vrf mgmt 10.99.0.5 version 3 minpoll 5 maxpoll 8", "logging host ipv6 2001:db8::20 transport tcp port 6514",
		"line vty 0 4\n exec-timeout 10 30\n access-class 10 in", "username viewer privilege 1 secret $6$", "username ops ssh privilege 1",
		"banner motd ^CAuthorised access only\\nAll use is logged^C", "logging level bgp debugging", "ip http vrf mgmt"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	t.Log(text)
}
