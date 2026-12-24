package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const accessTestConfig = `router-id 10.0.0.1
aaa new-model
aaa authentication login VPN local
!
username alice password wonder-land
!
ip local pool CLIENTS 10.9.0.10 10.9.0.200
ipv6 local pool CLIENTS6 2001:db8:9::/112 128
ip local pool CERTS 10.10.0.0 10.10.0.255
!
crypto pki trustpoint VPN
!
crypto ikev2 authorization policy CLIENTS
 pool CLIENTS
 ipv6 pool CLIENTS6
 dns 10.1.0.53 10.1.0.54
 ipv6 dns 2001:db8:1::53
 def-domain example.com
 split-dns corp.example.com
 split-dns lab.example.com
 route set remote ipv4 10.1.0.0 255.255.0.0
 route set remote ipv6 2001:db8:1::/48
!
crypto ikev2 authorization policy CERTS
 pool CERTS
!
crypto ikev2 profile CLIENTS
 match identity remote any
 identity local fqdn vpn.example.com
 authentication local rsa-sig
 authentication remote eap query-identity
 pki trustpoint VPN
 aaa authentication eap VPN
 aaa authorization group eap list default CLIENTS
 virtual-template 1
!
crypto ikev2 profile CERTS
 match identity remote any
 identity local fqdn vpn.example.com
 authentication local rsa-sig
 authentication remote rsa-sig
 pki trustpoint VPN
 aaa authorization group cert list default CERTS
 virtual-template 2
!
crypto ipsec transform-set T esp-gcm 256
!
crypto ipsec profile CLIENTS
 set transform-set T
 set ikev2-profile CLIENTS
!
crypto ipsec profile CERTS
 set transform-set T
 set ikev2-profile CERTS
!
interface Loopback0
 ip address 10.9.0.77 255.255.255.255
!
interface Virtual-Template1
 ip unnumbered Loopback0
 tunnel source 192.0.2.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile CLIENTS
!
interface Virtual-Template2
 tunnel source 192.0.2.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile CERTS
!
end
`

func TestIPsecAccessConfig(t *testing.T) {
	c := ipsecParse(t, accessTestConfig)
	c.InterfaceNaming = "cisco"
	text := renderIOS(c)
	again := ipsecParse(t, text)
	if !reflect.DeepEqual(c.IPsec, again.IPsec) || !reflect.DeepEqual(c.Interfaces, again.Interfaces) {
		t.Fatalf("changed by a round trip:\n%s", text)
	}
	for _, l := range strings.Split(accessTestConfig, "\n") {
		if (strings.HasPrefix(l, "crypto ikev2") || strings.HasPrefix(l, "interface V") || strings.HasPrefix(l, " ")) && !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	conns, err := ipsecConns(c)
	if err != nil || len(conns) != 2 {
		t.Fatal(conns, err)
	}
	a, b := conns[0], conns[1]
	if a.Name != "vtemplate1" || !a.Dynamic || a.GRE || !a.V4 || !a.V6 || a.Remote.IsValid() || a.Access.EAP != "VPN" || !a.Access.Query || len(a.Access.Pool4) != 191 ||
		len(a.Access.DNS) != 3 || !slices.Equal(a.Access.Nets, []netip.Prefix{pfx("10.1.0.0/16"), pfx("2001:db8:1::/48")}) || !slices.Contains(a.Access.Reserve, ip("10.9.0.77")) {
		t.Errorf("Virtual-Template1: %+v %+v", a, a.Access)
	}
	if b.Access.EAP != "" || b.V6 || !isCertAuth(b.AuthRemote) || !slices.Equal(b.Access.routes(), []netip.Prefix{pfx("10.10.0.0/24")}) {
		t.Errorf("Virtual-Template2: %+v %+v", b, b.Access)
	}
	// the routes cover the pool exactly
	n := 0
	for _, r := range a.Access.routes() {
		if r.Addr().Is4() {
			n += 1 << (32 - r.Bits())
		}
	}
	if n != 191 {
		t.Errorf("routes to %d addresses", n)
	}
}

func TestIPsecAccessNames(t *testing.T) {
	want := ipsecParse(t, accessTestConfig)
	for _, s := range []string{"interface Virtual-Template1 type tunnel", "interface Virtual-Template 1 type tunnel", "int virtual-template 1", "interface vtemplate1"} {
		c := ipsecParse(t, strings.Replace(accessTestConfig, "interface Virtual-Template1", s, 1))
		if !reflect.DeepEqual(c.Interfaces, want.Interfaces) {
			t.Errorf("%q: %+v", s, c.Interfaces)
		}
	}
}

func TestIPsecAccessRefuses(t *testing.T) {
	for _, x := range [][3]string{
		{" virtual-template 1\n", "", "virtual-template 1 is missing"},
		{" virtual-template 1\n", " virtual-template 3\n", "virtual-template 1 is missing"},
		{" aaa authorization group eap list default CLIENTS\n", "", "which addresses clients get"},
		{" aaa authorization group eap list default CLIENTS\n", " aaa authorization group cert list default CLIENTS\n", "does not fit"},
		{" aaa authorization group eap list default CLIENTS\n", " aaa authorization group eap list default NONE\n", "no crypto ikev2 authorization policy NONE"},
		{" aaa authentication eap VPN\n", "", "aaa authentication eap LIST is missing"},
		{" aaa authentication eap VPN\n", " aaa authentication eap NONE\n", "NONE"},
		{"aaa authentication login VPN local\n", "aaa authentication login VPN enable\n", ""},
		{"aaa authentication login VPN local\n", "tacacs server X\n address ipv4 192.0.2.50\n key abcdefgh\naaa authentication login VPN group tacacs+\n", "cannot authenticate EAP"},
		{" authentication local rsa-sig\n", " authentication local pre-share\n", ""},
		{" pool CLIENTS\n", " pool NONE\n", "no ip local pool NONE"},
		{" pool CLIENTS\n ipv6 pool CLIENTS6\n", "", "pool or ipv6 pool is missing"},
		{"2001:db8:9::/112 128", "2001:db8:9::/48 56", "prefix delegation"},
		{" route set remote ipv6 2001:db8:1::/48\n", "", "may reach no IPv6 network"},
		{" pool CERTS\n", " pool CLIENTS\n", "give out the same addresses"},
		{" tunnel source 192.0.2.1\n", " tunnel source 192.0.2.1\n tunnel destination 198.51.100.1\n", "no tunnel destination"},
		{" tunnel source 192.0.2.1\n", "", "tunnel source"},
		{" tunnel mode ipsec ipv4\n", "", "tunnel mode ipsec"},
		{"interface Virtual-Template1\n", "interface Tunnel1\n", ""},
		{" tunnel source 192.0.2.2\n", " tunnel source 192.0.2.1\n", "share tunnel mode"},
		{"interface Virtual-Template2\n", "interface Tunnel9\n ip address 10.99.0.1 255.255.255.0\n ip nhrp network-id 1\n tunnel source 192.0.2.1\n tunnel mode gre multipoint\n tunnel protection ipsec profile GRE\n!\n" +
			"crypto ikev2 profile GRE\n match identity remote any\n authentication local rsa-sig\n authentication remote rsa-sig\n pki trustpoint VPN\n!\n" +
			"crypto ipsec profile GRE\n set transform-set T\n set ikev2-profile GRE\n!\ninterface Virtual-Template2\n", "between the same addresses"},
		{" dns 10.1.0.53 10.1.0.54\n", " dns 2001:db8::1\n", ""},
		{" authentication remote rsa-sig\n", " authentication remote rsa-sig\n aaa authentication eap VPN\n", ""},
		{" authentication remote rsa-sig\n", " authentication remote pre-share\n", ""},
	} {
		text := strings.Replace(accessTestConfig, x[0], x[1], 1)
		if text == accessTestConfig {
			t.Fatalf("%q is not in the configuration", x[0])
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q -> %q: %v", x[0], x[1], err)
		} else {
			t.Log(err)
		}
	}
}

func TestIPsecAccessAround(t *testing.T) {
	c := ipsecParse(t, strings.Replace(accessTestConfig, "\nend\n", "\nfirewall\n input-policy drop\n!\nend\n", 1))
	all := strings.Join(controlPlaneRules(c), "\n")
	if !strings.Contains(all, "udp dport { 500, 4500 }") || !strings.Contains(all, "meta l4proto 50") {
		t.Errorf("no IKE and ESP in\n%s", all)
	}
	c.VPP = &VPPConfig{}
	if m := vppTunnelModes(c); !strings.Contains(m["vtemplate1"], "IPsec runs in the kernel") {
		t.Error(m)
	}
	// while the interface is away its pool is guarded: nothing for clients leaves in clear
	guards := ipsecGuardsOf(c, func(string) uint32 { return rtTableMain })
	if !strings.Contains(fmt.Sprint(guards), "10.10.0.0/24") || !strings.Contains(fmt.Sprint(guards), "2001:db8:9::/112") {
		t.Errorf("guards %v", guards)
	}
	// the unit follows the pools and the router's addresses
	spec := func(from, to string) any {
		return ipsecAccessSpec(ipsecParse(t, strings.Replace(accessTestConfig, from, to, 1)))
	}
	base := spec("", "")
	for _, x := range [][2]string{{"10.9.0.200", "10.9.0.201"}, {"10.9.0.77", "10.9.0.78"}, {"10.1.0.53", "10.1.0.55"}} {
		if reflect.DeepEqual(base, spec(x[0], x[1])) {
			t.Errorf("a change of %s is not seen", x[0])
		}
	}
	if ipsecAccessSpec(ipsecParse(t, greTestConfig)) != nil {
		t.Error("a specification without a virtual-template")
	}
}

func TestIPsecAccessRoutes(t *testing.T) {
	c := ipsecParse(t, strings.Replace(accessTestConfig, "interface Virtual-Template2\n", "vrf definition RED\n!\ninterface Virtual-Template2\n vrf forwarding RED\n", 1))
	conns, err := ipsecConns(c)
	if err != nil {
		t.Fatal(err)
	}
	ribs := map[string]*MainRIB{"": newMainRIB(newFakeFIB()), "RED": newMainRIB(newFakeFIB())}
	index := map[string]int{"vtemplate1": 11}
	a := accessRoutes{rib: func(v string) *MainRIB { return ribs[v] }, ifindex: func(n string) int { return index[n] }}
	has := func(vrf, p string, i int) {
		t.Helper()
		got := 0
		for _, r := range ribs[vrf].Selected() {
			if r.Prefix == pfx(p) && r.Proto == protoIKEv2 {
				got = r.Ifindex
			}
		}
		if got != i {
			t.Errorf("%s in %q goes to interface %d, want %d", p, vrf, got, i)
		}
	}
	a.set(c, conns)
	has("", "2001:db8:9::/112", 11)
	has("RED", "10.10.0.0/24", 0) // no interface yet
	index["vtemplate2"], index["vtemplate1"] = 12, 21
	a.sync()
	has("", "2001:db8:9::/112", 21)
	has("RED", "10.10.0.0/24", 12)
	has("", "10.10.0.0/24", 0)
	ribs["RED"] = newMainRIB(newFakeFIB()) // the VRF was made again
	a.sync()
	has("RED", "10.10.0.0/24", 12)
	a.set(c, nil)
	has("", "2001:db8:9::/112", 0)
	has("RED", "10.10.0.0/24", 0)
}

// The policies of a client name its address on one side and what it may reach on the other.
func TestXfrmClientSelectors(t *testing.T) {
	p := ipsecPolicies{Tunnel: "vtemplate1", IfID: 7, Reqid: 9, V4: true, V6: true, Local: ip("192.0.2.1"), Remote: ip("198.51.100.7"),
		Hosts: []netip.Addr{ip("10.9.0.10"), ip("2001:db8:9::1")}, Nets: []netip.Prefix{pfx("10.1.0.0/16"), pfx("172.16.0.0/12"), pfx("2001:db8:1::/48")}}
	in, out := xfrmSelectors(p, xfrmPolicyIn), xfrmSelectors(p, xfrmPolicyOut)
	if len(in) != 3 || len(out) != 3 {
		t.Fatalf("%d and %d selectors", len(in), len(out))
	}
	if !bytes.Equal(out[0][:4], []byte{10, 9, 0, 10}) || !bytes.Equal(out[0][16:20], []byte{10, 1, 0, 0}) || out[0][42] != 32 || out[0][43] != 16 {
		t.Errorf("out %x", out[0])
	}
	if !bytes.Equal(in[1][:4], []byte{172, 16, 0, 0}) || !bytes.Equal(in[1][16:20], []byte{10, 9, 0, 10}) || in[1][42] != 12 || in[1][43] != 32 {
		t.Errorf("in %x", in[1])
	}
	if in[2][42] != 48 || in[2][43] != 128 {
		t.Errorf("IPv6 in %x", in[2])
	}
	p.Hosts = []netip.Addr{} // a client without an address yet: nothing, and not everything
	if n := len(xfrmSelectors(p, xfrmPolicyIn)); n != 0 {
		t.Errorf("%d selectors for a client without an address", n)
	}
}
