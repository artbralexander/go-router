package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const ipsecTestConfig = `hostname r1
router-id 10.0.0.1
!
vrf definition WAN
!
vrf definition LAN
!
crypto pki trustpoint CORP
!
crypto ikev2 nat keepalive 15
crypto ikev2 fragmentation mtu 1400
crypto ikev2 cookie-challenge 0
!
crypto ikev2 proposal STRONG
 encryption aes-gcm-256 aes-gcm-128
 prf sha384
 group 20 31
!
crypto ikev2 proposal CBC
 encryption aes-cbc-256
 integrity sha512 sha256
 group 14
!
crypto ikev2 policy HERE
 match fvrf WAN
 match address local 192.0.2.1
 proposal STRONG
 proposal CBC
!
crypto ikev2 policy ANY
 match fvrf any
 proposal CBC
!
crypto ikev2 keyring KEYS
 peer partner
  address 198.51.100.1
  pre-shared-key a-long-key-with-many-characters
 peer cloud
  address 203.0.113.0 255.255.255.0
  pre-shared-key local hex 00112233445566778899aabbccddeeff00112233
  pre-shared-key remote another-long-key-with-characters
 peer six
  address 2001:db8:1::/48
  pre-shared-key the-key-of-the-ipv6-site-xxx
 peer named
  identity fqdn branch.example.com
  pre-shared-key a-key-for-a-named-peer-xxxxx
!
crypto ikev2 profile PARTNER
 match identity remote address 198.51.100.1
 match identity remote fqdn domain example.com
 match identity remote fqdn branch.example.com
 match identity remote email vpn@example.com
 match identity remote key-id site-7
 match identity remote address 203.0.113.0 255.255.255.0
 identity local fqdn r1.example.net
 authentication local pre-share
 authentication remote pre-share
 keyring local KEYS
 lifetime 28800
 dpd 20 3 on-demand
 nat force-encap
!
crypto ikev2 profile CERT
 match identity remote any
 identity local dn
 authentication local ecdsa-sig
 authentication remote rsa-sig
 pki trustpoint CORP
 no dpd
!
crypto ipsec transform-set GCM esp-gcm 256
 esn
!
crypto ipsec transform-set CBC esp-aes 128 esp-sha256-hmac
!
crypto ipsec profile PARTNER
 set transform-set GCM CBC
 set ikev2-profile PARTNER
 set pfs group20
 set security-association lifetime seconds 1800
 set security-association lifetime kilobytes 1000000
 set security-association replay window-size 256
!
crypto ipsec profile CERT
 set ikev2-profile CERT
 responder-only
!
interface Tunnel1
 vrf forwarding LAN
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel mode ipsec ipv4
 tunnel vrf WAN
 tunnel protection ipsec profile PARTNER
!
interface Tunnel2
 ipv6 address 2001:db8:ffff::1/64
 tunnel source 2001:db8::1
 tunnel destination 2001:db8:1::1
 tunnel mode ipsec ipv6
 tunnel protection ipsec profile CERT
!
end
`

func ipsecParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIPsecIOSRoundTrip(t *testing.T) {
	c := ipsecParse(t, ipsecTestConfig)
	text := renderIOS(c)
	again := ipsecParse(t, text)
	if !reflect.DeepEqual(c.IPsec, again.IPsec) || !reflect.DeepEqual(c.Interfaces, again.Interfaces) {
		t.Fatalf("changed by a round trip:\n%s", text)
	}
	for _, l := range strings.Split(ipsecTestConfig, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "crypto ip") || strings.HasPrefix(l, "crypto ik") || strings.HasPrefix(l, " ") && !strings.Contains(l, "interface") {
			if !strings.Contains(text, l+"\n") {
				t.Errorf("not rendered: %q", l)
			}
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

func TestIPsecConnections(t *testing.T) {
	c := ipsecParse(t, ipsecTestConfig)
	conns, err := ipsecConns(c)
	if err != nil || len(conns) != 2 {
		t.Fatal(conns, err)
	}
	a, b := conns[0], conns[1]
	if a.VRF != "WAN" || a.Remote != netip.MustParseAddr("198.51.100.1") || !a.V4 || a.V6 || string(a.PSKLocal) != "a-long-key-with-many-characters" ||
		len(a.IKE) != 2 || a.IKE[0].Groups[0] != groupP384 || len(a.ESP) != 2 || !a.ESP[0].ESN || a.PFS != groupP384 || a.Replay != 256 ||
		a.Life.Child != 30*time.Minute || a.Life.IKE != 8*time.Hour || !a.Life.OnDemand || !a.ForceEncap || a.LocalID.Type != ikeIDFQDN || len(a.RemoteIDs) != 6 {
		t.Fatalf("Tunnel1: %+v", a)
	}
	if b.VRF != "" || b.V4 || !b.V6 || !b.Passive || b.Life.DPD != 0 || b.TrustPoint != "CORP" || b.LocalID.Type != ikeIDDN || b.IKE[0].Encr[0].ID != encrAESCBC {
		t.Fatalf("Tunnel2: %+v", b)
	}
	if a.IfID == b.IfID || !isIPsecIfID(a.IfID) || !isIPsecIfID(b.IfID) {
		t.Fatalf("interface IDs %x %x", a.IfID, b.IfID)
	}
	// the ID of a tunnel does not depend on the others
	c.Interfaces = c.Interfaces[1:]
	if again, err := ipsecConns(c); err != nil || again[0].IfID != b.IfID {
		t.Fatal("the interface ID moved", err)
	}
	ring := c.IPsec.Keyrings[0]
	for dst, want := range map[string]string{"198.51.100.1": "partner", "203.0.113.9": "cloud", "2001:db8:1::5": "six", "192.0.2.99": "named"} {
		if p, ok := ring.peerFor(netip.MustParseAddr(dst), c.IPsec.IKEProfiles[0].Match); !ok || p.Name != want {
			t.Errorf("key for %s: %q %v, want %s", dst, p.Name, ok, want)
		}
	}
}

// Whatever a tunnel needs and lacks is an error, never a guess.
func TestIPsecRefuses(t *testing.T) {
	for _, x := range [][3]string{
		{" tunnel protection ipsec profile PARTNER\n", "", "needs \"tunnel protection"},
		{"ipsec profile PARTNER\n!", "ipsec profile NONE\n!", "no crypto ipsec profile NONE"},
		{" set ikev2-profile PARTNER\n", "", "set ikev2-profile is missing"},
		{" authentication remote pre-share\n", "", "both needed"},
		{" keyring local KEYS\n", "", "need keyring"},
		{" keyring local KEYS\n", " keyring local NONE\n", "no crypto ikev2 keyring"},
		{"  address 198.51.100.1\n", "  address 198.51.100.2\n", ""}, // falls to the named peer
		{" set transform-set GCM CBC\n", " set transform-set NONE\n", "no crypto ipsec transform-set"},
		{"\n pki trustpoint CORP\n", "\n", "needs pki trustpoint"},
		{" encryption aes-gcm-256 aes-gcm-128\n", " encryption 3des\n", "unknown encryption"},
		{" encryption aes-gcm-256 aes-gcm-128\n", " encryption aes-cbc-256\n", "needs integrity"},
		{" prf sha384\n", " prf md5\n", "unknown prf"},
		{" group 20 31\n", " group 2\n", "group"},
		{" prf sha384\n", "", "needs prf"},
		{"esp-aes 128 esp-sha256-hmac", "esp-aes 128", ""},
		{" replay window-size 256", " replay window-size 5000", ""},
		{" set security-association replay window-size 256\n", " set security-association replay disable\n", "extended sequence numbers"},
		{" tunnel destination 198.51.100.1\n", " tunnel destination vpn.example.com\n", "unicast IPv4 endpoint"},
		{" tunnel mode ipsec ipv4\n", "", "needs \"tunnel mode ipsec"},
		{" identity local fqdn r1.example.net\n", " identity local dn\n", "certificate"},
		{"local hex 0011", "local hex 001", "even number"},
	} {
		text := strings.Replace(ipsecTestConfig, x[0], x[1], 1)
		if text == ipsecTestConfig {
			t.Fatalf("%q is not in the configuration", x[0])
		}
		_, err := parseIOS(text)
		if x[0] == "  address 198.51.100.1\n" {
			if err != nil {
				t.Errorf("%q: %v", x[1], err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q -> %q: %v", x[0], x[1], err)
		} else {
			t.Log(err)
		}
	}
}

func TestIPsecMTU(t *testing.T) {
	gcm := []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}}}}
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if a, b := ipsecMTU(1500, v4, gcm), ipsecMTU(1500, v4, espDefaultProposals); a != 1438 || b != 1422 {
		t.Fatal(a, b)
	}
	// no size up to the result may exceed the outer MTU, and the next one must
	for _, p := range [][]ikePropConf{gcm, espDefaultProposals} {
		for _, r := range []netip.Addr{v4, v6} {
			for outer := 1280; outer <= 1500; outer++ {
				size := func(inner int) int {
					worst := 0
					for _, e := range p[0].Encr {
						hdr, iv, icv, block := 28, 8, 16, 4
						if r.Is6() {
							hdr = 48
						}
						if !e.aead() {
							iv, icv, block = 16, 16, 16
						}
						worst = max(worst, hdr+8+iv+(inner+2+block-1)/block*block+icv)
					}
					return worst
				}
				m := ipsecMTU(outer, r, p)
				if size(m) > outer || size(m+1) <= outer {
					t.Fatalf("outer %d to %v: %d gives %d, %d gives %d", outer, r, m, size(m), m+1, size(m+1))
				}
			}
		}
	}
}
