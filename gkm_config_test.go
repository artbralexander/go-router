package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const gkmKSConfig = `router-id 10.0.0.1
ip access-list standard SITES
 permit 198.51.100.0 0.0.0.255
!
ip access-list extended PRIVATE
 deny tcp any any eq 22
 deny tcp any eq 22 any
 permit ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255
!
crypto ikev2 keyring K
 peer sites
  address 198.51.100.0 255.255.255.0
  pre-shared-key correct-horse-battery-staple
!
crypto ikev2 profile MEMBERS
 match identity remote address 198.51.100.0 255.255.255.0
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
!
crypto ipsec profile GETVPN
 set transform-set CBC
 set security-association lifetime seconds 1800
!
crypto gkm group BRANCHES
 identity number 1234
 server local
  gikev2 MEMBERS
  address ipv4 192.0.2.10
  rekey transport unicast
  rekey retransmit 5 number 4
  authorization address ipv4 SITES
  authorization identity address 198.51.100.0 255.255.255.0
  authorization identity fqdn domain sites.example
  client limit 50
  sa ipsec 1
   profile GETVPN
   match address ipv4 PRIVATE
!
interface eth0
 ip address 192.0.2.10 255.255.255.0
!
end
`

const gkmGMConfig = `router-id 10.0.0.2
ip access-list extended MINE
 deny icmp any any
!
ip access-list extended MGMT
 deny tcp any eq 22 any
!
crypto ikev2 keyring K
 peer ks1
  address 192.0.2.10
  pre-shared-key correct-horse-battery-staple
 peer ks2
  address 192.0.2.11
  pre-shared-key another-horse-battery-staple
!
crypto ikev2 profile KS
 match identity remote address 192.0.2.10 255.255.255.255
 match identity remote address 192.0.2.11 255.255.255.255
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto gkm group BRANCHES
 identity address ipv4 10.255.0.1
 server address ipv4 192.0.2.10
 server address ipv4 192.0.2.11
 client protocol gikev2 KS
!
crypto map WAN gkm fail-close
 match address MGMT
 activate
!
crypto map WAN 10 gkm
 description the branches
 match address MINE
 set group BRANCHES
!
interface eth0
 ip address 198.51.100.1 255.255.255.0
 crypto map WAN
!
end
`

func TestGKMConfig(t *testing.T) {
	for _, conf := range []string{gkmKSConfig, gkmGMConfig} {
		c := ipsecParse(t, conf)
		text := renderIOS(c)
		if again := ipsecParse(t, text); !reflect.DeepEqual(c.IPsec, again.IPsec) {
			t.Fatalf("changed by a round trip:\n%s", text)
		}
		in := false
		for _, l := range strings.Split(conf, "\n") {
			if !strings.HasPrefix(l, " ") {
				in = strings.HasPrefix(l, "crypto gkm") || strings.HasPrefix(l, "crypto map") || strings.HasPrefix(l, "interface")
			}
			if in && !strings.Contains(text, l+"\n") {
				t.Errorf("not rendered: %q\n%s", l, text)
			}
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if j, err := parseConfig(raw); err != nil || !reflect.DeepEqual(j.IPsec, c.IPsec) {
			t.Errorf("JSON: %v", err)
		}
		// GETVPN is nothing for the IPsec that has peers
		if maps, conns, err := cryptoMaps(c); err != nil || len(maps)+len(conns) != 0 {
			t.Error(len(maps), len(conns), err)
		}
		if s := cmapShieldSpec(c); s != nil {
			t.Error("the shield of crypto maps:", s)
		}
	}
}

func TestGKMPlan(t *testing.T) {
	p := planGKM(ipsecParse(t, gkmKSConfig))
	if len(p.Servers) != 1 || len(p.Conns) != 1 || len(p.Problems)+len(p.Members)+len(p.Ports) != 0 {
		t.Fatalf("%+v", p)
	}
	s := p.Servers[0]
	if s.Life != 30*time.Minute || s.Retry != 5*time.Second || s.Tries != 4 || s.Max != 50 || s.Suite.Encr.Bits != 256 || s.Suite.Integ != integSHA256 ||
		len(s.SAs) != 1 || len(s.Steps) != 3 || len(s.Nets) != 1 || len(s.IDs) != 2 || s.Local.String() != "192.0.2.10" {
		t.Errorf("%+v", s)
	}
	if x := p.Conns[0]; !x.Dynamic || !x.GKM.Server || len(x.IKE) == 0 || len(x.IKE[0].KeyWrap) == 0 || x.Life.DPD == 0 {
		t.Errorf("%+v", x)
	}

	p = planGKM(ipsecParse(t, gkmGMConfig))
	if len(p.Members) != 1 || len(p.Conns) != 1 || len(p.Ports) != 1 || len(p.Problems) != 0 {
		t.Fatalf("%+v", p)
	}
	if x := p.Conns[0]; len(x.Ring) != 2 || bytes.Equal(x.Ring[0].Local, x.Ring[1].Local) || len(x.RemoteIDs) != 2 || len(x.GKM.Servers) != 2 {
		t.Errorf("%+v", x)
	}
	if x := p.Ports[0]; x.Problem != "" || x.Open || x.Shut || len(x.Exempt) != 1 || len(x.Except) != 1 || x.Exempt[0].Proto != 1 {
		t.Errorf("%+v", x)
	}
	if !slices.Equal(p.closed(), []string{linuxName("eth0")}) {
		t.Error(p.closed())
	}
	open := planGKM(ipsecParse(t, strings.Replace(gkmGMConfig, " activate\n", " no activate\n", 1)))
	if !open.Ports[0].Open || len(open.closed()) != 0 {
		t.Errorf("%+v", open.Ports[0])
	}
	if planGKM(ipsecParse(t, cmapTestConfig)).empty() == false {
		t.Error("a plan without a group")
	}
}

// What is missing or does not fit is a reason, never an error; a member's interface stays
// closed then.
func TestGKMIncomplete(t *testing.T) {
	for _, x := range [][4]string{
		{"ks", " identity number 1234\n", "", "identity number is missing"},
		{"ks", "  address ipv4 192.0.2.10\n", "", "address ipv4 is missing"},
		{"ks", "  gikev2 MEMBERS\n", "", "its IKEv2 profile is missing"},
		{"ks", "  gikev2 MEMBERS\n", "  gikev2 NONE\n", "no crypto ikev2 profile NONE"},
		{"ks", "   match address ipv4 PRIVATE\n", "", "match address is missing"},
		{"ks", "   match address ipv4 PRIVATE\n", "   match address ipv4 NONE\n", "NONE"},
		{"ks", "   profile GETVPN\n", "", "no crypto ipsec profile"},
		{"ks", "  sa ipsec 1\n   profile GETVPN\n   match address ipv4 PRIVATE\n", "", "sa ipsec is missing"},
		{"ks", "ipv4 SITES\n  auth", "ipv4 NONE\n  auth", "no standard access list NONE"},
		{"ks", "CBC esp-aes 256 esp-sha256-hmac\n", "CBC esp-gcm 256\n", "AES-GCM is not safe"},
		{"ks", "CBC esp-aes 256 esp-sha256-hmac\n", "CBC esp-aes 256 esp-sha256-hmac\n mode transport\n", "there is no transport mode"},
		{"ks", " server local\n", " server address ipv4 192.0.2.99\n server local\n", "the key server or a member"},
		{"gm", " identity address ipv4 10.255.0.1\n", "", "identity number is missing"},
		{"gm", " client protocol gikev2 KS\n", "", "client protocol gikev2 is missing"},
		{"gm", " server address ipv4 192.0.2.10\n server address ipv4 192.0.2.11\n", "", "server address ipv4 is missing"},
		{"gm", " server address ipv4 192.0.2.10\n", " server address ipv4 198.51.100.1\n", "this router's own"},
		{"gm", " set group BRANCHES\n", "", "set group is missing"},
		{"gm", " set group BRANCHES\n", " set group NONE\n", "no crypto gkm group NONE"},
		{"gm", " match address MINE\n", " match address NONE\n", "no extended access list NONE"},
		{"gm", " match address MGMT\n", " match address NONE\n", "no extended access list NONE"},
		{"gm", " deny icmp any any\n", " permit ip any any\n deny icmp any any\n", "deny lines first"},
		{"gm", "crypto map WAN 10 gkm\n", "crypto map WAN 20 gkm\n set group OTHER\ncrypto map WAN 10 gkm\n", "has one entry"},
		{"gm", " ip address 198.51.100.1 255.255.255.0\n", " vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\n", "is in VRF CUST"},
	} {
		conf := map[string]string{"ks": gkmKSConfig, "gm": strings.Replace(gkmGMConfig, "ip access-list", "vrf definition CUST\n!\nip access-list", 1)}[x[0]]
		text := strings.Replace(conf, x[1], x[2], 1)
		if text == conf {
			t.Fatalf("%q is not in the configuration", x[1])
		}
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%q -> %q: an error: %v", x[1], x[2], err)
			continue
		}
		p := planGKM(c)
		why := strings.Join(gkmWarnings(p), "\n")
		if !strings.Contains(why, x[3]) {
			t.Errorf("%q -> %q: %q", x[1], x[2], why)
		}
		if len(p.Servers) != 0 {
			t.Errorf("%q -> %q: the key server runs", x[1], x[2])
		}
		if x[0] == "gm" {
			if len(p.Ports) != 1 || p.Ports[0].Problem == "" || len(p.closed()) != 1 {
				t.Errorf("%q -> %q: not closed: %+v", x[1], x[2], p.Ports)
			}
			if again := ipsecParse(t, renderIOS(c)); !reflect.DeepEqual(again.IPsec, c.IPsec) {
				t.Errorf("%q -> %q: changed by a round trip", x[1], x[2])
			}
		}
	}
}

func TestGKMRefuses(t *testing.T) {
	for _, x := range [][3]string{
		{"crypto map WAN 10 gkm\n", "crypto map WAN 20 ipsec-isakmp\n match address MGMT\n set peer 203.0.113.1\n set ikev2-profile KS\ncrypto map WAN 10 gkm\n", "gkm"},
		{"crypto map WAN 10 gkm\n", "crypto map WAN 10 gkm\n set peer 203.0.113.1\n", ""},
		{" server address ipv4 192.0.2.10\n", " server address ipv4 224.0.0.1\n", "not an IPv4 address"},
		{"crypto map WAN 10 gkm\n", "crypto map ipv6 SIX 10 gkm\ncrypto map WAN 10 gkm\n", "GETVPN is for IPv4"},
		{" client protocol gikev2 KS\n", " client protocol gdoi KS\n", ""},
	} {
		if _, err := parseIOS(strings.Replace(gkmGMConfig, x[0], x[1], 1)); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q: %v", x[1], err)
		} else {
			t.Log(err)
		}
	}
}

func TestGKMSurroundings(t *testing.T) {
	drop := "\nfirewall\n input-policy drop\n!\nend\n"
	ks := ipsecParse(t, strings.Replace(gkmKSConfig, "\nend\n", drop, 1))
	gm := ipsecParse(t, strings.Replace(gkmGMConfig, "\nend\n", drop, 1))
	for _, x := range []struct {
		c    *Config
		want []string
	}{
		{ks, []string{"ip daddr 192.0.2.10 udp dport 848"}},
		{gm, []string{"ip saddr 192.0.2.10 udp sport 848 udp dport 848", "ip saddr 192.0.2.11 udp sport 848 udp dport 848", "ip daddr 240.71.0.0/16 meta l4proto 50"}},
	} {
		all := strings.Join(controlPlaneRules(x.c), "\n")
		for _, w := range x.want {
			if !strings.Contains(all, w) {
				t.Errorf("not allowed: %s\n%s", w, all)
			}
		}
	}
	if ks.IPsec.gkmActive() || !gm.IPsec.gkmActive() {
		t.Error("gkmActive")
	}
	gm.VPP = &VPPConfig{Ports: []VPPPort{{Name: "eth0"}}}
	if m := vppPortModes(gm)[linuxName("eth0")]; !strings.Contains(m, "crypto map") {
		t.Errorf("on VPP: %q", m)
	}
}

func TestGKMShow(t *testing.T) {
	c := ipsecParse(t, gkmKSConfig)
	c.IPsec.GKMGroups = append(c.IPsec.GKMGroups, ipsecParse(t, gkmGMConfig).IPsec.GKMGroups[0], GKMGroup{Name: "HALF"})
	c.IPsec.GKMGroups[1].Name = "OTHER"
	st := (*gkmRunner)(nil).status(c)
	if len(st.Servers) != 1 || len(st.Members) != 2 || st.Members[1].Problem == "" {
		t.Fatalf("%+v", st)
	}

	// from two engines that have done something, no key is shown
	n, ks, ms := newGKMGroup(t, 1, 2, testGKMServer(time.Hour))
	k, _ := ks.e.GKMStatus()
	_, m := ms[0].e.GKMStatus()
	m[0].Interfaces = []gkmInterfaceStatus{{Interface: linuxName("GigabitEthernet0/0"), Map: "WAN", Counters: &GKMCounters{Encrypted: 77, NoKey: 5}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(GKMStatus{Servers: k, Members: append(m, st.Members[1])})
	}))
	defer srv.Close()
	var out strings.Builder
	cli := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, host: "r1"}
	text := ""
	for _, line := range []string{"show crypto gkm", "show crypto gkm ks members", "show crypto gkm gm", "show crypto gkm group HALF"} {
		text += cliRun(t, cli, &out, line)
	}
	t.Log(text)
	for _, w := range []string{"Group G, key server (G-IKEv2)", "Members: 2, registrations 2", "Member 192.0.2.1,", "(registered, identity", "Packets encrypted 77", "no key 5",
		"Group HALF, member", "inactive: no interface has a crypto map with this group"} {
		if !strings.Contains(text, w) {
			t.Errorf("not shown: %s", w)
		}
	}
	raw, _ := json.Marshal(append([]any{k}, m[0]))
	for _, g := range ms[0].mem().gens {
		for _, sa := range g.policy.SAs {
			for _, s := range []string{text, string(raw), n.logs()} {
				if h := hex.EncodeToString(sa.Key[:8]); strings.Contains(strings.ToLower(s), h) || strings.Contains(s, base64.StdEncoding.EncodeToString(sa.Key)[:10]) {
					t.Error("a key is shown")
				}
			}
		}
	}
}
