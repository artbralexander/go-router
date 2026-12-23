package main

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const cmapTestConfig = `router-id 10.0.0.1
vrf definition CUST
!
object-group network BRANCH
 10.8.0.0 255.255.0.0
 host 10.9.0.1
!
ip access-list extended TO-PARTNER
 deny ip any host 10.2.0.9
 permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
 permit tcp host 10.1.0.1 object-group BRANCH eq 443
!
ip access-list extended ROAMING
 permit ip 10.1.0.0 0.0.255.255 10.128.0.0 0.127.255.255
!
ipv6 access-list SIX
 permit ipv6 2001:db8:1::/48 2001:db8:2::/48
!
crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key correct-horse-battery-staple
 peer six
  address 2001:db8:f::1/128
  pre-shared-key correct-horse-battery-staple
!
crypto ikev2 profile P
 match identity remote address 0.0.0.0 0.0.0.0
 match identity remote address 2001:db8:f::1/128
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec transform-set GCM esp-gcm 256
!
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
 mode transport
!
crypto dynamic-map ROAM 10
 match address ROAMING
 set ikev2-profile P
 reverse-route
!
crypto map VPN local-address Loopback0
!
crypto map VPN 10 ipsec-isakmp
 description the partner
 match address TO-PARTNER
 set peer 198.51.100.1
 set peer 203.0.113.1 default
 set transform-set GCM CBC
 set ikev2-profile P
 set pfs group20
 set security-association lifetime seconds 1800
 set security-association lifetime kilobytes 100000
 set security-association replay window-size 64
 set security-association idle-time 600
 set reverse-route distance 15
 set reverse-route tag 77
 reverse-route remote-peer 192.0.2.254 static
!
crypto map VPN 65000 ipsec-isakmp dynamic ROAM
!
crypto map ipv6 VPN 10 ipsec-isakmp
 match address SIX
 set peer 2001:db8:f::1
 set ikev2-profile P
 responder-only
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
!
interface eth0
 ip address 192.0.2.129 255.255.255.128
 ipv6 address 2001:db8:e::1/64
 crypto map VPN
 ipv6 crypto map VPN
!
interface eth1
 ip address 198.18.0.1 255.255.255.0
 crypto map VPN
!
end
`

func TestCMapConfig(t *testing.T) {
	c := ipsecParse(t, cmapTestConfig)
	text := renderIOS(c)
	again := ipsecParse(t, text)
	if !reflect.DeepEqual(c.IPsec, again.IPsec) {
		t.Fatalf("changed by a round trip:\n%s", text)
	}
	in := false
	for _, l := range strings.Split(cmapTestConfig, "\n") {
		if !strings.HasPrefix(l, " ") {
			in = strings.HasPrefix(l, "crypto map") || strings.HasPrefix(l, "crypto dynamic-map") || strings.HasPrefix(l, "interface e")
		}
		if in && !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	// from JSON, in another order, it is the same configuration
	j := ipsecParse(t, cmapTestConfig)
	slices.Reverse(j.IPsec.MapBindings)
	slices.Reverse(j.IPsec.CryptoMaps[0].Entries)
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if j, err = parseConfig(raw); err != nil || !reflect.DeepEqual(j.IPsec, c.IPsec) {
		t.Errorf("another order in JSON: %v", err)
	}

	maps, conns, err := cryptoMaps(c)
	if err != nil || len(maps) != 2 || len(conns) != 4 {
		t.Fatal(len(maps), len(conns), err)
	}
	v4 := maps[slices.IndexFunc(maps, func(m cmapConf) bool { return !m.V6 })]
	v6 := maps[slices.IndexFunc(maps, func(m cmapConf) bool { return m.V6 })]
	if len(v4.Ifaces) != 2 || len(v4.Entries) != 2 || len(v4.Flows) != 4 || !v4.Entries[1].dynamic() || !v4.Entries[1].Passive {
		t.Errorf("%+v", v4)
	}
	if x := v4.Entries[0]; !strings.HasSuffix(x.Conns[0], " 203.0.113.1") || x.ESP.Replay != 64 || x.ESP.PFS != 20 || x.ESP.NeedTransport ||
		!x.Route.Static || x.Route.Distance != 15 || x.Route.Gateway != netip.MustParseAddr("192.0.2.254") {
		t.Errorf("entry 10: %+v", x)
	}
	if !v6.Entries[0].Passive || v6.Source == v4.Source {
		t.Errorf("%+v", v6)
	}
}

func TestCMapRefuses(t *testing.T) {
	for _, x := range [][3]string{
		{" set peer 2001:db8:f::1\n", " set peer 198.51.100.7\n", "the map is for IPv6"},
		{" match address SIX\n", " match address SEVEN\n", "no IPv6 access list SEVEN"},
		{" set transform-set GCM CBC\n", " set transform-set NONE\n", "NONE"},
		{" match address ROAMING\n set ikev2-profile P\n", " match address ROAMING\n set ikev2-profile Q\n", "Q"},
		{" match address ROAMING\n", " match address ROAMING\n set peer 198.51.100.9\n", "a dynamic map has no peers"},
		{" match address ROAMING\n set ikev2-profile P\n reverse-route\n", " match address ROAMING\n set ikev2-profile P\n reverse-route static\n", "does not have"},
		{"ipsec-isakmp dynamic ROAM\n", "ipsec-isakmp dynamic RAOM\n", "no crypto dynamic-map RAOM"},
		{"object-group BRANCH eq 443", "object-group BRANCH range 443 444", "not a range of ports"},
		{"interface Loopback0\n", "interface Loopback0\n crypto map VPN\n", "a loopback sends nothing"},
		{" 198.18.0.1 255.255.255.0\n crypto map VPN\n", " 198.18.0.1 255.255.255.0\n crypto map NONE\n", "there is no such map"},
		{"interface eth1\n", "interface eth1\n vrf forwarding CUST\n", "not in the VRF"},
		{"crypto map VPN 65000 ipsec-isakmp dynamic ROAM\n", "crypto map W 10 ipsec-isakmp\n match address ROAMING\n set peer 203.0.113.1\n set ikev2-profile P\ncrypto map W local-address Loopback0\ninterface eth2\n ip address 198.18.1.1 255.255.255.0\n crypto map W\n", "between the same addresses"},
	} {
		text := strings.Replace(cmapTestConfig, x[0], x[1], 1)
		if text == cmapTestConfig {
			t.Fatalf("%q is not in the configuration", x[0])
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q -> %q: %v", x[0], x[1], err)
		} else {
			t.Log(err)
		}
	}
	// an unbound map may be unfinished: it is written before it is used
	if _, err := parseIOS("router-id 10.0.0.1\ncrypto map NEW 10 ipsec-isakmp\n match address LATER\nend\n"); err != nil {
		t.Error(err)
	}
	if _, err := parseIOS("router-id 10.0.0.1\ncrypto isakmp policy 10\nend\n"); err == nil || !strings.Contains(err.Error(), "there is no IKEv1") {
		t.Error("IKEv1:", err)
	}
}

func TestCMapSurroundings(t *testing.T) {
	c := ipsecParse(t, strings.Replace(cmapTestConfig, "\nend\n", "\nfirewall\n input-policy drop\n!\nend\n", 1))
	all := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{"ip saddr 198.51.100.1/32 udp dport { 500, 4500 }", "ip saddr 203.0.113.1/32 meta l4proto 50", "ip daddr 192.0.2.1/32 udp dport { 500, 4500 }", "ip6 saddr 2001:db8:f::1/128 meta l4proto 50"} {
		if !strings.Contains(all, want) {
			t.Errorf("not allowed: %s\n%s", want, all)
		}
	}
	c.VPP = &VPPConfig{Ports: []VPPPort{{Name: "eth0"}, {Name: "eth1"}}}
	modes := vppPortModes(c)
	for _, i := range []string{linuxName("eth0"), linuxName("eth1")} {
		if !strings.Contains(modes[i], "crypto map (IPsec runs in the kernel)") {
			t.Errorf("%s: %q", i, modes[i])
		}
	}
	if !c.hasCryptoMap(linuxName("eth1")) || c.hasCryptoMap("lo0") {
		t.Error("hasCryptoMap")
	}
	if s := cmapShieldSpec(ipsecParse(t, greTestConfig)); s != nil {
		t.Error("a shield without a map:", s)
	}
}

func TestCMapShield(t *testing.T) {
	c := ipsecParse(t, cmapTestConfig)
	s := cmapShieldSpec(c).(string)
	for _, want := range []string{
		"delete table inet bgprouter_cmap",
		"elements = { 192.0.2.1 }",
		"elements = { 2001:db8:e::1 }",
		"rt ipsec exists return",
		"meta ipsec exists return",
		"ip daddr 10.2.0.9/32 return",
		"ip saddr 10.1.0.0/16 ip daddr 10.2.0.0/16 counter drop",
		"ip saddr 10.2.0.0/16 ip daddr 10.1.0.0/16 counter drop",
		"ip saddr 10.1.0.1/32 ip daddr 10.9.0.1/32 meta l4proto 6 th dport 443 counter drop",
		"ip saddr 10.9.0.1/32 ip daddr 10.1.0.1/32 meta l4proto 6 th sport 443 counter drop",
		"ip frag-off & 0x1fff != 0 ip saddr 10.1.0.1/32 ip daddr 10.9.0.1/32 meta l4proto 6 counter drop",
		"ip6 saddr 2001:db8:1::/48 ip6 daddr 2001:db8:2::/48 meta mark set meta mark xor 0x80000000 return",
		"icmpv6 type 133-137 return",
		"type filter hook prerouting priority -300",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("not in the script: %s", want)
		}
	}
	if t.Failed() {
		t.Log(s)
	}
	// it follows the address, and stays when nft refuses
	var got []string
	sh := &cmapShield{load: func(s string) error { got = append(got, s); return nil }}
	maps, _, _ := cryptoMaps(c)
	a := []netip.Addr{netip.MustParseAddr("192.0.2.77")}
	if err := sh.set(maps, nil); err != nil || len(got) != 1 {
		t.Fatal(err, len(got))
	}
	sh.addresses(a)
	sh.addresses(a)
	if len(got) != 2 || !strings.Contains(got[1], "192.0.2.77") {
		t.Error(len(got))
	}
	if err := sh.set(nil, nil); err != nil || got[2] != cmapNftClear {
		t.Error("not cleared", err)
	}
}

func TestCMapXfrm(t *testing.T) {
	p := cmapPolicy{Box: cmapBox{Local: netip.MustParsePrefix("10.1.0.0/16"), Remote: netip.MustParsePrefix("10.2.0.0/24"), Proto: protoTCP, RPort: 443},
		Action: cmapProtect, Prio: cmapItemPrio(0, nil), Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("198.51.100.1"), Reqid: 0x42000007}
	b := p.encode(5)
	if binary.BigEndian.Uint16(b[32:]) != 443 || binary.BigEndian.Uint16(b[34:]) != 0xffff || b[42] != 24 || b[43] != 16 || b[44] != 6 || binary.NativeEndian.Uint32(b[48:]) != 5 {
		t.Errorf("selector % x", b[:xfrmSelectorLen])
	}
	if b[160] != xfrmPolicyOut || b[161] != 0 || !isCMapPrio(binary.NativeEndian.Uint32(b[152:])) || len(b) != xfrmPolInfoLen+4+xfrmTmplLen {
		t.Errorf("% x", b)
	}
	p.Action = cmapBlock
	if x := p.encode(5); x[161] != xfrmActionBlock || len(x) != xfrmPolInfoLen {
		t.Error("block")
	}
	if sel, ok := ownCMapPolicy(b); !ok || !strings.HasPrefix(string(sel), string(b[:xfrmSelectorLen])) {
		t.Error("not recognised as ours")
	}
	other := slices.Clone(b)
	binary.NativeEndian.PutUint32(other[152:], 100)
	if _, ok := ownCMapPolicy(other); ok {
		t.Error("another program's policy taken for ours")
	}
	// smaller parts of an item come first, and all before the item's rest and the next item
	big, small := cmapBox{Local: p.Box.Local, Remote: p.Box.Local}, cmapBox{Local: p.Box.Remote, Remote: p.Box.Remote, Proto: 6, LPort: 1, RPort: 2}
	if !(cmapItemPrio(3, &small) < cmapItemPrio(3, &big) && cmapItemPrio(3, &big) < cmapItemPrio(3, nil) && cmapItemPrio(3, nil) < cmapItemPrio(4, &small)) ||
		!isCMapPrio(cmapItemPrio(cmapMaxItems, nil)) || cmapItemPrio(cmapMaxItems, nil) >= cmapPrioIn {
		t.Error("precedence")
	}
	q := p
	q.Prio, q.Action = cmapItemPrio(9, nil), cmapBypass
	want, order := cmapWanted([]cmapTable{{Name: "M", Ifaces: []string{"a", "b", "gone"}, Policies: []cmapPolicy{q, p}}},
		func(n string) int { return map[string]int{"a": 1, "b": 2}[n] })
	if len(want) != 4 || len(order) != 4 {
		t.Errorf("%d policies: in, fwd and one for each interface expected", len(want))
	}
	for k, x := range want {
		if k[0] == xfrmPolicyOut && x[161] != xfrmActionBlock {
			t.Error("the later policy with the same selector won")
		}
	}

	id, k, err := parseXfrmAcquire(cmapSeedAcquire())
	if err != nil || id != 0x42000007 || k != testPkt("10.1.0.1", "10.2.0.1", 17, 1000, 53) {
		t.Errorf("%x %+v %v", id, k, err)
	}
	if _, _, err := parseXfrmAcquire(cmapSeedAcquire()[:xfrmAcquireLen]); err == nil {
		t.Error("no template, and no error")
	}
}

func cmapSeedAcquire() []byte {
	b := make([]byte, xfrmAcquireLen)
	s := b[xfrmAcquireSelOff:]
	copy(s, []byte{10, 2, 0, 1})
	copy(s[16:], []byte{10, 1, 0, 1})
	binary.BigEndian.PutUint16(s[32:], 53)
	binary.BigEndian.PutUint16(s[36:], 1000)
	binary.NativeEndian.PutUint16(s[40:], afINET)
	s[44] = 17
	return rtattr(b, xfrmaTmpl, cmapTemplate(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 0x42000007, false, false))
}

func TestCMapReverseRoutes(t *testing.T) {
	m := newMainRIB(nil)
	testConnected(m, "192.0.2.0/24")
	pfx, gw := netip.MustParsePrefix("10.2.0.0/16"), netip.MustParseAddr("192.0.2.254")
	var x cmapRoutes
	rib := func(vrf string) *MainRIB {
		if vrf == "" {
			return m
		}
		return nil
	}
	via := cmapVia{Prefix: pfx, Via: gw, Route: cmapRoute{On: true, Distance: 15, Tag: 7}}
	x.sync([]cmapVia{via, {VRF: "gone", Prefix: pfx, Via: gw}}, rib)
	if len(x.have) != 1 || x.have[cmapRouteKey{"", pfx}].Tag != 7 {
		t.Fatalf("%+v", x.have)
	}
	if r, ok := m.Lookup(netip.MustParseAddr("10.2.3.4")); !ok || r.Proto != protoIKEv2 || r.NextHop != gw {
		t.Errorf("%+v", r)
	}
	if r := x.have[cmapRouteKey{"", pfx}]; !r.needsResolve() {
		t.Error("the peer may be many hops away")
	}
	x.sync(nil, rib)
	if r, ok := m.Lookup(netip.MustParseAddr("10.2.3.4")); ok {
		t.Errorf("left: %+v", r)
	}
}

func TestCMapCLI(t *testing.T) {
	e := newE2ERigPorts(t, cmapTestConfig, "eth0", "eth1")
	show := func(line string) string { return cliRun(t, e.c, e.out, line) }
	wantLines(t, show("show crypto map"),
		`Crypto Map IPv4 "VPN" 10 ipsec-isakmp`, "        Peer = 198.51.100.1", "            deny ip any host 10.2.0.9",
		"        PFS (Y/N): Y, DH group: group20", `Crypto Map IPv4 "VPN" 65000 ipsec-isakmp dynamic ROAM (entry 10)`, `Crypto Map IPv6 "VPN" 10 ipsec-isakmp`)
	t.Log(e.out.String())
	if s := show("show crypto map tag NONE"); !strings.Contains(s, "No crypto map NONE") {
		t.Error(s)
	}
	// "no" with only the sequence number, as on IOS, and typing it again
	e.mustApply(t, "no crypto map VPN 65000", "end")
	if m := e.r.config().IPsec.cryptoMap("VPN", false); len(m.Entries) != 1 {
		t.Errorf("%+v", m)
	}
	e.mustApply(t, "crypto map VPN 5 ipsec-isakmp", "match address ROAMING", "end")
	wantLines(t, show("show crypto map"), "        WARNING: this entry is incomplete: set ikev2-profile is missing (only IKEv2 is supported, there is no IKEv1 (\"crypto isakmp\")): its traffic is dropped")
	maps, _, err := cryptoMaps(e.r.config())
	if err != nil || len(maps[0].Entries) != 2 || len(maps[0].Entries[0].Conns) != 0 || len(ipsecWarnings(e.r.config())) != 1 {
		t.Errorf("incomplete entry: %+v %v", maps, err)
	}
	e.mustApply(t, "crypto map VPN 5 ipsec-isakmp", "set peer 203.0.113.9", "set ikev2-profile P", "exit", "interface eth1", "no crypto map", "end")
	c := e.r.config()
	if m := c.IPsec.cryptoMap("VPN", false); len(m.Entries) != 2 || m.Entries[0].Seq != 5 || m.Entries[1].List != "TO-PARTNER" || len(c.IPsec.MapBindings) != 2 {
		t.Errorf("%+v %+v", m, c.IPsec.MapBindings)
	}
	e.mustApply(t, "crypto map VPN 5 ipsec-isakmp", "no match address", "no set peer 203.0.113.9", "set peer 203.0.113.10", "match address ROAMING", "end")
	if m := e.r.config().IPsec.cryptoMap("VPN", false); !slices.Equal(m.Entries[0].Peers, []string{"203.0.113.10"}) {
		t.Errorf("%+v", m.Entries[0])
	}
	if s := e.session(t, "no crypto map VPN 5", "no crypto map VPN 10", "end"); !strings.Contains(s, "no such map") {
		t.Error("a bound map lost all its entries:", s)
	}
	e.mustApply(t, "interface eth0", "no crypto map VPN", "no ipv6 crypto map VPN", "exit", "no crypto map VPN", "no crypto map ipv6 VPN", "no crypto dynamic-map ROAM", "end")
	if c := e.r.config().IPsec; len(c.CryptoMaps)+len(c.DynamicMaps)+len(c.MapBindings) != 0 {
		t.Errorf("left: %+v", c)
	}
}
