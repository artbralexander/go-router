package main

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const dhcpIOSText = `hostname gw1
router-id 192.0.2.1
vrf definition red
!
interface lan0
 ip address 10.1.0.1 255.255.255.0
 ip address 10.9.0.1 255.255.255.0 secondary
!
interface lan1
 ip address 10.4.0.1 255.255.255.0
 ip helper-address 10.1.0.250
 ip helper-address vrf red 172.16.0.9
 ip helper-address global 10.1.0.251
 ipv6 dhcp relay destination 2001:db8::547
 ipv6 dhcp relay destination fe80::1 lan0
 ipv6 dhcp relay destination vrf red 2001:db8:1::547
!
interface eth0
 ip address dhcp hostname gw
 ip dhcp client client-id hex 0102.0304.0506
 ip dhcp client vendor-class ascii bgprouter
 ip dhcp client default-router distance 10
 ip dhcp client classless-static-route
!
ip dhcp relay information option
ip dhcp relay information policy keep
no ip dhcp relay information check
ip dhcp database /var/lib/bgprouter/leases.json
ip dhcp excluded-address 10.1.0.1 10.1.0.9
ip dhcp excluded-address vrf red 172.16.5.1
ip dhcp pool lan0
 address range 10.1.0.100 10.1.0.150
 address range 10.1.0.200 10.1.0.210
 default-router 10.1.0.1 10.1.0.2
 dns-server 10.1.0.1
 domain-name lab.example
 domain-search lab.example example
 lease 0 12 0
 next-server 10.1.0.9
 bootfile pxelinux.0
 bootfile-arch 7 efi/grubx64.efi
 classless-static-route 10.0.0.0/8 10.1.0.254
 option 42 ip 10.1.0.123 10.1.0.124
 option 66 ascii tftp.lab
 option 43 hex 0104c0a80001
 address 10.1.0.5 hardware-address 00:11:22:33:44:55
 address 10.1.0.6 client-id 01001122334466
!
ip dhcp pool second
 network 10.9.0.0/24
 lease infinite
!
ip dhcp pool remote
 vrf red
 network 172.16.5.0 255.255.255.0
 default-router 172.16.5.1
!
`

func TestDHCPIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(dhcpIOSText)
	if err != nil {
		t.Fatal(err)
	}
	d := c.DHCP
	if len(d.Interfaces) != 3 || len(d.Excluded) != 2 || d.Excluded[1].VRF != "red" || d.Excluded[1].End != "" {
		t.Fatalf("dhcp %+v", d)
	}
	p := d.Interfaces[0]
	if p.RangeStart != "10.1.0.100" || len(p.Ranges) != 1 || p.Router != "10.1.0.1" || p.Routers[0] != "10.1.0.2" ||
		p.LeaseTime != 43200 || len(p.Options) != 3 || p.Options[0].IP[1] != "10.1.0.124" || p.Static[1].ClientID != "01001122334466" ||
		p.ArchBootfile[0].Arch != 7 || p.Routes[0].Gateway != "10.1.0.254" || len(p.DomainSearch) != 2 {
		t.Fatalf("pool %+v", p)
	}
	if d.Interfaces[1].LeaseTime != -1 || d.Interfaces[2].Network != "172.16.5.0/24" || d.Interfaces[2].VRF != "red" {
		t.Fatalf("pools %+v", d.Interfaces[1:])
	}
	r := c.DHCPRelay
	if !r.Information || r.Policy != "keep" || !r.NoCheck || len(r.Interfaces) != 1 || len(r.Interfaces[0].Servers) != 3 ||
		r.Interfaces[0].Servers[1].VRF != "red" || !r.Interfaces[0].Servers[2].Global || len(r.Interfaces6[0].Servers) != 3 ||
		r.Interfaces6[0].Servers[1].Interface != "lan0" || r.Interfaces6[0].Servers[2].VRF != "red" {
		t.Fatalf("relay %+v", r)
	}
	w := c.WAN
	if w.ClientID == nil || w.ClientID.Hex != "010203040506" || w.VendorClass != "bgprouter" || w.Distance != 10 || !w.Classless {
		t.Fatalf("wan %+v", w)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	a, _ := json.Marshal(c)
	b, _ := json.Marshal(c2)
	if string(a) != string(b) {
		t.Fatalf("round trip differs:\n%s\n%s\n%s", a, b, text)
	}
	for _, want := range []string{"ip helper-address vrf red 172.16.0.9", "ipv6 dhcp relay destination fe80::1 lan0",
		"no ip dhcp relay information check", " lease infinite", " address 10.1.0.6 client-id 01001122334466"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %q", want)
		}
	}
}

func TestDHCPConfigRejects(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface lan0\n ip address 10.1.0.1 255.255.255.0\n!\n"
	bad := map[string]string{
		"ip dhcp pool lan0\n address range 10.1.0.20 10.1.0.10\n":                                                                   "reversed",
		"ip dhcp pool x\n network 10.2.0.0/24\n address range 10.3.0.1 10.3.0.2\n":                                                  "outside network",
		"ip dhcp pool x\n network 10.2.0.1/24\n":                                                                                    "host bits",
		"ip dhcp pool x\n network 10.2.0.0/24\n vrf blue\n":                                                                         "not defined",
		"ip dhcp pool x\n network 10.2.0.0/24\n!\nip dhcp pool y\n network 10.2.0.128/25\n":                                         "overlapping",
		"ip dhcp pool lan0\n!\nip dhcp pool x\n network 10.1.0.0/24\n":                                                              "served by pool",
		"ip dhcp pool lan0\n option 53 hex 01\n":                                                                                    "managed by the server",
		"ip dhcp pool lan0\n option 150 hex zz\n":                                                                                   "hex",
		"ip dhcp pool lan0\n address 10.1.0.5 hardware-address 0011.2233.4455\n address 10.1.0.5 hardware-address 0011.2233.4466\n": "reserved twice",
		"ip dhcp pool lan0\n domain-search bad..name\n":                                                                             "domain",
		"ip dhcp excluded-address 10.1.0.9 10.1.0.1\n":                                                                              "reversed",
		"interface lan0\n ip helper-address 10.9.9.9\n!\nip dhcp pool lan0\n":                                                       "DHCP server",
		"interface lan0\n ip helper-address vrf blue 10.9.9.9\n":                                                                    "not defined",
		"interface lan0\n ipv6 dhcp relay destination fe80::1\n":                                                                    "outgoing interface",
		"interface eth0\n ip dhcp client default-router distance 5\n ipv6 dhcp client pd\n":                                         "ip address dhcp",
		"interface eth0\n ip dhcp client classless-static-route\n":                                                                  "ip address dhcp",
		"ip dhcp relay information policy keep\n!\ninterface lan0\n ip helper-address 0.0.0.0\n":                                    "server address",
	}
	for text, want := range bad {
		_, err := parseIOS(base + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
	}
}

func TestDHCPRelayForwardAndReply(t *testing.T) {
	cfg := &DHCPRelayConfig{Information: true, Interfaces: []DHCPRelayIface{{Name: "lan1", Servers: []DHCPRelayServer{{Address: "10.0.0.5"}}}},
		Interfaces6: []DHCP6RelayIface{{Name: "lan1", Servers: []DHCPRelayServer{{Address: "2001:db8::5"}}}}}
	r := newDHCPRelay(cfg, "gw1", nil)
	r.addr4 = func(string) (netip.Addr, int, error) { return netip.MustParseAddr("10.4.0.1"), 3, nil }
	r.addr6 = func(string) (netip.Addr, int, error) { return netip.MustParseAddr("2001:db8:4::1"), 3, nil }
	req := clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, nil)
	out, err := r.forward4("lan1", req)
	if err != nil || out.GIAddr.String() != "10.4.0.1" || out.Hops != 1 || !bytesEqual(out.Options[optRelayInfo], encodeRelayInfo("lan1", "gw1")) {
		t.Fatalf("forward %+v %v", out, err)
	}
	// the policy for requests that already carry the option
	withInfo := clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, map[uint8][]byte{optRelayInfo: {1, 1, 'x'}})
	cfg.Policy = "drop"
	if _, err := r.forward4("lan1", withInfo); err == nil {
		t.Fatal("policy drop forwarded")
	}
	cfg.Policy = ""
	withInfo = clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, map[uint8][]byte{optRelayInfo: {1, 1, 'x'}})
	if out, _ := r.forward4("lan1", withInfo); !bytesEqual(out.Options[optRelayInfo], encodeRelayInfo("lan1", "gw1")) {
		t.Fatal("policy replace kept the client's option")
	}
	tooFar := clientMsg(dhcpDiscover, "02:00:00:00:00:01", 1, nil)
	tooFar.Hops = 16
	if _, err := r.forward4("lan1", tooFar); err == nil {
		t.Fatal("hop limit ignored")
	}
	// the server's reply: the option must come back unchanged, and is removed
	rep := &dhcpPacket{Op: 2, XID: 1, GIAddr: netip.MustParseAddr("10.4.0.1"), CHAddr: mustMAC("02:00:00:00:00:01")}
	rep.setOpt(optMsgType, []byte{dhcpOffer})
	if _, _, err := r.reply4(rep); err == nil {
		t.Fatal("reply without our option relayed")
	}
	rep.setOpt(optRelayInfo, encodeRelayInfo("lan1", "gw1"))
	ifn, cl, err := r.reply4(rep)
	if err != nil || ifn != "lan1" || cl.Options[optRelayInfo] != nil {
		t.Fatalf("reply %s %+v %v", ifn, cl, err)
	}
	rep.GIAddr = netip.MustParseAddr("10.9.9.9")
	if _, _, err := r.reply4(rep); err == nil {
		t.Fatal("reply for a foreign giaddr relayed")
	}

	// DHCPv6: wrap and unwrap
	sol := (&dh6Msg{Type: dh6Solicit, XID: 7, Opts: []dh6Opt{{o6ClientID, []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 1}}}}).encode()
	peer := netip.MustParseAddr("fe80::2")
	fwd, err := r.forward6("lan1", sol, peer)
	if err != nil || fwd[0] != dh6RelayForw || fwd[1] != 0 || netip.AddrFrom16([16]byte(fwd[2:18])).String() != "2001:db8:4::1" {
		t.Fatalf("relay-forward %x %v", fwd, err)
	}
	repl := append([]byte{dh6RelayRepl, 0}, fwd[2:34]...)
	inner := (&dh6Msg{Type: dh6Advertise, XID: 7}).encode()
	repl = appendDH6Opts(repl, []dh6Opt{{o6IfaceID, []byte("lan1")}, {o6RelayMsg, inner}})
	ifn, to, msg, err := r.reply6(repl)
	if err != nil || ifn != "lan1" || to != peer || !bytesEqual(msg, inner) {
		t.Fatalf("relay-reply %s %s %x %v", ifn, to, msg, err)
	}
	// nested relays count hops; too many are dropped
	again, err := r.forward6("lan1", fwd, netip.MustParseAddr("2001:db8:4::9"))
	if err != nil || again[1] != 1 {
		t.Fatalf("nested %x %v", again, err)
	}
	deep := append([]byte(nil), fwd...)
	deep[1] = 8
	if _, err := r.forward6("lan1", deep, peer); err == nil {
		t.Fatal("hop limit ignored")
	}
	for _, b := range [][]byte{repl[:20], append([]byte{dh6RelayRepl, 0}, make([]byte, 32)...), append(append([]byte{dh6RelayRepl, 0}, fwd[2:34]...), 0, 9, 0, 5)} {
		if _, _, _, err := r.reply6(b); err == nil {
			t.Errorf("malformed relay-reply accepted: %x", b)
		}
	}
	st := r.Status()
	if len(st.Interfaces) != 2 || st.Interfaces[0].Address != "10.4.0.1" || !reflect.DeepEqual(st.Interfaces[1].Servers, []string{"2001:db8::5"}) {
		t.Fatalf("status %+v", st)
	}
}

// Relay agents and relayed pools open what they need under a drop policy, and on VPP the
// relay's ports stay with the kernel, while a network pool claims no port.
func TestDHCPRelayFirewallAndVPP(t *testing.T) {
	c := &Config{
		Firewall: &FirewallConfig{InputPolicy: "drop"},
		DHCP:     &DHCPConfig{Interfaces: []DHCPIfaceConf{{Name: "lan0"}, {Name: "far", Network: "10.20.0.0/24"}}},
		DHCPRelay: &DHCPRelayConfig{Interfaces: []DHCPRelayIface{{Name: "eth3", Servers: []DHCPRelayServer{{Address: "10.0.0.1"}}}},
			Interfaces6: []DHCP6RelayIface{{Name: "eth4"}}},
	}
	s := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{`iifname { "lan0" } udp dport 67`, `udp sport 67 udp dport 67`, `iifname { "eth3" } udp dport 67`,
		`iifname { "eth4" } ip6 saddr fe80::/10 udp sport 546 udp dport 547`, `udp sport 547 udp dport 547`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, `"far"`) {
		t.Errorf("network pool used as an interface:\n%s", s)
	}
	base := "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth2 dpdk 0000:00:09.0\n"
	v := vppCfg(t, base+"interface eth1\n ip address 10.1.0.1/24\n ip helper-address 10.9.9.9\n!\ninterface eth2\n ip address 10.2.0.1/24\n ipv6 address 2001:db8:2::1/64\n ipv6 dhcp relay destination 2001:db8::547\n!\nip dhcp pool far\n network 10.20.0.0/24\n")
	if got := vppPortModes(v); !reflect.DeepEqual(got, map[string]string{"eth1": "DHCP relay", "eth2": "DHCPv6 relay"}) {
		t.Errorf("modes %v", got)
	}
}
