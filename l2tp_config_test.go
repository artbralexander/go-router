package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const l2tpIOS = `router-id 192.0.2.1
vrf definition red
exit
l2tp-class CORE
 hostname pe1
 password hiddenpw
 digest secret digestpw1 hash sha
 digest secret digestpw2
 hidden
 hello 20
 cookie size 8
 receive-window 100
 retransmit retries 10
 retransmit timeout min 2
 retransmit timeout max 6
 retransmit initial retries 5
 retransmit initial timeout min 3
 retransmit initial timeout max 7
 timeout setup 120
l2tp-class PLAIN
 digest
 digest hash sha
 hello 0
pseudowire-class ANY
 encapsulation l2tpv3
 ip local interface Loopback0
pseudowire-class SITES
 encapsulation l2tpv3
 protocol l2tpv3 CORE
 ip local interface Loopback0
 ip pmtu
 ip dfbit set
 ip tos value 160
 ip ttl 64
 sequencing both
pseudowire-class STATIC
 encapsulation l2tpv3
 protocol none
 ip local interface Loopback0
 vc type vlan
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface eth5
 xconnect 192.0.2.2 100 encapsulation l2tpv3 pw-class SITES mtu 1600
interface eth6
 xconnect 192.0.2.2 101 pw-class ANY
interface eth7
 xconnect 192.0.2.3 102 encapsulation l2tpv3 manual pw-class STATIC
  l2tp id 111 4294967295
  l2tp cookie local 8 1111 2222
  l2tp cookie remote 4 3333
  l2tp hello PLAIN
l2vpn vfi context V
 vpn id 7
 member 192.0.2.4 encapsulation l2tpv3 pw-class SITES
bridge-domain 7
 member eth8
 member vfi V
end
`

func TestIOSL2TPRoundTrip(t *testing.T) {
	c, err := parseIOS(l2tpIOS)
	if err != nil {
		t.Fatal(err)
	}
	want := &L2VPNConfig{
		L2TPClasses: []L2TPClassConfig{
			{Name: "CORE", Hostname: "pe1", Password: "hiddenpw", Digests: []L2TPDigest{{Secret: "digestpw1", Hash: "sha"}, {Secret: "digestpw2"}},
				Hidden: true, CookieSize: 8, Hello: 20, Window: 100, Retries: 10, TimeoutMin: 2, TimeoutMax: 6, InitialRetries: 5, InitialMin: 3, InitialMax: 7, SetupTimeout: 120},
			{Name: "PLAIN", Digests: []L2TPDigest{{}, {Hash: "sha"}}, NoHello: true},
		},
		Classes: []PWClassConfig{
			{Name: "ANY", Encap: "l2tpv3", PWL2TPConfig: PWL2TPConfig{LocalInterface: "Loopback0"}},
			{Name: "SITES", Encap: "l2tpv3", PWL2TPConfig: PWL2TPConfig{L2TPClass: "CORE", LocalInterface: "Loopback0", PMTU: true, DFBit: true, TOS: 160, TTL: 64, Sequencing: "both"}},
			{Name: "STATIC", Encap: "l2tpv3", VCType: "vlan", PWL2TPConfig: PWL2TPConfig{Protocol: "none", LocalInterface: "Loopback0"}},
		},
		Xconnects: []XconnectConfig{
			{Interface: "eth5", Peer: "192.0.2.2", VCID: 100, Class: "SITES", MTU: 1600, Encap: "l2tpv3"},
			{Interface: "eth6", Peer: "192.0.2.2", VCID: 101, Class: "ANY", Encap: "l2tpv3"},
			{Interface: "eth7", Peer: "192.0.2.3", VCID: 102, Class: "STATIC", Encap: "l2tpv3", Manual: &L2TPManual{LocalSession: 111, RemoteSession: 4294967295,
				LocalCookie: &L2TPCookie{8, "1111 2222"}, RemoteCookie: &L2TPCookie{4, "3333"}, HelloClass: "PLAIN"}},
		},
		VFIs:          []VFIConfig{{Name: "V", VPNID: 7, Members: []VFIMember{{Peer: "192.0.2.4", Class: "SITES", Encap: "l2tpv3"}}}},
		BridgeDomains: []BridgeDomainConfig{{ID: 7, Interfaces: []string{"eth8"}, VFI: "V"}},
	}
	if !reflect.DeepEqual(c.L2VPN, want) {
		a, _ := json.MarshalIndent(c.L2VPN, "", " ")
		t.Fatalf("parsed\n%s", a)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(again.L2VPN, want) || renderIOS(again) != text {
		t.Errorf("round trip:\n%s", text)
	}
	for _, l := range []string{" xconnect 192.0.2.2 101 encapsulation l2tpv3 pw-class ANY", "  l2tp cookie local 8 1111 2222", " protocol none", " hello 0"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("no %q in\n%s", l, text)
		}
	}
	// JSON gives the same router
	js, _ := json.Marshal(c)
	j, err := parseConfig(js)
	if err != nil || !reflect.DeepEqual(j.L2VPN, want) {
		t.Errorf("JSON: %v %+v", err, j)
	}
	// the cookie on the wire: the high half first
	if b, _ := want.Xconnects[2].Manual.LocalCookie.encode(); b != "\x00\x00\x08\xae\x00\x00\x04\x57" {
		t.Errorf("% x", b)
	}
}

func TestIOSL2TPRejects(t *testing.T) {
	cls := "pseudowire-class X\n encapsulation l2tpv3\n ip local interface Loopback0\npseudowire-class M\n"
	for text, want := range map[string]string{
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation mpls pw-class X\n":                                     "has encapsulation l2tpv3",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 pw-class M\n":                                   "has encapsulation mpls",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 pw-class NOPE\n":                                "not defined",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3\n":                                              "",
		cls + " protocol l2tpv3 NOPE\n":                                                                                   "l2tp-class NOPE is not defined",
		"l2tp-class A\n digest\n digest\n digest hash sha\n":                                                              "at most two",
		"l2tp-class A\n cookie size 5\n":                                                                                  "",
		"l2tp-class A\n hello 1001\n":                                                                                     "",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 manual pw-class X\n  l2tp id 0 5\n":             "",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 manual pw-class X\n  l2tp cookie local 4 1 2\n": "",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 manual pw-class X\n  l2tp hello NOPE\n":         "l2tp-class NOPE is not defined",
		cls + "interface eth5\n xconnect 192.0.2.2 1 encapsulation l2tpv3 manual pw-class X\n  l2tp id 5 6\ninterface eth6\n xconnect 192.0.2.2 2 encapsulation l2tpv3 manual pw-class X\n  l2tp id 5 7\n": "session ID 5 is also used",
		"interface eth5\n xconnect 192.0.2.2 1 encapsulation mpls\n": "needs MPLS",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
	}
}

// configure terminal: every line alone, in the order an operator types them, and the
// "no" forms.
func TestCLIE2EL2TP(t *testing.T) {
	e := newE2ERigPorts(t, "router-id 192.0.2.1\nend\n", "eth0", "eth5", "eth6")
	e.mustApply(t, "l2tp-class K", "digest secret a hash sha", "digest secret b", "cookie size 8", "exit",
		"pseudowire-class X", "encapsulation l2tpv3", "protocol l2tpv3 K", "ip local interface Loopback0", "ip tos value 32", "exit",
		"interface eth5", "xconnect 192.0.2.2 7 encapsulation l2tpv3 pw-class X", "exit",
		"interface eth6", "xconnect 192.0.2.2 8 encapsulation l2tpv3 manual pw-class X", "l2tp id 5 6", "l2tp cookie local 4 9", "l2tp cookie remote 4 10", "end")
	l := e.r.config().L2VPN
	if len(l.Xconnects) != 2 || l.Xconnects[1].Manual == nil || *l.Xconnects[1].Manual.RemoteCookie != (L2TPCookie{4, "10"}) || len(l.L2TPClasses[0].Digests) != 2 {
		t.Fatalf("%+v", l)
	}
	e.mustApply(t, "l2tp-class K", "no digest secret b", "cookie size 4", "exit",
		"pseudowire-class X", "no ip tos", "sequencing transmit", "sequencing both", "protocol none", "exit",
		"interface eth6", "xconnect 192.0.2.2 8 encapsulation l2tpv3 manual pw-class X", "l2tp id 5 9", "no l2tp cookie local", "end")
	l = e.r.config().L2VPN
	if k := l.L2TPClasses[0]; !reflect.DeepEqual(k.Digests, []L2TPDigest{{Secret: "a", Hash: "sha"}}) || k.CookieSize != 4 {
		t.Errorf("class %+v", k)
	}
	if k := l.Classes[0]; k.TOS != 0 || k.Sequencing != "both" || k.Protocol != "none" || k.L2TPClass != "" {
		t.Errorf("pseudowire-class %+v", k)
	}
	if m := l.Xconnects[1].Manual; m.RemoteSession != 9 || m.LocalCookie != nil || m.RemoteCookie == nil {
		t.Errorf("manual %+v", m)
	}
	e.mustApply(t, "interface eth6", "no xconnect", "exit", "interface eth5", "no xconnect", "exit", "no pseudowire-class X", "no l2tp-class K", "end")
	if l := e.r.config().L2VPN; l != nil && (len(l.Xconnects)+len(l.Classes)+len(l.L2TPClasses)) != 0 {
		t.Errorf("left %+v", l)
	}
}

func TestL2TPFirewallAndVPP(t *testing.T) {
	c, err := parseIOS(l2tpIOS + "firewall\n input-policy drop\n")
	if err != nil {
		t.Fatal(err)
	}
	rules := strings.Join(controlPlaneRules(c), "\n")
	for _, peer := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		if !strings.Contains(rules, "ip saddr "+peer+"/32 meta l4proto 115") {
			t.Errorf("no rule for %s:\n%s", peer, rules)
		}
	}
	c.MPLS = &MPLSConfig{Interfaces: []string{"eth1"}}
	c.VPP = &VPPConfig{}
	for _, n := range []string{"eth1", "eth5", "eth8"} {
		c.VPP.Ports = append(c.VPP.Ports, VPPPort{Name: n})
	}
	modes := vppPortModes(c)
	if modes["eth5"] == "" || modes["eth8"] == "" || strings.Contains(modes["eth1"], "L2VPN") {
		t.Errorf("VPP port modes %v", modes)
	}
}

func TestL2TPNFTScript(t *testing.T) {
	p := func(l, r string, df bool) l2tpDPPlan {
		return l2tpDPPlan{Path: l2tpPath{Local: ip(l), Remote: ip(r)}, DF: df}
	}
	s := l2tpNFT([]l2tpDPPlan{p("192.0.2.1", "192.0.2.3", true), p("192.0.2.1", "192.0.2.2", false), p("192.0.2.1", "192.0.2.2", false), {}})
	for _, w := range []string{"{ 192.0.2.2 . 192.0.2.1, 192.0.2.3 . 192.0.2.1 } accept", "ip daddr { 192.0.2.1 } counter drop", "{ 192.0.2.1 . 192.0.2.3 } ip frag-off set 0x4000"} {
		if !strings.Contains(s, w) {
			t.Errorf("no %q in\n%s", w, s)
		}
	}
	if s := l2tpNFT(nil); s != "table ip bgprouter_l2tp\ndelete table ip bgprouter_l2tp\n" {
		t.Error(s)
	}
	if s := l2tpNFT([]l2tpDPPlan{p("192.0.2.1", "192.0.2.3", false)}); strings.Contains(s, "output") {
		t.Error(s)
	}
}

// The tc program that sets the DF bit, on Ethernet and on devices without a header.
func TestL2TPDFProgram(t *testing.T) {
	path := l2tpPath{Local: ip("192.0.2.1"), Remote: ip("192.0.2.3")}
	h := newVMHash(l2tpDFKeyLen, 4)
	h.hash[string(l2tpDFKey(path))] = []byte{1, 0, 0, 0}
	packet := func(proto byte, frag uint16, src, dst string) []byte {
		p := make([]byte, 60)
		p[0], p[8], p[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(p[2:], 60)
		binary.BigEndian.PutUint16(p[4:], 0xfff0)
		binary.BigEndian.PutUint16(p[6:], frag)
		copy(p[12:], ip(src).AsSlice())
		copy(p[16:], ip(dst).AsSlice())
		binary.BigEndian.PutUint16(p[10:], ipChecksum(p[:20]))
		return p
	}
	for _, l3 := range []int16{0, 14} {
		code, err := l2tpDFProgram(5, l3).assemble()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name     string
			proto    byte
			frag     uint16
			src, dst string
			want     uint16
		}{
			{"data", 115, 0, "192.0.2.1", "192.0.2.3", 0x4000},
			{"has it", 115, 0x4000, "192.0.2.1", "192.0.2.3", 0x4000},
			{"first fragment", 115, 0x2000, "192.0.2.1", "192.0.2.3", 0x2000},
			{"last fragment", 115, 185, "192.0.2.1", "192.0.2.3", 185},
			{"another peer", 115, 0, "192.0.2.1", "192.0.2.4", 0},
			{"other direction", 115, 0, "192.0.2.3", "192.0.2.1", 0},
			{"another protocol", 47, 0, "192.0.2.1", "192.0.2.3", 0},
		} {
			frame := append(make([]byte, l3), packet(c.proto, c.frag, c.src, c.dst)...)
			res, err := (&bpfVM{maps: map[int]*vmMap{5: h}}).runProg(code, vmRun{frame: frame, tc: true, ifindex: 1})
			if err != nil || int32(res.verdict) != tcActUnspec {
				t.Fatalf("%d %s: verdict %d, %v", l3, c.name, int32(res.verdict), err)
			}
			want := append(make([]byte, l3), packet(c.proto, c.want, c.src, c.dst)...)
			if !bytes.Equal(res.frame, want) {
				t.Errorf("%d %s:\n% x, want\n% x", l3, c.name, res.frame, want)
			}
		}
	}
}

func TestRouteOIFs(t *testing.T) {
	one := rtattr(make([]byte, 12), rtaOIFAttr, nlU32(4))
	if got := routeOIFs(one); !reflect.DeepEqual(got, []int{4}) {
		t.Error(got)
	}
	var nhs []byte
	for _, i := range []uint32{7, 9, 7} {
		gw := rtattr(nil, rtaGateway, []byte{192, 0, 2, byte(i)})
		nh := make([]byte, 8)
		binary.NativeEndian.PutUint16(nh, uint16(8+len(gw)))
		binary.NativeEndian.PutUint32(nh[4:], i)
		nhs = append(append(nhs, nh...), gw...)
	}
	if got := routeOIFs(rtattr(make([]byte, 12), rtaMultipath, nhs)); !reflect.DeepEqual(got, []int{7, 9}) {
		t.Error(got)
	}
	if got := routeOIFs([]byte{1, 2}); got != nil {
		t.Error(got)
	}
}

func TestL2TPNetlinkBodies(t *testing.T) {
	d := &l2tpDPPlan{LocalSID: 0x01020304, RemoteSID: 5, LocalCookie: "ours", RemoteCookie: "theirs88", Sublayer: true, SeqTx: true}
	at := map[uint16]string{}
	for b := l2tpSessionBody(7, "l2pw0t", d)[4:]; len(b) >= 4; {
		n := int(b[0]) | int(b[1])<<8
		at[uint16(b[2])|uint16(b[3])<<8] = string(b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
	want := map[uint16]string{l2tpAttrConnID: "\x07\x00\x00\x00", l2tpAttrSessionID: "\x04\x03\x02\x01", l2tpAttrPeerSessionID: "\x05\x00\x00\x00",
		l2tpAttrPWType: "\x05\x00", l2tpAttrIfname: "l2pw0t\x00", l2tpAttrL2SpecType: "\x01", l2tpAttrCookie: "theirs88", l2tpAttrPeerCookie: "ours",
		l2tpAttrSendSeq: "\x01", l2tpAttrRecvSeq: "\x00"}
	if !reflect.DeepEqual(at, want) {
		t.Errorf("%q", at)
	}
	if b := l2tpSockaddr(netip.MustParseAddr("192.0.2.1").As4(), 9); string(b) != "\x02\x00\x00\x00\xc0\x00\x02\x01\x09\x00\x00\x00\x00\x00\x00\x00" {
		t.Errorf("% x", b)
	}
	for _, a := range []*bpfAsm{pwVLANPushProgram(100), pwVLANPopProgram()} {
		if _, err := a.assemble(); err != nil {
			t.Error(err)
		}
	}
}

// L2TPv3 pseudowires and EVPN over MPLS in one router, without "mpls ip": each part has
// its own bridge domains, and a change of one leaves the other's unit alone.
func TestL2TPBesideEVPNMPLS(t *testing.T) {
	text := strings.Replace(evMPLSConfig, "!\nend\n", "", 1) + `pseudowire-class X
 encapsulation l2tpv3
 ip local interface Loopback0
!
l2vpn vfi context REMOTE
 vpn id 30
 member 192.0.2.7 encapsulation l2tpv3 pw-class X
!
bridge-domain 30
 member eth8
 member vfi REMOTE
!
interface eth9
 xconnect 192.0.2.2 7 encapsulation l2tpv3 pw-class X
!
end
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	c.MPLS = nil // whether or not the core has it
	if err := c.validateL2VPN(); err != nil {
		t.Fatal(err)
	}
	if c.evpnBridgesOnly() || !c.L2VPN.usesL2TP() || c.L2VPN.usesMPLS() {
		t.Errorf("evpnBridgesOnly %v, usesL2TP %v, usesMPLS %v", c.evpnBridgesOnly(), c.L2VPN.usesL2TP(), c.L2VPN.usesMPLS())
	}
	if p, idle := planEVPNMPLS(c); p == nil || len(p.EVIs) != 2 || len(idle) != 0 {
		t.Errorf("instances %+v, idle %v", p, idle)
	}
	if b := l2vpnSpecOf(c).L.BridgeDomains; len(b) != 1 || b[0].ID != 30 {
		t.Errorf("the pseudowire manager's bridge domains: %+v", b)
	}
	before := l2vpnSpecOf(c)
	d, err := parseIOS(strings.Replace(text, " member eth3\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, l2vpnSpecOf(d)) {
		t.Error("a port of an EVPN instance changes the pseudowires' unit")
	}
	c.VPP = &VPPConfig{}
	for _, n := range []string{"eth3", "eth8", "eth9"} {
		c.VPP.Ports = append(c.VPP.Ports, VPPPort{Name: n})
	}
	for _, n := range []string{"eth3", "eth8", "eth9"} {
		if !strings.Contains(vppPortModes(c)[n], "L2VPN") && !strings.Contains(vppPortModes(c)[n], "EVPN") {
			t.Errorf("on VPP %s is %q", n, vppPortModes(c)[n])
		}
	}
}
