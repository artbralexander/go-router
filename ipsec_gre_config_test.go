package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const greTestConfig = `router-id 10.0.0.1
vrf definition WAN
!
crypto ikev2 keyring K
 peer hub
  address 198.51.100.1
  pre-shared-key the-key-of-the-hub-xxxxxxxxx
 peer spokes
  address 0.0.0.0 0.0.0.0
  pre-shared-key the-key-of-all-the-others-xx
 peer s9
  identity fqdn s9.example.com
  pre-shared-key local the-key-we-show-s9-xxxxxxxx
  pre-shared-key remote the-key-s9-shows-us-xxxxxxx
 peer six
  address 2001:db8:1::/48
  pre-shared-key the-key-of-the-ipv6-site-xxx
!
crypto ikev2 profile P
 match identity remote any
 identity local fqdn s1.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec transform-set T esp-gcm 256
 mode transport
!
crypto ipsec transform-set R esp-gcm 128
 mode transport require
!
crypto ipsec profile P
 set transform-set T
 set ikev2-profile P
!
crypto ipsec profile R
 set transform-set R
 set ikev2-profile P
!
interface Tunnel1
 ip address 10.0.1.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel vrf WAN
 tunnel protection ipsec profile R
!
interface Tunnel2
 ip address 10.0.2.1 255.255.255.252
 tunnel source 2001:db8::1
 tunnel destination 2001:db8:1::1
 tunnel mode gre ipv6
 tunnel protection ipsec profile P
!
interface Tunnel3
 ip address 10.0.3.1 255.255.255.0
 ip nhrp network-id 1
 tunnel source 192.0.2.1
 tunnel mode gre multipoint
 tunnel key 3
 tunnel protection ipsec profile P shared
!
interface Tunnel4
 ip address 10.0.4.1 255.255.255.0
 ip nhrp network-id 2
 tunnel source 192.0.2.1
 tunnel mode gre multipoint
 tunnel key 4
 tunnel protection ipsec profile P shared
!
end
`

func TestIPsecGREConfig(t *testing.T) {
	c := ipsecParse(t, greTestConfig)
	text := renderIOS(c)
	again := ipsecParse(t, text)
	if !reflect.DeepEqual(c.IPsec, again.IPsec) || !reflect.DeepEqual(c.Interfaces, again.Interfaces) {
		t.Fatalf("changed by a round trip:\n%s", text)
	}
	for _, l := range strings.Split(greTestConfig, "\n") {
		if (strings.HasPrefix(l, " tunnel") || strings.HasPrefix(l, " mode")) && !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	conns, err := ipsecConns(c)
	if err != nil || len(conns) != 3 {
		t.Fatalf("%d connections: %v", len(conns), err)
	}
	a, b, m := conns[0], conns[1], conns[2]
	if !a.GRE || !a.Transport || !a.NeedTransport || a.Dynamic || a.IfID != 0 || a.VRF != "WAN" || a.Source != "192.0.2.1" ||
		a.Remote != netip.MustParseAddr("198.51.100.1") || !slices.Equal(a.Keys, []uint32{0}) || string(a.PSKLocal) != "the-key-of-the-hub-xxxxxxxxx" {
		t.Errorf("Tunnel1: %+v", a)
	}
	if !b.V6 || b.V4 || b.NeedTransport || !b.Transport || string(b.PSKRemote) != "the-key-of-the-ipv6-site-xxx" {
		t.Errorf("Tunnel2: %+v", b)
	}
	if !m.Dynamic || !slices.Equal(m.tunnels(), []string{"Tunnel3", "Tunnel4"}) || !slices.Equal(m.Keys, []uint32{3, 4}) || len(m.Ring) != 4 || m.PSKLocal != nil {
		t.Errorf("Tunnel3 and 4: %+v", m)
	}
	id := ikeID{ikeIDFQDN, "s9.example.com"}
	if k := pickKey(m.Ring, netip.MustParseAddr("203.0.113.5"), &id, m.RemoteIDs); k == nil || string(k.Local) != "the-key-we-show-s9-xxxxxxxx" || string(k.Remote) != "the-key-s9-shows-us-xxxxxxx" {
		t.Errorf("the key of s9: %+v", k)
	}
	for _, ic := range c.Interfaces {
		if ic.GRE == nil {
			continue
		}
		mtu, err := protectedMTU(c, ic)
		// GCM over IPv4: 1438 inside; 24 or 28 for GRE. Over IPv6: 1418 and 44
		if want := map[string]int{"Tunnel1": 1414, "Tunnel3": 1410, "Tunnel4": 1410}[ic.Name]; err != nil || want != 0 && mtu != want || mtu < 1280 || mtu > 1420 {
			t.Errorf("%s: MTU %d, %v", ic.Name, mtu, err)
		}
	}
	// a change of profile keeps the device; protecting it makes it anew
	g := *c.Interfaces[slices.IndexFunc(c.Interfaces, func(i InterfaceConf) bool { return i.Name == "Tunnel1" })].GRE
	o, plain := g, g
	o.Protection, plain.Protection = "P", ""
	if !reflect.DeepEqual(g.unitSpec(), o.unitSpec()) || reflect.DeepEqual(g.unitSpec(), plain.unitSpec()) {
		t.Error("unitSpec")
	}
}

func TestIPsecGRERefuses(t *testing.T) {
	for _, x := range [][3]string{
		{" tunnel mode gre ipv6\n", " tunnel mode ipv6\n", "cannot be protected"},
		{" tunnel vrf WAN\n", " tunnel vrf WAN\n keepalive 10 3\n", "remove \"keepalive\""},
		{" tunnel destination 198.51.100.1\n", " tunnel destination hub.example.com\n", "host name"},
		{" tunnel key 4\n tunnel protection ipsec profile P shared\n", " tunnel key 3\n", "share tunnel mode"},
		{" tunnel key 4\n", " tunnel key 3\n tunnel vrf WAN\n", "share tunnel mode"},
		{" tunnel protection ipsec profile P shared\n!\ninterface Tunnel4", " tunnel protection ipsec profile P\n!\ninterface Tunnel4", "shared"},
		{" tunnel protection ipsec profile R\n", " tunnel protection ipsec profile NONE\n", "no crypto ipsec profile"},
		{" tunnel vrf WAN\n tunnel protection ipsec profile R\n", " tunnel key 3\n", "different tunnel keys"},
		{" tunnel vrf WAN\n", " tunnel vrf WAN\n tunnel key 3\n", "different tunnel keys"},
		{"\nend\n", "\ninterface Tunnel5\n tunnel source 2001:db8::1\n tunnel destination 2001:db8:1::1\n tunnel mode gre ipv6\n tunnel key 9\nend\n", "different addresses"},
		{" keyring local K\n", "", "keyring"},
		{" peer hub\n  address 198.51.100.1\n  pre-shared-key the-key-of-the-hub-xxxxxxxxx\n peer spokes\n  address 0.0.0.0 0.0.0.0\n", " peer spokes\n  address 203.0.113.0 255.255.255.0\n", "key"},
	} {
		text := strings.Replace(greTestConfig, x[0], x[1], 1)
		if text == greTestConfig {
			t.Fatalf("%q is not in the configuration", x[0])
		}
		if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%q -> %q: %v", x[0], x[1], err)
		} else {
			t.Log(err)
		}
	}
}

func TestIPsecGREFirewallAndVPP(t *testing.T) {
	text := strings.Replace(greTestConfig, "\nend\n", "\nfirewall\n input-policy drop\n!\nend\n", 1)
	all := strings.Join(controlPlaneRules(ipsecParse(t, text)), "\n")
	if !strings.Contains(all, "ip saddr 198.51.100.1/32 udp dport { 500, 4500 }") || !strings.Contains(all, "meta l4proto 50") {
		t.Errorf("no IKE and ESP in\n%s", all)
	}
	c := ipsecParse(t, greTestConfig)
	c.VPP = &VPPConfig{}
	for n, why := range vppTunnelModes(c) {
		if !strings.Contains(why, "IPsec runs in the kernel") {
			t.Errorf("%s: %s", n, why)
		}
	}
	if len(vppTunnelModes(c)) != 4 {
		t.Error(vppTunnelModes(c))
	}
}

// The shield comes before the device and goes after it; without one there is no device.
func TestIPsecGREShield(t *testing.T) {
	old := ipsecShieldOp
	defer func() { ipsecShieldOp = old }()
	var ops []string
	fail := false
	ipsecShieldOp = func(s ipsecShield, add bool) error {
		ops = append(ops, map[bool]string{true: "+", false: "-"}[add]+s.String())
		if fail {
			return errors.New("no XFRM here")
		}
		return nil
	}
	c := ipsecParse(t, greTestConfig)
	r := &Router{}
	for _, ic := range c.Interfaces {
		if ic.GRE == nil {
			continue
		}
		g := *ic.GRE
		undo, err := r.startGREProtection(c, ic, &g)
		if err != nil || g.MTU == 0 || ic.GRE.MTU != 0 {
			t.Fatal(ic.Name, err, g.MTU)
		}
		undo()
	}
	want := []string{"+192.0.2.1 to 198.51.100.1 key 0", "-192.0.2.1 to 198.51.100.1 key 0", "+2001:db8::1 to 2001:db8:1::1 key 0", "-2001:db8::1 to 2001:db8:1::1 key 0",
		"+192.0.2.1 to any key 3", "-192.0.2.1 to any key 3", "+192.0.2.1 to any key 4", "-192.0.2.1 to any key 4"}
	if !slices.Equal(ops, want) {
		t.Errorf("%q", ops)
	}
	fail = true
	for _, ic := range c.Interfaces {
		if g := ic.GRE; g != nil {
			cp := *g
			if _, err := r.startGREProtection(c, ic, &cp); err == nil {
				t.Error("a protected tunnel would start without its shield")
			}
			cp.Protection = ""
			if _, err := r.startGREProtection(c, ic, &cp); err != nil {
				t.Error("an unprotected tunnel needs no shield:", err)
			}
		}
	}
}

func TestXfrmGREMessages(t *testing.T) {
	a := netip.MustParseAddr
	at := func(b []byte, off int, want string) {
		t.Helper()
		w, _ := hex.DecodeString(want)
		if !bytes.Equal(b[off:off+len(w)], w) {
			t.Errorf("offset %d: %x, want %s", off, b[off:off+len(w)], want)
		}
	}
	p := ipsecPolicies{Tunnel: "Tunnel0", GRE: true, Reqid: 0x42000007, Local: a("192.0.2.1"), Remote: a("203.0.113.9"), Host: a("192.168.1.2"), Keys: []uint32{0x00010203}, V4: true}
	out := xfrmGREPolicy(p, xfrmPolicyOut, p.Keys[0])
	at(out, 0, "c0a80102")          // to the peer's GRE address
	at(out, 16, "c0000201")         // from ours
	at(out, 32, "0203ffff0001ffff") // key: low half as destination port, high half as source port
	at(out, 42, "20202f")           // two /32 prefixes, protocol 47
	tm := out[xfrmPolInfoLen+4:]    // the template has the outer addresses of tunnel mode
	at(tm, 0, "cb007109")           //
	at(tm, 28, "c0000201")          //
	if tm[20] != 50 || tm[48] != 1 || binary.NativeEndian.Uint32(tm[44:]) != p.Reqid || binary.NativeEndian.Uint32(out[152:]) != 0x42000000 || out[160] != xfrmPolicyOut || out[161] != 0 {
		t.Errorf("%x", out)
	}
	p.Transport, p.Host = true, p.Remote
	in := xfrmGREPolicy(p, xfrmPolicyIn, 0)
	at(in, 0, "c0000201")
	at(in, 16, "cb007109")
	at(in, 32, "0000ffff0000ffff")
	if tm := in[xfrmPolInfoLen+4:]; tm[48] != 0 || !bytes.Equal(tm[28:44], make([]byte, 16)) || !bytes.Equal(tm[:16], make([]byte, 16)) {
		t.Errorf("transport template %x", tm)
	}
	sh := xfrmShieldPolicy(ipsecShield{Local: p.Local, Key: 5}, xfrmPolicyIn)
	at(sh, 0, "c0000201")
	at(sh, 16, "00000000")
	if sh[42] != 32 || sh[43] != 0 || sh[161] != xfrmActionBlock || binary.NativeEndian.Uint32(sh[152:]) <= binary.NativeEndian.Uint32(in[152:]) || len(sh) != xfrmPolInfoLen {
		t.Errorf("shield %x", sh)
	}
	// inbound over IPv6 no key counts, and shared tunnels still have shields of their own
	p6 := ipsecPolicies{GRE: true, Reqid: p.Reqid, Local: a("2001:db8::1"), Remote: a("2001:db8::2"), Host: a("2001:db8::2"), V6: true}
	at(xfrmGREPolicy(p6, xfrmPolicyIn, 7), 32, "0000000000000000")
	at(xfrmGREPolicy(p6, xfrmPolicyOut, 7), 32, "0007ffff0000ffff")
	s7, s8 := shieldSelector(ipsecShield{p6.Local, p6.Host, 7, 0}, xfrmPolicyIn), shieldSelector(ipsecShield{p6.Local, p6.Host, 8, 0}, xfrmPolicyIn)
	at(s7, 32, "0000000000000000")
	if bytes.Equal(s7, s8) {
		t.Error("two tunnels with one shield")
	}
	// identical selectors would replace each other in the kernel
	if bytes.Equal(shieldSelector(ipsecShield{p.Local, p.Host, 0, 0}, xfrmPolicyIn), in[:xfrmSelectorLen]) {
		t.Error("the shield and the protect policy have the same selector")
	}
	for _, b := range [][]byte{out, in, sh} {
		del, ok := ownGREPolicy(b)
		if !ok || len(del) != xfrmPolIDLen || !bytes.Equal(del[:xfrmSelectorLen], b[:xfrmSelectorLen]) || del[60] != b[160] {
			t.Errorf("not recognised: %x", b)
		}
		foreign := bytes.Clone(b)
		binary.NativeEndian.PutUint32(foreign[152:], 100)
		if _, ok := ownGREPolicy(foreign); ok {
			t.Error("somebody else's priority")
		}
		foreign = append(bytes.Clone(b[:xfrmPolInfoLen]), rtattr(nil, xfrmaIfID, []byte{1, 0, 0, 0})...)
		if _, ok := ownGREPolicy(foreign); ok {
			t.Error("somebody else's interface")
		}
	}
	s := testESPSA()
	s.IfID, s.Reqid, s.Transport, s.SelSrc, s.SelDst = 0, 0x42000007, true, s.Src, s.Dst
	b, err := xfrmSA(s)
	if err != nil {
		t.Fatal(err)
	}
	at(b, 0, "c6336401")
	at(b, 16, "c0000201")
	if e, err := parseXfrmSA(b); err != nil || !e.own() || e.IfID != 0 || e.Req != s.Reqid || b[214] != 0 || b[44] != protoGRE {
		t.Errorf("%+v %v mode %d proto %d", e, err, b[214], b[44])
	}
	if bytes.Contains(b[xfrmSAInfoLen:], []byte{8, 0, xfrmaIfID, 0}) {
		t.Error("an interface ID of 0 is refused by older kernels")
	}
	s.Reqid = 0
	if _, err := xfrmSA(s); err == nil {
		t.Error("an SA without a mark of ours")
	}
}

// What FRR and Cisco routers put into the NAT address extension.
func TestNHRPNATExtension(t *testing.T) {
	a := netip.MustParseAddr
	c := nhrpCIE{PrefixLen: 32, MTU: 1400, Holdtime: 600, NBMA: a("203.0.113.9"), Proto: a("10.255.0.2")}
	b := encodeCIEs([]nhrpCIE{c, c})
	if want := "00200000" + "0578" + "0258" + "04000400" + "cb007109" + "0aff0002"; hex.EncodeToString(b[:20]) != want || len(b) != 40 {
		t.Errorf("%x, want %s twice", b, want)
	}
	got, err := decodeCIEs(b)
	if err != nil || !reflect.DeepEqual(got, []nhrpCIE{c, c}) {
		t.Errorf("%+v %v", got, err)
	}
	for i := range b {
		if i%20 != 0 {
			if _, err := decodeCIEs(b[:i]); err == nil {
				t.Errorf("%d bytes were accepted", i)
			}
		}
	}
	p := &nhrpPacket{Exts: []nhrpExt{natExt(c)}}
	if p.natAddr(a("10.255.0.2")) != c.NBMA || p.natAddr(a("10.255.0.3")).IsValid() {
		t.Error("whose address it is")
	}
}
