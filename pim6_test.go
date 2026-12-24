package main

import (
	"encoding/hex"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mldMaxRespTime(code uint16) time.Duration {
	ms := int(code)
	if code >= 32768 {
		ms = (int(code&0xfff) | 0x1000) << ((code>>12)&7 + 3)
	}
	return time.Duration(ms) * time.Millisecond
}

func TestMLDCodec(t *testing.T) {
	g, s1, s2 := ip("ff3e::8000:1"), ip("2001:db8::1"), ip("2001:db8::2")
	q, err := parseMLD(encodeMLDQuery(netip.Addr{}, 10*time.Second, true, 2, 125, nil))
	if err != nil || q.Type != igmpQuery || !q.V3 || q.QRV != 2 || q.QQIC != 125 || !q.Group.IsUnspecified() {
		t.Errorf("general query %+v %v", q, err)
	}
	q, err = parseMLD(encodeMLDQuery(g, time.Second, true, 2|8, 125, []netip.Addr{s1, s2}))
	if err != nil || !q.Suppress || q.Group != g || !reflect.DeepEqual(q.Sources, []netip.Addr{s1, s2}) {
		t.Errorf("source query %+v %v", q, err)
	}
	if q, err = parseMLD(encodeMLDQuery(g, time.Second, false, 0, 0, nil)); err != nil || q.V3 {
		t.Errorf("v1 query %+v %v", q, err)
	}
	if m, err := parseMLD(encodeMLDReport(icmp6MLDReport, g)); err != nil || m.Type != igmpReportV2 || m.Group != g {
		t.Errorf("v1 report %+v %v", m, err)
	}
	if m, err := parseMLD(encodeMLDReport(icmp6MLDDone, g)); err != nil || m.Type != igmpLeave || m.Group != g {
		t.Errorf("done %+v %v", m, err)
	}
	recs := []igmpRecord{{Type: igmpIsInclude, Group: g, Sources: []netip.Addr{s1, s2}}, {Type: igmpToExclude, Group: ip("ff1e::1")}}
	if m, err := parseMLD(encodeMLDReportV2(recs)); err != nil || m.Type != igmpReportV3 || !reflect.DeepEqual(m.Records, recs) {
		t.Errorf("v2 report %+v %v", m, err)
	}
	whole := encodeMLDReportV2(recs)
	for n := range whole {
		if _, err := parseMLD(whole[:n]); err == nil {
			t.Errorf("report cut to %d bytes accepted", n)
		}
	}
	for _, d := range []time.Duration{0, time.Second, 25 * time.Second, 40 * time.Second, 300 * time.Second, 8000 * time.Second} {
		got := mldMaxRespTime(mldFloatCode(int(d / time.Millisecond)))
		if got > d || d-got > d/1000 {
			t.Errorf("response time %v coded as %v", d, got)
		}
	}
}

func TestPIM6Checksum(t *testing.T) {
	src, dst := ip("fe80::1"), ip("ff02::d")
	h := pimSeal6(src, dst, (&pimHelloMsg{Holdtime: 105, GenID: 7, HasGenID: true, Secondary: []netip.Addr{ip("2001:db8::1")}}).encode())
	typ, body, err := pimParse6(src, dst, h)
	if err != nil || typ != pimHello {
		t.Fatal(typ, err)
	}
	if m, err := parsePIMHello(body); err != nil || m.Holdtime != 105 || len(m.Secondary) != 1 || m.Secondary[0] != ip("2001:db8::1") {
		t.Errorf("%+v %v", m, err)
	}
	if _, _, err := pimParse6(ip("fe80::2"), dst, h); err == nil {
		t.Error("the pseudo-header is not in the checksum")
	}
	// a Register covers its first 8 bytes, but a checksum over all of it is accepted too
	reg := (&pimRegisterMsg{Packet: dataPacket(ip("2001:db8:1::1"), ip("ff1e::1"))}).encode()
	a, b := ip("2001:db8::1"), ip("2001:db8::2")
	short := pimSeal6(a, b, reg)
	short[len(short)-1] ^= 1 // the data packet has its own checksum
	if _, _, err := pimParse6(a, b, short); err != nil {
		t.Error(err)
	}
	full := append([]byte(nil), reg...)
	full[2], full[3] = 0, 0
	c := pimChecksum6(a, b, full, len(full))
	full[2], full[3] = byte(c>>8), byte(c)
	if _, _, err := pimParse6(a, b, full); err != nil {
		t.Error(err)
	}
}

func TestEmbeddedRP(t *testing.T) {
	for g, want := range map[string]string{
		"ff7e:140:2001:db8:beef:feed::1":    "2001:db8:beef:feed::1", // the shape of RFC 3956 section 3
		"ff7e:b20:2001:db8::1234":           "2001:db8::b",
		"ff7e:f40:2001:db8:beef:feed::1234": "2001:db8:beef:feed::f",
		"ff7e:130:2001:db8:beef:feed::1":    "2001:db8:beef::1",
		"ff7e:40:2001:db8:beef:feed::1":     "", // interface identifier 0
		"ff7e:141:2001:db8:beef:feed::1":    "", // prefix longer than 64
		"ff7e:100:2001:db8:beef:feed::1":    "",
		"ff3e:140:2001:db8:beef:feed::1":    "", // no R flag
		"ff7e:140:fe80::1":                  "", // link-local
		"ff1e::1":                           "",
	} {
		rp, ok := embeddedRP(ip(g))
		if ok != (want != "") || ok && rp != ip(want) {
			t.Errorf("%s: %v %v, want %q", g, rp, ok, want)
		}
	}
	for g, want := range map[string]bool{"ff3e::1": true, "ff35::8000:1": true, "ff3e:40:2001:db8::1": false, "ff7e::1": false, "ff1e::1": false} {
		if ssmGroup6(ip(g)) != want {
			t.Errorf("ssm %s: want %v", g, want)
		}
	}
}

func TestPIM6RPChoice(t *testing.T) {
	cfg := PIMConfig{RPs: []PIMRPConf{{Address: "2001:db8::9"}, {Address: "2001:db8::8", PIMGroups: PIMGroups{Group: "ff7e:140:2001:db8:5::/80"}}}}
	p, err := newPIMAF(true, &cfg, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := func(g, rp, from string) {
		t.Helper()
		if a := p.groupRP(ip(g)); a.RP != rp || a.Source != from {
			t.Errorf("%s: %+v, want %s from %s", g, a, rp, from)
		}
	}
	want("ff1e::1", "2001:db8::9", "static")
	want("ff7e:140:2001:db8:1::5", "2001:db8:1::1", "embedded") // before the RP for everything
	want("ff7e:140:2001:db8:5::5", "2001:db8::8", "static")     // configured for these very groups
	// a router named by a group serves it only if it is configured as that RP
	p.own = map[netip.Addr]bool{ip("2001:db8:1::1"): true}
	want("ff7e:140:2001:db8:1::5", "2001:db8::9", "static")
	cfg.RPs = append(cfg.RPs, PIMRPConf{Address: "2001:db8:1::1", PIMGroups: PIMGroups{Group: "ff7e:140:2001:db8:1::/80"}})
	p.setConfig(&cfg)
	want("ff7e:140:2001:db8:1::5", "2001:db8:1::1", "static")
	p.own = nil
	cfg.NoEmbeddedRP = true
	want("ff7e:140:2001:db8:2::5", "2001:db8::9", "static")
}

func TestMRT6Structures(t *testing.T) {
	if b := mif6ctl(3, 0x102, false); len(b) != 12 || b[0] != 3 || b[2] != 0 || b[3] != 1 || b[4] != 2 || b[5] != 1 {
		t.Errorf("mif6ctl % x", b)
	}
	if b := mif6ctl(31, 5, true); b[2] != 1 || b[4] != 0 {
		t.Errorf("register mif6ctl % x", b)
	}
	b := mf6cctl(ip("2001:db8::1"), ip("ff1e::2"), 4, []int{0, 9, 31})
	if len(b) != 92 || b[0] != 10 || b[23] != 1 || b[28] != 10 || b[36] != 0xff || b[51] != 2 || b[56] != 4 || hex.EncodeToString(b[60:64]) != "01020080" {
		t.Errorf("mf6cctl % x", b)
	}
	msg := append([]byte{0, 1, 2, 0, 0, 0, 0, 0}, nullRegisterPacket(ip("2001:db8::1"), ip("ff1e::2"))[8:]...)
	if e, ok := parseMRT6Msg(msg); !ok || e.Kind != mrNoCache || e.Vif != 2 || e.Src != ip("2001:db8::1") || e.Grp != ip("ff1e::2") {
		t.Errorf("%+v %v", e, ok)
	}
	msg[1] = 3
	if _, ok := parseMRT6Msg(msg); ok {
		t.Error("a whole-packet upcall without its packet")
	}
	if e, ok := parseMRT6Msg(append(msg, dataPacket(ip("2001:db8::1"), ip("ff1e::2"))...)); !ok || e.Kind != mrWholePkt || len(e.Pkt) != 48 {
		t.Errorf("%+v %v", e, ok)
	}
}

func TestTentativeAddress(t *testing.T) {
	const text = "fe800000000000000000000000000001 02 40 20 c0     eth0\nfe800000000000000000000000000002 02 40 20 80     eth0\n" +
		"fe800000000000000000000000000001 03 40 20 80     eth1\nfe800000000000000000000000000003 02 40 20 88     eth0\n"
	for a, want := range map[string]bool{"fe80::1": true, "fe80::2": false, "fe80::3": true, "fe80::9": false} {
		if tentativeIn(text, "eth0", ip(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
	if tentativeIn(text, "eth1", ip("fe80::1")) {
		t.Error("another interface's flags")
	}
}

// newPIM6Line is newPIMLine for IPv6; routes have link-local next hops.
func newPIM6Line(t *testing.T, cfg PIMConfig) *pimLine {
	l := newPIMLab(t)
	l.v6 = true
	rt := func(p, nh, ifn string) pimRoute { return pimRoute{netip.MustParsePrefix(p), ip(nh), ifn} }
	x := &pimLine{l: l}
	x.r1 = l.router("R1", "1.1.1.1", cfg, []pimRoute{rt("2001:db8:3::/64", "fe80::2", "R1-b"), rt("2001:db8:23::/64", "fe80::2", "R1-b")},
		pimLabIf{seg: "src", addr: "2001:db8:1::1/64"}, pimLabIf{seg: "l12", addr: "2001:db8:12::1/64"})
	x.r2 = l.router("R2", "2.2.2.2", cfg, []pimRoute{rt("2001:db8:1::/64", "fe80::1", "R2-a"), rt("2001:db8:3::/64", "fe80::3", "R2-b")},
		pimLabIf{seg: "l12", addr: "2001:db8:12::2/64"}, pimLabIf{seg: "l23", addr: "2001:db8:23::2/64"})
	x.r3 = l.router("R3", "3.3.3.3", cfg, []pimRoute{rt("2001:db8:1::/64", "fe80::2", "R3-a"), rt("2001:db8:12::/64", "2001:db8:23::2", "R3-a")},
		pimLabIf{seg: "l23", addr: "2001:db8:23::3/64"}, pimLabIf{seg: "rcv", addr: "2001:db8:3::3/64"})
	x.src = l.host("src", "fe80::100")
	x.rcv = l.host("rcv", "fe80::200")
	waitFor(t, 10*time.Second, "neighbors", func() bool {
		return len(x.r1.status().Neighbors) == 1 && len(x.r2.status().Neighbors) == 2 && len(x.r3.status().Neighbors) == 1
	})
	return x
}

func TestPIM6Trees(t *testing.T) {
	t.Parallel()
	const src = "2001:db8:1::100"
	x := newPIM6Line(t, PIMConfig{RPs: []PIMRPConf{{Address: "2001:db8:12::2"}}})
	if n := x.r1.status().Neighbors[0]; n.Address != "fe80::2" {
		t.Errorf("neighbor %+v", n)
	}
	// source-specific, any source with MLDv2 and with MLDv1
	x.rcv.join("ff3e::1:1", true, src)
	x.rcv.join("ff1e::2", true)
	x.rcv.join("ff1e::3", false)
	waitFor(t, 15*time.Second, "(*,G) at the RP", func() bool {
		n := 0
		for _, m := range x.r2.status().Mroutes {
			if m.Source == "*" && len(m.Outgoing) == 1 {
				n++
			}
		}
		return n == 2
	})
	for _, g := range []string{"ff3e::1:1", "ff1e::2", "ff1e::3", "ff3e::9"} {
		x.l.stream("src", src, g)
	}
	waitFor(t, 20*time.Second, "data at the receiver", func() bool {
		return x.rcv.got(src, "ff3e::1:1") > 3 && x.rcv.got(src, "ff1e::2") > 3 && x.rcv.got(src, "ff1e::3") > 3
	})
	waitFor(t, 20*time.Second, "register-stop at the first-hop router", func() bool {
		x.r1.pim.mu.Lock()
		defer x.r1.pim.mu.Unlock()
		sg := x.r1.pim.sgs[sgKey{ip(src), ip("ff1e::2")}]
		return sg != nil && sg.fhr && !sg.regStop.IsZero()
	})
	versions := map[string]int{}
	for _, g := range x.r3.status().Groups {
		versions[g.Group] = g.Version
	}
	if want := map[string]int{"ff3e::1:1": 2, "ff1e::2": 2, "ff1e::3": 1}; !reflect.DeepEqual(versions, want) {
		t.Errorf("groups %v, want %v", versions, want)
	}
	if x.rcv.got(src, "ff3e::9") != 0 || x.l.wire("l12", src, "ff3e::9") != 0 {
		t.Error("a source-specific group nobody asked for was forwarded")
	}
	x.rcv.leave("ff1e::2")
	x.rcv.leave("ff1e::3")
	waitFor(t, 20*time.Second, "state gone after the leaves", func() bool {
		for _, m := range x.r3.status().Mroutes {
			if m.Source == "*" {
				return false
			}
		}
		return true
	})
}

// The group names its RP: only the RP itself is configured.
func TestPIM6EmbeddedRPTree(t *testing.T) {
	t.Parallel()
	const src, g = "2001:db8:1::100", "ff7e:240:2001:db8:12::77" // RP 2001:db8:12::2, which is R2
	x := newPIM6Line(t, PIMConfig{})
	if err := x.r2.pim.Reconfigure(&PIMConfig{Interfaces: x.r2.pim.cfg.Interfaces, RPs: []PIMRPConf{{Address: "2001:db8:12::2", PIMGroups: PIMGroups{Group: "ff7e:240:2001:db8:12::/80"}}}}, ip("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	x.rcv.join(g, true)
	x.l.stream("src", src, g)
	waitFor(t, 20*time.Second, "data at the receiver", func() bool { return x.rcv.got(src, g) > 3 })
	if x.r1.pim.groupRP(ip(g)).Source != "embedded" {
		t.Error("r1 did not take the RP from the group")
	}
}

func TestPIM6BSR(t *testing.T) {
	t.Parallel()
	x := newPIM6Line(t, PIMConfig{})
	cfg := PIMConfig{Interfaces: x.r2.pim.cfg.Interfaces, BSRCandidate: &PIMBSRConf{Address: "2001:db8:12::2"},
		RPCandidates: []PIMRPCandConf{{Address: "2001:db8:23::2", PIMGroups: PIMGroups{Group: "ff1e::/16"}}}}
	if err := x.r2.pim.Reconfigure(&cfg, ip("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*pimLabRouter{x.r1, x.r3} {
		waitFor(t, 15*time.Second, "RP learned", func() bool {
			a := r.pim.groupRP(ip("ff1e::1"))
			return a.RP == "2001:db8:23::2" && a.Source == "bootstrap" && a.HashLen == 126
		})
	}
}

const pim6IOS = `hostname r1
router-id 1.1.1.1
ip routing
vrf definition red
!
interface eth0
 ipv6 address 2001:db8:1::1/64
 ipv6 pim dr-priority 5
 ipv6 pim hello-interval 10
 ipv6 pim bsr border
 ipv6 mld query-interval 60
 ipv6 mld query-max-response-time 5
!
interface eth1
 ipv6 address 2001:db8:2::1/64
 no ipv6 pim
!
interface eth2
 vrf forwarding red
 ipv6 address 2001:db8:3::1/64
!
interface eth3
 ipv6 pim
!
interface eth4
 ip address 10.0.0.1 255.255.255.0
!
interface Loopback0
 ipv6 address 2001:db8::1/128
!
ipv6 access-list RPS
 permit ipv6 any ff1e::/16
!
ipv6 multicast-routing
ipv6 pim rp-address 2001:db8::1
ipv6 pim rp-address 2001:db8::1 RPS
ipv6 pim rp-address 2001:db8::2 ff18::/16
no ipv6 pim rp embedded
ipv6 pim bsr candidate bsr 2001:db8::1 100 priority 7
ipv6 pim bsr candidate rp 2001:db8::1 group-list RPS interval 30 priority 9
ipv6 pim anycast-rp 2001:db8::1 2001:db8::11
ipv6 pim spt-threshold infinity
ipv6 multicast-routing vrf red
ipv6 pim vrf red rp-address 2001:db8:3::1
end
`

func TestPIM6IOSRoundTrip(t *testing.T) {
	c, err := parseIOS(pim6IOS)
	if err != nil {
		t.Fatal(err)
	}
	names := func(vrf string) (out []string) {
		if pc := c.pim6Conf(vrf); pc != nil {
			for _, i := range pc.Interfaces {
				out = append(out, i.Name)
			}
		}
		return out
	}
	if got := names(""); !reflect.DeepEqual(got, []string{"eth0", "eth3"}) {
		t.Errorf("interfaces %v", got)
	}
	if got := names("red"); !reflect.DeepEqual(got, []string{"eth2"}) {
		t.Errorf("interfaces in red %v", got)
	}
	pc, lists := c.pimResolved(c.pimConf(true, ""), true)
	if len(lists["RPS"]) != 1 || lists["RPS"][0].Prefix.String() != "ff1e::/16" || !pc.NoEmbeddedRP || *pc.BSRCandidate.HashLen != 100 || pc.BSRCandidate.Priority != 7 {
		t.Errorf("%+v %v", pc, lists)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.PIM6, again.PIM6) || !reflect.DeepEqual(c.VRFs, again.VRFs) {
		t.Errorf("round trip changed the configuration:\n%s", text)
	}
	for _, l := range strings.Split(pim6IOS, "\n") {
		if strings.Contains(l, "ipv6 pim") || strings.Contains(l, "ipv6 mld") || strings.Contains(l, "ipv6 multicast") {
			if !strings.Contains(text, l+"\n") {
				t.Errorf("not rendered: %q", l)
			}
		}
	}
	// without the global command nothing runs, whatever else is configured
	off, err := parseIOS(strings.ReplaceAll(pim6IOS, "ipv6 multicast-routing\n", ""))
	if err != nil || off.pimConf(true, "") != nil || off.pimConf(true, "red") == nil {
		t.Errorf("runs without ipv6 multicast-routing: %v", err)
	}
}

func TestPIM6ConfigValidation(t *testing.T) {
	for name, c := range map[string]PIMConfig{
		"ipv4 rp":        {RPs: []PIMRPConf{{Address: "10.0.0.1"}}},
		"link-local rp":  {RPs: []PIMRPConf{{Address: "fe80::1"}}},
		"ipv4 range":     {RPs: []PIMRPConf{{Address: "2001:db8::1", PIMGroups: PIMGroups{Group: "239.0.0.0/8"}}}},
		"auto-rp":        {AutoRP: &PIMAutoRPConf{Listener: true}},
		"ssm range":      {SSMRange: "ff3e::/32"},
		"ipv4 candidate": {BSRCandidate: &PIMBSRConf{Address: "10.0.0.1"}},
	} {
		if err := c.validateAF(true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCLIShowPIM6(t *testing.T) {
	_, c, out := newFakeRouter(t)
	wantLines(t, cliRun(t, c, out, "show ipv6 pim neighbor"), "Neighbor Address", "fe80::2", "eth0", "1 / DR")
	wantLines(t, cliRun(t, c, out, "show ipv6 pim interface"), "fe80::1", "DR Address")
	wantLines(t, cliRun(t, c, out, "show ipv6 pim group-map"), "Group(s) ff00::/8, Static", "RP 2001:db8::9", "ff70::/12, Embedded: the RP named by the group", "SSM range ff3x::/32")
	wantLines(t, cliRun(t, c, out, "show ipv6 pim group-map ff1e::1"), "RP 2001:db8::9 (static) for group ff1e::1")
	wantLines(t, cliRun(t, c, out, "show ipv6 mroute"), "(*, ff1e::1)", "RP 2001:db8::9", "RPF nbr fe80::2", "Outgoing interface list:")
	wantLines(t, cliRun(t, c, out, "show ipv6 mroute ff1e::1 count"), "")
	wantLines(t, cliRun(t, c, out, "show ipv6 mld groups"), "ff1e::1", "EXCLUDE", "v2")
	wantLines(t, cliRun(t, c, out, "show ipv6 mld interface"), "fe80::1", "v2")
	wantLines(t, cliRun(t, c, out, "show ipv6 pim bsr election"), "No bootstrap router known")
	// the IPv4 commands still ask the IPv4 instance
	wantLines(t, cliRun(t, c, out, "show ip pim neighbor"), "10.0.0.2")
}
