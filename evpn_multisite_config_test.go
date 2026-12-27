package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const msConfigText = `hostname gw1
l2vpn router-id 10.0.0.1
!
interface eth0
 ip address 10.1.1.1 255.255.255.0
 mpls ip
!
mpls ldp router-id 10.0.0.1
!
router bgp 65000
 bgp router-id 10.0.0.1
 neighbor 10.0.0.9 remote-as 65000
 address-family l2vpn evpn
  neighbor 10.0.0.9 activate
!
l2vpn evpn
 vtep source 10.0.0.1
 vni 10100
  route-target both 65000:10100
!
l2vpn evpn instance 10 vlan-based
 route-target both 65000:10
!
l2vpn vfi context SITES
 vpn id 30
 member 10.0.3.1 encapsulation mpls
!
bridge-domain 10
 member eth1
 member vni 10100
 member evpn-instance 10
 member vfi SITES
!
evpn multisite border-gateway 281474976710655
`

func TestMultisiteConfig(t *testing.T) {
	c := mustParse(t, msConfigText)
	if c.EVPN.Site != multisiteMaxID {
		t.Fatalf("site %d", c.EVPN.Site)
	}
	text := renderIOS(c)
	wantLines(t, text, "evpn multisite border-gateway 281474976710655", " member vni 10100", " member evpn-instance 10", " member vfi SITES")
	if again := renderIOS(mustParse(t, text)); again != text {
		t.Fatalf("not the same after loading:\n%s\n---\n%s", text, again)
	}
	ps := planGateways(c)
	if len(ps) != 1 || ps[0].VNI != 10100 || ps[0].BD != 10 || ps[0].EVI != 10 || !ps[0].PWs || !slices.Equal(ps[0].ACs, []string{"eth1"}) {
		t.Fatalf("plan %+v", ps)
	}
	if c.vniBridges() {
		t.Fatal("the instance makes the bridge")
	}
	if i := slices.IndexFunc(c.evpnVNIs(), func(v EVPNVNIConf) bool { return v.Bridge == "l2bd10" }); i != 0 {
		t.Fatalf("bridge of the vni: %+v", c.evpnVNIs())
	}
	if c.EVPN.VNIs[0].Bridge != "" {
		t.Fatal("the configuration itself was changed")
	}

	acc := strings.Replace(strings.Replace(msConfigText, "member vfi", "member access-vfi", 1), " member evpn-instance 10\n", "", 1)
	c = mustParse(t, acc)
	if !strings.Contains(renderIOS(c), " member access-vfi SITES") || !c.vniBridges() {
		t.Fatalf("access-vfi:\n%s", renderIOS(c))
	}
	for name, bad := range map[string]string{
		"access-vfi with an instance": strings.Replace(msConfigText, "member vfi", "member access-vfi", 1),
		"two bridge domains":          msConfigText + "bridge-domain 11\n member vni 10100\n",
		"ports of the vni":            strings.Replace(msConfigText, "  route-target both 65000:10100\n", "  member interface eth2\n", 1),
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMultisiteIdle(t *testing.T) {
	for cut, want := range map[string]string{
		" vni 10100\n  route-target both 65000:10100\n":                    "vni 10100 is not configured",
		" vtep source 10.0.0.1\n":                                          "no vtep source",
		"l2vpn evpn instance 10 vlan-based\n route-target both 65000:10\n": "evpn-instance 10 is not configured",
	} {
		if !strings.Contains(msConfigText, cut) {
			t.Fatal(cut)
		}
		c, err := parseIOS(strings.Replace(msConfigText, cut, "", 1))
		if err != nil {
			t.Errorf("without %q: %v", cut, err)
			continue
		}
		if st := multisiteStatus(nil, c); len(st.Idle) != 1 || !strings.Contains(st.Idle[0].Why, want) {
			t.Errorf("without %q: %+v, want %q", cut, st.Idle, want)
		}
	}
	if st := multisiteStatus(nil, mustParse(t, msConfigText)); len(st.Idle) != 0 {
		t.Errorf("complete, but idle: %+v", st.Idle)
	}
}

func TestMultisiteProbe(t *testing.T) {
	for _, p := range []gwProbe{
		{Site: multisiteMaxID, Router: ip("10.0.0.1"), VTEP: ip("10.0.0.1"), Side: gwSideM, Bye: true},
		{Router: ip("10.0.0.2"), VTEP: ip("2001:db8::2")},
	} {
		b := p.frame()
		if len(b) != gwFrameLen || !isProbeMAC(hwText(b[6:12])) {
			t.Fatalf("% x", b)
		}
		if got, ok := parseProbe(b); !ok || got != p {
			t.Fatalf("%+v, want %+v", got, p)
		}
		for i := range b[:42] {
			parseProbe(b[:i])
			c := bytes.Clone(b)
			c[i] ^= 0xff
			parseProbe(c)
		}
	}
	if e := multisiteESI(100); e.String() != "03:00:00:00:00:00:64:00:03:09" {
		t.Fatalf("esi %s", e)
	}
}

func TestMultisiteGates(t *testing.T) {
	g := newBDGates()
	kicks, wakes := 0, 0
	g.watch(func() { wakes++ })
	if !g.confirmed(10) || len(g.peers(10)) > 0 {
		t.Fatal("without a manager nothing forwards")
	}
	g.attach(func() { kicks++ })
	g.set(10, true)
	g.set(10, true)
	if kicks != 1 || g.confirmed(10) {
		t.Fatalf("closed: %d kicks", kicks)
	}
	old := map[int]bdGate{} // a pass that began before
	g.done(old, nil)
	if g.confirmed(10) {
		t.Fatal("confirmed by a pass that did not know")
	}
	wakes = 0
	g.done(g.view(), map[int]map[netip.Addr]bool{10: {ip("10.0.3.1"): true}})
	if !g.confirmed(10) || !g.peers(10)[ip("10.0.3.1")] || wakes != 1 {
		t.Fatalf("not confirmed, or not told (%d)", wakes)
	}
	pe := ip("10.0.2.1")
	g.set(10, false)
	g.setPEs(10, map[netip.Addr]bool{pe: true})
	v := g.view()[10]
	if v.why(pe) == "" || v.why(ip("10.0.3.1")) != "" || g.confirmed(10) {
		t.Fatalf("%+v", v)
	}
}

func TestMultisiteShow(t *testing.T) {
	w := newMSNet(t, 1, msModes("mpls"))
	defer w.close()
	w.place()
	w.pass(20 * time.Second)
	w.announce()
	w.pass(4 * time.Second)
	st := w.nodes[gA].x.MultisiteStatus()
	if len(st.Domains) != 1 || !st.Domains[0].Forwards || st.Domains[0].VTEPs != 2 || st.Domains[0].PEs != 3 || len(st.Domains[0].MACs) != len(w.names) {
		t.Fatalf("%+v", st)
	}
	st.Idle = []MultisiteIdle{{BD: 11, VNI: 10111, Why: "no router bgp"}}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(st) }))
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "gw1", clock: time.Now}
	text := cliRun(t, c, out, "show evpn multisite")
	wantLines(t, text, "Site: 100, segment 03:00:00:00:00:00:64:00:03:09, ready", "Other gateways: 10.0.0.2",
		"Bridge-domain 10: vni 10100 - evpn-instance 10100", "Role: forwards", "MTU: vxlan 1450, mpls 1500", "% Warning: the sides have different MTUs", "idle: no router bgp")
	text = cliRun(t, c, out, "show evpn multisite mac")
	wantLines(t, text, "vxlan", "mpls", "local")
}

// The example of docs/evpn-multisite.md and the lab's routers load, and nothing in them is left out.
func TestMultisiteExamples(t *testing.T) {
	texts := map[string]string{}
	doc, err := os.ReadFile("docs/evpn-multisite.md")
	if err != nil && !os.IsNotExist(err) { // docs/ is not part of the Docker image build
		t.Fatal(err)
	}
	if err == nil {
		_, example, _ := strings.Cut(string(doc), "```\n")
		example, _, _ = strings.Cut(example, "```")
		base, _, _ := strings.Cut(msConfigText, "\nl2vpn evpn\n") // up to the BGP neighbor
		texts["documentation"] = base + "\n" + regexp.MustCompile(` +! .*`).ReplaceAllString(example, "") + "end\n"
	}
	for _, f := range []string{"gw1", "gw2", "pe3", "pe4"} {
		b, err := os.ReadFile("lab/evpn-interwork/" + f + ".cfg")
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(b)
	}
	for name, text := range texts {
		c, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		joined := 0
		for i := range c.L2VPN.BridgeDomains {
			b := &c.L2VPN.BridgeDomains[i]
			if b.VNI == 0 {
				continue
			}
			joined++
			if why := c.multisiteIdle(b); why != "" {
				t.Errorf("%s: bridge-domain %d does not join its sides: %s", name, b.ID, why)
			}
		}
		if want := map[string]int{"documentation": 1, "gw1": 2, "gw2": 2}[name]; joined != want || (want > 0) != (c.EVPN != nil && c.EVPN.Site == 100) {
			t.Errorf("%s: %d bridge domains with a VNI, want %d; %+v", name, joined, want, c.EVPN)
		}
		if _, idle := planEVPNMPLS(c); len(idle) != 0 {
			t.Errorf("%s: instances that do not run: %+v", name, idle)
		}
	}
}

// A type 1 route whose label a route reflector has cleared belongs to the VNI of its route targets.
func TestADRouteWithoutLabel(t *testing.T) {
	b, _, _ := policyBGP(t, nil, NeighborConfig{})
	vni := func(n uint32, rt string) EVPNVNIConf { return EVPNVNIConf{VNI: n, RouteTarget: rt} }
	e, err := newEVPN(&EVPNConfig{VTEP: "10.0.0.1", VNIs: []EVPNVNIConf{vni(100, "65000:1"), vni(200, "65000:2"), vni(201, "65000:2")}}, b, ip("10.0.0.1"), newFakeDP())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		label, rd uint32
		rt        uint32
		want      uint32
	}{
		{100, 7, 1, 100}, {0, 7, 1, 100}, {200, 7, 1, 0}, // the label decides
		{0, 200, 2, 200}, {0, 201, 2, 201}, {0, 7, 2, 0}, // one of two, by the RD
		{0, 100, 3, 0},
	} {
		n, extra := (&evpnRoute{Type: evpnEthAD, RD: rdIP(ip("10.0.0.2"), uint16(x.rd)), ESI: multisiteESI(5), Labels: []uint32{x.label}}).nlri()
		r, ok := e.resolveES(n, &bgpPath{src: &session{}, extra: extra, Attrs: &pathAttrs{NextHop: ip("10.0.0.2"),
			ExtCommunities: []uint64{routeTarget(65000, x.rt), l2AttrEC(gwFwd, 0), encapVXLAN()}}})
		if ok != (x.want != 0) || r.vni != x.want || ok && r.role != gwFwd {
			t.Errorf("%+v: vni %d flags %d, %v", x, r.vni, r.role, ok)
		}
	}
}

// A label path over a link that is down is none, and whoever follows the paths hears of it.
func TestLiveTransport(t *testing.T) {
	m := newMainRIB(&fakeFIB{routes: map[netip.Prefix]Route{}})
	m.Set(&Route{Prefix: pfx("10.0.0.0/24"), Proto: "connected", Ifindex: 7})
	ch := m.Subscribe()
	a := ip("10.0.0.9")
	for _, down := range []bool{false, true, false} {
		m.FailLink(7, down)
		if got := len(m.LiveTransport(a)); got != int(b2i(!down)) || len(m.Transport(a)) != 1 {
			t.Errorf("link down %v: %d live paths, %d paths", down, got, len(m.Transport(a)))
		}
		if down {
			select {
			case <-ch:
			default:
				t.Error("nobody hears of the link")
			}
		}
	}
	// a gateway with a host route of its own that names no interface
	m.Set(&Route{Prefix: pfx("10.0.0.9/32"), Proto: "ospf", NextHop: a})
	m.Set(&Route{Prefix: pfx("192.0.2.9/32"), Proto: "ospf", NextHop: a})
	for _, down := range []bool{true, false} {
		m.FailLink(7, down)
		if got := len(m.LiveTransport(ip("192.0.2.9"))); got != int(b2i(!down)) {
			t.Errorf("through a next hop, link down %v: %d live paths", down, got)
		}
	}
}

// Settings of "l2vpn evpn" keep their header when there is nothing else in the block.
func TestEVPNHeaderOfSettingsAlone(t *testing.T) {
	base := "hostname gw\nrouter bgp 65000\n bgp router-id 10.0.0.1\n!\n"
	dup := "l2vpn evpn\n mac duplication limit 10 time 60 freeze permanent\n!\n"
	for _, more := range []string{
		"evpn multisite border-gateway 7\n!\n",
		"l2vpn evpn instance 10 vlan-based\n route-target both 65000:10\n!\n",
	} {
		c, err := parseIOS(base + dup + more)
		if err != nil {
			t.Fatal(err)
		}
		text := renderIOS(c)
		if !strings.Contains(text, "l2vpn evpn\n mac duplication limit 10 time 60") {
			t.Fatalf("the setting has lost its header:\n%s", text)
		}
		if back, err := parseIOS(text); err != nil || back.EVPN == nil || back.EVPN.MACDuplication == nil {
			t.Errorf("not read back: %v\n%s", err, text)
		}
	}
}

func TestMultisiteMulticastFloods(t *testing.T) {
	c := mustParse(t, strings.Replace(msConfigText, " vni 10100\n", " vni 10100\n  multicast advertise enable\n", 1))
	if !c.hasEVPNMcast() || len(planMcast(c)) != 0 {
		t.Fatalf("plan %+v", planMcast(c))
	}
	if st := c.mcastFlooding(EVPNMcastStatus{}); len(st.VNIs) != 1 || st.VNIs[0].State != "flooding" || !strings.Contains(st.VNIs[0].Reason, "bridge-domain 10") {
		t.Fatalf("status %+v", st)
	}
}
